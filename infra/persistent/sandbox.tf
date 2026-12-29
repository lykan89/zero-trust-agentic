# The code sandbox (run_python) as a Lambda function. It lives in this stack, not the session stack, because an
# idle Lambda and an empty VPC cost nothing, and a Lambda inside a VPC can take 20+ minutes to release its network
# interface on delete, which would slow every `down.sh`.
#
#   - its own VPC with one subnet, no internet gateway, no NAT, no endpoints: there is nowhere to send anything
#   - a security group with no outbound rule at all (not even DNS)
#   - an execution role with which Lambda creates the function's network interface, and nothing else. Code inside the
#     function gets the same keys, so every call that comes from the function is denied, writing its log too (ADR 0050)
#   - signed: the zip is signed by AWS Signer (signer.tf) and the code signing config makes Lambda refuse any other
#   - tenant isolation: Lambda never reuses an environment for another tenant id, and services/sandbox.py sends one
#     id per person. AWS sets this only when a function is created: changing it later replaces the function
#   - no tenant isolation in this AWS account (var.sandbox_tenant_isolation = false): one function per demo user
#     instead (keycloak/realm-zta.json, as in the session stack). Two functions never share an environment
#   - Python 3.13 on arm64, 256 MB, 20 s; services/sandbox_lambda/handler.py runs each program as `python -I -`

data "archive_file" "sandbox" {
  type        = "zip"
  source_file = "${path.module}/../../services/sandbox_lambda/handler.py"
  output_path = "${path.module}/.build/sandbox.zip"
}

resource "aws_vpc" "sandbox" {
  cidr_block           = "10.50.0.0/24"
  enable_dns_support   = false
  enable_dns_hostnames = false
  tags                 = { Name = "zta-sandbox-isolated" }
}

resource "aws_subnet" "sandbox" {
  vpc_id            = aws_vpc.sandbox.id
  cidr_block        = "10.50.0.0/26"
  availability_zone = "${var.region}a"
  tags              = { Name = "zta-sandbox-isolated" }
}

resource "aws_default_security_group" "sandbox" {
  vpc_id = aws_vpc.sandbox.id # no rules: the default group allows nothing
}

resource "aws_security_group" "sandbox" {
  name        = "zta-sandbox-no-egress"
  description = "Code sandbox: no inbound and no outbound traffic"
  vpc_id      = aws_vpc.sandbox.id
  # No ingress and no egress blocks: Terraform removes AWS's default allow-all egress rule.
}

resource "aws_s3_object" "sandbox_zip" {
  bucket = aws_s3_bucket.lambda_artifacts.id
  key    = "unsigned/sandbox.zip"
  source = data.archive_file.sandbox.output_path
  etag   = data.archive_file.sandbox.output_md5

  depends_on = [aws_s3_bucket_versioning.lambda_artifacts]
}

resource "aws_signer_signing_job" "sandbox" {
  profile_name = aws_signer_signing_profile.sandbox.name

  source {
    s3 {
      bucket  = aws_s3_object.sandbox_zip.bucket
      key     = aws_s3_object.sandbox_zip.key
      version = aws_s3_object.sandbox_zip.version_id
    }
  }

  destination {
    s3 {
      bucket = aws_s3_bucket.lambda_artifacts.id
      prefix = "signed/"
    }
  }

  ignore_signing_job_failure = false
}

resource "aws_lambda_code_signing_config" "sandbox" {
  description = "zta sandbox: only code signed by the zta_sandbox profile"

  allowed_publishers {
    signing_profile_version_arns = [aws_signer_signing_profile.sandbox.version_arn]
  }

  policies {
    untrusted_artifact_on_deployment = "Enforce"
  }
}

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "sandbox" {
  name               = "zta-sandbox-exec"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

resource "aws_iam_role_policy_attachment" "sandbox_vpc" {
  role       = aws_iam_role.sandbox.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

# Gets nothing new: the role may not write into it (ADR 0050). infra/scripts/sandbox_keys.py tries to.
resource "aws_cloudwatch_log_group" "sandbox" {
  name              = "/aws/lambda/zta-sandbox"
  retention_in_days = 7
}

locals {
  sandbox_name = "zta-sandbox"

  # The name must be the one services/sandbox.py works out: a SHA-256 of ["organisation", "user"], so no names in AWS.
  sandbox_people = var.sandbox_tenant_isolation ? {} : {
    for u in jsondecode(file("${path.module}/../../keycloak/realm-zta.json")).users :
    "${local.sandbox_name}-${substr(sha256(format("[%q, %q]", u.attributes.tenant[0], u.username)), 0, 16)}" => "${u.attributes.tenant[0]}/${u.username}"
  }
  sandbox_functions = var.sandbox_tenant_isolation ? toset([local.sandbox_name]) : toset(keys(local.sandbox_people))
}

data "aws_iam_policy_document" "sandbox_code" {
  statement {
    sid    = "CodeMayDoNothing"
    effect = "Deny"

    actions   = ["*"]
    resources = ["*"]

    # AWS ties this to the function's keys, so it also holds when they are used from somewhere else (tried on AWS,
    # 2026-12-29). Lambda's own calls for the network interface don't have it (AWS: "Using source function ARN").
    condition {
      test     = "ArnLike"
      variable = "lambda:SourceFunctionArn"
      values   = ["arn:${data.aws_partition.current.partition}:lambda:${var.region}:${local.account_id}:function:${local.sandbox_name}*"]
    }
  }

  statement {
    sid    = "NoLog"
    effect = "Deny"

    # Lambda writes a function's log with the function's own keys, so whoever copies them could write into it too.
    actions   = ["logs:*"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "sandbox_code" {
  name   = "code-may-do-nothing"
  role   = aws_iam_role.sandbox.id
  policy = data.aws_iam_policy_document.sandbox_code.json
}

#trivy:ignore:AVD-AWS-0066 X-Ray tracing is not needed; the app traces each sandbox call on its side.
resource "aws_lambda_function" "sandbox" {
  for_each = local.sandbox_functions

  function_name           = each.key
  description             = "Runs untrusted Python for run_python: no network, no permissions, signed code only"
  role                    = aws_iam_role.sandbox.arn
  runtime                 = "python3.13"
  architectures           = ["arm64"]
  handler                 = "handler.handler"
  memory_size             = 256
  timeout                 = 20
  s3_bucket               = aws_signer_signing_job.sandbox.signed_object[0].s3[0].bucket
  s3_key                  = aws_signer_signing_job.sandbox.signed_object[0].s3[0].key
  code_signing_config_arn = aws_lambda_code_signing_config.sandbox.arn

  dynamic "tenancy_config" {
    for_each = var.sandbox_tenant_isolation ? [1] : []
    content {
      tenant_isolation_mode = "PER_TENANT"
    }
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.sandbox.name
  }

  vpc_config {
    subnet_ids         = [aws_subnet.sandbox.id]
    security_group_ids = [aws_security_group.sandbox.id]
  }

  depends_on = [aws_iam_role_policy_attachment.sandbox_vpc, aws_iam_role_policy.sandbox_code]
}
