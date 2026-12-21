# AWS-side detective guardrails (account wide, stay on between sessions).

# Strong passwords and no reuse for any IAM user who signs in to the console.
resource "aws_iam_account_password_policy" "this" {
  minimum_password_length        = 16
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  password_reuse_prevention      = 24
  max_password_age               = 90
}

# ---------------------------------------------------------------------------------------------------------------
# GuardDuty: reads CloudTrail, VPC flow logs, DNS logs, EKS audit logs, RDS logins and Lambda network activity
# and raises findings (crypto-mining, credential misuse, odd API calls). Runtime monitoring stays off: Falco does that
# inside the cluster without an extra AWS agent pod. Phase 6 sends the findings to Microsoft Sentinel.
# ---------------------------------------------------------------------------------------------------------------
resource "aws_guardduty_detector" "this" {
  count                        = var.enable_guardduty ? 1 : 0
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

resource "aws_guardduty_detector_feature" "this" {
  for_each = var.enable_guardduty ? {
    S3_DATA_EVENTS         = "ENABLED"
    EKS_AUDIT_LOGS         = "ENABLED"
    RDS_LOGIN_EVENTS       = "ENABLED"
    LAMBDA_NETWORK_LOGS    = "ENABLED"
    EBS_MALWARE_PROTECTION = "DISABLED"
    RUNTIME_MONITORING     = "DISABLED"
  } : {}

  detector_id = aws_guardduty_detector.this[0].id
  name        = each.key
  status      = each.value
}

# ---------------------------------------------------------------------------------------------------------------
# AWS Config + Security Hub CSPM: checks the account against AWS Foundational Security Best Practices.
# Config records only the resource types those checks need, once a day, so sessions that create and delete
# ~150 resources do not run up per-item charges.
# ---------------------------------------------------------------------------------------------------------------
resource "aws_s3_bucket" "config" {
  count  = var.enable_security_hub ? 1 : 0
  bucket = "zta-config-${local.account_id}"
}

resource "aws_s3_bucket_ownership_controls" "config" {
  count  = var.enable_security_hub ? 1 : 0
  bucket = aws_s3_bucket.config[0].id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "config" {
  count                   = var.enable_security_hub ? 1 : 0
  bucket                  = aws_s3_bucket.config[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

#trivy:ignore:AVD-AWS-0132 SSE-S3 is enough for Config snapshots; a customer KMS key would cost $1/month.
resource "aws_s3_bucket_server_side_encryption_configuration" "config" {
  count  = var.enable_security_hub ? 1 : 0
  bucket = aws_s3_bucket.config[0].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

#trivy:ignore:AVD-AWS-0090 Config snapshots are rewritten daily; versions would only add storage.
resource "aws_s3_bucket_lifecycle_configuration" "config" {
  count  = var.enable_security_hub ? 1 : 0
  bucket = aws_s3_bucket.config[0].id
  rule {
    id     = "expire-after-30-days"
    status = "Enabled"
    filter {}
    expiration {
      days = 30
    }
  }
}

data "aws_iam_policy_document" "config_bucket" {
  count = var.enable_security_hub ? 1 : 0

  statement {
    sid       = "AWSConfigBucketCheck"
    actions   = ["s3:GetBucketAcl", "s3:ListBucket"]
    resources = [aws_s3_bucket.config[0].arn]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid       = "AWSConfigBucketDelivery"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.config[0].arn}/AWSLogs/${local.account_id}/Config/*"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.config[0].arn,
      "${aws_s3_bucket.config[0].arn}/*",
    ]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "config" {
  count      = var.enable_security_hub ? 1 : 0
  bucket     = aws_s3_bucket.config[0].id
  policy     = data.aws_iam_policy_document.config_bucket[0].json
  depends_on = [aws_s3_bucket_public_access_block.config]
}

data "aws_iam_policy_document" "config_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "config" {
  count              = var.enable_security_hub ? 1 : 0
  name               = "zta-config-recorder"
  assume_role_policy = data.aws_iam_policy_document.config_trust.json
}

resource "aws_iam_role_policy_attachment" "config" {
  count      = var.enable_security_hub ? 1 : 0
  role       = aws_iam_role.config[0].name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_config_configuration_recorder" "this" {
  count    = var.enable_security_hub ? 1 : 0
  name     = "zta"
  role_arn = aws_iam_role.config[0].arn

  recording_group {
    all_supported = false
    resource_types = [
      "AWS::CloudTrail::Trail",
      "AWS::EC2::SecurityGroup",
      "AWS::EC2::VPC",
      "AWS::ECR::Repository",
      "AWS::EKS::Cluster",
      "AWS::ElasticLoadBalancingV2::LoadBalancer",
      "AWS::IAM::Policy",
      "AWS::IAM::Role",
      "AWS::IAM::User",
      "AWS::KMS::Key",
      "AWS::Lambda::Function",
      "AWS::RDS::DBInstance",
      "AWS::S3::Bucket",
      "AWS::WAFv2::WebACL",
    ]
    recording_strategy {
      use_only = "INCLUSION_BY_RESOURCE_TYPES"
    }
  }

  recording_mode {
    recording_frequency = "DAILY"
  }
}

resource "aws_config_delivery_channel" "this" {
  count          = var.enable_security_hub ? 1 : 0
  name           = "zta"
  s3_bucket_name = aws_s3_bucket.config[0].bucket
  depends_on     = [aws_config_configuration_recorder.this, aws_s3_bucket_policy.config]
}

resource "aws_config_configuration_recorder_status" "this" {
  count      = var.enable_security_hub ? 1 : 0
  name       = aws_config_configuration_recorder.this[0].name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.this]
}

resource "aws_securityhub_account" "this" {
  count                     = var.enable_security_hub ? 1 : 0
  enable_default_standards  = false
  control_finding_generator = "SECURITY_CONTROL"
  auto_enable_controls      = true
  depends_on                = [aws_config_configuration_recorder_status.this]
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  count         = var.enable_security_hub ? 1 : 0
  standards_arn = "arn:${data.aws_partition.current.partition}:securityhub:${var.region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.this]
}
