# GitHub Actions gets short-lived AWS credentials through OIDC: no AWS access keys are stored in GitHub.
# Each role trusts exactly one repository and one kind of run (pull request, or the main branch), and can do one job.

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

# GitHub's subject for a repository created after 15 July 2026 carries the owner's and the repository's numeric ids:
# repo:OWNER@OWNER-ID/REPO@REPO-ID:... A name can be given up and taken by someone else; an id cannot.
# To see this repository's prefix: gh api repos/OWNER/REPO/actions/oidc/customization/sub (sub_claim_prefix).
locals {
  github_name               = split("/", var.github_repository)
  github_subject_repository = "${local.github_name[0]}@${var.github_owner_id}/${local.github_name[1]}@${var.github_repository_id}"
  github_subjects = {
    pull_request = "repo:${local.github_subject_repository}:pull_request"
    main         = "repo:${local.github_subject_repository}:ref:refs/heads/main"
  }
}

data "aws_iam_policy_document" "github_trust" {
  for_each = local.github_subjects

  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [each.value]
    }
  }
}

# --- zta-github-plan: `terraform plan` on pull requests. Read-only, plus the lock file in the state bucket. ---
# Any workflow on a pull request from this repository's own branches can take this role, so it must not reach a secret.
# AWS's ReadOnlyAccess allows s3:Get* and ssm:Get*; the deny below wins over it. The session stack's state holds the
# token signing key and nearly every password, so its plan runs on the PC only, never in CI.
resource "aws_iam_role" "github_plan" {
  name                 = "zta-github-plan"
  assume_role_policy   = data.aws_iam_policy_document.github_trust["pull_request"].json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "github_plan_readonly" {
  role       = aws_iam_role.github_plan.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/ReadOnlyAccess"
}

data "aws_iam_policy_document" "github_plan_no_secrets" {
  statement {
    sid    = "NoSecretsInState"
    effect = "Deny"
    actions = [
      "s3:GetObject*",
    ]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::zta-tfstate-${local.account_id}/session.tfstate*"]
  }
  statement {
    sid    = "NoSecretStores"
    effect = "Deny"
    actions = [
      "kms:Decrypt",
      "secretsmanager:GetSecretValue",
      "ssm:GetParameter",
      "ssm:GetParameterHistory",
      "ssm:GetParameters",
      "ssm:GetParametersByPath",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "github_plan_no_secrets" {
  name   = "no-secrets"
  role   = aws_iam_role.github_plan.id
  policy = data.aws_iam_policy_document.github_plan_no_secrets.json
}

data "aws_iam_policy_document" "github_plan_lock" {
  statement {
    actions   = ["s3:PutObject", "s3:DeleteObject"]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::zta-tfstate-${local.account_id}/*.tflock"]
  }
}

resource "aws_iam_role_policy" "github_plan_lock" {
  name   = "state-lock"
  role   = aws_iam_role.github_plan.id
  policy = data.aws_iam_policy_document.github_plan_lock.json
}

# --- zta-github-push: push images to ECR, main branch only. ---
resource "aws_iam_role" "github_push" {
  name                 = "zta-github-push"
  assume_role_policy   = data.aws_iam_policy_document.github_trust["main"].json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "github_push" {
  statement {
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }
  statement {
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:BatchGetImage",
      "ecr:CompleteLayerUpload",
      "ecr:DescribeImages",
      "ecr:GetDownloadUrlForLayer",
      "ecr:InitiateLayerUpload",
      "ecr:PutImage",
      "ecr:UploadLayerPart",
    ]
    resources = [for r in aws_ecr_repository.this : r.arn]
  }
}

resource "aws_iam_role_policy" "github_push" {
  name   = "ecr-push"
  role   = aws_iam_role.github_push.id
  policy = data.aws_iam_policy_document.github_push.json
}

# --- zta-github-sign: sign a release with the KMS key (ADR 0046). ---
# Only for a job of the workflow sign-release as it is on main, in the environment "release", where a person has to
# approve it (B-204: with the trust above, every job on main could have taken this role). GitHub's subject names the
# environment then and no longer the branch, so the branch is asked for by itself. AWS checks these claims since 2026.
data "aws_iam_policy_document" "github_sign_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${local.github_subject_repository}:environment:release"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:ref"
      values   = ["refs/heads/main"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:job_workflow_ref"
      values   = ["${var.github_repository}/.github/workflows/sign-release.yml@refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "github_sign" {
  name                 = "zta-github-sign"
  assume_role_policy   = data.aws_iam_policy_document.github_sign_trust.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "github_sign" {
  statement {
    actions   = ["kms:Sign"]
    resources = [aws_kms_key.release_signing.arn]
  }
}

resource "aws_iam_role_policy" "github_sign" {
  name   = "kms-sign"
  role   = aws_iam_role.github_sign.id
  policy = data.aws_iam_policy_document.github_sign.json
}

# --- zta-github-eval: call the one verification model on Bedrock (nightly eval, second DeepEval judge). ---
resource "aws_iam_role" "github_eval" {
  name                 = "zta-github-eval"
  assume_role_policy   = data.aws_iam_policy_document.github_trust["main"].json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "github_eval" {
  statement {
    actions   = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
    resources = ["arn:${data.aws_partition.current.partition}:bedrock:${var.region}::foundation-model/${var.eval_model_id}"]
  }
}

resource "aws_iam_role_policy" "github_eval" {
  name   = "bedrock-invoke"
  role   = aws_iam_role.github_eval.id
  policy = data.aws_iam_policy_document.github_eval.json
}
