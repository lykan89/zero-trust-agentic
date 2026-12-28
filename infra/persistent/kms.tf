# Customer-managed KMS keys ($1/month each). They live here, not in the session stack, so a key is not created
# and scheduled for deletion every session.

# Envelope encryption of Kubernetes Secrets in the EKS control plane (etcd).
resource "aws_kms_key" "eks_secrets" {
  description             = "zta: EKS Kubernetes Secrets encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

resource "aws_kms_alias" "eks_secrets" {
  name          = "alias/zta-eks-secrets"
  target_key_id = aws_kms_key.eks_secrets.key_id
}

# Vault in the cluster opens itself with this key, through Pod Identity (ADR 0045).
resource "aws_kms_key" "vault_unseal" {
  description             = "zta: Vault auto-unseal"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

resource "aws_kms_alias" "vault_unseal" {
  name          = "alias/zta-vault-unseal"
  target_key_id = aws_kms_key.vault_unseal.key_id
}

# The release key (ADR 0046). The private half never leaves KMS, and only the GitHub "sign" role may sign with it, in the
# one way the workflow does. Without this policy AWS leaves it to IAM, and then every administrator's login may sign, the
# one on your PC included. An administrator can still change the policy; that leaves an entry in CloudTrail.
data "aws_iam_policy_document" "release_signing" {
  statement {
    sid = "TheAccountLooksAfterTheKey"
    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${local.account_id}:root"]
    }
    actions = [
      "kms:CancelKeyDeletion",
      "kms:CreateAlias",
      "kms:DeleteAlias",
      "kms:DescribeKey",
      "kms:DisableKey",
      "kms:EnableKey",
      "kms:GetKeyPolicy",
      "kms:GetKeyRotationStatus",
      "kms:GetPublicKey",
      "kms:ListGrants",
      "kms:ListKeyPolicies",
      "kms:ListResourceTags",
      "kms:PutKeyPolicy",
      "kms:RevokeGrant",
      "kms:ScheduleKeyDeletion",
      "kms:TagResource",
      "kms:UntagResource",
      "kms:UpdateAlias",
      "kms:UpdateKeyDescription",
      "kms:Verify",
    ]
    resources = ["*"]
  }
  statement {
    sid = "OnlyTheApprovedWorkflowSigns"
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.github_sign.arn]
    }
    actions   = ["kms:Sign"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "kms:SigningAlgorithm"
      values   = ["ED25519_SHA_512"]
    }
    condition {
      test     = "StringEquals"
      variable = "kms:MessageType"
      values   = ["RAW"]
    }
  }
}

#trivy:ignore:AVD-AWS-0065 Asymmetric signing keys cannot be rotated automatically; rotate by making a new key.
resource "aws_kms_key" "release_signing" {
  description              = "zta: release manifest signing (Ed25519)"
  customer_master_key_spec = "ECC_NIST_EDWARDS25519"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 7
  policy                   = data.aws_iam_policy_document.release_signing.json
}

# The public half, which the app is told to trust (infra/session/app.tf).
data "aws_kms_public_key" "release_signing" {
  key_id = aws_kms_key.release_signing.arn
}

resource "aws_kms_alias" "release_signing" {
  name          = "alias/zta-release-signing"
  target_key_id = aws_kms_key.release_signing.key_id
}
