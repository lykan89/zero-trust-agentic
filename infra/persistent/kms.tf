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

# Vault auto-unseal (Phase 3): Vault in the cluster unseals itself with this key through Pod Identity.
resource "aws_kms_key" "vault_unseal" {
  description             = "zta: Vault auto-unseal"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

resource "aws_kms_alias" "vault_unseal" {
  name          = "alias/zta-vault-unseal"
  target_key_id = aws_kms_key.vault_unseal.key_id
}

# Release signing (Phase 2): the signed manifest moves from the Ed25519 key in .keys/ on your PC to this KMS key.
# The private half never leaves KMS; only the GitHub "sign" role may call kms:Sign with it.
#trivy:ignore:AVD-AWS-0065 Asymmetric signing keys cannot be rotated automatically; rotate by making a new key.
resource "aws_kms_key" "release_signing" {
  description              = "zta: release manifest signing (Ed25519)"
  customer_master_key_spec = "ECC_NIST_EDWARDS25519"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 7
}

resource "aws_kms_alias" "release_signing" {
  name          = "alias/zta-release-signing"
  target_key_id = aws_kms_key.release_signing.key_id
}
