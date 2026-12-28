# The session stack reads these through terraform_remote_state.
output "account_id" {
  value = local.account_id
}

output "eks_secrets_key_arn" {
  value = aws_kms_key.eks_secrets.arn
}

output "vault_unseal_key_arn" {
  value = aws_kms_key.vault_unseal.arn
}

output "release_signing_key_arn" {
  value = aws_kms_key.release_signing.arn
}

output "release_public_key" {
  description = "The release key's public half. Put it in the repository variable RELEASE_TRUSTED_KEY. It is not a secret."
  value       = data.aws_kms_public_key.release_signing.public_key
}

output "ecr_repository_urls" {
  value = { for k, r in aws_ecr_repository.this : k => r.repository_url }
}

output "github_role_arns" {
  description = "Put these in the GitHub workflows (role-to-assume). They are not secrets."
  value = {
    plan = aws_iam_role.github_plan.arn
    push = aws_iam_role.github_push.arn
    sign = aws_iam_role.github_sign.arn
    eval = aws_iam_role.github_eval.arn
  }
}

output "domain_name" {
  value = var.domain_name
}

output "zone_id" {
  value = try(data.aws_route53_zone.this[0].zone_id, null)
}

output "certificate_arn" {
  value = try(aws_acm_certificate_validation.this[0].certificate_arn, null)
}

output "guardrail_id" {
  value = aws_bedrock_guardrail.app.guardrail_id
}

output "guardrail_version" {
  value = aws_bedrock_guardrail_version.app.version
}

output "signer_profile_name" {
  value = aws_signer_signing_profile.sandbox.name
}

output "signer_profile_version_arn" {
  value = aws_signer_signing_profile.sandbox.version_arn
}

output "lambda_artifacts_bucket" {
  value = aws_s3_bucket.lambda_artifacts.bucket
}

output "sandbox_function_name" {
  description = "The function's name, or with one function per person the part before the person's id."
  value       = local.sandbox_name
}

output "sandbox_function_arns" {
  value = [for f in aws_lambda_function.sandbox : f.arn]
}

output "sandbox_isolation" {
  description = "SANDBOX_LAMBDA_ISOLATION for the app: how Lambda keeps people apart."
  value       = var.sandbox_tenant_isolation ? "tenant_id" : "function"
}

output "sandbox_functions" {
  description = "Whose function is whose, for a test by hand (empty with tenant isolation: one function for everyone)."
  value       = { for name, person in local.sandbox_people : person => name }
}
