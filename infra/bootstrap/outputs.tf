output "state_bucket" {
  description = "Pass this to the other stacks: terraform init -backend-config=\"bucket=<this>\" (infra/scripts do it for you)."
  value       = aws_s3_bucket.state.bucket
}

output "account_id" {
  value = data.aws_caller_identity.current.account_id
}
