# Code signing for the Lambda code sandbox: the session stack zips services/sandbox_lambda/, uploads it here,
# AWS Signer signs it with this profile, and Lambda refuses any zip not signed by it (code signing config).
resource "aws_signer_signing_profile" "sandbox" {
  name        = "zta_sandbox"
  platform_id = "AWSLambda-SHA384-ECDSA"

  signature_validity_period {
    value = 1
    type  = "YEARS"
  }
}

resource "aws_s3_bucket" "lambda_artifacts" {
  bucket = "zta-lambda-artifacts-${local.account_id}"
}

resource "aws_s3_bucket_ownership_controls" "lambda_artifacts" {
  bucket = aws_s3_bucket.lambda_artifacts.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "lambda_artifacts" {
  bucket                  = aws_s3_bucket.lambda_artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Signer needs versioned source objects.
resource "aws_s3_bucket_versioning" "lambda_artifacts" {
  bucket = aws_s3_bucket.lambda_artifacts.id
  versioning_configuration {
    status = "Enabled"
  }
}

#trivy:ignore:AVD-AWS-0132 SSE-S3 is enough for code zips; a customer KMS key would cost $1/month.
resource "aws_s3_bucket_server_side_encryption_configuration" "lambda_artifacts" {
  bucket = aws_s3_bucket.lambda_artifacts.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "lambda_artifacts" {
  bucket = aws_s3_bucket.lambda_artifacts.id
  rule {
    id     = "keep-3-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      newer_noncurrent_versions = 3
      noncurrent_days           = 1
    }
    expiration {
      days = 30
    }
  }
  depends_on = [aws_s3_bucket_versioning.lambda_artifacts]
}
