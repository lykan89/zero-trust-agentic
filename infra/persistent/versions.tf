# Persistent stack: the things that stay between cloud sessions and cost almost nothing while idle
# (budgets, audit trail, keys, image registry, GitHub roles, DNS certificate). Apply it once; change it rarely.
terraform {
  required_version = ">= 1.11"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
  }

  # State lives in the bucket that infra/bootstrap created. The bucket name holds the account id, so it is passed
  # at init time: terraform init -backend-config="bucket=zta-tfstate-<account id>" (infra/scripts do this).
  # use_lockfile = true: Terraform writes persistent.tfstate.tflock next to the state while it works, so two
  # applies can never run at once (S3-native locking; no DynamoDB table needed since Terraform 1.11).
  backend "s3" {
    key          = "persistent.tfstate"
    region       = "ap-southeast-2"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = "zero-trust-agentic"
      Stack     = "persistent"
      ManagedBy = "terraform"
    }
  }
}
