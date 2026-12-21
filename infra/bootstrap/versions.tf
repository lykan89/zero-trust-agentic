# Bootstrap stack: creates the S3 bucket that holds the Terraform state of the other two stacks.
# It keeps its own (tiny) state in a local file, infra/bootstrap/terraform.tfstate, because the bucket it would
# store state in does not exist until this stack has run. That file is git-ignored (*.tfstate*); losing it is
# harmless: the bucket stays, and `terraform import` can adopt it again.
terraform {
  required_version = ">= 1.11"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = "zero-trust-agentic"
      Stack     = "bootstrap"
      ManagedBy = "terraform"
    }
  }
}
