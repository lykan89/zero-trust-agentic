# Detection stack: the central log store and the alarms, in Microsoft Azure (ADR 0031). It stays between cloud sessions,
# so that the logs of a session outlive it. Apply it once with infra/scripts/detection.sh; it costs cents while idle.
# Its state lies beside the others in the S3 bucket and holds no secret.
terraform {
  required_version = ">= 1.11"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.16"
    }
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 3.10"
    }
    time = {
      source  = "hashicorp/time"
      version = "~> 0.14"
    }
  }

  backend "s3" {
    key          = "detection.tfstate"
    region       = "ap-southeast-2"
    encrypt      = true
    use_lockfile = true
  }
}

# Both sign in as you, through the Azure CLI (az login).
provider "azurerm" {
  features {}
  # Azure services that a new subscription has switched off. Spell them exactly as Azure does, "microsoft.insights" in
  # small letters: the provider skips a name it doesn't find in Azure's list, without an error (B-112).
  resource_providers_to_register = [
    "microsoft.insights", "Microsoft.AlertsManagement", "Microsoft.OperationalInsights",
    "Microsoft.OperationsManagement", "Microsoft.SecurityInsights",
  ]
}

provider "azuread" {}
