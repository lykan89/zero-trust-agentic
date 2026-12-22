variable "region" {
  description = "The account's home region (see infra/README.md, \"Region\")."
  type        = string
  default     = "ap-southeast-2"
}

variable "alert_email" {
  description = "Where budget and cost-anomaly alerts go. Put it in persistent.auto.tfvars (git-ignored), never in a .tf file."
  type        = string
}

variable "monthly_budget_usd" {
  description = "Monthly budget. Alerts at one third, two thirds and all of it, plus a forecast alert."
  type        = number
  default     = 30
}

variable "daily_budget_usd" {
  description = "Daily budget: catches a forgotten session within a day (one session is about $2.50)."
  type        = number
  default     = 5
}

variable "anomaly_threshold_usd" {
  description = "Cost Anomaly Detection mails you when an unusual spend pattern is worth at least this much."
  type        = number
  default     = 5
}

variable "github_repository" {
  description = "owner/name of the GitHub repository whose workflows may assume the CI roles."
  type        = string
  default     = "lykan89/zero-trust-agentic"
}

variable "github_owner_id" {
  description = "The numeric id of the repository's owner (gh api repos/OWNER/REPO --jq .owner.id). Part of the subject in GitHub's tokens; not a secret."
  type        = string
  default     = "74977465"

  validation {
    condition     = can(regex("^[0-9]+$", var.github_owner_id))
    error_message = "The owner id is a number, not a name."
  }
}

variable "github_repository_id" {
  description = "The numeric id of the repository (gh api repos/OWNER/REPO --jq .id). A deleted and recreated repository gets a new one."
  type        = string
  default     = "1504212707"

  validation {
    condition     = can(regex("^[0-9]+$", var.github_repository_id))
    error_message = "The repository id is a number, not a name."
  }
}

variable "ecr_repositories" {
  description = "Container image repositories. One app image: API, UI, gateway, tool servers and researcher share it (the code sandbox is a Lambda zip, not an image)."
  type        = list(string)
  default     = ["zta/app"]
}

variable "domain_name" {
  description = "Domain bought in Route 53 (for example zta-demo.click). Empty = no DNS zone lookup and no certificate yet."
  type        = string
  default     = ""
}

variable "eval_model_id" {
  description = "The one Bedrock model the eval role may call (verification model)."
  type        = string
  default     = "openai.gpt-oss-120b-1:0"
}

variable "create_cloudtrail" {
  description = "Create a multi-region management-event trail. The first such trail in an account is free; set false if you already have one."
  type        = bool
  default     = true
}

variable "existing_anomaly_monitor_arn" {
  description = "AWS allows one service-wide anomaly monitor per account and may have made one for you. If apply fails with a limit error, put its ARN here (aws ce get-anomaly-monitors) and the alert subscription uses it."
  type        = string
  default     = ""
}

variable "enable_guardduty" {
  description = "GuardDuty threat detection. Off: accounts from AWS's new sign-up refuse it on every plan. Free 30 days, then a few $/month at this size."
  type        = bool
  default     = false
}

variable "enable_security_hub" {
  description = "Security Hub CSPM + AWS Config (daily recording of a short list of resource types). Off: accounts from AWS's new sign-up refuse Security Hub on every plan. Free 30 days, then ~$1-3/month."
  type        = bool
  default     = false
}

variable "enable_access_analyzer" {
  description = "IAM Access Analyzer: flags anything shared outside the account. Off: accounts from AWS's new sign-up refuse it on every plan. Free."
  type        = bool
  default     = false
}

variable "sandbox_tenant_isolation" {
  description = "Lambda tenant isolation for the code sandbox: one environment per person. Some accounts are refused (\"Tenancy configuration is not supported for this account\"): set false there, and each organisation gets its own function instead. Ask AWS Support to enable it, then set it back to true."
  type        = bool
  default     = true
}

variable "sandbox_organisations" {
  description = "The organisations (the users' tenant attribute) that get their own sandbox function when sandbox_tenant_isolation is false. For any other organisation run_python runs nothing."
  type        = list(string)
  default     = ["foodcart", "quickcart"]

  validation {
    condition     = alltrue([for o in var.sandbox_organisations : can(regex("^[a-z][a-z0-9-]{1,40}$", o))])
    error_message = "Each organisation must be lower-case letters, digits and hyphens, 2 to 41 characters."
  }
}
