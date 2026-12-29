variable "region" {
  description = "The account's home region (see infra/README.md, \"Region\")."
  type        = string
  default     = "ap-southeast-2"
}

variable "state_bucket" {
  description = "State bucket from infra/bootstrap (zta-tfstate-<account id>); used to read the persistent stack's outputs."
  type        = string
}

variable "admin_cidr" {
  description = "Your public IP as a /32. Only this address may reach the Kubernetes API. up.sh fills it in."
  type        = string

  validation {
    condition     = can(cidrhost(var.admin_cidr, 0)) && var.admin_cidr != "0.0.0.0/0"
    error_message = "admin_cidr must be a CIDR such as 203.0.113.7/32, and never 0.0.0.0/0."
  }
}

variable "name" {
  description = "Name of the cluster and prefix of the session resources."
  type        = string
  default     = "zta"
}

variable "kubernetes_version" {
  description = "EKS version. 1.36 is the newest that Cilium 1.20 is tested against."
  type        = string
  default     = "1.36"
}

variable "cilium_version" {
  type    = string
  default = "1.20.6"
}

variable "vpc_cidr" {
  type    = string
  default = "10.40.0.0/16"
}

variable "node_instance_type" {
  description = "One Graviton node: 4 vCPU, 16 GiB, $0.1344/h on demand."
  type        = string
  default     = "t4g.xlarge"
}

variable "node_capacity_type" {
  description = "ON_DEMAND, or SPOT (about 60% cheaper, but AWS may take the node back with 2 minutes' notice)."
  type        = string
  default     = "ON_DEMAND"
}

variable "node_disk_gb" {
  type    = number
  default = 40
}

variable "enable_bedrock_endpoint" {
  description = "Private VPC endpoint for Bedrock (model calls stay off the internet). $0.01/h."
  type        = bool
  default     = true
}

variable "session_minutes" {
  description = "The safety timer fires this long after the session started (4.5 h)."
  type        = number
  default     = 270
}

# --- The app and the parts around it. Each part can be switched off for a smaller session. ----------------------

variable "app_image_digest" {
  description = "Digest (sha256:...) of the signed app image in ECR to run. up.sh picks the newest one."
  type        = string

  validation {
    condition     = can(regex("^sha256:[0-9a-f]{64}$", var.app_image_digest))
    error_message = "app_image_digest must look like sha256:<64 hex characters>."
  }
}

variable "release_key_in_kms" {
  description = "The release is signed with the key in AWS KMS (infra/README.md, \"The release key\"). false: until its first signature."
  type        = bool
  default     = true
}

variable "allowed_cidrs" {
  description = "Who may open the site (HTTPS 443 on the load balancer). Default: anyone; set your own IP to lock it down."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "github_repository" {
  description = "owner/name of the repository whose release workflow signs the app image (Kyverno checks this)."
  type        = string
  default     = "lykan89/zero-trust-agentic"
}

variable "model_base_url" {
  description = "OpenAI-compatible endpoint of the primary model (reached through the Portkey gateway)."
  type        = string
  default     = "https://api.deepseek.com/v1"
}

variable "model_name" {
  type    = string
  default = "deepseek-flash"
}

variable "model_price_input_per_mtok" {
  description = "US dollars per million input tokens, to count what a run costs. Default: DeepSeek's peak price (December 2026)."
  type        = number
  default     = 0.30
}

variable "model_price_output_per_mtok" {
  description = "US dollars per million output tokens. Default: DeepSeek's peak price (December 2026); off-peak is half."
  type        = number
  default     = 1.20
}

variable "model_api_key_parameter" {
  description = "SSM SecureString holding the model key. You create it by hand; Terraform never sees the value."
  type        = string
  default     = "/zta/deepseek-api-key"
}

variable "enable_web_research" {
  description = "Web research (ADR 0026): the assistant may send one question about the public web to Firecrawl, an outside company. Needs the key below. Off: no web tool server and no way out to Firecrawl."
  type        = bool
  default     = false
}

variable "firecrawl_api_key_parameter" {
  description = "SSM SecureString holding the Firecrawl key. You create it by hand; Terraform never sees the value. Only used with enable_web_research."
  type        = string
  default     = "/zta/firecrawl-api-key"
}

variable "enable_logfire" {
  description = "Send the pods' traces to Pydantic Logfire (ADR 0049), an outside company, through one collector pod. Needs the token below. Off: traces are printed in the pods only."
  type        = bool
  default     = false
}

variable "logfire_region" {
  description = "Where the Logfire project is: \"us\" or \"eu\". A write token begins with pylf_v1_us_ or pylf_v1_eu_."
  type        = string
  default     = "us"

  validation {
    condition     = contains(["us", "eu"], var.logfire_region)
    error_message = "logfire_region must be \"us\" or \"eu\"."
  }
}

variable "logfire_token_parameter" {
  description = "SSM SecureString holding the Logfire project's write token. You create it by hand; Terraform never sees the value. Only used with enable_logfire."
  type        = string
  default     = "/zta/logfire-token"
}

variable "fallback_model_id" {
  description = "Bedrock model: answers when the primary model fails, and gets the confidential text the primary may not have (ADR 0032). Empty = neither."
  type        = string
  default     = "openai.gpt-oss-120b-1:0"
}

variable "model_cleared_for" {
  description = "What the primary model may be sent: \"public\" (tickets and confidential sections go to the Bedrock model instead) or \"confidential\" (everything)."
  type        = string
  default     = "public"

  validation {
    condition     = contains(["public", "confidential"], var.model_cleared_for)
    error_message = "model_cleared_for must be \"public\" or \"confidential\"."
  }
}

variable "enable_waf" {
  description = "AWS WAF on the load balancer (managed rule sets + rate limits). About $6/month pro rata + $0.60 per million requests."
  type        = bool
  default     = true
}

variable "enable_kyverno" {
  description = "Kyverno: only images signed by the release workflow may run in the zta namespace."
  type        = bool
  default     = true
}

variable "enable_falco" {
  description = "Falco runtime detection (eBPF) on the node."
  type        = bool
  default     = true
}

variable "enable_bedrock_guardrail" {
  description = "Use the persistent stack's Bedrock Guardrail as a second prompt-injection check on ingested text."
  type        = bool
  default     = true
}

variable "enable_sentinel" {
  description = "Send the audit trail and security events to Microsoft Sentinel (ADR 0031). Apply infra/detection first and store its secret."
  type        = bool
  default     = false
}

variable "sentinel_secret_parameter" {
  description = "SSM SecureString holding the log collector's Azure secret (infra/scripts/detection.sh secret). Only used with enable_sentinel."
  type        = string
  default     = "/zta/sentinel-client-secret"
}
