variable "alert_email" {
  description = "Where alarms go. Put it in detection.auto.tfvars (git-ignored)."
  type        = string
  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be an e-mail address."
  }
}

variable "location" {
  description = "Azure region of the log store. Australia East is Sydney, like the AWS side."
  type        = string
  default     = "australiaeast"
}

variable "daily_cap_gb" {
  description = "Collection stops for the rest of the day above this many GB, so a fault can't run up a bill. A session sends well under 0.1."
  type        = number
  default     = 1
}

variable "keep_days" {
  description = "How long both tables are kept. The first 90 days can be searched at once and are free with Sentinel."
  type        = number
  default     = 180
  validation {
    condition     = var.keep_days >= 90 && var.keep_days <= 730
    error_message = "keep_days must be 90 to 730."
  }
}
