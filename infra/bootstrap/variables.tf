variable "region" {
  description = "AWS region for every stack."
  type        = string
  default     = "us-east-1"
}

variable "state_versions_kept" {
  description = "Old versions kept per state file (your undo history). Older ones are deleted after a day."
  type        = number
  default     = 3
}
