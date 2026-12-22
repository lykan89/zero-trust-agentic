variable "region" {
  description = "AWS region for every stack: the account's home region. Accounts from AWS's new sign-up may build in that one region only."
  type        = string
  default     = "ap-southeast-2"
}

variable "state_versions_kept" {
  description = "Old versions kept per state file (your undo history). Older ones are deleted after a day."
  type        = number
  default     = 3
}
