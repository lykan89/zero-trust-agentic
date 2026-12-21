#!/usr/bin/env bash
# Plan and apply the persistent stack (budgets, guardrails, KMS, ECR, GitHub roles, Bedrock Guardrail, sandbox). Run it once, and again
# only after you change infra/persistent. Extra arguments go to terraform, e.g. ./persistent.sh plan
source "$(dirname "$0")/common.sh"
tf_init persistent
cmd="${1:-apply}"; shift || true
terraform -chdir="$INFRA_DIR/persistent" "$cmd" -input=false "$@"
