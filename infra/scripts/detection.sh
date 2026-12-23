#!/usr/bin/env bash
# The log store and the alarms in Microsoft Azure (infra/detection, ADR 0031). Run it once, and again only after you change
# that folder. Needs the Azure CLI, signed in (az login), beside what the other scripts need.
#
#   detection.sh plan | apply | destroy    Terraform, like persistent.sh. Extra arguments go to terraform.
#   detection.sh secret                    a new password for the log collector, from Azure into AWS; the old one ends
source "$(dirname "$0")/common.sh"
command -v az >/dev/null || { echo "the Azure CLI is missing (docs/alerts.md, step 2)" >&2; exit 1; }
ARM_SUBSCRIPTION_ID="$(az account show --query id --output tsv | tr -d '\r')" || { echo "sign in first: az login" >&2; exit 1; }
export ARM_SUBSCRIPTION_ID

tf_init detection
cmd="${1:-apply}"; shift || true
if [[ "$cmd" != secret ]]; then
  terraform -chdir="$INFRA_DIR/detection" "$cmd" -input=false "$@"
  exit
fi

# The password is never on the screen, in a file or in Terraform's state. This PC's process list shows it while the aws
# command runs: on Windows that program can't read it from a pipe. It is valid for one year.
client="$(terraform -chdir="$INFRA_DIR/detection" output -raw collector_client_id | tr -d '\r')"
password="$(az ad app credential reset --id "$client" --query password --output tsv --only-show-errors | tr -d '\r')"
[[ -n "$password" ]] || { echo "Azure gave no password: nothing was stored" >&2; exit 1; }
# The two MSYS settings keep /zta/... from being turned into a Windows path (B-78).
MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' aws ssm put-parameter --name /zta/sentinel-client-secret \
  --type SecureString --overwrite --value "$password" --query Version --output text >/dev/null
echo "Stored in AWS as /zta/sentinel-client-secret. A running session takes it at the next start of the collector:"
echo "  kubectl -n logs rollout restart daemonset/log-shipper"
