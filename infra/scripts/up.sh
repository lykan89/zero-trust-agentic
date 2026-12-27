#!/usr/bin/env bash
# Start a cloud session: everything at once. VPC, EKS + Cilium + one node, load balancer + WAF, LB controller,
# Kyverno, Falco and the whole app (about 30-40 minutes). Terraform shows the plan and waits for "yes".
# Extra arguments go to terraform apply, e.g. ./up.sh -var=enable_falco=false
source "$(dirname "$0")/common.sh"
CIDR="$(my_cidr)"
DIGEST="${APP_IMAGE_DIGEST:-$(newest_image_digest)}"
echo "Kubernetes API will be reachable from ${CIDR} only"
echo "App image: zta/app@${DIGEST}"
tf_init session
# shellcheck disable=SC2046
terraform -chdir="$INFRA_DIR/session" apply -input=false $(session_vars "$DIGEST") "$@" || {
  echo "Stopped before the end. If the app did not start: infra/scripts/diag.sh saves what shows the reason." >&2
  echo "What was created keeps running: run up.sh again to go on, or infra/scripts/down.sh to end." >&2
  exit 1
}

aws eks update-kubeconfig --region "$REGION" --name zta >/dev/null
S="$INFRA_DIR/session"
echo
echo "Session is up. kubectl now points at the cluster."
echo "Site:        $(terraform -chdir="$S" output -raw app_url)   (self-signed certificate: accept the warning once)"
echo "Approvals:   $(terraform -chdir="$S" output -raw approval_page_url)   (passkeys: trust the certificate first, infra/README.md)"
echo "Demo logins: terraform -chdir=infra/session output -json demo_logins"
echo "Safety timer fires at (UTC): $(terraform -chdir="$S" output -raw safety_timer_fires_at_utc)"
echo "End the session with: infra/scripts/down.sh"
