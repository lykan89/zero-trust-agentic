#!/usr/bin/env bash
# End a cloud session: destroy everything in the session stack, then check that nothing billable is left.
# Terraform shows what it will delete and waits for "yes". Extra arguments go to terraform destroy.
source "$(dirname "$0")/common.sh"
tf_init session
S="$INFRA_DIR/session"
DIGEST="$(current_image_digest)"

# Everything that lives only inside the cluster (Helm releases: Cilium, LB controller, Kyverno, Falco, the app;
# the zta namespace) disappears with the cluster. Forgetting it in Terraform first means destroy never needs to
# reach the Kubernetes API, which only allows the IP you had at `up` and may already be gone if the safety timer
# fired. AWS resources (load balancer, roles, ...) stay in the state and are destroyed normally.
for r in $(terraform -chdir="$S" state list 2>/dev/null | grep -E '^(helm_release|kubernetes_)' || true); do
  terraform -chdir="$S" state rm "$r" >/dev/null && echo "forgot in-cluster resource $r"
done

destroy() {
  # shellcheck disable=SC2046
  terraform -chdir="$S" destroy -input=false $(session_vars "$DIGEST") "$@"
}

if ! destroy "$@"; then
  # A subnet cannot be deleted while a leftover network interface (Cilium's, after a forced node stop) is in it.
  echo "Destroy failed; removing detached network interfaces in the session VPC and trying once more"
  VPC_ID="$(aws_text ec2 describe-vpcs --filters Name=tag:Name,Values=zta Name=tag:Project,Values=zero-trust-agentic --query 'Vpcs[0].VpcId')"
  if [[ "$VPC_ID" != "None" && -n "$VPC_ID" ]]; then
    for eni in $(aws_text ec2 describe-network-interfaces --filters Name=vpc-id,Values="$VPC_ID" Name=status,Values=available --query 'NetworkInterfaces[].NetworkInterfaceId'); do
      echo "  deleting $eni"; aws ec2 delete-network-interface --network-interface-id "$eni"
    done
  fi
  destroy "$@"
fi

# The database disk is made by the EBS CSI driver inside the cluster, so Terraform does not know it. Delete any
# session volume left unattached (tagged Stack=session by the storage class).
for vol in $(aws_text ec2 describe-volumes --filters Name=tag:Project,Values=zero-trust-agentic Name=tag:Stack,Values=session Name=status,Values=available --query 'Volumes[].VolumeId'); do
  [[ "$vol" == "None" ]] && continue
  echo "deleting leftover session volume $vol"; aws ec2 delete-volume --volume-id "$vol"
done

echo
"$(dirname "$0")/status.sh"
