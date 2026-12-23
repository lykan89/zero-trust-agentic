#!/usr/bin/env bash
# Why is a pod not ready? Saves pod states, events and logs of the running session in .local/diag (git-ignored).
# It only reads. Start with pods.txt and events.txt. Run it before down.sh too: the logs go with the cluster.
# Kubernetes Secrets are not read, and tokens, passwords and keys that a program printed are replaced by ***.
source "$(dirname "$0")/common.sh"
command -v kubectl >/dev/null || { echo "kubectl is missing (infra/README.md, \"Before the first run\")" >&2; exit 1; }
aws eks update-kubeconfig --region "$REGION" --name zta >/dev/null
kubectl -n zta get pods
D="$INFRA_DIR/../.local/diag"
mkdir -p "$D"
rm -f "$D"/*.txt

hide() {
  tr -d '\r' | sed -E \
    -e 's/(bearer )[^ "]+/\1***/Ig' \
    -e 's#(://[^:/ ]*:)[^@ ]+@#\1***@#g' \
    -e 's/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+/***/g' \
    -e 's/(^|[^A-Za-z0-9])(hv[sbr]\.|sk-|fc-|AKIA|ASIA)[A-Za-z0-9_-]{16,}/\1***/g' \
    -e 's/((token|password|secret|unseal key|api[_-]?key)[^ =:]*[=: ]+)[^ ]+/\1***/Ig'
}
save() { local f="$1"; shift; { "$@" 2>&1 || true; } | hide > "$D/$f.txt"; }
batch() { while [ "$(jobs -rp | wc -l)" -ge 5 ]; do sleep 0.3; done; }   # five at a time

echo "Collecting (about 1 minute) ..."
save pods      kubectl get pods -A -o wide &
save objects   kubectl -n zta get deploy,statefulset,job,pvc,svc,endpointslices,targetgroupbindings &
save events    kubectl -n zta get events --sort-by=.lastTimestamp -o custom-columns=T:.lastTimestamp,N:.count,R:.reason,O:.involvedObject.name,M:.message &
save describe  kubectl -n zta describe pods &
save operator  kubectl -n kube-system logs deploy/cilium-operator --since=15m --tail=200 &   # network addresses
batch; save nodes   kubectl get ciliumnodes -o yaml &
batch; save shipper kubectl -n logs logs daemonset/log-shipper --all-containers --prefix --tail=60 &   # with Sentinel
batch; save kyverno kubectl -n kyverno logs deploy/kyverno-admission-controller --tail=60 &  # refused images
for p in $(kubectl -n zta get pods -o name | tr -d '\r'); do
  n="${p#pod/}"
  batch; save "log-$n"  kubectl -n zta logs "$p" --all-containers --prefix --tail=80 &
  batch; save "prev-$n" kubectl -n zta logs "$p" --all-containers --prefix --tail=50 --previous &
done
wait
# A container that never restarted has no earlier log, only kubectl's message about that.
for f in "$D"/prev-*.txt; do
  if ! grep -qv 'previous terminated container .* not found' "$f"; then rm -f "$f"; fi
done
echo "Saved in .local/diag. Look through a file before you share it."
