# ADR 0039: Each pod may ask the name server only for the names it needs

Status: accepted (2026-12-26). Tried on a local Kubernetes with Cilium 1.20.6, the version we use on AWS, then
on AWS on 2026-12-29 ([checkout](../aws-checkout.md)).

## Context

In the cluster nothing may talk to anything unless a rule allows it. One rule was for everybody: `allow-dns`, any pod, any
name. The cluster's name server passes a question that it can't answer on to the internet, up to the name server of whoever
owns the name. So a taken-over pod can send data out as a question, `<secret>.evil.test`, without a single open connection
(audit finding 3, B-165). It could even do so from the database's pod, which may call nobody.

We tried it: a small cluster, the chart's own rules, one stand-in pod for each of the 19 workloads, and a name server
outside that wrote down what it was asked. All 19 made-up secrets arrived.

## Decision

- **A list of names per pod.** The chart makes it from the two tables it already has: the services a pod calls (`$flows`)
  and the internet names it may reach (`$fqdn`). No wildcard, and no list means no name server: Postgres, Redis, OPA and
  the mail server ask for nothing. The log collector has the same kind of list with its three names.
- **`allow-dns` is gone.** Lists alone would change nothing: Cilium ignores a list of names as soon as another rule opens the
  same port without one. We tried that as well: with the lists and the old rule together, again all 19 arrived.
- **`ndots: 1` in every pod.** By default a pod tries `api.deepseek.com.zta.svc.cluster.local` first. That is refused now,
  and programs on Alpine stop at a refusal. The model gateway runs on it and would have lost its provider.
- **The model library's reports are off** (B-166). The trial showed that ONNX Runtime asks for
  `mobile.events.data.microsoft.com`: since version 1.29 it sends a device id and the machine's make-up to Microsoft. In the
  cluster that was blocked, on a PC it was not. `ORT_DISABLE_TELEMETRY=1` is set in `services/__init__.py` and in the image.

## What we saw on the test cluster

- With the new rules none of the 19 secrets arrived, and each pod could look up and call exactly what the tables say.
- These went nowhere either: another record type, TCP, a name below an allowed one, an allowed name inside another, two
  questions in one packet, the name server's pods asked directly, a name server outside.
- The whole app started from the same chart (model scripted, the key from AWS replaced by a made-up one, no Lambda). alice
  asked for an email, she and ben signed it with passkeys, and it arrived. The token service, the approval page and the
  database without a superuser (ADRs 0033, 0037, 0038) had not run in a cluster before. The log collector was not part of it.
- While all pods restarted, only questions that the app doesn't need were refused: the Microsoft name, `registry.npmjs.org`
  (the model gateway) and `checkip.amazonaws.com` (Streamlit).

## What it costs, and what stays open

- Every question now goes through Cilium's own name proxy. While Cilium restarts on a node, its pods can't look up names.
- A new service or a new outside name needs a row in the chart's tables, or the pod can't find it. The error is "no such
  host" or "try again", not "connection refused".
- A name rule opens the address behind the name. If other sites share that address, a pod could reach them too.
- Pods that aren't ours (Kyverno, Falco, the load balancer controller) still ask freely. A DNS firewall in the VPC would
  cover them.
- An outside place that a pod needs stays a way out: the model gateway may talk to the model provider.

## Where

`deploy/chart/templates/networkpolicies.yaml`, `deploy/chart/templates/_helpers.tpl` (`zta.dnsConfig`),
`deploy/log-shipper/templates/log-shipper.yaml`, `services/__init__.py`, `Dockerfile`, `tests/attacks/test_dns_names.py`.
