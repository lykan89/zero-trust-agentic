# ADR 0049: On AWS all traces leave through one pod

Status: accepted (2026-12-29). Tried on a local Kubernetes with Cilium 1.20.6, the version we use on AWS, with a stand-in for
Logfire, then on AWS with the real one on 2026-12-29 ([checkout](../aws-checkout.md)).

## Context

On a PC the app sends its traces to Pydantic Logfire as soon as `LOGFIRE_TOKEN` is set. On AWS it did not: the chart set no
token, and no pod had a way out to Logfire. The pods printed their traces, and those were gone with the pod. For a run on
AWS that is to be shown and explained, the traces are the best evidence there is.

The short way would be a token and a way out for each of our pods. Twelve pods would then hold a key they don't need, and
twelve would have a door to the internet. ADRs 0024 and 0039 closed exactly those doors.

Looking at it, we also found that a trace broke off at the tool gateway (B-275). The gateway, the tool servers, the token
service and the researcher received the number of the caller's trace and didn't use it, so each began a new one.

## Decision

- **One collector pod**, `trace-collector`, the OpenTelemetry Collector's official image, pinned by digest. Our pods send it
  their traces (`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`). It alone reads the project's write token, from SSM Parameter Store
  with its own AWS identity into memory, and it alone may reach `logfire-us.pydantic.dev` (or `-eu`).
- **Nobody else inside.** Only our own programs may call it, and it calls none of them. It takes traces, no logs and no
  metrics, and prints none of them.
- **Off by default** (`enable_logfire`), like web research and Sentinel: Logfire is an outside company.
- **What is in a trace stays as it was.** Every pod cleans its spans before they leave it (services/log_privacy.py, ADR
  0025), also on this way: people are pseudonyms, texts are digests. A test reads what arrives.
- **One question is one trace**, through all programs. Each of ours that runs on its own continues the trace that its caller
  names. The two that are open to the internet, the chat page and the approval page, don't: a stranger could otherwise
  write into somebody else's trace. Only the trace's number is taken over, not the free text a caller may add to it.

## What we saw on the test cluster

- The whole app started from the chart. One request ("summarize ticket FC-4521 and email it") was one trace of 479 spans from
  five pods: API, token service, gateway, article search and ticket server.
- None of the people's names, no question and no token was in what arrived.
- The gateway could neither look up `logfire-us.pydantic.dev` nor reach its address, and the model gateway couldn't call the
  collector.

## Consequences

- The audit log's `trace_id` now leads from a gateway's or a tool server's row to the whole question.
- A write token can only write. Whoever takes over the collector could send false traces and read those that pass by, which
  hold no texts and no names.
- A taken-over pod can hand the collector whatever it wants. It ends up in our own Logfire project, which the attacker can't
  read, so it is no way out.
- When the collector or Logfire is down, the app goes on. Traces wait in memory for a few minutes, then they are lost. The
  audit log doesn't depend on any of this.
- One more pod. It used about 25 MiB of memory in our trial.

## Where

`deploy/chart/templates/trace-collector.yaml`, `networkpolicies.yaml` and `_helpers.tpl`, `infra/session/app.tf`,
`services/observability.py`, `services/gateway/client.py`, `tests/attacks/test_trace_collector.py`,
`tests/test_tracing_across_pods.py`.
