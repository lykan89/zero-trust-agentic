# ADR 0031: Security events go to Microsoft Sentinel, and an alarm writes an e-mail

Status: accepted (2026-12-23). Built and tested without an Azure account. First real run on 2026-12-24:
rows of all six sources arrived, and three attacks set off on purpose raised their alarms.

## Context

Everything of interest was written down (ADR 0025) and nobody was told. Fifty refusals in a minute, a refresh token used
twice or a shell in a pod were lines that somebody had to look for. In the cloud it was worse: the audit log, Keycloak's
events, OPA's decisions, Vault's audit device and Falco's alerts all live in the cluster, and the cluster is destroyed
after three or four hours. Rows cut off the end of the audit chain could not be noticed at all.

The owner chose Microsoft Sentinel.

## Decision

- **One collector per node** (Fluent Bit, deploy/log-shipper) reads the pods' consoles and sends to two tables in Azure:
  `ZTAAudit_CL` (the audit trail) and `ZTAEvents_CL` (Keycloak, OPA, Vault, Falco).
- **An allow list decides what leaves** (files/select.lua). It names the kinds of line that may go; everything else
  stays on the node. A console can hold anything: Vault prints its root token when it starts in dev mode.
- **The audit trail goes through the console.** With `AUDIT_STDOUT=on`, services/audit.py prints each row after the
  database stored it, with both hashes. The API's and the gateway's database logins get no new rights, and nothing
  reads the audit table from outside.
- **The collector may write and nothing else.** Its Azure identity has one role on one collection rule: it can't read,
  change or delete a log. Somebody who takes over the cluster can stop new records or send false ones, but can't touch
  what was sent before.
- **Its secret never passes through Terraform.** infra/scripts/detection.sh moves it from Azure to AWS Systems Manager;
  the collector's pod reads it into memory with its own AWS role.
- **The store stays between sessions** (infra/detection, its own Terraform state). Every session starts a new database
  and new audit chains, so each row carries the session it belongs to.
- **Nine alarms** (infra/detection/rules/*.kql), each a file that a test runs in Microsoft's own query engine. Sentinel
  groups repeats into one incident, and one Azure Monitor rule mails you within about 20 minutes. docs/alerts.md says
  what each one means and what to do.
- **A cap of 1 GB a day**, so that a fault can't run up a bill, and 180 days of retention.

## Why

- **Reading Postgres from outside** would give the collector a login that reads every company's audit log.
- **The API sending rows itself** would put Azure's credentials into the pod that reads strangers' text, and make each
  request wait for Azure or lose rows.
- **CloudWatch and Amazon's own tools** are cheaper to connect, but whoever controls the AWS account controls the copy
  too. An account at another provider is a separate lock.
- **Splunk** was the other candidate. Its trial ends after 14 days (Cloud) or limits alerting (Free).
- **All console output** instead of an allow list is simpler and is what most guides do. It would copy access logs,
  stack traces and Vault's root token to a second provider for no alarm that needs them.

## Consequences

- With `enable_sentinel` off, which is the default, the collector isn't there. The app still prints its audit rows in
  the cloud, where they stay on the node like every other console line.
- Usernames and the IP addresses of sign-ins now reach a second provider. For real people's data that needs a processing
  agreement and an entry in the records of processing.
- Changing rows in Postgres is still found only by `python -m services.audit verify`. Comparing its last hash with the
  store (docs/alerts.md) shows rows cut off the end.
- Nobody notices when the collector itself stops. An alarm for silence would ring every evening, because the cluster is
  off most of the time.
- The rows are not signed on their way. Whoever takes over the node, or steals the collector's secret, can send false
  rows. Those break the chain, which raises an alarm, unless the attacker holds the audit key too.
