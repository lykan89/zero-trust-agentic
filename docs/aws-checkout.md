# Checkout of the AWS session

One walk through the whole app in the cloud: every service, every guard and every tool gets one scenario. Most of it is
done by a script, the rest needs a person with a browser and a passkey. Each question carries a trace number of its own, so
what the browser saw, the audit log and Logfire can be laid side by side.

## Run it

After `infra/scripts/up.sh` ([infra/README.md](../infra/README.md)), in the repository's folder:

```bash
python infra/scripts/checkout.py                 # everything the script can do
python infra/scripts/checkout.py --only 2,3,12   # some scenarios
python infra/scripts/checkout.py --local         # the app on this PC, without the scenarios that need AWS
```

To see everything, start the session with `-var=enable_web_research=true -var=enable_logfire=true` and turn the Sentinel
alarms on. It needs `kubectl`, `terraform`, `aws` signed in, and the Python packages of the app. On Windows start it in
PowerShell, with the project's own Python (`.\.venv\Scripts\python.exe infra\scripts\checkout.py`): scenario 13 opens a shell in
a pod, which Falco only counts as one when there is a real terminal. The report is `.local/checkout/report.md`, which git
ignores.

What it does to the session:

* It signs in as the demo people. On AWS it sets up an authenticator for each one who has none yet and keeps the keys in
  `.local/checkout/phones.json`. Whoever wants to use their own phone signs in in the browser **first**; the script then asks
  for the six digits.
* 9 takes the model provider's name out of the network rules for one question, 12 deletes the Vault pod. Both are put right
  before the scenario ends. If the script is killed in the middle of 9, start it again: it puts the rules back first.
* 10, 11 and 13 raise alarms on purpose. After 11 Liam can't sign in for some minutes.
* It never confirms an email. A request for one gets a no.

## The scenarios

| # | Scenario | What it goes through | By |
|---|---|---|---|
| 1 | A stolen password opens nothing, and Keycloak's admin pages are closed | WAF, load balancer, Keycloak, second factor | script |
| 2 | Alice asks about the refund policy | API, OPA, token service, tool gateway, article server, pgvector, Portkey, DeepSeek, audit log | script |
| 3 | Tom asks about a ticket: only the model that may read it gets it | ticket server, labels, Bedrock | script |
| 4 | Tom tries the other company's ticket, then opens the poisoned article | row-level security, taint rules, safe renderer | script |
| 5 | Alice emails a summary. She and Ben, her team lead, both confirm it with a passkey | approval page, signed approvals, email server, Mailpit | you |
| 6 | Tom has a sum worked out in the sandbox, which has no way out | code runner, Lambda, KMS signature | script |
| 7 | Tom has a public question looked up, then again after reading a ticket | researcher, web server, Firecrawl, labels | script |
| 8 | Tom uploads a harmless file and one with a planted instruction | upload checks, Bedrock Guardrail, quarantine | script |
| 9 | The model provider is gone for a moment | Cilium's network rules, Portkey, Bedrock as the second model | script |
| 10 | Omar stops Liam's assistant and lifts the switch again | kill switch, Redis, Sentinel | script, you read the email |
| 11 | Ten wrong passwords for Liam | Keycloak, Sentinel | script, you read the email |
| 12 | Vault's pod is deleted | Vault, KMS unseal, database logins that run out | script |
| 13 | An intruder in the cluster | Kyverno, image signatures, Cilium's DNS rules, WireGuard, Falco | script |
| 14 | The role for pull requests tries to read the session's secrets | GitHub's sign-in at AWS, IAM | script |
| 15 | The audit log of both companies is whole | keyed audit chain | script |

## Find a question in Logfire

Every scenario in the report ends with its trace numbers. In Logfire's Live view, search for `trace_id = '...'`. One question
is one trace through all programs ([ADR 0049](adr/0049-traces-leave-through-one-pod.md)). It holds names of steps, times and results, and no text of anybody
([logging-standard.md](logging-standard.md)).

The audit log has the same number in every row (`trace_id`). Use it and not the conversation: the tool gateway's rows name no
conversation, because the gateway never learns it.

## At the end

`infra/scripts/diag.sh` keeps the evidence, `infra/scripts/down.sh` removes everything and `infra/scripts/status.sh` has to
say that nothing is left.
