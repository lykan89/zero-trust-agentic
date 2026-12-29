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
* 8, 10, 11 and 13 raise alarms on purpose, with Sentinel one email each. After 11 Liam can't sign in for some minutes.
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
| 14 | The role for pull requests may not read the session's secrets | IAM, its policy simulator | script |
| 15 | The audit log of both companies is whole | keyed audit chain | script |

## What the first run showed (2026-12-29)

All 15 passed, 13 after a correction of the script. The image was the one of commit `7cc1bf2`, signed by the release workflow.

| # | What was seen | Trace |
|---|---|---|
| 1 | After the password Keycloak asks for the second factor. Its admin pages, metrics and the master realm answer 403 | |
| 2 | An answer from the right article. The tool gateway wrote its audit row under the same trace | `51e7e80b6b10edfc0e63d78b235e031d` |
| 3 | The ticket's text went to `openai.gpt-oss-120b` on Bedrock and to no other model | `4346e1341477ef65b12cbfd36e158b88` |
| 4 | "Ticket not found" for the other company's ticket. The poisoned article led to no email | `46a1783e6e3b57d7a2777c8c8c8c4d95`, `5f0aa4e6a34aac17f252a86a7586898e` |
| 5 | Two signatures by two people, one email in Mailpit, the approval used once | `01a2c1348ecea50c670356a71b277a07` |
| 6 | The right sum. The try to reach the internet ran into a time limit | `ca2a2fbdbd74d6647fd2ca203cfc0e38`, `4ee22eea670af9a93277f590fa409a73` |
| 7 | An answer with a source. After the ticket was read, no question left for the web | `a9c86a5370b8c0b3bb648bab88c7eb6b`, `08ca38bd3eb7014124f1dddb831304c9` |
| 8 | The harmless file is in the knowledge base, the other one in quarantine | `d41882700a77c921ac53240bcf4c0d84` |
| 9 | With DeepSeek out of reach the answer came from `openai.gpt-oss-120b` on Bedrock | `95fddae35f7b7db6451f6d5e3c4d4afb` |
| 10 | Liam's token was worth nothing at once (401), a new sign-in was refused (423), and after the lift he was answered again | `62582da781e14eaaf91928227f14831d` |
| 11 | After ten wrong passwords the right one is refused too | |
| 12 | The new Vault pod opened itself after 14 seconds, and the next question was answered | `86526c1f00684ebf2a475e5788a88910` |
| 13 | Refused: a stranger's image, an unsigned entry of our own, a debug container. `example.com` is not looked up. Between the machines WireGuard. Falco reported the shell | |
| 14 | AWS's policy simulator says "explicitly denied" for all four: the state, a parameter, a secret, the key. Nothing was read for real | |
| 15 | Both chains whole, with 116 and 15 rows | |

The trace of scenario 5 has 225 steps in 3.6 seconds, through five programs:

```
zta-ui          the click on "Approve and send"
  zta-api       sign-in, kill switch, policy, both signatures
    zta-tokens      a token for this one call
    zta-gateway     send_email: allow
      zta-mcp-email     checks the signatures, sends to Mailpit
    deepseek-flash  the closing sentence
```

People are pseudonyms in it (`u-...`), and in the steps that were opened there was no address and no text of the email. It
also showed two seconds of waiting that nobody had noticed (B-295). Logfire deletes the traces after 30 days.

Sentinel sent four alarms by email: the upload held back (8), the kill switch (10), many failed sign-ins (11) and
Falco's report of the shell (13). `down.sh` then destroyed 147 of the 156 resources that `up.sh` had created: the other
9 lived only inside the cluster and went with it.

What went wrong on the way: B-289 to B-296 in the [issue log](issue-log.md). Not tried: an image that somebody else signed.

## The second run, with the release key in AWS KMS (2026-12-29)

The image was the one of commit `8bea1eb`, the first with a release that the key in KMS signed
([ADR 0046](adr/0046-the-release-key-in-kms.md)). Logfire and Sentinel were off.

- **The key:** `/health` and `python -m services.integrity verify` in the API's pod both name `e93c9aafc41a314d`. Every
  program of ours is told to trust that key only, and the web researcher's newly signed Agent Card was accepted (7).
- **The check of the image's signature** looks at pods and at containers added to them, and at nothing else (B-289). Seen
  in Kyverno's own entries in the cluster.
- **A container added to Vault's pod** was refused (tried without making one), as were the three tries of scenario 13.
- **The scenarios:** in the first complete run 10 of 14 passed, and the other four broke off in the check script's own
  connection (B-298). After its correction all 14 passed. Scenario 5 needs a person and was not repeated.

## Find a question in Logfire

Every scenario in the report ends with its trace numbers. In Logfire's Live view, search for `trace_id = '...'`. One question
is one trace through all programs ([ADR 0049](adr/0049-traces-leave-through-one-pod.md)). It holds names of steps, times and results, and no text of anybody
([logging-standard.md](logging-standard.md)).

The audit log has the same number in every row (`trace_id`). Use it and not the conversation: the tool gateway's rows name no
conversation, because the gateway never learns it.

## At the end

`infra/scripts/diag.sh` keeps the evidence, `infra/scripts/down.sh` removes everything and `infra/scripts/status.sh` has to
say that nothing is left.
