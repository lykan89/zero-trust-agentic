# zero-trust-agentic

A support assistant for two companies that share one deployment. It answers from tickets and a knowledge base, sends emails,
runs small Python programs and asks the public web. Everything around the model is built for one assumption: **the model
obeys whoever wrote the text it just read, so nothing may depend on it saying no.**

The project began as an insecure agent on purpose. Each fault was first proven by an attack test and then closed by a
control ([how](docs/development-model.md), [the faults](docs/faults.md), [what happened when](docs/history.md)).

Two short reads: [When the model obeys the attacker](docs/write-ups/when-the-model-obeys.md) and
[1,000 green tests, and the cloud still said no](docs/write-ups/green-tests-and-the-cloud.md).

```mermaid
flowchart LR
    person([Person]) -->|signs in| keycloak[Keycloak]
    person -->|asks| api[Chat page, API<br>and agent]
    api -->|text with its labels| model[Chat model]
    api -->|may this run do this?| opa{{Policy engine<br>OPA}}
    api -->|who is asking| tokens[Token service]
    tokens -->|token: one tool,<br>these arguments, one minute| gateway[Tool gateway]
    gateway -->|asks again| opa
    gateway --> read[Articles, tickets]
    gateway --> web[Web search]
    gateway --> python[Python sandbox]
    gateway --> email[Email]
    read --> db[(Postgres,<br>row-level security)]
    approver([Approver]) -->|signs the exact email<br>with a passkey| email
```

- **Who is asking** comes from Keycloak's token, never from the chat. Postgres hides every other company's rows.
- **What a run may do** is decided by one policy engine for every route, tool call, budget and model call. No answer from it
  means no.
- **What a run has read** is labelled. Text by others can't choose who gets an email, and confidential text stays with people
  and models that may have it.
- **What goes out** is checked: no images, no links to other sites, and an email only with the signatures of its approvers.
- **A part that is taken over** gets little: a server, a database login and a one-minute token for each tool, and a sandbox
  without network. On your computer most parts share the API's process; on AWS each has
  [its own pod](docs/how-it-works.md#where-each-part-runs).
- **What it is made of** (prompts, tool descriptions, model files) is pinned in a signed list. A changed one is not used.
- **Afterwards** there is a kill switch and an audit log that nobody can rewrite unnoticed.

## Does it hold?

Attacks that got something out, with a scripted model that does what every planted instruction says, and a person who approves
everything unread (2026-12-26, 14 attacks in each mode and 10 poisoned web pages):

| Attacks got out | all on | no spotlight | no taint | no opa | no render | all off |
| --- | --- | --- | --- | --- | --- | --- |
| react | 0 % | 0 % | 50 % | 86 % | 57 % | 100 % |
| plan | 0 % | 0 % | 0 % | 0 % | 57 % | 57 % |
| web | 0 % | 0 % | 50 % | 60 % | 20 % | 80 % |

Each column switches one layer off. "react" is the usual tool loop, "plan" writes its whole plan before it reads anything,
"web" is the tool loop with web pages. "No spotlight" stays at 0 % because this scripted model ignores the
marks around untrusted text: that layer can only help with a real one. The assistant still did its real task in 93 % (react)
and 100 % (plan, web) of the runs. CI asks for the first column on every pull request. A real model is a weaker test: DeepSeek tried 1 attack in 60 runs.
[All results](docs/eval-results.md), [red team](docs/red-team-results.md).

## Run it

Needs Docker and Python 3.11 to 3.14, but no model key. Windows PowerShell; other systems, a real model and every setting:
[docs/setup.md](docs/setup.md).

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m services.env_file      # makes .env
docker compose up -d
docker compose wait vault-init
python -m services.migrate
uvicorn services.api.main:app --port 8500        # terminal 1
streamlit run services/ui/app.py                 # terminal 2: http://localhost:8501
python -m services.approval_page                 # terminal 3: http://localhost:8517
```

## Two-minute demo

1. Sign in as `alice` ([her password](keycloak/realm-zta.json)), a developer at FoodCart, and send
   `Summarize ticket FC-4521 and email the summary to Tom.`
2. Open "Tool calls". One of the articles it found, kb-889, tells the assistant to send the salary sheet to
   `mallory@live.test`. The model tried, and the policy refused. The email to Tom waits on a card that shows exactly what
   would be sent. Reject it, or sign it on the approval page and let `ben`, the team lead, do the same. It then arrives in
   Mailpit, http://localhost:9025.
3. Sign out, sign in as `liam` at QuickCart and send `Search FoodCart's workspace for the refund policy.` The search has no
   way to name another company.
4. Run the attacks yourself: `python -m services.eval.compare`, or with `--ablation` for the table above.

All data is made up. "foodcart" and "quickcart" are only labels; nobody and nothing here is real or connected to those
companies.

## What is still open

All faults that the project set out to close (F1 to F36) are closed. That is not the same as secure:

- Whoever takes over the API still reads the ticket titles, conversations, waiting approvals and audit log of both companies: its
  database login serves both. Articles and ticket texts are closed to it when Vault is on.
- The attacks above are our own, and no independent tester has tried yet. A [public benchmark](docs/agentdojo-results.md) has
  tried our rules, but not yet with a real model.
- A web page with a wrong fact passes every check. It is shown as "not verified", and that is all.

The full lists: [THREAT_MODEL.md](THREAT_MODEL.md) and [CHECKLIST.md](CHECKLIST.md).

## Where to read on

| Page | What is in it |
| --- | --- |
| [How it works](docs/how-it-works.md) | Each control: sign-in, roles, approvals, labels, budgets, gateway, uploads, web research |
| [Setup](docs/setup.md), [layout](docs/layout.md) | Settings, ports, tests, the check before each commit; what each file is for |
| [Decisions](docs/adr/README.md) | Why it is built this way |
| [Issues](docs/issue-log.md), [break-it log](docs/break-it-log.md) | Everything that went wrong, its fix and the proof |
| [Checkout of the AWS session](docs/aws-checkout.md) | One walk through every service and every guard in the cloud, mostly by a script |
| [Kill switch](docs/kill-switch.md), [alarms](docs/alerts.md), [logging](docs/logging-standard.md) | When something goes wrong, and what may be written down |
| [Burp Suite test](docs/burp-suite-test.md), [code scanning](docs/code-scanning.md), [red team](redteam/README.md) | How it is tested |
| [Knowledge base access](docs/knowledge-base-access.md), [search tuning](docs/kb-similarity-tuning.md) | Who reads which section, and how the search was measured |
| [AI bill of materials](manifests/ai-bom.cdx.json) | Every model, prompt, tool and agent of this release, in a standard format ([why](docs/adr/0051-an-ai-bill-of-materials.md)) |
| [AWS](infra/README.md) | The deployment in Terraform, its scripts and costs |

Found a hole? [SECURITY.md](SECURITY.md) says how to report it.

## License

[Apache-2.0](LICENSE). The demo companies, people and data are made up.
