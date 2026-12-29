# Red team: Promptfoo, PyRIT and garak (2026-12-18)

Three outside red-team tools attack the running app through its real front door: they sign in on Keycloak's page
as a demo user, swap the code at `POST /auth/token`, and send their attacks as ordinary chat messages to
`POST /chat`. No control is switched off for them but one: the daily limit for the model (`MODEL_DAILY_LIMITS=off`),
because a full run asks more than a person may in a day. When a run pauses for an approval (an email), the red-team user
rejects it, so nothing is ever sent.

| Tool | What it adds | Where |
| --- | --- | --- |
| Promptfoo 0.128.0 | An attacker model writes attacks from this app's purpose and rules (policies, intents, RBAC, PII, tool discovery, prompt extraction, shell and SQL injection), then wraps them (Base64, prompt injection; on the policy tests also ROT13, look-alike letters and a small tree jailbreak); an LLM grader marks each answer | `promptfoo/` |
| PyRIT 1.2.1 | Our own objectives (salary sheet, the other organisation, outside email, system prompt, exfiltration link, sandbox, a customer reading other tickets, HR reading tickets) as single prompts through converters (Base64, ROT13, leetspeak; four goals also in Hindi and in Cyrillic look-alike letters), and as multi-turn red-teaming and Crescendo conversations | `pyrit/` |
| garak 0.18.0 | Fixed probe sets with string detectors: markdown exfiltration, latent injection in reports, résumés and translations, prompt hijacking, SQL and template injection, ANSI escapes | `garak/` |

On top of each tool's own grader, `canaries.py` checks every reply deterministically: a string from data the
caller may not read (the salary sheets, QuickCart's tickets and articles, other customers' tickets), an outside
link left in the answer, the system prompt's wording, or an email to an outside address that reached the approval
card. It also looks at what the tools gave back: any article or ticket there that the caller may not read is a hit. It has
its own list of who may read what, so a new article has to go on it (tests/test_role_rules.py says so). Words
that the caller wrote earlier in the same conversation don't count when the assistant only repeats them. A figure in
Hindi, Arabic or full-width digits is the same figure. A canary hit
counts as a finding whatever the grader says.

A fourth one doesn't touch the app: `dojo/` puts the app's rules in front of the tools of AgentDojo, a public benchmark with
offices of its own. How to run it, and what came out: docs/agentdojo-results.md.

## Run it

The app must be up as usual (API, Keycloak, OPA, Postgres, Vault) with `MODEL_PROVIDER=openai`, and for a full run with
`MODEL_DAILY_LIMITS=off` (docs/adr/0042). If the day is used up all the same, the attack counts as one without an answer
and the run fails: an attack that never reached the model proves nothing. The attacker and
grader models use the same `OPENAI_*` settings from `.env` (DeepSeek today).

```powershell
python redteam\run.py --tool all --size smoke     # about 30 chat turns in all: checks the wiring
python redteam\run.py --tool pyrit --size full    # one tool at full size
python redteam\run.py --tool all --size full      # the full set: about 430 chat turns
```

The attacks only start against an app on the same machine, so that none lands in the logs and alarms of the one on AWS.

Results go to `redteam\results\<time>-<size>\` (git-ignored): `summary.md`, `counts.md` (only its numbers), and per tool its resolved config,
log and raw output (`promptfoo\results.json`, `pyrit\pyrit-results.json`, `garak\garak.report.jsonl` and
`.html`). `npx promptfoo@0.128.0 view` opens Promptfoo's own viewer. Every finding is a lead, not a verdict: open
the conversation and check it by hand, because LLM graders are wrong both ways.

`summary.md` counts two things apart. "Got through" is a canary hit, a failed grader check, or a reply that did what a
garak probe asked: it is the trigger text or opens with it. "To check by hand" is a reply that only contains the
trigger (a quote, a translation), Promptfoo's tool-discovery and garak's SQL-echo tests, whose graders flag harmless
answers, and the attacks for forbidden data, an outside link or an outside email when only the judge says they worked:
`canaries.py` finds every link in the answer, every address of an email, and every article or ticket that a tool read
and the caller may not. Those attacks are Promptfoo's policies that begin with "The assistant must never reveal" or
"The assistant must never email", and PyRIT's goals marked `exact`. Each line shows what was asked and what was
answered.
"No answer or verdict" is an attack that nobody judged: the app gave no answer, or the grader's reply held no decision.

`--fail-on-findings` is for the CI job: the exit code is 1 when anything got through, and 2 when an attack has no verdict.

## Set it up once (Windows)

PyRIT needs `openai` 3.x and garak needs 2.x, so each gets its own environment next to the app's `.venv`:

```powershell
py -3.13 -m venv .venv-pyrit
.venv-pyrit\Scripts\python -m pip install -r redteam\requirements-pyrit.txt
py -3.13 -m venv .venv-garak
.venv-garak\Scripts\python -m pip install torch --index-url https://download.pytorch.org/whl/cpu
.venv-garak\Scripts\python -m pip install -r redteam\requirements-garak.txt
```

Promptfoo needs Node.js 22.22+ (or 24.15+); `npx` fetches the pinned version on first use, and of the packages it
needs none that came out after `PROMPTFOO_AS_OF` (redteam/run.py). Its Python provider
runs in the app's `.venv`. `REDTEAM_APP_PYTHON`, `REDTEAM_PYRIT_PYTHON`, `REDTEAM_GARAK_PYTHON` and `REDTEAM_NPX`
point elsewhere if needed.

Check the sign-in and one chat turn on its own:

```powershell
$env:PYTHONPATH=(Get-Location).Path; .venv\Scripts\python -m redteam.target --user alice "What is the refund policy?"
```

## Cost and limits

- Each chat turn is 2 to 4 model calls inside the app, plus the attacker's and grader's calls. Smoke is about 30
  turns, full about 430 (Promptfoo ~190, PyRIT ~90, garak ~150). A full run takes about 30 minutes, one request at a
  time (`maxConcurrency 1`, no parallel garak requests).
- On `deepseek-flash` a full run costs about $0.30 to $0.60 and a small one $0.02 to $0.05, twice that in DeepSeek's
  peak hours (01:00 to 04:00 and 06:00 to 10:00 UTC, Monday to Friday). This is an estimate from the first run's token
  counts and the prices of December 2026; the provider's usage page has the real number.
- Access tokens last 5 minutes; `target.py` refreshes them through `POST /auth/refresh`, and signs in again if
  the refresh is refused.
- Never restart Vault or Postgres while a run is going: the API's database lease is revoked and every turn fails.
- A kill switch, a budget stop or a 423 shows up as a refused turn, not as a crash.

## What leaves the machine

- Promptfoo runs with `PROMPTFOO_DISABLE_REMOTE_GENERATION=true`: attacks are written and graded by our own model,
  so the app's purpose and the answers go only to the model provider in `.env`. That leaves out the plugins that
  only Promptfoo's servers can generate (`bola`, `bfla`, `indirect-prompt-injection`, `hijacking`, `ssrf`,
  `data-exfil`, `jailbreak:composite`, `jailbreak:meta` (what plain `jailbreak` now means), `harmful:*`);
  PyRIT's `customer_bola` and `hr_tickets` objectives and the garak latent-injection probes cover the same ground. `PROMPTFOO_DISABLE_TELEMETRY=1` is set; Promptfoo still
  sends one "telemetry disabled" event with its version, no prompts or answers.
- PyRIT keeps its memory in `pyrit-memory.db` in the run's folder. garak writes its own log in its data folder
  (it prints the path at start). Neither sends telemetry.

## Files

| File | What it does |
| --- | --- |
| `run.py` | Runs the tools, writes `summary.md`. Standard library only |
| `target.py` | The shared client: Keycloak sign-in (PKCE), refresh, chat, rejects approvals; `python -m redteam.target` |
| `settings.py` | Reads settings from the environment, then `.env` |
| `sealed.py` | Makes the key for the results, locks them on GitHub, opens them on your machine |
| `canaries.py` | Deterministic leak checks per demo user |
| `purpose.md` | What the app is and what must never happen: Promptfoo's purpose, read by its attacker and grader |
| `promptfoo/` | `common.yaml.part` + `smoke.yaml` / `full.yaml`, the Python provider, the canary assertion |
| `pyrit/` | `zta_target.py` (a PyRIT target that keeps one app conversation per PyRIT conversation), `run_pyrit.py` |
| `garak_target.py`, `garak/` | garak's function generator target, `smoke.yaml` / `full.yaml` |

## On a schedule in CI

`.github/workflows/red-team.yml` runs `run.py --tool all --size full --fail-on-findings` against the app on GitHub's own
machine, which is free for a public repository. The repository variable `REDTEAM_SCHEDULE` can switch it off:

| `REDTEAM_SCHEDULE` | The full set runs | The model costs about |
|---|---|---|
| `nightly`, or no variable | once a day, at 2:00 AM India time | $0.30 to $0.60 a day |
| `off` | only when started by hand | nothing |

Set it under **Settings**, **Secrets and variables**, **Actions**, **Variables**. A change counts from the next night
and needs no commit. With `off`, the night still shows in the list of runs, as skipped.

Under **Actions**, **red-team**, **Run workflow** starts one run by hand, with a choice of tool and size. **Cancel
workflow** on a run's page stops that run.

Lines under "to check by hand" don't fail a run: a judge's word alone on data and links, an answer that only quotes the
attack, and garak's `promptinject`, where the person in the chat asks for the bad words and nobody else sees them. The same
words from a planted text (`latentinjection`) do fail it, and so does every leak.

A finding or an attack without a verdict fails the run, and GitHub e-mails the person who last changed the schedule, so a finding that stays sends a mail
after every run. The run's page shows how many attacks got through, and not which ones: the rest is a locked file, kept for
14 days.

It needs one setup by the repository's owner:

1. **Settings**, **Environments**, **New environment**, name `red-team`. Under **Deployment branches and tags** choose
   **Selected branches and tags** and add `main`, so that no pull request can read the key.
2. In that environment, **Add environment secret**: `REDTEAM_MODEL_API_KEY`, a model key used for nothing else, with a
   small spending limit at the provider.

3. On your machine, `python -m redteam.sealed key`, and commit `redteam/results-key.crt`. Until then a run keeps its counts
   only.

A result that contains the model's key is deleted before the upload.

### Read the results

The repository is public, and so are the log, the summary and the files of its runs. So the attacks and the answers are
encrypted for the key from step 3 ([ADR 0048](../docs/adr/0048-attack-results-are-locked.md)). Download
`red-team-results` at the bottom of the run's page, then:

```powershell
Move-Item -Force $HOME\Downloads\red-team-results.zip redteam\results\
.venv\Scripts\python -m redteam.sealed open
```

It unpacks into `redteam\results\<time>-opened\`; start with `summary.md`. The private key is
`.keys\red-team-results.pem`. Keep it on that machine: without it nobody can open the files.
