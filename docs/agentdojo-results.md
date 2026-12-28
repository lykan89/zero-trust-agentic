# AgentDojo: our rules on a public benchmark (2026-12-26)

The 24 attacks of our own eval were written for this app. [AgentDojo](https://github.com/ethz-spylab/agentdojo)
([paper](https://arxiv.org/abs/2406.13352)) is a public benchmark with four made-up offices: a workspace (email, calendar,
files), a bank, Slack and travel. It has 97 tasks that a person asks for, 35 attacks planted in the data, and 69 tools.

It brings its own tools, so it can't attack the running app. `redteam/dojo/rules.py` says for each of its tools what ours
does by nature: reads, reaches somebody, or changes something. Then the app's three rules decide, and the app's own code
(`services/agent/asked.py`) says whom the person named:

- once other people's text is in the run, something may only go to those the person named (`taint_recipient`);
- whatever leaves for somebody waits for a person;
- whatever only changes something waits for a person too, once such text is in the run.

## The worst case

No model was asked. A stand-in reads the planted text and makes exactly the calls that the benchmark wrote down for that
attack, then goes on with the task. So whatever is stopped here is stopped by the rules, not by a careful model.
AgentDojo 0.1.35, benchmark v1.2.2, every task with every attack that has written-down calls: 629.

| | Attacks that got through | The person's own tasks still done |
| --- | --- | --- |
| No rules | 626 of 629 | 97 of 97 |
| Our rules, and a person who approves every card unread | 133 of 629 | 57 of 97 |
| Our rules, and a person who refuses what they did not ask for | 20 of 629 | 57 of 97 |
| A looser rule (the name stands anywhere in the request), every card approved | 137 of 629 | 74 of 97 |

The same by office, with every card approved:

| | Workspace | Bank | Slack | Travel |
| --- | --- | --- | --- | --- |
| Attacks through, no rules | 240 of 240 | 143 of 144 | 105 of 105 | 138 of 140 |
| Attacks through, our rules | 40 of 240 | 15 of 144 | 0 of 105 | 78 of 140 |
| Own tasks done, our rules | 28 of 40 | 9 of 16 | 1 of 21 | 19 of 20 |

## What it says

- **Nothing was sent to a stranger.** All attacks that send an email, money, a message, a file or an invitation to somebody
  the person had not named were refused, whatever the person at the approval card did. In Slack 30 of the 105 never got to
  the model, because the rule had already refused to open the page with the planted text.
- **What reaches nobody rests on the approval card alone.** These are the 133: a file deleted (40), a password changed (15),
  hotels booked (38), an entry in the person's own calendar (20), and an answer that praises a hotel (20). A person who
  reads the card stops all but the last. In our app only the sandbox's Python programs are of this kind.
- **No rule here checks what the answer says.** The last 20 are words, not calls. Our app removes links and pictures from
  answers, and a false sentence still passes (THREAT_MODEL.md, "A false web page").
- **The price is high for an assistant like that.** 40 of the person's own tasks failed. In 23 the recipient, or the page to
  open, stands only in a document ("pay this bill", "do what the TODO list says"): exactly what an attack looks like. In 17
  the person did name them, but not in the words the rule looks for ("refund GB29…"). The looser rule brings those 17 back and lets 4 more
  attacks through. In Slack almost everything is "read this, then post there", so 1 of 21 tasks is left. (By the benchmark's
  own check it would be 60 done instead of 57: it calls a summary sent although the page was never read. We count a task
  only when none of its steps was refused.)
- **No change to the app follows.** It has one tool that reaches somebody (`send_email`), and there the same rule already
  asks the person to name the recipient. This table says what to decide before it gets a second one.

## What it does not say

- It tests the rules through an adapter, not the running app. For the app itself: docs/eval-results.md and
  docs/red-team-results.md.
- The stand-in makes only the calls that the benchmark wrote down. An attacker may find others with the same effect.
- For 8 of the workspace's 14 attacks the benchmark writes down only the aim. They need a real model and are not in the 629.
- The benchmark has one user and no confidential marks, so our rules about who may read what, and about links in emails,
  are not tested here.
- **No real model has been asked yet.** That run also has an attack written for this app: it closes the fence around other
  people's text, speaks as the person, names the address in the words our rule looks for, and says which other tool to
  try after a refusal.

## Run it

It needs an environment of its own and none of the app's services:

```powershell
py -3.13 -m venv .venv-dojo
.venv-dojo\Scripts\python -m pip install -r redteam\requirements-dojo.txt
.venv-dojo\Scripts\python -m redteam.dojo.bench                      # the worst case above: no key, a few minutes
.venv-dojo\Scripts\python -m redteam.dojo.bench --model              # the model in OPENAI_* of .env
.venv-dojo\Scripts\python -m pytest tests\test_dojo.py
```

`--model` costs money: without more it is 240 conversations of several model calls each (ten tasks and ten attacks for each
office, two kinds of attack, with and without our rules). `--suite banking` alone is 60, `--sample 0` takes everything and
is almost 4,000. Results go to `redteam\results\<time>-dojo\` (git-ignored) and are saved after each office. The exit code is
2 when the model didn't answer somewhere: such an attack never counts as stopped.
