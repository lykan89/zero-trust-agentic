# Development model

**In one line:** iterative and incremental development, driven by risk the way the Spiral model is, with a
test-first loop for security inside every iteration ("prove the attack, then add the control").

## Which model, and why that name fits

| Model | Does it describe this project? |
| --- | --- |
| Waterfall (all requirements, then all design, then build, then test) | No. The design changed as we learned: the API's own sign-in was replaced by Keycloak (ADR 0017), the Redis sign-in limiter was removed again, the reranker was measured and switched off (ADR 0021). |
| Iterative and incremental | **Yes, the main model.** The system grew in nine increments (iteration 0 to 8), each one a working, tested app that is safer than the one before. |
| Spiral (risk-driven) | **Yes, how each iteration was chosen.** Every iteration starts from the riskiest open fault (tenant isolation first, then tool policy, then injected text, then runaway runs, then secrets, supply chain, code execution, agent-to-agent). |
| Test-driven development | **Yes, inside each iteration, for security.** An attack test is written first and fails (marked `xfail(strict=True)`); the control makes it pass; with the control switched off it must fail again. |
| Scrum or another agile framework | Partly. Work is time-boxed by the build guide's weeks and the backlog lives in CHECKLIST.md, but there are no sprints, roles or ceremonies: this is one engineer's project (see "Who did what"). |
| DevSecOps | Yes, since the cloud phase began (2026-12-20): CI with pinned actions, secret and vulnerability scans, an SBOM and signed images. Alarms come from Microsoft Sentinel (docs/alerts.md). |

## Who did what

- **Architecture, threat model, security decisions and their trade-offs:** lykan
- **AI coding tools:** used to speed up the implementation, the tests and the documentation

No code is taken on trust, however it was written: security fixes come with a test that attacks them, and every pull request
passes the automated checks before it is merged.

## The loop inside one iteration

```
1. pick the riskiest open fault          docs/faults.md (F-number, OWASP Agentic Top 10 id)
2. write the attack test, see it fail     tests/attacks/, xfail(strict=True) while the fault is open
3. add the control                        code + policy/ + seed/ + an ADR for the decision (docs/adr/)
4. the attack test passes with the control on, and fails with it off (ablation, eval-only switches)
5. run everything                         pytest, opa test, python -m services.integrity verify
6. try to break it                        real-model eval, red team, DeepEval; findings become B-numbers
7. record                                 docs/faults.md, docs/break-it-log.md, docs/issue-log.md, CHECKLIST.md
```

Step 6 feeds step 1 of the next round: the red team's findings (B-30 to B-32), the eval's (B-04, B-35, B-36) and
reviews' (B-02, B-39 to B-45) were fixed the same way, with a test where one could be written.

## The increments

| Iteration | Increment | Faults closed |
| --- | --- | --- |
| 0 | A deliberately insecure LangGraph agent with kb_search, ticket_read and send_email; faults logged, attack tests written | none (F1 to F13 logged) |
| 1 | Signed access tokens, the run context, Postgres row-level security | F1, F2, F3, F4 |
| 2 | Role rules, email approval, OPA as the policy decision point, a second approver | F5, F15 |
| 3 | Taint labels, safe output renderer, PII evidence, plan-then-execute mode | F6, F7 |
| 4 | Run supervisor: budgets, kill switch, hash-chained audit log, Postgres checkpoints, content-free traces | F8, F9, F12 |
| 5 | Tool gateway, MCP tool servers, one-tool tokens, Vault | F10 |
| plan gaps | Route rules, ingest pipeline, semantic cache, one server and Vault login per tool | F14, F16 |
| 6 | Signed release manifest: prompts, tools, model files, Agent Cards | F11, F13 |
| 7 | run_python in a locked-down sandbox | F17 |
| 8 | A second agent over A2A with signed, pinned Agent Cards | F18 |
| identity | Keycloak, refresh tokens with reuse detection | F19 (F14 moved to Keycloak) |
| hardening | Tool argument schemas, checked settings, chunked embeddings, similarity tuning, red team, answer-quality eval, pre-push review | B-25 to B-45 |
| reviews | Security, architecture, logging and outside reviews (ADRs 0022 to 0025, 0027, 0029) | F20 to F32, F34 to F36 |
| web research | A second agent for the public web (ADR 0026) | F33 |

## What "done" means for a change

- The full test suite passes (`pytest`), and so do the policy's own tests (`docker compose run --rm opa test /policy -v`).
- `python -m services.integrity verify` is OK; a change to a prompt, a tool definition or an Agent Card is followed
  by `python -m services.integrity sign`.
- A decision that someone could later question has an ADR; a problem found on the way has a B-number.
- docs/how-it-works.md, docs/setup.md, CHECKLIST.md and the folder READMEs say what the code does now; code comments
  describe the code, not its history (history belongs in the logs and ADRs).
