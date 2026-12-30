# ADR 0034: Every database login but the API's works for one company at a time

Status: accepted (2026-12-26). Tested with Postgres 17 and Vault in local containers, and it ran on
AWS on 2026-12-29 ([checkout](../aws-checkout.md)). The signed note comes from the token service now: [ADR 0037](0037-token-service.md).

## Context

Since ADR 0029 the logins of the kb-search and tickets servers see a row only with a scope proof: the API's signed note
of tenant, role, user, who it is for and until when. The other logins still named their company themselves in
`app.tenant_id` (findings 7 and 21 of [the outside audit](../security-audit-2026-12-24.md), B-148). We tried it with each
login on its own:

| Login | What it could do in the other company |
| --- | --- |
| gateway, researcher | read its kill switches and its whole audit log, and add rows to that log |
| ingest (uploads) | read the texts held back in quarantine, and delete all 23 of its articles |
| web | use up its web searches of the day |

Nobody could reach this from the chat or over the API. It matters once one of these processes is taken over.

## Decision

Each of these logins now needs a note too (seed/023). It travels with the request that the login works for:

| Login | Where its note comes from | Lasts |
| --- | --- | --- |
| gateway | every tool token, claim `gateway_proof` | 70 s, like the token |
| web | the `web_search` token, claim `scope_proof` | 70 s |
| researcher | the delegation token, claim `scope_proof` | 5 min |
| ingest | the upload pipeline asks for it right before it writes | 5 min |

- No valid note: an error instead of a row. The gateway can't record a call without one, so it forwards nothing.
- `take_web_search()` counts for the company in the note. The version that took the company as an argument is gone.
- An audit row of the gateway or the researcher must name the person in the note.
- These two logins may read only the columns of the audit log that the next row needs (`tenant`, `seq`, `hash`), not what
  the rows say.

## Why

- **The comparison sits inside a function (B-149).** Written as `tenant = <the note's>`, it did not hold. Postgres saw two
  conditions on the same column, "equals the setting" and "equals the note". It merged them: it checked once that the
  setting equals the note, and then compared the rows with the setting only. A login may change that setting while its
  query runs, and then it got the other company's rows. Postgres never unfolds a function that has a `SET` clause, so
  there it compares every row with the note. Two rules of seed/020 (comments, article chunks) were written the same way.
  They were not open, because they also look up the ticket or article, whose rule was already a function. They use the
  function now too, and a test refuses a rule without one.
- **A note of its own for the gateway**, not the tool server's. Each note names who may use it, so a tool server's note is
  worth nothing at the gateway's login, and the other way round.
- **The researcher's note outlives its token**, because its audit row is written at the end, after the search and its
  model's answer.
- **The upload login gets one although it runs inside the API**, which could ask for any note. What it stops is the login
  on its own: a password or a Vault secret id that got out.

## Consequences

- A taken-over process can still do its own job for the people it serves at that moment: a gateway can read the kill
  switches of their company, a web server can use up their searches.
- A taken-over **API** is not stopped. Its login vouches for people, so it needs no note and can ask for any (ADR 0029).
  Since ADR 0037 it can't ask for one any more. Since 2026-12-30 (B-312), with Vault on, its login has no right to read
  articles, their pieces, or the texts of tickets and comments: it never needed them. `services/db.py` takes the rights
  away after each migration and each run of the indexer. Without Vault they stay, because the tool servers share this
  login there. What is left is what the API works with itself: ticket titles, conversations, waiting approvals and the
  audit log, for the company it names.
- **The email server's login has no note.** All it can do is spend an approval, and for that it has to know the
  approval's random id, company, person, tool and arguments. It knows them only from the token it was given.
- One more short database call for each tool call and upload: a note takes about half a millisecond.
- The API, the gateway, the researcher and the database have to be updated together. A gateway with the new database and
  an API that is still the old one refuses every tool call until the API is new too.
- Without Vault (F10 mode) the gateway, the researcher and the tool servers use the API's login, so only the upload login
  and the count of web searches ask for a note there.

## Where

seed/020_scope_proof.sql, seed/023_every_login_one_company.sql, services/auth/tool_tokens.py,
services/auth/agent_tokens.py, services/gateway/main.py, services/a2a/researcher.py, services/ingest/pipeline.py,
services/web/quota.py, tests/attacks/test_tool_servers.py
