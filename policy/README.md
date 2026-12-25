# policy/

The support assistant's rules, run by Open Policy Agent (OPA 1.23, Rego v1). The app never decides on
its own: `services/policy.py` asks OPA and enforces the answer, and denies everything when OPA cannot
be reached.

| File | What it holds |
| --- | --- |
| `zta.rego` | The rules: `route` and `routes_for` (one HTTP request), `tools_for`, `decision` (one tool call), `may_approve` (who may answer an approval) |
| `data.json` | The tables the rules read: public routes and roles per route, tools per role, approvals, second approvers, email domains, confidential sections, link hosts |
| `authz.rego` | Who may ask OPA what: questions, the policy list and health. Everything else, writes included, is refused |
| `logs.rego` | What OPA leaves out of its own decision log: arguments become names, people and text are removed |
| `zta_test.rego`, `authz_test.rego`, `logs_test.rego` | Unit tests for the rules |

## The questions the app asks

- `POST /v1/data/zta/route` with `{"method": "GET", "path": "/tickets", "role": "hr"}` (the route's
  template, `role` null without a token) -> `{"verdict": "allow" | "deny", "rule", "reason"}`. Rules:
  `public_route`, `unknown_route` (no rule: nobody), `sign_in` (no token), `route_role`. Asked before
  every API request except `GET /health`.
- `POST /v1/data/zta/routes_for` with `{"role": "customer"}` -> `["GET /auth/me", ...]`
- `POST /v1/data/zta/tools_for` with `{"role": "developer"}` -> `["kb_search", "ticket_read", "send_email"]`
- `POST /v1/data/zta/decision` with `{"tenant", "role", "user", "tool", "args", "context"}` ->
  `{"verdict": "allow" | "deny" | "approve", "rule", "reason", "approvers"}`. `context` carries the
  taint labels (iteration 3): `untrusted`, `sensitive` (confidential items read, with their readers),
  `recipient` (`named_by_user`, `user`, `role`), `web` (what is in a question for the public web).
- `POST /v1/data/zta/web_question` with `{"args": {"question"}}` -> `{"verdict": "allow" | "deny", "rule", "reason"}`: may this text go to
  the public web at all? Asked by the web tool server right before it sends (docs/adr/0026).
- `POST /v1/data/zta/may_approve` with `{"approver": {...}, "request": {"requested_by", "tenant", "stage"}}` -> true or false

For send_email the rules are checked in this order, and the first that matches decides:
`email_recipient` (one address, inside the organisation), `email_size`, `email_links` (links only to the
organisation's hosts, in the subject and the body), `taint_recipient` (after reading documents, tickets or pasted text,
only people the user asked to email in their own words, docs/adr/0027),
`taint_confidential` (the recipient may read every confidential item read), then `approve` with the
approvers (`requester`, plus `tl` for a developer). Postgres checks the same approvers again (F35): after a change to
`second_approver` or `needs_approval`, change the table `second_approvers` in seed/017_approval_grants.sql too.

`email_links` counts everything that a mail program can turn into a link (B-138), not only `https://...`: a name after two
slashes, a name that starts with `www.`, `mailto:`, an IP address (B-140), and a name with an ending from the table
`link_endings`. That table holds the endings that exist on the internet, from the npm package `tlds` 1.261.0, plus `test` and
`example` for the demo. So a file name such as `README.md` or `db.py` is refused too, and so is a number such as `1.2.3.4`. An
ending that is newer than the table passes when it stands alone, without `www.` or slashes. A plain email address in the text
is allowed.

For research (one question for the public web) the order is: `web_question_form` (plain words, at most 200
characters, no address, no search operator, no word over 40 characters), `web_question_ids` (our ticket numbers and
article ids), `web_question_pii`, `taint_web_confidential` (the run read something confidential): these refuse, and no
approval can change that. Then the person is asked: `web_after_untrusted`, `web_pasted_text`, `web_names`,
`web_unscanned`. Otherwise `web_question` allows it. The limits and patterns are in `web_limits`. `context.web` carries
the facts (`pii`, `scanned`, `names`, `longest_message`); a missing fact counts as not checked.

`agent_only_tools` names a tool that belongs to an agent and to no role (`web_search`), with the tool whose roles
count for it (`research`). It is never in `tools_for`, so no person's model is offered it.

## Change a rule

1. Edit `data.json` for a table change (for example a new role for a tool, or a new API route in
   `route_roles`: a route without an entry is refused to everyone), or `zta.rego` for logic.
2. `docker compose run --rm opa test /policy -v` runs the unit tests.
3. OPA reloads the files by itself (`--watch`). On Windows with Docker Desktop, run
   `docker compose restart opa`, because file changes do not reach the container. The same goes for a branch switch
   or a pull that changes this folder; `pytest` stops and says so when OPA holds other rules than these files.
4. `pytest` checks the app still behaves.

Try a decision by hand:

```
curl -s -X POST localhost:8181/v1/data/zta/decision -d '{"input": {"tenant": "foodcart", "role": "developer",
  "tool": "send_email", "args": {"to": "tom@foodcart.test", "subject": "Hi", "body": "Hello"}}}'
```

OPA's API could also replace policies. It runs with `--authorization=basic`, so `authz.rego` refuses every write
(F27): rules change only by changing these files. If the app starts asking a new kind of question, add its path there.
