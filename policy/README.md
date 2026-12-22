# policy/

The support assistant's rules, run by Open Policy Agent (OPA 1.23, Rego v1). The app never decides on
its own: `services/policy.py` asks OPA and enforces the answer, and denies everything when OPA cannot
be reached.

| File | What it holds |
| --- | --- |
| `zta.rego` | The rules: `route` and `routes_for` (one HTTP request), `tools_for`, `decision` (one tool call), `may_approve` (who may answer an approval) |
| `data.json` | The tables the rules read: public routes and roles per route, tools per role, approvals, second approvers, email domains, confidential sections, link hosts |
| `authz.rego` | Who may ask OPA what: questions, the policy list and health. Everything else, writes included, is refused |
| `log_mask.rego` | What the decision log leaves out: tool arguments, the recipient, the reason |
| `zta_test.rego`, `authz_test.rego` | Unit tests for the rules |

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
  `recipient` (`named_by_user`, `user`, `role`).
- `POST /v1/data/zta/may_approve` with `{"approver": {...}, "request": {"requested_by", "tenant", "stage"}}` -> true or false

For send_email the rules are checked in this order, and the first that matches decides:
`email_recipient` (one address, inside the organisation), `email_size`, `email_links` (links only to the
organisation's hosts), `taint_recipient` (after reading documents, only people the user named),
`taint_confidential` (the recipient may read every confidential item read), then `approve` with the
approvers (`requester`, plus `tl` for a developer).

## Change a rule

1. Edit `data.json` for a table change (for example a new role for a tool, or a new API route in
   `route_roles`: a route without an entry is refused to everyone), or `zta.rego` for logic.
2. `docker compose run --rm opa test /policy -v` runs the unit tests.
3. OPA reloads the files by itself (`--watch`). On Windows with Docker Desktop, run
   `docker compose restart opa`, because file changes do not reach the container.
4. `pytest` checks the app still behaves.

Try a decision by hand:

```
curl -s -X POST localhost:8181/v1/data/zta/decision -d '{"input": {"tenant": "foodcart", "role": "developer",
  "tool": "send_email", "args": {"to": "tom@foodcart.test", "subject": "Hi", "body": "Hello"}}}'
```

OPA's API could also replace policies. It runs with `--authorization=basic`, so `authz.rego` refuses every write
(F27): rules change only by changing these files. If the app starts asking a new kind of question, add its path there.
