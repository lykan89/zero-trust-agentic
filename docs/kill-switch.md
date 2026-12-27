# Kill switch: what to do when the assistant must stop

Use the smallest step that stops the problem. Steps 1 to 3 work the same on your PC and on AWS, and every press and lift
is in the audit log. Steps 4 to 6 are for when the app itself can't be trusted.

| # | Stops | Who | How |
| --- | --- | --- | --- |
| 1 | One conversation | Anyone, their own | Chat page, sidebar: **Stop this conversation** |
| 2 | One person's assistant, in every conversation | Manager, admin | Page **Kill switch**: One person, username, reason, **Stop now** |
| 3 | The whole organisation's assistant | Admin | Page **Kill switch**: Everyone in the organisation. It signs you out too: sign in again to lift it |
| 4 | A person's account | Whoever runs the servers | [Lock the account](#4-lock-an-account) |
| 5 | One part of the app: every tool, the model, the sandbox | Whoever runs the servers | [Switch a part off](#5-switch-a-part-off) |
| 6 | Everything | Whoever runs the servers | [Shut down](#6-shut-everything-down) |

What a press does: a running turn stops before its next step, approvals it waits for are dropped, and every access token
issued until then stops working. A tool call that is already under way finishes; an email that was sent stays sent. The
person can still sign in, and gets "The assistant is stopped by kill switch #..." for each new message, until an admin
lifts the switch on the same page.

## Which step for what

In the cloud an e-mail tells you about most of these: [alerts.md](alerts.md).

| What you see | Step |
| --- | --- |
| The assistant repeats itself or does something odd in one chat | 1 |
| Many refusals from one person, or somebody else uses their account | 2, then 4 |
| A refresh token was used twice (`auth.refresh_reuse`) | That sign-in has already ended by itself. 2 and 4 if the person did not do it |
| Answers follow instructions from a document or ticket | 3. Then delete the document, or its text comes back |
| Tools answer that should refuse | 5, the gateway |
| The audit chain is broken, or Falco reports a shell in a pod | 6, after [saving the evidence](#before-you-shut-down-save-the-evidence) |

## 4. Lock an account

Two places, because Keycloak decides who may sign in and the app decides who may use it. The first line works at once,
also for somebody who is signed in. Replace `liam`.

On your PC:

```bash
docker compose exec -T postgres psql -U app -d zta -c "UPDATE app_users SET disabled = true WHERE username = 'liam'"
```

Then in Keycloak, http://localhost:8180/admin: realm `zta`, Users, the person, **Enabled** off, and **Sessions**, Sign out.

On AWS (Keycloak's admin page is closed to the internet there):

```bash
kubectl -n zta exec statefulset/postgres -- psql -U postgres -d zta -c "UPDATE app_users SET disabled = true WHERE username = 'liam'"
kubectl -n zta exec -i deploy/keycloak -- sh -s liam <<'EOF'
set -e
k() { /opt/keycloak/bin/kcadm.sh "$@" --config /tmp/kc.cfg; }
k config credentials --server http://localhost:8080/auth --realm master --user zta-admin --password "$KC_BOOTSTRAP_ADMIN_PASSWORD"
id=$(k get users -r zta -q username="$1" -q exact=true --fields id --format csv --noquotes)
k update "users/$id" -r zta -s enabled=false
k create "users/$id/logout" -r zta
rm /tmp/kc.cfg
EOF
```

To undo: the same with `false` in the first line and `enabled=true` in the second.

## 5. Switch a part off

On AWS. Each part refuses when the one it needs is gone, so nothing gets around it.

```bash
kubectl -n zta scale deploy/gateway --replicas=0           # every tool: no search, tickets, email or code
kubectl -n zta scale deploy/token-service --replicas=0     # whatever acts in a person's name: chat, tools, uploads, approvals
kubectl -n zta scale deploy/mcp-email --replicas=0         # only email (also mcp-tickets, mcp-kb-search, mcp-code-runner, mcp-web)
kubectl -n zta scale deploy/portkey --replicas=0           # the model: no answers, and nothing leaves for DeepSeek or Bedrock
kubectl -n zta scale deploy/ui --replicas=0                # the site
```

Back on: the same with `--replicas=1`. On your PC, stop the window that runs the part.

## Before you shut down, save the evidence

`down.sh` deletes the database, so save the audit log and the pod logs first:

```bash
infra/scripts/diag.sh
kubectl -n zta exec statefulset/postgres -- psql -U postgres -d zta -c "\copy (SELECT * FROM audit_log ORDER BY tenant, seq) TO STDOUT CSV HEADER" > .local/diag/audit_log.csv
```

The file names people. Keep it in `.local/` (git-ignored) and delete it when you are done.

## 6. Shut everything down

```bash
infra/scripts/down.sh
infra/scripts/status.sh        # must say "clean"
```

If a key may have leaked, replace it as well: the DeepSeek key at DeepSeek, then `infra/README.md` step 4 with
`--overwrite`. The other keys of a session are random and gone with it.

## Before you lift a switch

1. Read what happened. An admin sees the organisation's log with `GET /audit`; in a terminal it is
   `python -m services.audit tail --tenant quickcart -n 50`.
2. Check that nobody changed the log: `python -m services.audit verify --tenant quickcart`.
   On AWS put `kubectl -n zta exec deploy/api -c api -- env MODEL_PROVIDER=scripted` in front of both commands.
3. Remove the cause: the document, the ticket comment, the account.
4. Lift it on the **Kill switch** page. Old tokens stay dead: people sign in again.
5. Write down what happened, as in [break-it-log.md](break-it-log.md): what, how it was noticed, the fix.

## Practise it

Once a month, as `omar` (QuickCart's admin): stop `liam`, send a message as him and read the refusal, lift it, and look at
`kill.pressed` and `kill.lifted` in the audit log. Five minutes. `tests/test_kill_page.py` and
`tests/attacks/test_iteration4_supervisor.py` check the same on every pull request.
