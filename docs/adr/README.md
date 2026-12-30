# Architecture decision records

Why the project is built the way it is. Each record: context, decision, why, consequences, where.
How the project is built and checked: docs/development-model.md. Every issue met on the way: docs/issue-log.md.

| ADR | Decision | Date |
| --- | --- | --- |
| [0001](0001-ed25519-jwt-access-tokens.md) | Ed25519 JWT access tokens issued by the API (people's tokens: Keycloak since 0017) | 2026-12-15 |
| [0002](0002-security-context-as-run-context.md) | Identity travels as LangGraph run context, never as tool arguments | 2026-12-15 |
| [0003](0003-postgres-row-level-security.md) | Row-level security decides which rows anyone can read | 2026-12-15 |
| [0004](0004-opa-policy-decision-point.md) | OPA is the policy decision point, and it fails closed | 2026-12-16 |
| [0005](0005-taint-labels-and-plan-mode.md) | Taint labels decide; fencing and plan mode reduce the chance | 2026-12-16 |
| [0006](0006-safe-renderer-and-pii-evidence.md) | Safe renderer before output; PII findings are evidence, not a gate | 2026-12-16 |
| [0007](0007-hybrid-search-local-embeddings.md) | Hybrid search in Postgres with a local embedding model | 2026-12-15 |
| [0008](0008-run-supervisor-kill-switch-audit.md) | A run supervisor with budgets, a kill switch and a hash-chained audit log | 2026-12-17 |
| [0009](0009-tool-gateway-mcp-tool-tokens.md) | Every tool call passes a gateway with a one-tool, one-minute token | 2026-12-17 |
| [0010](0010-vault-and-one-server-per-tool.md) | Vault dynamic credentials, one MCP server and one Vault identity per tool | 2026-12-17 |
| [0011](0011-redis-rate-limit-and-semantic-cache.md) | Redis for a semantic answer cache (its sign-in rate limit was replaced by Keycloak, 0017) | 2026-12-17 |
| [0012](0012-ingest-pipeline.md) | Flow 2: uploaded documents are cleaned, screened and can be quarantined | 2026-12-17 |
| [0013](0013-signed-release-manifest.md) | One signed manifest pins prompts, tool definitions, model files and agent cards | 2026-12-17 |
| [0014](0014-code-sandbox.md) | run_python runs in a throw-away, locked-down container | 2026-12-17 |
| [0015](0015-a2a-signed-pinned-agent-cards.md) | A2A with signed, pinned Agent Cards and delegation tokens | 2026-12-17 |
| [0016](0016-refresh-token-rotation.md) | Opaque refresh tokens, rotated on every use, with reuse detection | 2026-12-17 |
| [0017](0017-keycloak-identity-provider.md) | Keycloak issues the tokens; the API checks them and keeps its own record of each sign-in | 2026-12-18 |
| [0018](0018-pydantic-tool-arguments-and-settings.md) | Pydantic checks the shape of every tool call's arguments and every setting | 2026-12-18 |
| [0019](0019-chunked-article-embeddings.md) | Long articles are embedded in chunks; search uses each article's best chunk | 2026-12-18 |
| [0020](0020-deepeval-answer-quality.md) | DeepEval grades answer quality, with the project's own model as the judge, in its own environment | 2026-12-20 |
| [0021](0021-cross-encoder-reranker.md) | A small local cross-encoder reranks knowledge base search results | 2026-12-20 |
| [0022](0022-least-privilege-keys-and-vault-identities.md) | Only the API signs tokens, each Vault identity has its own secret, migrations run as their own job | 2026-12-21 |
| [0023](0023-approval-grants-keyed-audit-ticket-labels.md) | Approvals bound to the exact call and spent once; keyed audit chain that fails closed; every ticket labelled | 2026-12-21 |
| [0024](0024-lock-down-before-the-cloud.md) | OPA answers questions only, the Lambda sandbox serves one person per environment, CI roles bound to ids and kept from secrets | 2026-12-22 |
| [0025](0025-what-may-reach-a-log.md) | One exit for everything that is logged: keyed digests, pseudonyms, no headers, masks at the source | 2026-12-22 |
| [0026](0026-web-researcher.md) | The second agent researches the public web through Firecrawl, holds nothing private and cannot act on what it reads | 2026-12-22 |
| [0027](0027-who-the-person-asked-to-email.md) | An email's recipient counts as named only when the person asks for it in their own words, not in a mention or a paste | 2026-12-22 |
| [0028](0028-pull-request-review-bot.md) | Secrets and style are checked before the commit; an AI reviews the pull request, in three jobs that never share their rights | 2026-12-23 |
| [0029](0029-approvers-and-scope-proofs-in-postgres.md) | Postgres checks who approved, and a tool server reads only for the person the API signed for | 2026-12-23 |
| [0030](0030-detection-model-for-uploads.md) | A small local model reads every uploaded chunk for planted instructions | 2026-12-23 |
| [0031](0031-central-log-store-and-alarms.md) | Security events go to Microsoft Sentinel through an allow list; nine tested rules open an incident and send an e-mail | 2026-12-23 |
| [0032](0032-labels-before-the-model.md) | Confidential text goes only to a chat model that may have it: a trusted one takes over, or nothing is sent | 2026-12-26 |
| [0033](0033-database-without-superuser.md) | The tables' owner and Vault's login are ordinary roles; a superuser is needed for the first start only, and not on RDS | 2026-12-26 |
| [0034](0034-every-login-one-company.md) | Every database login but the API's works for one company at a time, with the API's signed note | 2026-12-26 |
| [0035](0035-no-scan-no-document.md) | An upload that can't be checked is not stored, hidden text goes or the file is refused, and every company has a limit | 2026-12-26 |
| [0036](0036-one-approval-one-action.md) | One approval is good for one action, also for a web search, a program and after a crash; the card shows the sentence an email rests on | 2026-12-26 |
| [0037](0037-token-service.md) | A small service of its own holds the signing key and signs only for people whose Keycloak token it has checked itself; the API holds no key | 2026-12-26 |
| [0038](0038-approvers-sign-with-a-passkey.md) | Whoever approves an email signs exactly that email with a passkey, on a page of its own, and the email server checks it | 2026-12-26 |
| [0039](0039-each-pod-has-its-own-names.md) | Each pod may ask the name server only for the names it needs, so a question is no way out of the cluster | 2026-12-26 |
| [0040](0040-one-program-per-pod.md) | The web researcher has a pod, network rules and an AWS identity of its own, and no pod holds two of our programs | 2026-12-26 |
| [0041](0041-search-compares-every-vector.md) | No vector index, because it would hide a small company's articles; a larger local embedding model, each model with its own similarity floor | 2026-12-26 |
| [0042](0042-a-daily-limit-for-model-use.md) | What a person and a company may use of the language model in a day | 2026-12-26 |
| [0043](0043-encrypted-between-machines.md) | HTTPS from the load balancer to the pods, no email without a checked encrypted connection, WireGuard between machines | 2026-12-26 |
| [0044](0044-a-second-factor-on-aws.md) | On AWS everyone signs in with a password and a one-time code, and the internet reaches only Keycloak's sign-in pages | 2026-12-26 |
| [0045](0045-vault-without-fixed-secrets.md) | On AWS Vault keeps its data, opens itself with a KMS key, and pods log in as themselves, without a stored secret | 2026-12-26 |
| [0046](0046-the-release-key-in-kms.md) | AWS KMS signs our releases, after a person has approved it, and only the chart's own images may run | 2026-12-26 |
| [0047](0047-the-review-bot-has-its-own-repository.md) | The review bot, its rules and its keys live in a repository of their own | 2026-12-28 |
| [0048](0048-attack-results-are-locked.md) | What the red team finds is locked, and only the counts are public | 2026-12-26 |
| [0049](0049-traces-leave-through-one-pod.md) | On AWS all traces leave through one pod, and one question is one trace through all programs | 2026-12-29 |
| [0050](0050-the-sandbox-writes-no-log.md) | On AWS the code sandbox writes no log, so its keys open nothing | 2026-12-29 |
| [0051](0051-an-ai-bill-of-materials.md) | An AI bill of materials in a standard format, made from the signed manifest | 2026-12-30 |
