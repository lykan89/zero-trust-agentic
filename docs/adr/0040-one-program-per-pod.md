# ADR 0040: The web researcher has a pod of its own, and no pod holds two of our programs

Status: accepted (2026-12-26). Tried on a local Kubernetes with Cilium 1.20.6, the version we use on AWS, then
on AWS on 2026-12-29 ([checkout](../aws-checkout.md)).

## Context

The web researcher reads pages that strangers wrote, so of all our programs it is the likeliest to be taken over. In the
cluster it ran as a second container in the API's pod (ADR 0026). It had its own key, its own Vault login and its own
settings. But containers of one pod share its address, its network rules and its AWS identity (audit finding 20, B-167).

We looked from inside the researcher's container on a small cluster with the chart's own rules:

| | In the API's pod | In its own pod |
| --- | --- | --- |
| Services it reaches | gateway, keycloak, opa, portkey, postgres, redis, token-service, vault, and the API itself on localhost | gateway, portkey, postgres, token-service, vault |
| AWS services it reaches | SSM, Bedrock, STS | SSM, for its model key at start |
| AWS rights | the API's: model key, fallback model, the upload guardrail | model key, fallback model |
| Files | the API's `/tmp`: it read and changed a file that the API had put there | nothing shared |

The audit had not named the last row. Every container of the pod mounted the same `/tmp`, the only place where the API may
write next to its uploads.

## Decision

- **A pod, a service account and an AWS role of its own**, `researcher`. The API may call it, and nobody else.
- **It exists only with web research on**, like the web tool server. It used to run beside the API even when it was off.
- **No pod holds two of our programs.** The chart can't express it any more, and a test counts.
- **The setting says where the researcher is, the card says who it is.** `A2A_WEB_RESEARCHER_URL` is
  `http://researcher:8520/a2a` in the cluster. The released card still names `http://127.0.0.1:8520/a2a`, the address on a
  single machine. Before every question the API fetches the card from the address in its settings and checks the release
  key's signature, the pinned digest and the skill, as before. Neither the question nor a token goes out before that.

## Why

- **Not a new card for the cluster.** One release runs in both places, and only the owner's release key can sign. The address
  in the card would add little: whoever can change the API's settings has the API. Our documents said that another address
  needs a new signature. It doesn't, so they are corrected.
- **Not only a separate `/tmp`.** Network rules and AWS identities belong to pods, not to containers.

## Consequences

- One more pod with web research on, one container less without it. The memory it asks for is the same.
- A question now crosses the cluster's network, unencrypted, like every other call between our pods (audit finding 25).
- The card doesn't prove who answers: it is public, so anybody could serve a copy. In the cluster the network rules and the
  service's name decide who is asked. A token sent to an impostor would be good for that one question, for 120 seconds.
- A taken-over researcher can still call the model with text of its choice, repeat its one search while its token lives, and
  read what its own database login may read.

## Also fixed: a new Keycloak that never got ready (B-168)

On the test cluster a changed Keycloak hung for 14 minutes. Kubernetes starts the new pod before it stops the old one, the new
Keycloak finds the old one in the database and wants to join it on port 7800, and our network rules refuse that. So the
new one never reports ready, and the old one is never stopped. We run one Keycloak, so the old one now stops first: an update
took 23 seconds, a start after a hard kill 20. Nobody can sign in during that time. `KC_CACHE=local` would also have worked,
but Keycloak's documentation wants it for development only.

## Where

`deploy/chart/templates/app.yaml`, `networkpolicies.yaml` and `keycloak.yaml`, `infra/session/app.tf`,
`tests/attacks/test_web_researcher_chart.py`, `tests/attacks/test_iteration8_a2a.py`, `tests/test_cloud_backends.py`.
