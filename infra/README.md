# infra/: the AWS cloud, in Terraform

Everything is built in one go: one `up.sh` brings up the whole cloud version of the app, one `down.sh` removes it.
Each part has an on/off switch (a Terraform variable) if you want a smaller session.

Four Terraform stacks, applied in this order. Each has its own state.

| Stack | What it holds | When you apply it | Cost while idle |
|---|---|---|---|
| `bootstrap/` | the S3 bucket that stores the other stacks' state | once, ever | ~$0 |
| `persistent/` | guardrails (budgets, cost anomaly alerts, CloudTrail, IAM password policy, S3 public-access block, EBS encryption), KMS keys, ECR, GitHub OIDC roles, Bedrock Guardrail, the signed Lambda code sandbox | once, then after you change it | ~$3-4/month (3 KMS keys at $1 each, a little S3) |
| `detection/` (optional) | in Microsoft Azure: the log store and the alarms ([docs/alerts.md](../docs/alerts.md)) | once, then after you change it | ~$0.50/month |
| `session/` | VPC, EKS + Cilium + one t4g.xlarge node, load balancer + WAF, LB controller, Kyverno, Falco, the whole app, safety timer | at the start of every work session, destroyed at the end | $0 when destroyed, ~$0.50-0.55/hour while up |

`scripts/` wraps the commands so a session is one command up and one command down. The Kubernetes side of the
app is the Helm chart in `deploy/chart/` (all pods) and `deploy/policies/` (admission rules); `session/app.tf`
installs both.

## Region: ap-southeast-2 (Sydney), the account's home region

An account made with AWS's new sign-up belongs to an organization that AWS manages. A rule of that organization
([service control policy](https://docs.aws.amazon.com/accounts/latest/reference/scps-and-rcps-for-projects.md)) refuses
almost everything outside one home region, which AWS picks when the account is made. Ours is Sydney
(https://settings.aws.com -> Projects shows it). In any other region even the state bucket fails with "explicit deny in a
service control policy". Sydney costs about $0.06 an hour more than N. Virginia.

* The region is in six places: the `region` variable of the three AWS stacks, the state backend in
  `detection/versions.tf`, `infra/scripts/common.sh` and `aws-region` in
  `.github/workflows/release.yml`.
* On these accounts AWS also refuses GuardDuty, Security Hub, IAM Access Analyzer and Spot nodes, on the Paid plan too.
  The first three are switches in the persistent stack, off by default. Falco, CloudTrail, WAF and the budgets stay on.
* An account without that rule (AWS's "advanced" sign-up) can turn them on in `persistent.auto.tfvars`.

## What runs in the cluster

One node (4 vCPU, 16 GiB). About 27 pods:

| Namespace | Pods | Image |
|---|---|---|
| `zta` (the app) | ui, api, token-service, gateway, mcp-kb-search, mcp-tickets, mcp-email, mcp-code-runner, with web research also researcher and mcp-web | our image `zta/app` in ECR, signed |
| `zta` (platform) | postgres (pgvector, 10 GB encrypted disk), redis, opa, vault (1 GB encrypted disk, opens itself with a KMS key), keycloak, portkey, mailpit, vault-init (job) | public images pinned by digest |
| `kube-system` | cilium agent + operator + hubble relay, coredns, ebs-csi (controller + node), pod identity agent, aws-load-balancer-controller | AWS / Cilium |
| `kyverno` | admission, background, cleanup, reports controllers | Kyverno |
| `falco` | falco (one per node) | Falco |
| `logs` (with Sentinel) | log-shipper (one per node): sends the security events to Azure | Fluent Bit, pinned by digest |

The code sandbox (`run_python`) is not a pod: it is the `zta-sandbox` Lambda function (persistent stack), in a
VPC with no route anywhere, accepting only code signed by AWS Signer. It runs in tenant isolation mode: an environment
that served one person never serves another (AWS charges a little for each new environment).
If the persistent apply stops with "Tenancy configuration is not supported for this account", AWS has not enabled that
mode for your account. Add `sandbox_tenant_isolation = false` to `persistent.auto.tfvars` and apply again: every demo
user of `keycloak/realm-zta.json` then gets their own function (idle functions cost nothing). `terraform output
sandbox_functions` says whose is whose. Two functions never share an environment, so people stay apart just the same,
but a new user has no sandbox until the next apply. To get the mode, open a case with AWS Support, then remove the line
and apply again.

Traffic: browser -> HTTPS -> ALB (self-signed certificate for its own DNS name, WAF) -> ui pod (`/`) or keycloak
pod (`/auth`), or on port 8443 the approval page. Of Keycloak only the sign-in pages are open; everything else, such as
the admin console, the master realm and the token endpoint, answers 403 on the ALB.
Inside the cluster every flow is denied unless a NetworkPolicy allows it, and a pod may ask the name server only for the
names it needs (ADR 0039). Internet egress is allowed per pod and per DNS name (Portkey -> the model provider and
Bedrock; api -> SSM, Bedrock, STS; mcp-code-runner -> Lambda; with web research on, mcp-web -> Firecrawl and SSM, researcher -> SSM).

Images: one ECR repository, `zta/app`. Each push to main builds, scans (Trivy), makes an SBOM, pushes and signs
(Cosign keyless) a new image; ECR keeps the 3 newest. Kyverno refuses any `zta/app` image in the `zta` namespace
that the release workflow on main did not sign, and a built-in admission policy refuses every image that is neither ours
nor named in the app's chart, each with its digest. That holds for `kubectl debug` too: use the app's own image with it. Versions kept: 3 images, 3 previous versions of each state file, 3 old sandbox zips.

## The approval page: trust the certificate first

Whoever approves an email signs it with a passkey on `https://<load balancer>:8443/` (ADR 0038). A browser offers no passkey
on a page whose certificate it warns about, and ours is self-signed. So each approver's computer has to trust this
session's certificate. On Windows, in Git Bash started as Administrator, at the root of the repository:

```
terraform -chdir=infra/session output -raw certificate_pem > zta.pem
certutil -addstore TrustedPeople zta.pem
```

Then start the browser again: `chrome://restart` in the address bar, because closing its window can leave it running. As long
as the address bar says "Not secure", the page can't offer a passkey. The store "Trusted People" is the narrow choice: it
trusts this one certificate for its own address and nothing that is signed with it. The certificate ends after 7 days. To take
it out again: `certutil -delstore TrustedPeople <its serial number>`. Every session has a new load balancer, so a new
certificate and new passkeys.
Tried on 2026-12-29 with Chrome on Windows 11. With a domain and a certificate from AWS this whole step is gone.

A lost device: end the person's passkey in the database, and they can set up a new one.

```
kubectl -n zta exec postgres-0 -- psql -U postgres zta -c "UPDATE passkeys SET removed_at = now() WHERE username = 'alice' AND removed_at IS NULL"
```

## What Terraform state is

Terraform code says what *should* exist. The **state** is Terraform's record of what it *did* create: a JSON
file that maps every resource in the code (`aws_lb.this`) to the real thing in AWS (`zta-alb`, its ARN, its
DNS name, every attribute). On each `plan`, Terraform reads the state, asks AWS what those resources look like now,
compares both with the code, and shows the difference. Without the state Terraform would not know that `zta-alb`
is "its" load balancer, so it would try to create a second one, or could not delete the first.

Why it matters here:

* **It is the only link** between the code and the account. Lose it and Terraform forgets everything it built
  (you then delete by hand or `terraform import` each resource back).
* **It can contain secrets**: any attribute of any resource, in plain text. That is why it is never committed
  (`.gitignore` has `*.tfstate*`), why long-lived secret *values* are never put into Terraform (the DeepSeek key goes into SSM Parameter Store by
  hand, see below; the session's own passwords are random, made fresh each session and gone at `down.sh`), and
  why the bucket is private, encrypted and HTTPS-only.
* **Two runs at once would corrupt it.** `use_lockfile = true` makes Terraform write a `*.tflock` file in the bucket
  while it works; a second run waits or fails instead of writing over the first.
* **Mistakes can be undone**: the bucket keeps the 3 previous versions of each state file.

Where it lives: `s3://zta-tfstate-<account id>/persistent.tfstate` and `.../session.tfstate` (the "S3 backend").
The bootstrap stack cannot keep its state in a bucket that does not exist yet, so its state is a local file,
`infra/bootstrap/terraform.tfstate` on your PC (git-ignored; harmless to lose, the bucket refuses to be destroyed).

The session stack reads the persistent stack's outputs (KMS key ARN, account id, ECR URL, sandbox function) straight from its state file
(`terraform_remote_state`), so the two stacks share values without copying them by hand.

The session state holds the token signing key and every password but Vault's. The GitHub role for pull
requests is refused that file, so plan and apply the session stack on your PC only.

## Before the first run (once)

On Windows, in PowerShell:

```powershell
winget install Hashicorp.Terraform Amazon.AWSCLI Kubernetes.kubectl
```

Then, in Git Bash (new window so PATH is fresh):

```bash
terraform version          # 1.11 or newer
aws --version              # aws-cli/2.x
aws login                  # sign in with your console user; short-lived keys, nothing stored long-term
                           # "already configured with Access Key credentials": you are signed in, go on
aws sts get-caller-identity   # shows your account id: you are signed in
```

If Terraform later says it finds no credentials, run `eval "$(aws configure export-credentials --format env)"` in
that window and try again.

Use an IAM user with MFA (or IAM Identity Center), not the root user. Whoever runs `up.sh` becomes the cluster's
admin.

## Step by step

```bash
cd /c/Users/lykan/OneDrive/Desktop/zero-trust-agentic

# 0. AWS account on the Paid plan: the Free plan only starts small machines, not our t4g.xlarge. Upgrade at
#    https://settings.aws.com -> Billing. Your credits still apply, and you can set a spend limit there.
export AWS_REGION=ap-southeast-2     # for the aws commands below, in every new window

# 1. State bucket (bootstrap). Review the plan, type yes.
terraform -chdir=infra/bootstrap init
terraform -chdir=infra/bootstrap apply

# 2. Persistent stack. Put your alert e-mail in a git-ignored file first.
#    The GitHub roles trust this repository by its ids. Check that the prefix GitHub sends is the one in
#    github_oidc.tf (repo:OWNER@OWNER-ID/REPO@REPO-ID); if not, fix github_owner_id and github_repository_id.
gh api repos/lykan89/zero-trust-agentic/actions/oidc/customization/sub
cp infra/persistent/terraform.tfvars.example infra/persistent/persistent.auto.tfvars
#    edit persistent.auto.tfvars: alert_email = "..."
infra/scripts/persistent.sh plan      # read it before applying
infra/scripts/persistent.sh           # apply, type yes
#    Confirm the two AWS e-mails (budget alerts, anomaly alerts).
#    If it fails with an anomaly-monitor limit error: aws ce get-anomaly-monitors, put the ARN in
#    existing_anomaly_monitor_arn in persistent.auto.tfvars, run it again.

# 3. Lock the provider versions for Windows, Linux (CI) and Mac, then commit the lock files.
for s in bootstrap persistent session; do
  terraform -chdir=infra/$s init -backend=false >/dev/null
  terraform -chdir=infra/$s providers lock -platform=windows_amd64 -platform=linux_amd64 -platform=darwin_arm64
done

# 4. The model key, typed once, never in Terraform, Kubernetes Secrets or git:
#    Run the "read" line on its own and paste the key when it asks (B-78). It keeps the key off the screen and out
#    of the shell history. The two MSYS settings stop Git Bash and MSYS2 from turning /zta/... into a Windows path.
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
read -rsp 'Paste the DeepSeek key and press Enter: ' KEY; echo
aws ssm put-parameter --name /zta/deepseek-api-key --type SecureString --value "$KEY"
#    Only if you want web research (off by default): the Firecrawl key, the same way.
read -rsp 'Paste the Firecrawl key and press Enter: ' KEY; echo
aws ssm put-parameter --name /zta/firecrawl-api-key --type SecureString --value "$KEY"
#    Only if you want the traces in Logfire (off by default): a write token of your project (Settings > Write tokens).
read -rsp 'Paste the Logfire write token and press Enter: ' KEY; echo
aws ssm put-parameter --name /zta/logfire-token --type SecureString --value "$KEY"
unset KEY MSYS_NO_PATHCONV MSYS2_ARG_CONV_EXCL

# 5. Let GitHub Actions push images: copy the push role ARN into a repository variable.
terraform -chdir=infra/persistent output -json github_role_arns     # the "push" value
#    GitHub -> Settings -> Secrets and variables -> Actions -> Variables -> New: AWS_PUSH_ROLE_ARN = <that ARN>
#    Then Actions -> release -> Run workflow (or push to main). It builds, scans, pushes and signs zta/app.
aws ecr describe-images --repository-name zta/app --query 'imageDetails[].imageDigest'   # one digest

# 6. First session: everything (~30-40 minutes). Terraform shows the plan; type yes.
infra/scripts/up.sh
#    Smaller session, e.g. without Falco and WAF:  infra/scripts/up.sh -var=enable_falco=false -var=enable_waf=false
kubectl get nodes -o wide                       # 1 node, Ready
kubectl get pods -A                             # everything Running (vault-init: Completed)
terraform -chdir=infra/session output -json demo_logins    # this session's random passwords
terraform -chdir=infra/session output -raw app_url         # open it; accept the certificate warning once
#    At the first sign-in Keycloak asks each person to scan a code with an authenticator app (Google or Microsoft
#    Authenticator, FreeOTP), and from then on for its six digits. Every session starts anew: delete old entries.

# 7. End the session. Always.
infra/scripts/down.sh
infra/scripts/status.sh        # must say "clean"
```

Every later session is just `infra/scripts/up.sh` ... work ... `infra/scripts/down.sh`. `up.sh` runs the newest
signed image; to pin another: `APP_IMAGE_DIGEST=sha256:... infra/scripts/up.sh`.
To change a running session, run `up.sh` again with the switch, e.g. `infra/scripts/up.sh -var=enable_web_research=true`.
The plan it prints is long; share only the lines from `Plan:` down.
To see that all of it works, walk through it: `python infra/scripts/checkout.py`, described in
[docs/aws-checkout.md](../docs/aws-checkout.md).

If a start fails or a pod is not ready, run `infra/scripts/diag.sh`. It saves pod states, events and logs in
`.local/diag` (git-ignored, secrets replaced by `***`); start with `pods.txt` and `events.txt`. Run it before `down.sh`
too if you want to keep the logs.
Need longer than 4.5 hours? `infra/scripts/extend.sh` restarts the safety timer from now.

## Somebody lost their phone

An administrator takes the authenticator app off the account and ends its sign-ins. Ask the person first, not by a message
that somebody else could have written: until the next sign-in the password alone is enough to set up a new phone. Replace
`alice`:

```bash
kubectl -n zta exec -i deploy/keycloak -- sh -s alice <<'EOF'
set -e
k() { /opt/keycloak/bin/kcadm.sh "$@" --config /tmp/kc.cfg; }
k config credentials --server http://localhost:8080/auth --realm master --user zta-admin --password "$KC_BOOTSTRAP_ADMIN_PASSWORD"
id=$(k get users -r zta -q username="$1" -q exact=true --fields id --format csv --noquotes)
for phone in $(k get "users/$id/credentials" -r zta --fields id,type --format csv --noquotes | grep ',otp' | cut -d, -f1); do
  k delete "users/$id/credentials/$phone" -r zta
done
k create "users/$id/logout" -r zta
rm /tmp/kc.cfg
EOF
```

If the password may be known to somebody else too, set a new one in the same place, before `rm`:
`k set-password -r zta --username "$1" --new-password '...'` (15 characters or more).

## Vault does not come up

```bash
kubectl -n zta logs vault-0 | grep -v '^{' | tail -20        # the lines that start with { are its record of requests
kubectl -n zta logs -l app.kubernetes.io/name=vault-init --tail=20
```

* `vault-0` is not ready and says nothing, or names `kms`: it can't use its key. The key is `alias/zta-vault-unseal` in
  infra/persistent, the pod's right to it is the role `vault` in infra/session/app.tf.
* `vault-init` says `permission denied` at its login: Vault can't ask Kubernetes, or the first setup was cut off halfway, or
  somebody else did it.
* `vault-init` says `password authentication failed` twice: Vault's disk is new, but the database is an old one, and only
  the old Vault knew the password.

In the last two cases start the app over with empty disks. This deletes the session's data: tickets, uploads, audit log.

```bash
infra/scripts/up.sh -replace=helm_release.app
```

## The release key

It signs the prompts, the tools, the Agent Cards and the model pins (`manifests/`). In AWS KMS nobody can copy it, and only
the workflow `sign-release` may use it, after your approval ([ADR 0046](../docs/adr/0046-the-release-key-in-kms.md)).
KMS already has the key. To move over, once:

```bash
infra/scripts/persistent.sh                    # who may sign, and how (type yes)
terraform -chdir=infra/persistent output -json github_role_arns      # the "sign" value
terraform -chdir=infra/persistent output -raw release_public_key     # the key's public half
```

1. GitHub -> Settings -> Environments -> New environment `release`. Switch on "Required reviewers" with yourself, switch off
   "Allow administrators to bypass", and under "Deployment branches" allow only `main`.
2. GitHub -> Settings -> Secrets and variables -> Actions -> Variables: `AWS_SIGN_ROLE_ARN` and `RELEASE_TRUSTED_KEY`, the two
   values from above. From now on CI is red until the release signed in step 3 is merged.
3. On a new branch from `main`, sign as below, and merge that branch. Then delete `.keys/release-signing.pem`: that key is worth nothing now.

Until step 3 is merged, start a session with `infra/scripts/up.sh -var=release_key_in_kms=false`.

To sign, after each intended change of a prompt, a tool or a model, on the branch with that change:

```bash
git push
gh workflow run sign-release.yml -f commit="$(git rev-parse HEAD)"       # a new model: add -f pin_model=true
gh run list --workflow sign-release.yml --limit 1                        # its number
#    Open the run on GitHub, read "What gets signed", then Review deployments -> release -> Approve.
rm -rf .local/signed && gh run download NUMBER -n signed-release -D .local/signed && cp -r .local/signed/. manifests/
python -m services.integrity verify                                      # OK, with the new key's number
```

Then commit `manifests/` with your change. CI is red without it.

* The job "Sign in AWS KMS" says `Not authorized to perform sts:AssumeRoleWithWebIdentity`: the environment isn't called
  `release`, or the ids in `infra/persistent/github_oidc.tf` are not the repository's (step 2 of "Step by step").
* The assistant stops every question with a failed integrity check: the image holds a release of another key. This names both:
  `kubectl -n zta exec deploy/api -c api -- env MODEL_PROVIDER=scripted python -m services.integrity verify`
  (without `MODEL_PROVIDER=scripted` it asks for the model's key, which only the running program was given, B-297)

## Switches (session stack variables)

| Variable | Default | What it turns on |
|---|---|---|
| `enable_waf` | true | WAF on the ALB: AWS IP reputation, known bad inputs, common rule set, 100 sign-ins / 5 min / IP, 2,000 requests / 5 min / IP |
| `enable_kyverno` | true | our own image runs only with the release workflow's signature (the list of allowed images stays on either way) |
| `release_key_in_kms` | true | the pods believe only a release signed with the key in AWS KMS; `false` until its first signature there ("The release key" above) |
| `enable_falco` | true | Falco runtime detection |
| `enable_bedrock_endpoint` | true | private VPC endpoint for Bedrock |
| `enable_bedrock_guardrail` | true | Bedrock Guardrail as a second prompt-injection check on uploads |
| `fallback_model_id` | `openai.gpt-oss-120b-1:0` | Bedrock model that answers when DeepSeek fails, and that gets the confidential text DeepSeek may not have ([ADR 0032](../docs/adr/0032-labels-before-the-model.md)); `""` = off, then nobody answers about a ticket |
| `model_cleared_for` | `public` | what DeepSeek may be sent; `confidential` = everything, tickets included |
| `enable_web_research` | false | web research (ADR 0026): the web tool server and its way out to `api.firecrawl.dev`; needs `/zta/firecrawl-api-key` |
| `enable_sentinel` | false | security events to Microsoft Sentinel and alarms by e-mail (ADR 0031); needs the `detection` stack and its secret, [docs/alerts.md](../docs/alerts.md) |
| `enable_logfire` | false | traces to Pydantic Logfire through one collector pod ([ADR 0049](../docs/adr/0049-traces-leave-through-one-pod.md)); needs `/zta/logfire-token`. A project in the EU: also `-var=logfire_region=eu` |
| `allowed_cidrs` | `["0.0.0.0/0"]` | who may open the site; e.g. `-var='allowed_cidrs=["203.0.113.7/32"]'` |
| `node_capacity_type` | `ON_DEMAND` | `SPOT` is ~60% cheaper but AWS can take the node back; accounts from the new sign-up refuse it |

## Secrets

| Secret | Where it comes from | Where it lives |
|---|---|---|
| DeepSeek API key | you, once (step 4) | SSM Parameter Store; the api pod, and with web research the researcher's, reads it at start into memory |
| Firecrawl API key | you, once (step 4), only for web research | SSM Parameter Store; the mcp-web pod reads it at start into memory, no other pod may |
| Logfire write token | you, once (step 4), only for traces in Logfire | SSM Parameter Store; the trace-collector pod reads it at start into memory, no other pod may |
| The log collector's Azure password | `infra/scripts/detection.sh secret`, valid for a year | SSM Parameter Store; the collector's pod reads it at start into memory, no other pod may |
| Demo user passwords, the two Keycloak client secrets and the admin password, Postgres, the token service's signing key | random, new every session (`session/app.tf`) | session state (encrypted S3) and Kubernetes Secrets (KMS-encrypted); gone after `down.sh` |
| Logging in to Vault | nothing to store: a pod shows the ten-minute token that Kubernetes makes for it (ADR 0045) | nowhere; Vault's root token is revoked at its first start |
| Signing the image | none: Cosign keyless (GitHub OIDC -> Sigstore) | nothing to store |
| Signing prompts, tools, Agent Cards and model pins | made in AWS KMS (`alias/zta-release-signing`) | KMS only; nobody can read it. Until its first signature: `.keys/release-signing.pem` on your PC |

The demo passwords in `keycloak/realm-zta.json` are for the local copy only. The cloud realm is made from that file
with every password and both client secrets replaced, and the only redirect of each client is its own https URL.

## The safety timer

If you forget `down.sh`, EventBridge Scheduler deletes the node group, the load balancer, the NAT gateway and the
Bedrock endpoint 4.5 hours after `up.sh`, and the EKS control plane 20 minutes later. What remains (VPC, subnets,
one Elastic IP, the disks of the database and of Vault, WAF) costs a few cents a day; run `down.sh` when you are back and it cleans
up the rest. The daily $5 budget mails you the same day either way.

## Known limits

What went wrong on the way to AWS and there, and how it was fixed: [docs/issue-log.md](../docs/issue-log.md), B-57 to B-79.

* The site uses a self-signed certificate (no domain): the browser warns once per session.
* Keycloak and Portkey run with a writable root filesystem (Keycloak builds its server at start; Portkey is
  untested read-only). Everything else is read-only.
* Tenant isolation of the sandbox function has not been tried on AWS: the first account did not have it (B-57).
* Inside the sandbox a program can read the function's AWS keys: Lambda refuses the call that hides them (B-58). IAM
  denies those keys everything, so the sandbox has no log on AWS ([ADR 0050](../docs/adr/0050-the-sandbox-writes-no-log.md)).
  `python infra/scripts/sandbox_keys.py` has a program copy the keys out and tries them from your computer. It needs no
  session, only the persistent stack. Right after an apply it can still see the old rule: wait a few minutes (B-306).
* The cost under an answer uses DeepSeek's prices, also when the Bedrock model answered.
* The upload detector (ADR 0030) adds 650 MB to the image and 1.2 GB to the API's memory. On AWS's ARM processors it needs
  0.7 seconds for each chunk.
