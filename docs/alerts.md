# Alarms: who gets told, what each one means, how to set it up

While a cloud session runs, a small collector sends the security events to Microsoft Sentinel in your own Azure
account. Nine rules look at them every five minutes. When one fires, you get an e-mail within about 20 minutes, and
Sentinel opens an incident that shows who and when. Why it is built like this: [ADR
0031](adr/0031-central-log-store-and-alarms.md).

- [What each alarm means and what to do](#what-each-alarm-means-and-what-to-do)
- [Set it up, once](#set-it-up-once)
- [What it costs](#what-it-costs)
- [Try it](#try-it)
- [Look something up](#look-something-up)
- [Where do the failed sign-ins come from?](#where-do-the-failed-sign-ins-come-from)
- [Is the audit log still whole?](#is-the-audit-log-still-whole)
- [When nothing arrives](#when-nothing-arrives)
- [Remove it](#remove-it)

## What each alarm means and what to do

The steps are those of the [kill switch guide](kill-switch.md). Every rule is a file in `infra/detection/rules/`.

| Alarm | What happened | First step |
| --- | --- | --- |
| One person was refused 10 times in 15 minutes | Somebody tries doors: pages, tools or uploads their role doesn't have. Everything was refused | Look at the rules and the person. Not them, or on purpose: step 2, then 4 |
| The assistant was refused 4 times in one conversation | A person, or a planted text, pushes the assistant towards tools it may not use. Everything was refused | Read which tools and rules. The person did not ask for it: find the document or ticket and remove it |
| A refresh token was used twice | Two devices hold the same sign-in: one of them is a thief's, or the browser repeated a request. That sign-in has already ended | Ask the person. Not them: steps 2 and 4 |
| Somebody pressed the kill switch | A person stopped the assistant for themselves, for somebody or for the organisation | Find out why. Follow "Before you lift a switch" |
| A prompt, tool or detection model does not match the signed release | A file of the app, a tool server or the model that screens uploads changed after the release was signed. The changed part was not used | Step 6, after saving the evidence. Compare the image with the release |
| An upload with instructions to the assistant was held back | A document contains text aimed at the assistant. It is in quarantine and can't be searched | Read it on the Upload page. False alarm: release it. Otherwise ask where the file came from |
| The audit chain has a gap | An audit row on the way to the store is missing, changed or added | [Check the chain in the database](#is-the-audit-log-still-whole) before `down.sh`. Broken there too: step 6, after saving the evidence |
| Many failed sign-ins | Ten wrong passwords in 15 minutes, or wrong ones for five different accounts, whoever typed them. Or five wrong one-time codes for one person (`WrongCodes`; `Names` then holds Keycloak's id): their password is known to somebody, so change it | [Find the address](#where-do-the-failed-sign-ins-come-from) before `down.sh`. An office's address: ask first. Otherwise close the site to it: `allowed_cidrs` in infra/README.md |
| Falco saw something unusual on the node | A program did something a container of ours never does, such as opening a shell or reading a password file | The incident names the pod. Not you with `kubectl exec`: step 6, after saving the evidence |

One refusal is not an alarm. The app refuses things all day; that is it working.

## Set it up, once

About 30 minutes, most of it the account. You run every step.

**1. An Azure account.** Sign up at <https://azure.microsoft.com/free>. Microsoft asks for a card and a phone number,
and gives $200 of credit for 30 days. The card isn't charged unless you upgrade. After 30 days, or when the credit is
gone, everything stops unless you upgrade to pay-as-you-go; [what it costs](#what-it-costs) then is about a dollar a
month. Turn on two-step sign-in for the account: whoever has it can read and delete these logs.

**2. The Azure command line.** In PowerShell, then open a new Git Bash or MSYS2 window:

```powershell
winget install --exact --id Microsoft.AzureCLI
```

```bash
az login                 # opens the browser
az account show --query "{name:name, user:user.name}" --output table     # the right account?
```

**3. The log store and the alarms.** You need to be signed in to AWS too, because Terraform keeps its state there. The
file holds your address and is git-ignored.

```bash
cd /c/Users/lykan/OneDrive/Desktop/zero-trust-agentic
echo 'alert_email = "you@example.com"' > infra/detection/detection.auto.tfvars     # your address
infra/scripts/detection.sh plan       # 21 to add, nothing to change or destroy
infra/scripts/detection.sh            # type yes; about 5 minutes
```

The first run switches on five Azure services in your account and shows nothing for a few minutes while it does.

**Confirm your address within 30 minutes.** Microsoft mails you a one-time code. Without it no alarm reaches you. Azure
portal > **Monitor** > **Alerts** > **Action groups** > **zta-owner**: enter the code at the e-mail `owner`, or press
**Resend** for a new one. You do this once for each address. The **Test** button there doesn't work on a free account
("Free subscription not supported"). Real alarms do: [set two off](#try-it) in the first session.

If it fails with "table could not be found", "Failed to resolve" or "not registered to use namespace", a new table or
service wasn't ready yet. Run the last command again; it goes on where it stopped.

**4. The collector's password,** from Azure straight into AWS. You won't see it. It is valid for one year.

```bash
infra/scripts/detection.sh secret
```

**5. From now on, start sessions with the collector:**

```bash
infra/scripts/up.sh -var=enable_sentinel=true
```

It adds one pod in the namespace `logs`.

## What it costs

Prices for Australia East, read from [Microsoft's price list](https://prices.azure.com/api/retail/prices) on 2026-12-23.

| What | Price | For this project |
| --- | --- | --- |
| Taking in logs, Sentinel included | $6.24 per GB. The first 31 days are free, up to 10 GB a day | A four-hour session sends a few MB: cents |
| Keeping them | 90 days free, then $0.029 per GB a month | Nothing you would notice |
| The rule that sends the mail | $0.50 a month | $0.50 a month |
| E-mails | The first 1,000 a month are free | $0 |

`daily_cap_gb` stops the intake at 1 GB a day, so the worst day costs about $6. The cap is a safety net: once it is
reached, the alarms are blind until the next day.

## Try it

Two alarms, as two people, on a running session:

1. Try to sign in as `liam` with a wrong password ten times. Keycloak locks the account for a few minutes after the
   fifth; the later tries count too.
2. As `omar`, open the **Kill switch** page, stop `liam` and lift it again.

Within about 20 minutes two mails arrive. In the [Azure portal](https://portal.azure.com) open **Microsoft Sentinel**
> **zta-logs** > **Incidents**. New accounts are sent on to the Microsoft Defender portal,
<https://security.microsoft.com>: there it is **Investigation & response** > **Incidents & alerts** > **Incidents**.

## Look something up

Azure portal > **Log Analytics workspaces** > **zta-logs** > **Logs**, then choose KQL mode. Paste one of these:

```kusto
// Everything one person did, newest first
ZTAAudit_CL
| where Actor == "liam"
| project At, Event, Tool = tostring(Detail.tool), Verdict = tostring(Detail.verdict), Rule = tostring(Detail.rule), ThreadId
| order by At desc
```

```kusto
// What arrived in the last hour, by source
union withsource = Table ZTAAudit_CL, ZTAEvents_CL
| where TimeGenerated > ago(1h)
| summarize Rows = count(), Last = max(TimeGenerated) by Table, Container
```

```kusto
// Who got a new phone (otp) or password, and what an administrator changed at Keycloak
ZTAEvents_CL
| where Source == "keycloak"
| where tostring(Data.type) in ("UPDATE_CREDENTIAL", "REMOVE_CREDENTIAL") or isnotempty(Data.operationType)
| project TimeGenerated, Person = tostring(Data.username), What = coalesce(tostring(Data.type), tostring(Data.operationType)),
    Kind = tostring(Data.credential_type), Where = tostring(Data.resourcePath)
| order by TimeGenerated desc
```

A new row takes one to five minutes to appear. Right after step 3 the first rows can take 15 minutes.

## Where do the failed sign-ins come from?

Keycloak sees the load balancer's address, because the load balancer removes the header in which a client could send a
made-up one. The firewall's log has the real address. AWS console > **CloudWatch** > **Logs Insights**, log group
`aws-waf-logs-zta`:

```
filter httpRequest.httpMethod = "POST" and httpRequest.uri like "/auth/realms/zta/login-actions/"
| stats count(*) as Tries by httpRequest.clientIp, action
| sort Tries desc
```

`down.sh` deletes this log. Without the firewall (`enable_waf=false`) there is none.

## Is the audit log still whole?

Two checks, both before `down.sh`. First: was a row changed, added or removed in the middle? Once for each company:

```bash
kubectl -n zta exec deploy/api -c api -- env MODEL_PROVIDER=scripted python -m services.audit verify --tenant quickcart
```

It prints how many rows it checked, and `ok` or the first bad row. (`MODEL_PROVIDER=scripted`: the pod reads the model's
key only when it starts, and this command needs no model.) With `tail` instead of `verify` it prints the last 20 rows.

Second: were rows cut off at the end? Compare the end of each chain in the database with the copy it can't reach:

```kusto
ZTAAudit_CL
| where TimeGenerated > ago(5h)
| summarize arg_max(Seq, Hash, Session) by Tenant
```

```bash
kubectl -n zta exec statefulset/postgres -- psql -U postgres -d zta -c "SELECT DISTINCT ON (tenant) tenant, seq, hash FROM audit_log ORDER BY tenant, seq DESC"
```

The database may be a few rows ahead, because the store is minutes behind. It must never be behind the store: then
somebody cut rows off.

## When nothing arrives

```bash
kubectl -n logs get pods
kubectl -n logs logs daemonset/log-shipper --all-containers --tail=30
```

| You see | It means |
| --- | --- |
| `Init:Error`, `ParameterNotFound` | Step 4 is missing |
| `Init:Error`, `AccessDenied` | Start the session again with `up.sh`; the pod came up before its AWS role |
| `401` or `invalid_client` | The collector's password is over a year old, or replaced. Step 4 again, then `kubectl -n logs rollout restart daemonset/log-shipper` |
| `403` from the endpoint | The role on the collection rule is minutes old. Azure needs up to 30 minutes. The collector keeps trying and loses nothing |
| Rows and incidents, but no mail | Your address isn't confirmed (end of step 3), or the mail is in Spam. It comes from `azure-noreply@microsoft.com`, `azureemail-noreply@microsoft.com` or `alerts-noreply@mail.windowsazure.com` |
| No errors, no rows | The daily cap is reached: **zta-logs** > **Usage and estimated costs** > **Daily cap** |

## Remove it

```bash
infra/scripts/detection.sh destroy
aws ssm delete-parameter --name /zta/sentinel-client-secret     # with MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' in front
```

This deletes the stored logs too.
