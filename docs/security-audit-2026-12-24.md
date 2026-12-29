# Outside source-code audit, 2026-12-24

Another AI read the source code and reported 28 findings. We checked each one against `main` at `46f08ff`, and ran 16 of
them against the real code in local containers. Nothing was run on AWS. This page keeps every finding, our verdict and
where it stands. Fixed ones have a row in [break-it-log.md](break-it-log.md).

**In short:** all 28 point at something real. They are 27 issues, because 5 and 6 are the same one. We rate 11 lower
than the audit does, and two that it left unrated (13 and 18) as high.

## The findings

"Ran" means we made it happen in a throwaway copy. "Read" means we followed the code and did not run it.

| # | Finding | Our verdict | Audit | Ours | Checked | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | An approval for one Python program runs another | True. The sandbox limits the harm | High | Medium | Ran | Fixed (B-125) |
| 2 | Tool tokens are made for old sign-ins and old roles | True. The database stops an email from a disabled account, not from a demoted one | High | High | Ran | Fixed (B-126) |
| 3 | Data can leave the cluster through DNS names | True. Needs a taken-over pod. Two rules have to change: `allow-dns` opens port 53 for every pod, and by Cilium's documentation such a rule cancels the name filter of the other one | High | Medium | Read, then ran on a test cluster (2026-12-26) | Fixed (B-165, ADR 0039) |
| 4 | The review bot runs the pull request's own code with the model key | True, but only for people who may push to the repository. Running it from `main` is not enough, because the same pull request can change the workflow; a repository of its own is | High | Low | Read, then ran (2026-12-26) | Fixed (B-208, ADR 0047) |
| 5 | A sandbox program can read the AWS keys of its Lambda function | True, seen in AWS's own Python image with made-up keys. The keys open no customer data: the role can write its own log and manage network interfaces. A copied key may escape the deny rule, which AWS applies to calls from inside the function | Critical | High | Ran, on AWS 2026-12-29 | The deny rule holds for copied keys too. Only writing the log was open: closed (B-303, ADR 0050), on AWS once infra/persistent is applied |
| 6 | "The sandbox holds no secrets" is not true on Lambda | The same issue as 5 | Critical | See 5 | Ran, on AWS 2026-12-29 | See 5 |
| 7 | The gateway's and the researcher's database logins may name any company | True, known since ADR 0029. The upload login and the web logins may too, which the audit missed | High | Medium | Ran | Fixed (B-148, ADR 0034) |
| 8 | A small DOCX unpacks to gigabytes before its size is checked | True: 1 MB used 2 GB of memory | High | High | Ran | Fixed (B-129) |
| 9 | The Lambda sandbox collects all output before cutting it | True, but it ends only that person's own call; the next one worked | High | Low | Ran, not on AWS | Fixed (B-183), on AWS once infra/persistent is applied |
| 10 | The approval of a web search is not used up | True, but only the same question can be asked again, within two minutes and the daily limit | High | Low | Read | Fixed (B-155, ADR 0036) |
| 11 | The database can't tell whether a person really approved | True, known since ADR 0029. Needs a signature from the approver's own passkey | High | High | Read | Fixed for emails (B-159, ADR 0037: an approval needs somebody who is signed in; B-161, ADR 0038: each approver signs the exact email). It holds where the email server runs on its own, as on AWS |
| 12 | A short paste counts as the person's own words | True, known since ADR 0027. The email still needs an approval, but its card may say "in their own words" about pasted text | High | Medium | Ran | Fixed (B-157, ADR 0036) |
| 13 | A request in the approval queue never ends | True. Belongs to 2 | none | High | Ran | Fixed (B-127) |
| 14 | The request leaves the queue before the run goes on | True: when the run fails, nobody can answer again and the conversation stays blocked | Medium | Medium | Ran | Fixed (B-128) |
| 15 | A crash can leave a second approval for the same action | True, but it takes a crash at the wrong moment and a second one within ten minutes | none | Low | Read | Fixed (B-156, ADR 0036) |
| 16 | When the scanner for personal data fails, the text is stored unmasked | True, and by design: a finding is recorded. Not good enough for real data | High | Medium | Ran | Fixed (B-150, ADR 0035) |
| 17 | Hidden HTML text gets past the cleaner | True for `style=display:none` without quotes, a hidden element that is never closed, and an HTML file named `.md` that starts with a byte-order mark. The later screening still reads the text | Medium | Medium | Ran | Fixed (B-151, B-152, ADR 0035) |
| 18 | PDFs have no page limit | True: 500 pages in 0.07 MB used 2 GB and 25 seconds. A long honest manual could do the same | none | High | Ran | Fixed (B-130) |
| 19 | Uploads: the size is checked late, and no company has a quota | Partly. There is no quota on the shared 1 GB. The upload API can't be reached from the internet; the open end is the upload page, which allows Streamlit's default of 200 MB | none | Low | Ran | Fixed (B-153, ADR 0035) |
| 20 | The researcher runs in the API's pod | True: it has the API's network rules and AWS identity, and also the API's `/tmp` | High | Medium | Read, then ran on a test cluster (2026-12-26) | Fixed (B-167, ADR 0040) |
| 21 | The counter of web searches trusts its caller | True, but that service holds the search key itself, so it can only use up another company's day | Medium | Low | Ran | Fixed (B-148, ADR 0034) |
| 22 | Plan mode offers tools it can't run | True. A bug that fails safely | none | Low | Read | Fixed (B-184) |
| 23 | Model costs are not limited well enough | Partly. Token, call and time limits always work, and the cloud sets prices. There is no daily limit per person or company, and the researcher's tokens are not counted | none | Low | Read | Fixed (B-188, B-189, ADR 0042) |
| 24 | A sign-in started in one browser can end in another | True for the page's own check. An attacker with an account could sign a victim in as the attacker | to be confirmed | Medium | Ran in part, then fully (2026-12-26) | Fixed (B-163, ADR 0017) |
| 25 | No TLS between the services or to the mail server | True, known (ADR 0024, topic 9 of the architecture review). Today's mail server is a test one. The way from the load balancer to the pods was in clear as well | none | Low | Read | Fixed (B-190 to B-192, ADR 0043); the cloud part is still to be seen on AWS |
| 26 | An email approval is used up before the mail is sent | True, and meant so: the same approval can never send twice | none | none | Read | Stays |
| 27 | A kill switch pressed and lifted within one token exchange is missed | True, and very narrow | none | Low | Read | Fixed (B-185) |
| 28 | A malformed agent-to-agent request gets an error 500 | True. The endpoint needs a sign-in and is not public. Others had the same trouble (B-187) | none | Low | Ran | Fixed (B-186) |

## What the audit missed

Found by our own review of the same day.

| Issue | Rating | Status |
| --- | --- | --- |
| On AWS, anyone could switch off the account lockout with one header, without an account | High | Fixed (B-122) |
| Keycloak's built-in client `admin-cli` took passwords directly, past the sign-in page | Medium | Fixed (B-123) |
| A made-up address in the same header got around the alarm for failed sign-ins | Medium | Fixed (B-124) |
| In plan mode an email was dropped when the approval took longer than three minutes | Medium | Fixed (B-131) |
| Nothing checks the labels before text goes to the model: confidential tickets reach an outside provider | High with real data | Fixed (B-143, ADR 0032) |
| The migrations and the indexer need a database superuser, which Amazon RDS doesn't give | Medium | Fixed (B-145, ADR 0033) |
| On AWS the API's pod can reach the mail server directly, past every approval | High | Fixed (B-162) |
| A link can put its own words, a link and a picture on the sign-in page | Medium | Fixed (B-164) |
| The library that runs the local models reports to Microsoft | Low | Fixed (B-166) |

## The order

1. The sign-in (B-122 to B-124).
2. The quick fixes: 1, 2, 8, 13, 14, 18 (B-125 to B-130).
3. The sandbox's keys: 5 and 6 (tried on AWS 2026-12-29, B-303).
4. Before real customer data: labels before the model (done, B-143); the superuser (done, B-145); 7 and 21 (done, B-148); uploads: 16, 17, 19 (done, B-150 to B-153).
5. After that: approvals and token signing: 10, 12, 15 (done, B-155 to B-157), 11 (done, B-159 and B-161). The browser sign-in: 24 (done, B-163). DNS: 3 (done, B-165). The researcher's pod: 20 (done, B-167). The small ones: 9, 22, 27, 28 (done, B-183 to B-186), 23 (done, B-188), 25 (done, B-190 to B-192). Next: 4.
