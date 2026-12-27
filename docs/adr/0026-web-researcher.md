# ADR 0026: The second agent researches the public web, and holds nothing private

Status: accepted (2026-12-22). Replaces the knowledge base researcher of [ADR 0015](0015-a2a-signed-pinned-agent-cards.md);
its cards, pins and delegation tokens stay.

## Context

The second agent, kb-researcher, searched the same knowledge base as the assistant, so it added a hop and no
knowledge. The owner asked for a researcher that uses Firecrawl and cleans what it fetches. A web page is written by
strangers, and a search question leaves the company. An agent with private data, hostile text and a way out is
the case where one planted sentence is enough to leak data (ASI01, LLM02).

Measured on our own upload filter: it missed 8 of 12 web-style attacks and flagged 8 of 225 ordinary help pages. So
the design may not depend on recognising an attack.

## Decision

- **Swap, do not add.** web-researcher has one tool, `web_search`, and one model call without tools. It loses the
  knowledge base and is not told who asks or for which organisation.
- **The question is the only thing that leaves**, at most 200 characters. OPA decides (policy/zta.rego, `research`):
  - refused, whoever says yes: a web address, a search operator or a word over 40 characters; our ticket and article
    ids; personal data; anything after the conversation read a confidential item, and every ticket is one;
  - the person is asked, with the exact question on the card: after any article, web answer or program output, after a
    pasted text over 300 characters, when it names the organisation or a colleague, or when it could not be scanned.
- **Nobody can change it on the way.** Its SHA-256 travels in the delegation token and in the tool token. The web
  tool server refuses any other text and asks OPA again before it sends.
- **One process touches the web**: services/mcp_servers/web_search.py holds the Firecrawl key and a daily counter
  (10 searches per organisation), no company data and no model. One request per question; nothing on a page can
  cause a second one.
- **A page that fails a check is dropped whole** (services/web/sanitize.py): Firecrawl's status and warnings, the
  address, the size, hidden text, links and images, the injection score, personal data. Presidio failing drops the
  page; the upload path carries on in that case.
- **Sources come from our code**, never from a model: plain text without a link, without what follows a `?`, under
  the words "From the web, not verified". A YouTube video, whose id stands after the `?`, is shown as `youtu.be/<id>`.
- **Its own identity.** On its own the researcher holds the tokens' public key only and a Vault login that reads kill
  switches and adds audit rows. It swaps its token at `POST /oauth/token` (RFC 8693), which gives it `web_search`
  and nothing else. This closes the gap left open in ADR 0022.
- **Off by default** (`WEB_RESEARCH=off`), here and in the chart (`webResearch.enabled`). Off means that the model
  is not offered the tool and, in the cloud, that the web pod and its network rule do not exist.

## Why

What a hijacked researcher can reach decides the damage, not whether we notice the hijack. It has nothing to leak, no
second request to leak it with, and its answer enters the assistant as untrusted text, so the existing taint rules
hold for everything after it. Also considered: a second, web-only agent beside the old one (as safe, one more card,
prompt and process to look after), and one agent with both sources (better combined answers, but private data, hostile
pages and a way out in one place).

## Consequences

- After a ticket or a confidential article, a web question needs a new conversation. After one web answer, the next
  question asks the person first.
- HR and team leads may now answer their own approval cards (`POST /chat/approve`). They could already get a card,
  for a program after reading a document, and had no way to answer it.
- `A2A_KB_RESEARCHER_*` are now `A2A_WEB_RESEARCHER_*`; the old names stop the start with a message.
- A question costs about 17 Firecrawl credits; the free plan has 1,000 a month.
- The upload path got two fixes on the way: text without ordinary word breaks kept the cleaner and Presidio busy for
  seconds to minutes (F33).

What stays open:

- A polite page with a wrong fact passes every check. The "not verified" panel is the only control.
- A secret in the person's own words matches no pattern. The same holds for a ticket number written out in words. (In
  other digits or with look-alike letters it is refused since 2026-12-26, B-172.)
- Firecrawl keeps the questions unless zero data retention is on, which is part of its Enterprise plan.
- Firecrawl turns a page into Markdown before we see it, so text hidden by CSS can arrive as ordinary text. It is
  fenced and scored like the rest.
- A hijacked researcher can repeat the same approved question while its delegation token lives (120 seconds). That
  costs credits and is stopped by the daily counter.
- In the cloud the researcher was a container in the API's pod: other key, other Vault login, same network rules and
  AWS identity. It first ran on AWS on 2026-12-23. (Since 2026-12-26 it has a pod of its own, ADR 0040.)

## Where

services/web/, services/mcp_servers/web_search.py, services/a2a/, services/auth/{agent,tool}_tokens.py,
services/agent/labels.py, policy/zta.rego, seed/019_web_research.sql, vault/init.sh, deploy/chart, infra/session.
Tests: tests/attacks/test_web_researcher.py, test_web_researcher_chart.py, test_iteration8_a2a.py,
tests/test_web_question.py, test_web_sanitize.py, test_web_page.py; tests/fake_firecrawl.py stands in for Firecrawl.
