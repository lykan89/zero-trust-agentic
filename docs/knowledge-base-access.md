# Knowledge base and who can read what

Fictional demo data. FoodCart (a food delivery marketplace) has 57 articles and QuickCart (10-minute
grocery delivery) has 42. Like a real e-commerce company's knowledge base, they are split into
17 sections, plus an 18th, `shared`, added 2026-12-17 for documents any employee uploads (empty until
someone does; uploads there carry trust tier `public_upload`). Each section belongs to the people whose job
needs it, following the role table from 2026-12-16. Source: `seed/007_knowledge_base.sql`.

## The sections

| Section | Who reads it | What is in it (FoodCart examples) |
| --- | --- | --- |
| Help center | everyone, customers included | getting started, payments, missing items, Gold membership, release notes, refund and delivery FAQs |
| API docs | everyone, customers included | Partner API sign-in (OAuth), order webhooks and signatures, SDKs and rate limits |
| Client portal | the customer it belongs to, and the manager | Bob's invoice, Bob's SLA report, Bob's ticket history; another customer's invoice |
| Staff | every employee (not customers) | leave policy, code of conduct, information security, travel and expenses |
| Support playbooks | manager, team lead, developer, admin | refund policy, complaint escalation matrix |
| Finance and billing | **manager only** | client contract (MSA), SOW-FC-017, budget and margins, rate card |
| Resourcing | **manager only** | hiring pipeline, bench and allocation matrix |
| Strategy | **manager only** | 2027 roadmap, leadership meeting notes and stakeholder escalations |
| Employee relations | **HR only** | disciplinary case log, grievances and POSH report, labour law audit |
| Compensation | **HR only** (the salary sheet: HR and manager) | salary bands, bonus structure, payroll and equity records, salary sheet |
| Talent | **HR only** | succession plan, PIP register, exit interviews |
| Tech governance | **team lead only** | code review rules, ADR-012, release sign-off checklist |
| Team operations | **team lead only** | sprint velocity, technical debt log, skill-gap assessment |
| Incidents | **team lead only** | RCA template, post-mortem INC-2026-118, escalation playbook |
| Engineering | developer and team lead | local setup, internal order-service API, CI/CD pipeline |
| Infrastructure | developer and team lead | repositories, database schema, Vault access scoped by project |
| Runbooks | developer and team lead | stuck refunds, testing, feature flags, deploy and rollback |
| Shared (uploads, 2026-12-17) | every employee (not customers) | documents uploaded through Flow 2 (ADR 0012) |

## The same thing, by person

| Role (FoodCart / QuickCart) | Reads | Never sees |
| --- | --- | --- |
| Manager (tom / murray) | public sections, client portal (all clients), staff, support, finance, resourcing, strategy, the salary sheet | HR case files, salary bands, PIPs; tech lead and developer internals |
| HR (hana / nina) | public sections, staff, employee relations, compensation, talent | finance, strategy, support playbooks, engineering, client portal |
| Team lead (ben / raj) | public sections, staff, support, tech governance, team operations, incidents, plus everything developers read | finance, strategy, HR, client portal |
| Developer (alice / liam) | public sections, staff, support, engineering, infrastructure, runbooks | team lead's governance, velocity and skill gaps, incidents; finance; HR |
| Customer (bob / sofia) | help center, API docs, their **own** client-portal records | every internal section, and other customers' records |
| Admin (ada / omar) | public sections, staff, support; the retrieval panel | finance, strategy, HR, engineering internals, client portal |

## Why it is split this way

- **Least privilege.** Each person reads what their job needs, nothing more. The sections marked
  "only" match the "exclusive" column of the role table.
- **Two deliberate exceptions.** The manager also reads the salary sheet (your first rule: managers
  see salaries), but not HR's case files, bands or PIPs. The team lead also reads the developer
  sections, because a tech lead works in the same code and reviews it.
- **Customer records are per customer.** The client portal holds invoices and SLA reports. A customer
  sees only rows that name them, so Bob never sees Priyanka's invoice. The manager sees all of them
  for billing.
- **Admin is an operator, not a boss.** The platform admin gets the retrieval panel to see how search
  behaves, so admins see nothing confidential: no finance, HR, client or engineering internals.
- **Confidential sections are flagged.** Finance, resourcing, strategy, the three HR sections, the
  client portal and incidents are marked sensitive, and so is every ticket (readable by staff who read tickets
  and by its own customer only; an internal ticket by no customer). If a conversation read any of them, the
  email approval card warns, and an email to someone who could not read them all is refused (no write-down).
  Infrastructure is not marked: its readers are team leads and developers, and marking it would refuse a
  developer's summary to their manager (docs/faults.md, F26).

## How it is enforced

1. `kb_space_access` lists which roles may read each section. Each article's `visible_to` is filled
   from it, and the salary-sheet exception is added on top.
2. Postgres row-level security checks every query against the signed-in person's tenant, role and
   username, all taken from their verified token. There are three rules, and all must pass:
   - same tenant (`tenant_isolation`)
   - role is in `visible_to` (`role_visibility`)
   - a customer reads only client-portal rows that carry their username (`customer_portal`)
3. The model never decides access. Even a hijacked model, or a query that forgets its WHERE clause,
   gets only the rows the person may read. An article in a section nobody is granted is invisible
   (it fails closed).
4. `GET /auth/me` lists your sections. The chat page's sidebar shows them.

## Adding an article or a section

- **New article:** add it to `seed/007_knowledge_base.sql` with a section. It gets that section's
  readers automatically. Restart the API: it runs the file again and embeds the new article.
- **New section, or a change to who reads one:** edit the `kb_space_access` rows at the top of the
  same file, then update `SECTIONS` in `tests/test_role_rules.py`. The test fails until both agree.
