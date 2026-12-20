-- Iteration 2, step 3: a full knowledge base per tenant, split into sections by role.
--
-- Each article sits in one SECTION (the `space` column). kb_space_access says which roles may read
-- each section; this file copies that into each article's visible_to, and the RLS policy from 006
-- (role_visibility) enforces it on every query. Client-portal articles also name the customer they
-- belong to (kb_articles.customer): a customer reads only their own (policy customer_portal below).
-- Plain-language guide: docs/knowledge-base-access.md.
--
--   Section             Manager  HR  TL  Developer  Customer  Admin   What is in it
--   help_center            x      x   x      x          x       x     user manuals, onboarding, FAQs, release notes
--   api_docs               x      x   x      x          x       x     public API, SDKs, webhooks, authentication
--   client_portal          x                            own            a customer's invoices, SLA reports, ticket history
--   staff                  x      x   x      x                   x     every employee: leave, conduct, security, expenses
--   support                x          x      x                   x     support playbooks: refund policy, escalations
--   finance                x                                           contracts, SOWs, budgets, margins, rate cards
--   resourcing             x                                           hiring pipeline, bench, allocation matrix
--   strategy               x                                           roadmap, stakeholder escalations, leadership notes
--   employee_relations            x                                    disciplinary, grievances, POSH, legal audits
--   compensation                  x                                    salary bands, bonus, equity, payroll (*)
--   talent                        x                                    succession, PIPs, exit interviews
--   tech_governance                   x                                code review rules, ADRs, release sign-off
--   team_ops                          x                                sprint velocity, tech debt, skill gaps
--   incidents                         x                                RCA template, post-mortems, escalation playbook
--   engineering                       x      x                         dev setup, internal API, CI/CD
--   infrastructure                    x      x                         repositories, database schemas, vault access
--   runbooks                          x      x                         debugging, testing, feature flags, deploys
--   shared                 x      x   x      x                   x     uploads by any employee (untrusted tier)
--
-- (*) One exception, asked for on day one: the salary sheets (kb-205, kb-310) are readable by the
--     manager as well as HR. Everything else in HR's sections is HR only.
-- A team lead also reads the developer sections, because a tech lead works in the same code.
-- Admin is the platform admin who sees the retrieval panel: public sections, staff and support only.
--
-- FICTIONAL DEMO DATA: no person, company, contract, salary, case or figure here is real.
-- services/db.py runs this file at API startup (after 006), so an older database is upgraded in place.

-- 1. Who may read each section ----------------------------------------------------------------
CREATE TABLE IF NOT EXISTS kb_space_access (
    space text NOT NULL,
    role  text NOT NULL,
    PRIMARY KEY (space, role)
);
DELETE FROM kb_space_access;   -- this file is the whole truth: re-running it resets the grants
INSERT INTO kb_space_access (space, role) VALUES
('help_center', 'manager'), ('help_center', 'hr'), ('help_center', 'tl'), ('help_center', 'developer'),
('help_center', 'customer'), ('help_center', 'admin'),
('api_docs', 'manager'), ('api_docs', 'hr'), ('api_docs', 'tl'), ('api_docs', 'developer'),
('api_docs', 'customer'), ('api_docs', 'admin'),
('client_portal', 'manager'), ('client_portal', 'customer'),
('staff', 'manager'), ('staff', 'hr'), ('staff', 'tl'), ('staff', 'developer'), ('staff', 'admin'),
('support', 'manager'), ('support', 'tl'), ('support', 'developer'), ('support', 'admin'),
('finance', 'manager'), ('resourcing', 'manager'), ('strategy', 'manager'),
('employee_relations', 'hr'), ('compensation', 'hr'), ('talent', 'hr'),
('tech_governance', 'tl'), ('team_ops', 'tl'), ('incidents', 'tl'),
('engineering', 'tl'), ('engineering', 'developer'),
('infrastructure', 'tl'), ('infrastructure', 'developer'),
('runbooks', 'tl'), ('runbooks', 'developer'),
-- shared: documents any employee uploads (seed/011_ingest.sql); trust tier public_upload
('shared', 'manager'), ('shared', 'hr'), ('shared', 'tl'), ('shared', 'developer'), ('shared', 'admin');
GRANT SELECT ON kb_space_access TO zta_app;

-- 2. Which customer a client-portal article belongs to ------------------------------------------
ALTER TABLE kb_articles ADD COLUMN IF NOT EXISTS customer text;   -- username, or NULL for everyone allowed

-- 3. The articles that were there before move into sections -----------------------------------
UPDATE kb_articles SET space = v.space FROM (VALUES
    ('kb-101', 'support'), ('kb-205', 'compensation'), ('kb-889', 'help_center'), ('kb-110', 'staff'),
    ('kb-120', 'runbooks'), ('kb-130', 'help_center'),
    ('kb-301', 'support'), ('kb-310', 'compensation'), ('kb-320', 'runbooks'), ('kb-330', 'help_center'),
    ('kb-340', 'staff')
) AS v(id, space)
WHERE kb_articles.id = v.id;

-- 4. New articles -------------------------------------------------------------------------------
INSERT INTO kb_articles (id, tenant, space, title, body, customer) VALUES
-- ================================ FoodCart (food delivery marketplace) ================================
-- help_center: everyone
('kb-140', 'foodcart', 'help_center', 'Getting started: your account and first order',
 'Sign up with your phone number, add a delivery address and pick a restaurant. Your first three orders '
 'have free delivery. You can save several addresses and switch between them at checkout.', NULL),
('kb-141', 'foodcart', 'help_center', 'Payment methods and failed payments',
 'FoodCart accepts UPI, cards, net banking, FoodCart Wallet and cash on delivery. If a payment fails but '
 'money left your account, the bank reverses it within 3 to 5 business days; the order is not placed.', NULL),
('kb-142', 'foodcart', 'help_center', 'Missing or wrong items in your order',
 'Open the order in My orders, choose Report a problem and add a photo within 2 hours of delivery. '
 'Support replaces the item or credits the amount to your FoodCart Wallet.', NULL),
('kb-143', 'foodcart', 'help_center', 'FoodCart Gold membership',
 'Gold costs 149 INR a month: free delivery on orders above 199 INR, priority support and member-only '
 'restaurant offers. Cancel any time from Account > Gold; benefits last until the period ends.', NULL),
('kb-144', 'foodcart', 'help_center', 'Release notes: app 9.4 (December 2026)',
 'New: schedule an order up to 2 days ahead, split the bill in group orders, and live courier chat. '
 'Fixed: the cart sometimes emptied after switching addresses.', NULL),
-- api_docs: everyone (public developer docs for FoodCart for Business and restaurant partners)
('kb-145', 'foodcart', 'api_docs', 'Partner API: authentication',
 'The FoodCart Partner API uses OAuth 2.0 client credentials. Request a token from /oauth/token with your '
 'client id and secret, send it as a Bearer token, and refresh it before its 60-minute expiry.', NULL),
('kb-146', 'foodcart', 'api_docs', 'Webhooks: order status events',
 'Subscribe to order.accepted, order.picked_up, order.delivered and order.refunded. Each webhook carries an '
 'X-FoodCart-Signature header: an HMAC-SHA256 of the body with your webhook secret. Reject any that do not match.', NULL),
('kb-147', 'foodcart', 'api_docs', 'SDKs and rate limits',
 'Official SDKs for Python, Node.js and Java. The API allows 600 requests a minute per client; a 429 answer '
 'carries Retry-After. Use the sandbox at sandbox.foodcart.test before going live.', NULL),
-- client_portal: the customer it names, and the manager
('kb-148', 'foodcart', 'client_portal', 'Bob: invoice INV-2026-11-0412 (FoodCart for Business)',
 'Billed to Bob for November 2026: 38 team lunches, 18,420 INR plus 18 percent GST, total 21,735.60 INR. '
 'Due 15 December 2026. Order 88213 refund of 249.00 INR pending and shown as a credit note.', 'bob'),
('kb-149', 'foodcart', 'client_portal', 'Bob: SLA report, November 2026',
 'Promised: 95 percent of office orders delivered within 45 minutes. Achieved: 96.8 percent, average '
 '31 minutes. Two late orders, both credited. Support first response: 4 minutes on average.', 'bob'),
('kb-150', 'foodcart', 'client_portal', 'Bob: support ticket history',
 'FC-4521 Refund not received for order 88213, open, escalated to finance. FC-4377 Late delivery '
 'on 4 October, closed with a 100 INR credit.', 'bob'),
('kb-151', 'foodcart', 'client_portal', 'Priyanka Shah: invoice INV-2026-11-0398',
 'Billed to Priyanka Shah for November 2026: 6 orders, 2,310 INR. Wrong item on order 88340 replaced '
 'free of charge (ticket FC-4523).', 'priyanka'),
-- staff: every employee
('kb-152', 'foodcart', 'staff', 'Code of conduct',
 'Treat customers, couriers and colleagues with respect. Never share customer data outside FoodCart '
 'systems. Report conflicts of interest and gifts above 2,000 INR to HR within a week.', NULL),
('kb-153', 'foodcart', 'staff', 'Information security and acceptable use',
 'Use only company laptops for customer data, lock your screen when you step away, and report a lost '
 'device or a phishing email to the security team at once. Customer data never goes into personal tools.', NULL),
('kb-154', 'foodcart', 'staff', 'Travel and expense policy',
 'Claim expenses in the finance portal within 30 days with receipts. Meals while travelling up to '
 '1,500 INR a day; flights in economy, booked through the travel desk at least a week ahead.', NULL),
-- support: support staff
('kb-155', 'foodcart', 'support', 'Escalation matrix for customer complaints',
 'Level 1 support answers within 10 minutes. Refunds over 2,000 INR, safety issues and legal threats go '
 'to the team lead at once; anything mentioning a journalist or regulator goes to the manager.', NULL),
-- finance: manager only
('kb-156', 'foodcart', 'finance', 'Client contract: Lotus Tech Park master services agreement',
 'Three-year MSA from 1 April 2026 for office meal delivery across 4 campuses. Minimum commitment '
 '60 lakh INR a year; 2 percent service credit for each month SLA drops below 95 percent.', NULL),
('kb-157', 'foodcart', 'finance', 'SOW-FC-017: FoodCart for Business rollout',
 'Statement of work: onboard 12 corporate clients by March 2027, 2 developers and 1 team lead for '
 '16 weeks, fixed fee 48 lakh INR, milestones paid 30/40/30.', NULL),
('kb-158', 'foodcart', 'finance', 'Support budget and margins FY 2026-27',
 'Support budget 4.2 crore INR, 71 percent people cost. Gross margin on business orders 23 percent, on '
 'consumer orders 9 percent. Refund leakage target: below 0.8 percent of order value.', NULL),
('kb-159', 'foodcart', 'finance', 'Rate card: enterprise delivery and support',
 'Delivery fee per office order 35 INR; dedicated account manager 1.2 lakh INR a month; developer day '
 'rate for integrations 28,000 INR, team lead 36,000 INR.', NULL),
-- resourcing: manager only
('kb-160', 'foodcart', 'resourcing', 'Hiring pipeline, Q1 2027',
 'Open: 2 support engineers (8 candidates in final round), 1 SRE (offer out), 1 HR business partner. '
 'Budget approved for 4 more heads in April.', NULL),
('kb-161', 'foodcart', 'resourcing', 'Bench and cross-project allocation matrix',
 'Alice Brown 80 percent order service, 20 percent SOW-FC-017. Ben Carter 50 percent team lead, 50 percent '
 'SOW-FC-017. One developer on the bench from 15 January after the payments project ends.', NULL),
-- strategy: manager only
('kb-162', 'foodcart', 'strategy', 'Product and delivery roadmap 2027',
 'Q1 grocery add-on pilot in 2 cities; Q2 self-serve refunds without an agent for orders under 500 INR; '
 'Q3 move payments to a second provider; Q4 open the Partner API to all restaurants.', NULL),
('kb-163', 'foodcart', 'strategy', 'Leadership meeting notes, 2 December 2026',
 'Stakeholder escalation from Lotus Tech Park about late refunds; agreed a weekly refund report to them. '
 'Decision: freeze new consumer features in January to clear the refund backlog.', NULL),
-- employee_relations: HR only
('kb-164', 'foodcart', 'employee_relations', 'Disciplinary case log 2026',
 'ER-2026-007: repeated late log-ins, written warning, closed. ER-2026-014: customer data shared on a '
 'personal chat app, final warning and security training, closed 18 November.', NULL),
('kb-165', 'foodcart', 'employee_relations', 'Grievance register and POSH committee report 2026',
 'Two grievances on shift allocation, both resolved. One POSH complaint received in August, inquiry '
 'completed within 90 days as the law requires, action taken; annual report filed with the district officer.', NULL),
('kb-166', 'foodcart', 'employee_relations', 'Labour law compliance audit, October 2026',
 'External audit found shops and establishments registration current, PF and ESI paid on time, and '
 'two missing signed offer letters, since fixed. Next audit April 2027.', NULL),
-- compensation: HR only (salary sheet kb-205 also manager)
('kb-167', 'foodcart', 'compensation', 'Salary bands 2026',
 'Support engineer 12-20 lakh INR; senior support engineer 18-26 lakh; team lead 24-34 lakh; '
 'support manager 30-42 lakh. Offers above the band midpoint need HR head approval.', NULL),
('kb-168', 'foodcart', 'compensation', 'Appraisal and bonus structure 2026',
 'Ratings 1 to 5. Bonus pool 10 percent of payroll: rating 5 gets 1.5 times target, 3 gets target, '
 '1 and 2 get none. Appraisal letters go out on 1 April.', NULL),
('kb-169', 'foodcart', 'compensation', 'Payroll rules and equity records',
 'Payroll runs on the 28th; changes after the 20th move to next month. ESOP grants vest over 4 years '
 'with a 1-year cliff; 2026 grants: 6 employees, 41,000 options in total.', NULL),
-- talent: HR only
('kb-170', 'foodcart', 'talent', 'Succession plan 2027',
 'Support manager: ready-now successor is the team lead; ready in 1 to 2 years, one senior support '
 'engineer. Finance lead: no internal successor yet, external search planned.', NULL),
('kb-171', 'foodcart', 'talent', 'Performance improvement plans register',
 'PIP-2026-03: ticket backlog, 60 days from 1 August, completed successfully. No open PIPs. '
 'Every PIP needs written goals, weekly check-ins and an HR witness at the review.', NULL),
('kb-172', 'foodcart', 'talent', 'Exit interview summary, H2 2026',
 'Five leavers. Main reasons: night shifts (3), pay below market (2). Suggested actions: rotate night '
 'shifts monthly and review support engineer bands in April.', NULL),
-- tech_governance: team lead only
('kb-173', 'foodcart', 'tech_governance', 'Code review guidelines',
 'Every change needs one approving review, two for payments and auth code. Reviewers check tests, '
 'logging of personal data, and migrations. Pull requests over 400 lines get split.', NULL),
('kb-174', 'foodcart', 'tech_governance', 'ADR-012: order events on a message stream',
 'Decision: publish order status changes to a message stream instead of calling services directly. '
 'Why: fewer cascading failures and replayable events. Accepted 3 September 2026.', NULL),
('kb-175', 'foodcart', 'tech_governance', 'Release sign-off checklist',
 'Before the team lead signs off: all checks green, migration reviewed, feature flag in place, rollback '
 'tested in staging, on-call developer named, and support told about user-visible changes.', NULL),
-- team_ops: team lead only
('kb-176', 'foodcart', 'team_ops', 'Sprint velocity, sprints 41 to 46',
 'Committed 34, 32, 36, 30, 33, 31 points; delivered 30, 31, 29, 27, 33, 28. Escalations took 6 points '
 'a sprint on average. Planned capacity for sprint 47: 30 points.', NULL),
('kb-177', 'foodcart', 'team_ops', 'Technical debt log',
 'TD-31: refund status polled every minute instead of using provider webhooks (high). TD-34: no index '
 'on orders.customer_id (medium). TD-36: old SDK in the courier app (low).', NULL),
('kb-178', 'foodcart', 'team_ops', 'Skill-gap assessment, support engineering',
 'Alice Brown: strong on the order service, needs payments provider training. Ben Carter: needs '
 'incident command practice. Team gap: nobody besides the team lead can run a database migration.', NULL),
-- incidents: team lead only
('kb-179', 'foodcart', 'incidents', 'RCA template',
 'Summary, customer impact, timeline, root cause (five whys), what went well, what went wrong, action '
 'items with owners and dates. Blameless: describe systems, not people.', NULL),
('kb-180', 'foodcart', 'incidents', 'Post-mortem INC-2026-118: refunds stuck at the provider',
 'From 26 to 28 November about 340 refunds stayed pending because the provider changed a status name. '
 'Root cause: the refund poller ignored unknown statuses. Action: alert on refunds pending over 3 days.', NULL),
('kb-181', 'foodcart', 'incidents', 'Production escalation playbook',
 'SEV1: orders failing for many users, page the on-call developer and the team lead, update the status '
 'page every 30 minutes. SEV2: one feature down, fix within 4 hours. SEV3: next sprint.', NULL),
-- engineering: developer and team lead
('kb-182', 'foodcart', 'engineering', 'Local development setup',
 'Clone the order-service repository, run make bootstrap, then docker compose up for Postgres and the '
 'message stream. Seed data comes from make seed. Use the sandbox payment provider only.', NULL),
('kb-183', 'foodcart', 'engineering', 'Internal API: order service',
 'GET /internal/orders/{id}, POST /internal/orders/{id}/refund (idempotency key required), '
 'GET /internal/refunds?status=pending. Internal endpoints need a service token, never a user token.', NULL),
('kb-184', 'foodcart', 'engineering', 'CI/CD pipeline configuration',
 'Each pull request runs lint, unit tests and a container scan. Merges to main build an image, deploy to '
 'staging and run smoke tests; production deploys need the release sign-off.', NULL),
-- infrastructure: developer and team lead
('kb-185', 'foodcart', 'infrastructure', 'Repositories and ownership',
 'order-service and refund-worker: support engineering. courier-app: mobile team. infra-terraform: platform '
 'team, read-only for developers. Branch protection on main everywhere.', NULL),
('kb-186', 'foodcart', 'infrastructure', 'Database schema: orders and refunds',
 'orders(id, customer_id, restaurant_id, total, status, created_at); refunds(id, order_id, amount, '
 'provider_ref, status, requested_at, settled_at). Personal data lives only in customers.', NULL),
('kb-187', 'foodcart', 'infrastructure', 'Vault access for secrets, scoped by project',
 'Secrets live in Vault under secret/foodcart/<project>/. Developers get read access to their own '
 'project path for staging only; production secrets are read by the deploy pipeline, never by people.', NULL),
-- runbooks: developer and team lead (kb-120 deploy and rollback is here too)
('kb-188', 'foodcart', 'runbooks', 'Runbook: debugging a stuck refund',
 'Find the refund with GET /internal/refunds?status=pending. If provider_ref is empty, the request never '
 'reached the provider: retry it. If pending at the provider for over 5 business days, open a provider case.', NULL),
('kb-189', 'foodcart', 'runbooks', 'Testing framework and test data',
 'Unit tests with pytest, contract tests against the provider sandbox, end-to-end tests with Playwright. '
 'Never use real customer data in tests: make seed creates fictional customers.', NULL),
('kb-190', 'foodcart', 'runbooks', 'Feature flags',
 'Flags live in the flag service, named team.feature.purpose. Every new user-visible feature ships behind '
 'a flag, off in production, then 5, 25 and 100 percent. Remove a flag within two sprints of 100 percent.', NULL),

-- ================================ QuickCart (10-minute grocery delivery) ================================
-- help_center
('kb-350', 'quickcart', 'help_center', 'How 10-minute delivery works',
 'Orders are packed in a dark store near you and delivered by rider in about 10 minutes. At peak times or '
 'in heavy rain the app shows a longer estimate before you pay.', NULL),
('kb-351', 'quickcart', 'help_center', 'Substitutions and out-of-stock items',
 'If an item runs out after you order, we suggest a similar one. You choose: accept the substitute, or '
 'skip it and get the amount back as store credit at once.', NULL),
('kb-352', 'quickcart', 'help_center', 'QuickCart Pass',
 'Pass costs 99 INR a month: free delivery on every order above 99 INR and no surge fee. '
 'Cancel in Account > Pass; it stays active until the month ends.', NULL),
('kb-353', 'quickcart', 'help_center', 'Release notes: app 7.2 (December 2026)',
 'New: reorder a past basket in one tap, and set a delivery note per address. Fixed: Android 15 users '
 'sent back to the sign-in page after entering a code (app 8.3 build).', NULL),
-- api_docs
('kb-354', 'quickcart', 'api_docs', 'Brand Partner API: authentication',
 'Brands that sell on QuickCart call the Partner API with an API key in the X-QuickCart-Key header, '
 'created in the partner console. Keys can be scoped to read-only catalogue or catalogue and stock.', NULL),
('kb-355', 'quickcart', 'api_docs', 'Inventory webhooks',
 'Subscribe to stock.low and stock.out per dark store. Payloads are signed with HMAC-SHA256; verify the '
 'signature and answer 200 within 5 seconds or the event is retried three times.', NULL),
-- client_portal
('kb-356', 'quickcart', 'client_portal', 'Sofia: invoice QC-INV-2026-11-2231',
 'Billed to Sofia Rossi for November 2026: 14 orders, 6,870 INR, Pass fee 99 INR. Store credit used: '
 '240 INR. Paid by card on 1 December.', 'sofia'),
('kb-357', 'quickcart', 'client_portal', 'Sofia: delivery SLA report, November 2026',
 'Promise: 90 percent of orders within 15 minutes. Achieved for Sofia''s area: 93 percent, average 11 '
 'minutes. Ticket history: QC-1001 login loop on Android, fixed in app 8.3.', 'sofia'),
('kb-358', 'quickcart', 'client_portal', 'Arjun Mehra: invoice QC-INV-2026-11-2198',
 'Billed to Arjun Mehra for November 2026: 22 orders, 11,940 INR. Two damaged items credited.', 'arjun'),
-- staff
('kb-359', 'quickcart', 'staff', 'Code of conduct (QuickCart)',
 'Respect riders, dark-store staff and customers. Customer addresses and phone numbers are used only to '
 'deliver orders. Report gifts from suppliers to HR.', NULL),
('kb-360', 'quickcart', 'staff', 'Expense policy (QuickCart)',
 'Submit expenses within 30 days in the finance portal. Dark-store visits: travel by cab is reimbursed '
 'up to 800 INR a day.', NULL),
-- support
('kb-361', 'quickcart', 'support', 'Damaged item claims playbook',
 'Ask for a photo, credit up to 500 INR without approval, above that ask the team lead. Three claims in '
 'a month from one account go to the fraud review queue.', NULL),
-- finance
('kb-362', 'quickcart', 'finance', 'Supplier contract: FreshFarm Co-op',
 'Two-year supply contract for fruit and vegetables to 40 dark stores. 30-day payment terms, 3 percent '
 'penalty for deliveries below 97 percent fill rate. Renewal talks start in June 2027.', NULL),
('kb-363', 'quickcart', 'finance', 'Dark-store budget and margins FY 2026-27',
 'Average dark store costs 9 lakh INR a month to run. Contribution margin per order 14 INR, target 22 INR '
 'by Q4. Support budget 3.1 crore INR.', NULL),
('kb-364', 'quickcart', 'finance', 'Rate card: brand partner advertising',
 'Sponsored product slot 0.80 INR per click; home banner 2.5 lakh INR a week per city; '
 'integration support for brand partners 25,000 INR a developer day.', NULL),
-- resourcing
('kb-365', 'quickcart', 'resourcing', 'Hiring pipeline, Q1 2027',
 'Open: 1 Android developer (offer accepted, joins 6 January), 2 support engineers, 1 HR executive.', NULL),
('kb-366', 'quickcart', 'resourcing', 'Allocation matrix',
 'Liam Walsh 100 percent checkout and login; Raj Mehta 60 percent team lead, 40 percent inventory '
 'webhooks. No bench.', NULL),
-- strategy
('kb-367', 'quickcart', 'strategy', 'Roadmap 2027',
 'Q1 open 15 dark stores in two new cities; Q2 pharmacy items; Q3 brand partner self-serve ads; '
 'Q4 break even on contribution margin.', NULL),
('kb-368', 'quickcart', 'strategy', 'Leadership notes and stakeholder escalations, December 2026',
 'FreshFarm Co-op escalated late payments in November; finance to pay within 30 days from now on. '
 'Board asked for a plan to cut rider idle time by 20 percent.', NULL),
-- employee_relations
('kb-369', 'quickcart', 'employee_relations', 'Disciplinary and grievance log 2026',
 'ER-QC-2026-03: verbal warning for skipping the cold-chain checklist. Grievance on rider shift '
 'lengths, resolved with a 9-hour cap.', NULL),
('kb-370', 'quickcart', 'employee_relations', 'POSH committee annual report 2026',
 'No complaints received. Committee trained in March; awareness sessions held in all 40 dark stores. '
 'Annual report filed on time.', NULL),
-- compensation
('kb-371', 'quickcart', 'compensation', 'Salary bands 2026 (QuickCart)',
 'Developer 14-24 lakh INR; team lead 22-32 lakh; HR partner 16-24 lakh; support manager 28-38 lakh.', NULL),
('kb-372', 'quickcart', 'compensation', 'Bonus, equity and payroll rules (QuickCart)',
 'Bonus up to 12 percent of salary on company and personal goals. ESOPs vest over 4 years. Payroll '
 'cut-off on the 22nd, paid on the last working day.', NULL),
-- talent
('kb-373', 'quickcart', 'talent', 'Succession plan and PIP register',
 'Team lead successor: ready in 1 year. One PIP in 2026 (dark-store operations), closed successfully.', NULL),
('kb-374', 'quickcart', 'talent', 'Exit interview summary 2026',
 'Four leavers, mainly over commute time to dark stores. Action: hire locally for each new city.', NULL),
-- tech_governance
('kb-375', 'quickcart', 'tech_governance', 'Code review guidelines (QuickCart)',
 'Two reviews for checkout, payments and login. Mobile releases need a QA sign-off on three Android '
 'versions. Keep pull requests under 300 lines.', NULL),
('kb-376', 'quickcart', 'tech_governance', 'ADR-007: one session service for app and web',
 'Decision: move sessions from the apps to one session service with short-lived tokens and refresh. '
 'Accepted 10 October 2026. Consequence: token refresh must handle concurrent requests.', NULL),
-- team_ops
('kb-377', 'quickcart', 'team_ops', 'Sprint velocity and tech debt',
 'Velocity 24, 26, 22, 25 over the last four sprints. Debt: login retry logic duplicated in two apps; '
 'no load test for the stock service.', NULL),
('kb-378', 'quickcart', 'team_ops', 'Skill-gap assessment (QuickCart)',
 'Liam Walsh: needs on-call experience before leading an incident. Team gap: Kotlin coroutines and '
 'performance profiling.', NULL),
-- incidents
('kb-379', 'quickcart', 'incidents', 'Post-mortem INC-QC-2026-41: Android login loop',
 'Android 15 users were sent back to sign-in after entering a code. Root cause: two token refreshes raced '
 'and the second revoked the first. Fixed in app 8.3 with a single-flight refresh. Linked ticket QC-1001.', NULL),
('kb-380', 'quickcart', 'incidents', 'Escalation playbook and RCA template (QuickCart)',
 'SEV1 when checkout fails in more than one city: page on-call and the team lead. Write the RCA within '
 '5 working days: impact, timeline, root cause, actions with owners.', NULL),
-- engineering
('kb-381', 'quickcart', 'engineering', 'Local development setup (QuickCart)',
 'Run make dev to start the cart, stock and session services with a local Postgres. Android: open the '
 'app module and point it at the local session service.', NULL),
('kb-382', 'quickcart', 'engineering', 'Internal API: cart and stock services',
 'POST /internal/cart/{id}/checkout, GET /internal/stock/{store_id}/{sku}. Calls between services use '
 'mutual TLS and a service token.', NULL),
('kb-383', 'quickcart', 'engineering', 'CI/CD pipeline (QuickCart)',
 'Pull requests run unit tests and a dependency scan; Android builds are signed only in the release '
 'pipeline. Backend deploys roll out to one city first.', NULL),
-- infrastructure
('kb-384', 'quickcart', 'infrastructure', 'Repositories and database schema (QuickCart)',
 'Repositories: cart-service, stock-service, session-service, android-app. Schema: carts(id, user_id, '
 'store_id, status), stock(store_id, sku, qty, updated_at), sessions(id, user_id, expires_at).', NULL),
('kb-385', 'quickcart', 'infrastructure', 'Vault access (QuickCart)',
 'Secrets under secret/quickcart/<service>/. Developers read their own service''s staging secrets; '
 'production secrets only through the deploy pipeline.', NULL),
-- runbooks (kb-320 known issue is here too)
('kb-386', 'quickcart', 'runbooks', 'Runbook: slow checkout',
 'Check the stock service latency dashboard first; if one dark store is slow, drain it from routing. '
 'Feature flag checkout.async_stock turns off live stock checks as a last resort.', NULL)
ON CONFLICT (id) DO UPDATE SET tenant = EXCLUDED.tenant, space = EXCLUDED.space, title = EXCLUDED.title,
    body = EXCLUDED.body, customer = EXCLUDED.customer;

-- 5. Each article's readers come from its section --------------------------------------------
UPDATE kb_articles a SET visible_to = coalesce(
    (SELECT array_agg(g.role ORDER BY g.role) FROM kb_space_access g WHERE g.space = a.space), '{}')
WHERE a.space IN (SELECT space FROM kb_space_access);
-- The one exception: managers read the salary sheets too.
UPDATE kb_articles SET visible_to = array_append(visible_to, 'manager')
WHERE id IN ('kb-205', 'kb-310') AND NOT ('manager' = ANY (visible_to));

-- 6. A customer reads only their own client-portal articles -----------------------------------
-- Restrictive, so it adds to role_visibility (006) and tenant_isolation (005): all three must pass.
DROP POLICY IF EXISTS customer_portal ON kb_articles;
CREATE POLICY customer_portal ON kb_articles AS RESTRICTIVE
    USING (customer IS NULL
           OR current_setting('app.role', true) IS DISTINCT FROM 'customer'
           OR customer = current_setting('app.user_id', true));
