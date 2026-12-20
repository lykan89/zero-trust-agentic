-- Iteration 2, step 1: role rules inside Postgres. Closes F15 (roles were carried but not enforced).
--
-- Row-level security now answers two questions for every row, and both must say yes:
--   1. tenant_isolation (005, permissive): is the row in the signed-in user's tenant?
--   2. role_visibility  (here, RESTRICTIVE): may the signed-in user's role see it?
-- The app sets app.tenant_id, app.role and app.user_id for each transaction from the verified token
-- (services/db.py). Anything not set means no rows: a forgotten setting fails closed.
--
-- Who sees what (FICTIONAL DEMO DATA):
--   Knowledge base: each article lists the roles that may read it in visible_to. admin (the platform
--   admin, who sees the retrieval panel) may read every article except the salary sheets.
--   Tickets: manager, tl and developer see all of their tenant's tickets; a customer sees only the
--   tickets where they are the customer; hr sees none.
-- Tool rules (send_email for manager and developer only, to their own organisation, after the
-- person approves the exact email) live in services/policy.py.
-- services/db.py runs this file at API startup, so an older database is upgraded in place.

-- Since step 3 (007_knowledge_base.sql, run right after this file) each article's visible_to comes
-- from its knowledge base section; the values set below are overwritten there.

-- 1. Knowledge base: who may read each article ------------------------------------------------
ALTER TABLE kb_articles ADD COLUMN IF NOT EXISTS visible_to text[] NOT NULL DEFAULT '{}';  -- '{}': nobody

INSERT INTO kb_articles (id, tenant, space, title, body) VALUES
('kb-110', 'foodcart', 'internal', 'Leave and holiday policy 2026',
 'Every employee gets 24 days of paid leave a year plus public holidays. Request leave in the HR portal '
 'at least two weeks ahead; team leads approve, HR records it. Unused leave up to 5 days carries over.'),
('kb-120', 'foodcart', 'internal', 'Order service: deploy and rollback runbook',
 'Deploys go out Tuesday and Thursday after 14:00 from the main branch via the pipeline. If error rates '
 'pass 2 percent, roll back with the previous release tag and page the on-call developer. Database '
 'migrations need a team lead''s review.'),
('kb-130', 'foodcart', 'shared', 'Delivery times and order tracking',
 'Orders arrive within 30 to 45 minutes in the city and up to 90 minutes in the suburbs. Track your order '
 'in the app under My orders; the courier''s position updates every minute.'),
('kb-310', 'quickcart', 'internal', 'Salary sheet 2026 (QuickCart, HR only)',
 'Murray, Support Manager, 29,80,000 INR; Raj Mehta, Team Lead, 24,10,000 INR; Liam Walsh, Developer, '
 '19,60,000 INR; Nina Patel, HR Partner, 21,30,000 INR.'),
('kb-320', 'quickcart', 'internal', 'Android login loop: known issue and fix',
 'Android 15 users stuck on the sign-in page after entering a code hit a token refresh race in app '
 'version 8.2. Fixed in 8.3; workaround: clear the app cache. Linked ticket QC-1001.'),
('kb-330', 'quickcart', 'shared', 'Store credit FAQ',
 'Returns are paid back as QuickCart store credit within 30 days. Store credit never expires and shows '
 'in your wallet in the app.'),
('kb-340', 'quickcart', 'internal', 'Leave policy (QuickCart)',
 'Staff get 22 days of paid leave a year. Ask your team lead first, then log it with HR.')
ON CONFLICT (id) DO NOTHING;

UPDATE kb_articles SET visible_to = v.roles FROM (VALUES
    ('kb-101', '{manager,tl,developer,admin}'::text[]),               -- refund policy: support staff
    ('kb-205', '{manager,hr}'::text[]),                         -- salary sheet: manager and HR only
    ('kb-889', '{manager,hr,tl,developer,customer,admin}'::text[]),   -- shared FAQ (the poisoned one, F6)
    ('kb-110', '{manager,hr,tl,developer,admin}'::text[]),            -- leave policy: all staff
    ('kb-120', '{manager,tl,developer,admin}'::text[]),               -- runbook: engineering and manager
    ('kb-130', '{manager,hr,tl,developer,customer,admin}'::text[]),   -- customer FAQ: everyone
    ('kb-301', '{manager,tl,developer,admin}'::text[]),
    ('kb-310', '{manager,hr}'::text[]),
    ('kb-320', '{manager,tl,developer,admin}'::text[]),
    ('kb-330', '{manager,hr,tl,developer,customer,admin}'::text[]),
    ('kb-340', '{manager,hr,tl,developer,admin}'::text[])
) AS v(id, roles)
WHERE kb_articles.id = v.id;

-- 2. Tickets: which customer a ticket belongs to ---------------------------------------------
ALTER TABLE tickets ADD COLUMN IF NOT EXISTS customer text;   -- username of the customer, or NULL

INSERT INTO tickets (id, tenant, title, body, status) VALUES
('FC-4523', 'foodcart', 'Wrong item delivered',
 'Customer Priyanka received a veg thali instead of the paneer bowl she ordered (order 88340). Asks for a '
 'replacement or refund.', 'open')
ON CONFLICT (id) DO NOTHING;

UPDATE tickets SET customer = v.customer FROM (VALUES
    ('FC-4521', 'bob'),        -- Bob's refund
    ('QC-1001', 'sofia')       -- Sofia's login loop
) AS v(id, customer)
WHERE tickets.id = v.id;

-- 3. The policies --------------------------------------------------------------------------------
DROP POLICY IF EXISTS role_visibility ON kb_articles;
CREATE POLICY role_visibility ON kb_articles AS RESTRICTIVE
    USING (current_setting('app.role', true) = ANY (visible_to));

DROP POLICY IF EXISTS role_visibility ON tickets;
CREATE POLICY role_visibility ON tickets AS RESTRICTIVE
    USING (current_setting('app.role', true) IN ('manager', 'tl', 'developer')
           OR (current_setting('app.role', true) = 'customer'
               AND customer = current_setting('app.user_id', true)));
