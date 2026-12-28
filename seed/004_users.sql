-- People who may use the app. FICTIONAL DEMO USERS. They sign in at Keycloak (ADR 0017), whose
-- realm file keycloak/realm-zta.json holds the same people with passwords "<username>-demo"; this table holds no
-- passwords any more. The API edge compares every access token with it (account enabled, same tenant and role).
-- Each tenant has 5 people, one per role: manager, hr, tl (team lead), developer, customer, plus a
-- platform admin, the only role that sees the retrieval panel (kb_search internals).
-- What each role may see and do: docs/how-it-works.md, docs/knowledge-base-access.md and policy/data.json.
-- services/db.py runs this same file at API startup, so an older database is upgraded in place (no `docker compose down
-- -v` needed). The Argon2id password hashes of iteration 1 are dropped.
CREATE TABLE IF NOT EXISTS app_users (
    username      text PRIMARY KEY,
    tenant        text NOT NULL,
    role          text NOT NULL,
    display_name  text NOT NULL,
    disabled      boolean NOT NULL DEFAULT false
);

ALTER TABLE app_users DROP CONSTRAINT IF EXISTS app_users_role_check;

-- Keycloak checks passwords now: the hashes go (005 grants no column of that name any more).
ALTER TABLE app_users DROP COLUMN IF EXISTS password_hash;

-- The demo people, for an empty directory only. This file runs again at every start, and whoever was given another role,
-- or was removed, since then must stay so (break-it log B-181).
INSERT INTO app_users (username, tenant, role, display_name) SELECT * FROM (VALUES
('tom',    'foodcart',  'manager',   'Tom'),
('hana',   'foodcart',  'hr',        'Hana Kim'),
('ben',    'foodcart',  'tl',        'Ben Carter'),
('alice',  'foodcart',  'developer', 'Alice Brown'),
('bob',    'foodcart',  'customer',  'Bob'),
('ada',    'foodcart',  'admin',     'Ada Okafor'),
('murray', 'quickcart', 'manager',   'Murray'),
('nina',   'quickcart', 'hr',        'Nina Patel'),
('raj',    'quickcart', 'tl',        'Raj Mehta'),
('liam',   'quickcart', 'developer', 'Liam Walsh'),
('sofia',  'quickcart', 'customer',  'Sofia Rossi'),
('omar',   'quickcart', 'admin',     'Omar Haddad')
) AS demo (username, tenant, role, display_name)
WHERE NOT EXISTS (SELECT FROM app_users);

-- The retired "agent" role.
UPDATE app_users SET role = 'developer' WHERE role = 'agent';

-- admin (ada, omar): platform admins. They see the retrieval panel, may search every article except
-- the salary sheets, and read no tickets and send no email (seed/006, services/policy.py).
ALTER TABLE app_users ADD CONSTRAINT app_users_role_check
    CHECK (role IN ('manager', 'hr', 'tl', 'developer', 'customer', 'admin'));
