-- Finding 23 of the outside audit (2026-12-26, docs/adr/0042): how much of the language model a person and their company
-- have used today. The limits themselves are policy (policy/data.json, "daily_budgets").
--
--   model_use_days       per company, person and day (UTC): calls, tokens, cost. No question and no answer. A row is
--                        deleted after 30 days.
--   add_model_use()      the only way to count: it adds, so nobody lowers a count
--   model_use_today()    what the person has used today, and the whole company
--
-- Both work for the person in app.tenant_id and app.user_id, which the API's login sets itself (as for its other tables).
-- services/db.py runs this file again in every migration.

CREATE TABLE IF NOT EXISTS model_use_days (
    tenant       text NOT NULL,
    username     text NOT NULL,
    day          date NOT NULL,
    model_calls  integer NOT NULL CHECK (model_calls >= 0),
    tokens       bigint NOT NULL CHECK (tokens >= 0),
    cost_usd     numeric(14, 6) NOT NULL CHECK (cost_usd >= 0),
    PRIMARY KEY (tenant, day, username)
);
REVOKE ALL ON model_use_days FROM zta_app;

CREATE OR REPLACE FUNCTION add_model_use(p_tokens bigint, p_cost_usd numeric)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    company text := nullif(current_setting('app.tenant_id', true), '');
    person text := nullif(current_setting('app.user_id', true), '');
    today date := (clock_timestamp() AT TIME ZONE 'UTC')::date;
BEGIN
    IF company IS NULL OR person IS NULL OR p_tokens IS NULL OR p_cost_usd IS NULL OR p_tokens < 0 OR p_cost_usd < 0 THEN
        RAISE EXCEPTION 'add_model_use: a person, and numbers from 0 up';
    END IF;
    DELETE FROM model_use_days WHERE day < today - 30;
    INSERT INTO model_use_days AS d (tenant, username, day, model_calls, tokens, cost_usd)
        VALUES (company, person, today, 1, p_tokens, p_cost_usd)
        ON CONFLICT (tenant, day, username) DO UPDATE SET model_calls = d.model_calls + 1,
            tokens = d.tokens + EXCLUDED.tokens, cost_usd = d.cost_usd + EXCLUDED.cost_usd;
END $$;

CREATE OR REPLACE FUNCTION model_use_today(OUT my_tokens bigint, OUT my_cost_usd numeric, OUT company_tokens bigint,
                                           OUT company_cost_usd numeric)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT coalesce(sum(tokens) FILTER (WHERE username = current_setting('app.user_id', true)), 0)::bigint,
           coalesce(sum(cost_usd) FILTER (WHERE username = current_setting('app.user_id', true)), 0),
           coalesce(sum(tokens), 0)::bigint, coalesce(sum(cost_usd), 0)
    FROM model_use_days
    WHERE tenant = current_setting('app.tenant_id', true) AND day = (clock_timestamp() AT TIME ZONE 'UTC')::date
$$;
REVOKE ALL ON FUNCTION add_model_use(bigint, numeric), model_use_today() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION add_model_use(bigint, numeric), model_use_today() TO zta_app;
