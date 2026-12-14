-- 0014: `evorra_admission`, the scoped role the admissions screen and the admission orchestrator
-- run under.
--
-- 0012 and 0013 created `tenant_applications` and `tenant_application_signals` without a single
-- grant, so neither scoped role 0011 introduced can touch them: `evorra_workspace` is one tenant's
-- view of its own rows, and `evorra_identity` is the sign-in path. Admitting a tenant is neither.
-- It is a platform decision about a company that is not a tenant yet, so it gets its own role
-- rather than widening either of those — the login path should not be able to decide an
-- application, and no tenant's workspace should be able to read another company's one.
--
-- The grants are the least the two writers need, column by column:
--   * the orchestrator reads an application `FOR UPDATE` (which needs UPDATE on some column),
--     reads and inserts signals, and writes the decision;
--   * the manual decision writer does the same to the decision columns and re-reads the deciding
--     operator's account — `sub`, `active`, `mfa_required` and `roles` only, never the password
--     hash or the TOTP secret.
-- `provisioned_workspace_id` is deliberately not grantable here: provisioning is a later step and
-- gets its grant when it exists. Nothing is granted on signals beyond SELECT and INSERT, so a
-- reading can be added and never rewritten through this role.

DO $roles$
BEGIN
  BEGIN
    CREATE ROLE evorra_admission NOLOGIN NOINHERIT;
  EXCEPTION WHEN duplicate_object OR unique_violation THEN
    NULL;
  END;
  IF EXISTS (
    SELECT 1 FROM pg_roles WHERE rolname = 'evorra_admission'
      AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolcanlogin OR rolinherit)
  ) OR EXISTS (
    SELECT 1 FROM pg_auth_members WHERE member = 'evorra_admission'::regrole
  ) THEN
    RAISE EXCEPTION 'evorra_admission must be an unprivileged application role';
  END IF;
  IF NOT pg_has_role(current_user, 'evorra_admission', 'SET') THEN
    EXECUTE format('GRANT evorra_admission TO %I WITH SET TRUE, INHERIT FALSE', current_user);
  END IF;
END
$roles$;
--> statement-breakpoint
GRANT USAGE ON SCHEMA public TO evorra_admission;
--> statement-breakpoint
GRANT SELECT, UPDATE (state, decision_outcome, decided_at) ON tenant_applications TO evorra_admission;
--> statement-breakpoint
GRANT SELECT, INSERT ON tenant_application_signals TO evorra_admission;
--> statement-breakpoint
GRANT SELECT (sub, active, mfa_required, roles) ON operator_accounts TO evorra_admission;
--> statement-breakpoint
-- `operator_accounts` forces row-level security (0011), so a column grant alone would read as an
-- empty table and every decision would be refused as `forbidden`. Every row is visible, through
-- the four granted columns only.
CREATE POLICY admission_reviewer ON operator_accounts FOR SELECT TO evorra_admission USING (true);
