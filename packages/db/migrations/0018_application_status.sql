-- 0018: `evorra_status`, the role the public `/apply/status/<token>` page reads through.
--
-- An applicant learns the outcome of an application from a signed link: there is no mail in an
-- air-gapped perimeter. The page that link opens is public, so it gets the narrowest read in the
-- schema rather than borrowing one: `evorra_admission` reads every application and every signal,
-- and `evorra_intake` reads nothing at all.
--
-- One grant, column by column: SELECT on the eight columns the page shows or filters by. Everything
-- else is withheld on purpose:
--   * no SELECT on `applicant_sub`: the contact address is personal data, and the page has no
--     reason to say whose application it is;
--   * no SELECT on `org_identifier_type`, `org_identifier_value` or `org_country`: the registration
--     number and jurisdiction are what screening reads, not what a status page shows;
--   * no SELECT on `expires_at`: the page reports a decision, not the register's housekeeping;
--   * no INSERT, UPDATE or DELETE: reading a status cannot change one.
-- `id` is in the list because the page filters on it, and Postgres checks column privileges on a
-- WHERE clause as on a select list. `tenant_applications` has no row-level security (0011 did not
-- enable it), so no policy is needed: the signed token is what limits the page to one row.

DO $roles$
BEGIN
  BEGIN
    CREATE ROLE evorra_status NOLOGIN NOINHERIT;
  EXCEPTION WHEN duplicate_object OR unique_violation THEN
    NULL;
  END;
  IF EXISTS (
    SELECT 1 FROM pg_roles WHERE rolname = 'evorra_status'
      AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolcanlogin OR rolinherit)
  ) OR EXISTS (
    SELECT 1 FROM pg_auth_members WHERE member = 'evorra_status'::regrole
  ) THEN
    RAISE EXCEPTION 'evorra_status must be an unprivileged application role';
  END IF;
  IF NOT pg_has_role(current_user, 'evorra_status', 'SET') THEN
    EXECUTE format('GRANT evorra_status TO %I WITH SET TRUE, INHERIT FALSE', current_user);
  END IF;
END
$roles$;
--> statement-breakpoint
GRANT USAGE ON SCHEMA public TO evorra_status;
--> statement-breakpoint
GRANT SELECT (id, state, decision_outcome, provisioned_workspace_id, requested_workspace_slug, org_legal_name, created_at, decided_at) ON tenant_applications TO evorra_status;
