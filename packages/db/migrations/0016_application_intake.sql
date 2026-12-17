-- 0016: `evorra_intake`, the role the public `/apply` form writes through.
--
-- Until now an application reached `tenant_applications` only from a seed. The public form is the
-- first writer anybody outside this deployment can reach, so it gets the narrowest role in the
-- schema rather than borrowing one: `evorra_admission` decides applications and reads every one of
-- them, and a form any visitor can submit must be able to do neither.
--
-- One grant, column by column: INSERT on the ten columns an undecided application has. Everything
-- else is withheld on purpose:
--   * no INSERT on `decision_outcome`, `decided_at` or `provisioned_workspace_id`, so the role
--     cannot write a decided or provisioned row — `tenant_applications_decided_at_matches_state`
--     demands those columns for `decided` and `provisioned`, and this role cannot supply them;
--   * no SELECT, so the form cannot read anybody's application, its own included. The writer
--     generates the id before it inserts and needs no RETURNING;
--   * no UPDATE and no DELETE, so a submitted application cannot be rewritten or withdrawn
--     through the door that created it.
-- `tenant_applications` has no row-level security (0011 did not enable it), so no policy is needed.
--
-- Postgres checks column privileges on every column an INSERT names, DEFAULT included, so the
-- writer names exactly these ten. An INSERT that listed a decision column with DEFAULT is refused.

DO $roles$
BEGIN
  BEGIN
    CREATE ROLE evorra_intake NOLOGIN NOINHERIT;
  EXCEPTION WHEN duplicate_object OR unique_violation THEN
    NULL;
  END;
  IF EXISTS (
    SELECT 1 FROM pg_roles WHERE rolname = 'evorra_intake'
      AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolcanlogin OR rolinherit)
  ) OR EXISTS (
    SELECT 1 FROM pg_auth_members WHERE member = 'evorra_intake'::regrole
  ) THEN
    RAISE EXCEPTION 'evorra_intake must be an unprivileged application role';
  END IF;
  IF NOT pg_has_role(current_user, 'evorra_intake', 'SET') THEN
    EXECUTE format('GRANT evorra_intake TO %I WITH SET TRUE, INHERIT FALSE', current_user);
  END IF;
END
$roles$;
--> statement-breakpoint
GRANT USAGE ON SCHEMA public TO evorra_intake;
--> statement-breakpoint
GRANT INSERT (id, applicant_sub, org_legal_name, org_country, org_identifier_type, org_identifier_value, requested_workspace_slug, state, created_at, expires_at) ON tenant_applications TO evorra_intake;
