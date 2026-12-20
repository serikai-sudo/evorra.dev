-- 0020: `evorra_founder`, the role that seats the first administrator of a workspace the
-- admission pipeline provisioned.
--
-- After 0019 a company the policy approves gets a workspace at once, and nobody can enter it:
-- provisioning writes no membership, and an invitation needs an inviter who is already a member
-- (`operator_invites_invitedBy_member_fk`) and may not grant `admin` (0008). There is no mail in
-- an air-gapped perimeter, so the only thing the applicant holds is the signed status link. The
-- first operator is seated from that link, once.
--
-- The role reaches no table. It may EXECUTE two functions and nothing else, and both are SECURITY
-- DEFINER with a fixed search_path, so what a caller can do is exactly what their bodies do:
--
--   * `evorra_founder_candidate(application)` answers whether the seat is open: the application is
--     provisioned on an approving decision, its workspace is active, and the workspace has no
--     member of either kind. It returns the applicant address (the status role is not widened to
--     read it) and the instant of the decision, which the caller measures its window from. Any
--     other state answers nothing, so "taken" and "never possible" look the same from outside.
--   * `evorra_seat_founder(application, password_hash, totp_secret, decided_after)` repeats every
--     check under a row lock on the application and the workspace, refuses an address that
--     already has an account (SQLSTATE EV001), and writes the account, the `admin` operator
--     membership and the `owner` membership. The zero-member check under the lock is what makes
--     the seat single-use: a second call finds a member and returns no row. `decided_after` keeps
--     the window inside the lock, so a NULL there refuses rather than opens.
--
-- The account's global `roles` is `["reviewer"]`, as for every claimed invitation: what this
-- person may do in the workspace is the membership. A global `admin` would be a platform-level
-- grant (the admissions screen and the provisioning door read it) that nobody approved.
--
-- The caller still owns the audit record and the workspace's first policy version: both are
-- written under `evorra_workspace` in the same transaction, so this migration grants nothing on
-- `audit_events` or `policy_versions`.

DO $roles$
BEGIN
  BEGIN
    CREATE ROLE evorra_founder NOLOGIN NOINHERIT;
  EXCEPTION WHEN duplicate_object OR unique_violation THEN
    NULL;
  END;
  IF EXISTS (
    SELECT 1 FROM pg_roles WHERE rolname = 'evorra_founder'
      AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolcanlogin OR rolinherit)
  ) OR EXISTS (
    SELECT 1 FROM pg_auth_members WHERE member = 'evorra_founder'::regrole
  ) THEN
    RAISE EXCEPTION 'evorra_founder must be an unprivileged application role';
  END IF;
  IF NOT pg_has_role(current_user, 'evorra_founder', 'SET') THEN
    EXECUTE format('GRANT evorra_founder TO %I WITH SET TRUE, INHERIT FALSE', current_user);
  END IF;
END
$roles$;
--> statement-breakpoint
CREATE FUNCTION evorra_founder_candidate(p_application text)
RETURNS TABLE(sub text, workspace_id text, decided_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
AS $candidate$
  SELECT a.applicant_sub, a.provisioned_workspace_id, a.decided_at
  FROM public.tenant_applications a
  JOIN public.workspaces w ON w.id = a.provisioned_workspace_id AND w.status = 'active'
  WHERE a.id = p_application
    AND a.state = 'provisioned'
    AND a.decision_outcome IN ('auto_approve', 'manual_approve')
    AND NOT EXISTS (SELECT 1 FROM public.operator_memberships m WHERE m.workspace_id = w.id)
    AND NOT EXISTS (SELECT 1 FROM public.memberships m WHERE m.workspace_id = w.id)
$candidate$;
--> statement-breakpoint
CREATE FUNCTION evorra_seat_founder(
  p_application text,
  p_password_hash text,
  p_totp_secret bytea,
  p_decided_after timestamptz
)
RETURNS TABLE(seated_sub text, seated_workspace text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public
AS $seat$
DECLARE
  v_sub text;
  v_workspace text;
BEGIN
  SELECT a.applicant_sub, a.provisioned_workspace_id INTO v_sub, v_workspace
  FROM public.tenant_applications a
  WHERE a.id = p_application
    AND a.state = 'provisioned'
    AND a.decision_outcome IN ('auto_approve', 'manual_approve')
    AND a.decided_at > p_decided_after
  FOR UPDATE;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  PERFORM 1 FROM public.workspaces w WHERE w.id = v_workspace AND w.status = 'active' FOR UPDATE;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  IF EXISTS (SELECT 1 FROM public.operator_memberships m WHERE m.workspace_id = v_workspace)
     OR EXISTS (SELECT 1 FROM public.memberships m WHERE m.workspace_id = v_workspace) THEN
    RETURN;
  END IF;
  IF EXISTS (SELECT 1 FROM public.operator_accounts o WHERE o.sub = v_sub) THEN
    RAISE EXCEPTION 'founder_account_exists' USING ERRCODE = 'EV001';
  END IF;
  INSERT INTO public.operator_accounts
    (sub, email, password_hash, totp_secret, provider, mfa_required, roles, active)
    VALUES (v_sub, v_sub, p_password_hash, p_totp_secret, 'password', true, '["reviewer"]'::jsonb, true);
  INSERT INTO public.operator_memberships (workspace_id, sub, roles)
    VALUES (v_workspace, v_sub, '["admin"]'::jsonb);
  INSERT INTO public.memberships (workspace_id, user_sub, role)
    VALUES (v_workspace, v_sub, 'owner');
  seated_sub := v_sub;
  seated_workspace := v_workspace;
  RETURN NEXT;
END
$seat$;
--> statement-breakpoint
REVOKE ALL ON FUNCTION evorra_founder_candidate(text), evorra_seat_founder(text, text, bytea, timestamptz) FROM PUBLIC;
--> statement-breakpoint
GRANT USAGE ON SCHEMA public TO evorra_founder;
--> statement-breakpoint
GRANT EXECUTE ON FUNCTION evorra_founder_candidate(text), evorra_seat_founder(text, text, bytea, timestamptz) TO evorra_founder;
