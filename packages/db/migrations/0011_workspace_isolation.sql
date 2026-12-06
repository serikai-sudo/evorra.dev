SET LOCAL evorra.workspace_id = '';
CREATE TABLE "operator_memberships" (
	"workspace_id" text DEFAULT nullif(current_setting('evorra.workspace_id', true), '') NOT NULL,
	"sub" text NOT NULL,
	"roles" jsonb NOT NULL,
	"active" boolean DEFAULT true NOT NULL,
	"created_at" timestamp with time zone DEFAULT date_trunc('milliseconds', now()) NOT NULL,
	CONSTRAINT "operator_memberships_workspace_id_sub_pk" PRIMARY KEY("workspace_id","sub"),
	CONSTRAINT "operator_memberships_roles" CHECK (jsonb_typeof("operator_memberships"."roles") = 'array'
      AND jsonb_array_length("operator_memberships"."roles") BETWEEN 1 AND 3
      AND "operator_memberships"."roles" <@ '["reviewer", "operator", "admin"]'::jsonb)
);

ALTER TABLE "agent_versions" DROP CONSTRAINT "agent_versions_policy_version_number_policy_versions_version_number_fk";

ALTER TABLE "tool_runs" DROP CONSTRAINT "tool_runs_policy_version_number_policy_versions_version_number_fk";

DROP INDEX "audit_events_request_id_idx";
DROP INDEX "audit_events_occurred_at_idx";
DROP INDEX "audit_events_event_type_idx";
DROP INDEX "operator_invites_pending_sub_key";
DROP INDEX "role_change_proposals_pending_subject_key";
ALTER TABLE "audit_checkpoints" DROP CONSTRAINT "audit_checkpoints_pkey";
ALTER TABLE "audit_events" DROP CONSTRAINT "audit_events_pkey";
ALTER TABLE "policy_versions" DROP CONSTRAINT "policy_versions_pkey";
ALTER TABLE "agent_versions" RENAME COLUMN "policy_version_number" TO "legacy_policy_version_number";
ALTER TABLE "agent_versions" ADD COLUMN "policy_version_number" bigint;
ALTER TABLE "audit_checkpoints" ADD COLUMN "workspace_id" text DEFAULT nullif(current_setting('evorra.workspace_id', true), '');
ALTER TABLE "audit_events" ADD COLUMN "workspace_id" text DEFAULT nullif(current_setting('evorra.workspace_id', true), '');
ALTER TABLE "operator_invites" ADD COLUMN "workspace_id" text DEFAULT nullif(current_setting('evorra.workspace_id', true), '');
ALTER TABLE "policy_versions" ADD COLUMN "workspace_id" text DEFAULT nullif(current_setting('evorra.workspace_id', true), '');
ALTER TABLE "role_change_proposals" ADD COLUMN "workspace_id" text DEFAULT nullif(current_setting('evorra.workspace_id', true), '');
ALTER TABLE "tool_runs" RENAME COLUMN "policy_version_number" TO "legacy_policy_version_number";
ALTER TABLE "tool_runs" ADD COLUMN "policy_version_number" bigint;
ALTER TABLE "operator_memberships" ADD CONSTRAINT "operator_memberships_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE no action ON UPDATE no action;
ALTER TABLE "operator_memberships" ADD CONSTRAINT "operator_memberships_sub_operator_accounts_sub_fk" FOREIGN KEY ("sub") REFERENCES "public"."operator_accounts"("sub") ON DELETE no action ON UPDATE no action;
CREATE INDEX "operator_memberships_subject" ON "operator_memberships" USING btree ("sub","workspace_id");
ALTER TABLE "policy_versions" ADD CONSTRAINT "policy_versions_workspace_sequence" UNIQUE NULLS NOT DISTINCT("workspace_id","version_number");
ALTER TABLE "agent_versions" ADD CONSTRAINT "agent_versions_workspace_policy_fk" FOREIGN KEY ("workspace_id","policy_version_number") REFERENCES "public"."policy_versions"("workspace_id","version_number") ON DELETE no action ON UPDATE no action;
ALTER TABLE "audit_checkpoints" ADD CONSTRAINT "audit_checkpoints_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE no action ON UPDATE no action;
ALTER TABLE "audit_events" ADD CONSTRAINT "audit_events_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE no action ON UPDATE no action;
ALTER TABLE "operator_invites" ADD CONSTRAINT "operator_invites_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE no action ON UPDATE no action;
ALTER TABLE "operator_invites" ADD CONSTRAINT "operator_invites_invitedBy_member_fk" FOREIGN KEY ("workspace_id","invited_by") REFERENCES "public"."operator_memberships"("workspace_id","sub") ON DELETE no action ON UPDATE no action;
ALTER TABLE "policy_versions" ADD CONSTRAINT "policy_versions_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE no action ON UPDATE no action;
ALTER TABLE "policy_versions" ADD CONSTRAINT "policy_versions_authorSub_member_fk" FOREIGN KEY ("workspace_id","author_sub") REFERENCES "public"."operator_memberships"("workspace_id","sub") ON DELETE no action ON UPDATE no action;
ALTER TABLE "policy_versions" ADD CONSTRAINT "policy_versions_approverSub_member_fk" FOREIGN KEY ("workspace_id","approver_sub") REFERENCES "public"."operator_memberships"("workspace_id","sub") ON DELETE no action ON UPDATE no action;
ALTER TABLE "role_change_proposals" ADD CONSTRAINT "role_change_proposals_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE no action ON UPDATE no action;
ALTER TABLE "role_change_proposals" ADD CONSTRAINT "role_change_proposals_proposerSub_member_fk" FOREIGN KEY ("workspace_id","proposer_sub") REFERENCES "public"."operator_memberships"("workspace_id","sub") ON DELETE no action ON UPDATE no action;
ALTER TABLE "role_change_proposals" ADD CONSTRAINT "role_change_proposals_subjectSub_member_fk" FOREIGN KEY ("workspace_id","subject_sub") REFERENCES "public"."operator_memberships"("workspace_id","sub") ON DELETE no action ON UPDATE no action;
ALTER TABLE "role_change_proposals" ADD CONSTRAINT "role_change_proposals_approverSub_member_fk" FOREIGN KEY ("workspace_id","approver_sub") REFERENCES "public"."operator_memberships"("workspace_id","sub") ON DELETE no action ON UPDATE no action;
ALTER TABLE "role_change_proposals" ADD CONSTRAINT "role_change_proposals_cancelledBy_member_fk" FOREIGN KEY ("workspace_id","cancelled_by") REFERENCES "public"."operator_memberships"("workspace_id","sub") ON DELETE no action ON UPDATE no action;
ALTER TABLE "tool_runs" ADD CONSTRAINT "tool_runs_workspace_policy_fk" FOREIGN KEY ("workspace_id","policy_version_number") REFERENCES "public"."policy_versions"("workspace_id","version_number") ON DELETE no action ON UPDATE no action;
CREATE INDEX "audit_events_request_id_idx" ON "audit_events" USING btree ("workspace_id","request_id");
CREATE INDEX "audit_events_occurred_at_idx" ON "audit_events" USING btree ("workspace_id","occurred_at" DESC NULLS LAST);
CREATE INDEX "audit_events_event_type_idx" ON "audit_events" USING btree ("workspace_id","event_type");
CREATE UNIQUE INDEX "operator_invites_pending_sub_key" ON "operator_invites" USING btree ("workspace_id","sub") WHERE "operator_invites"."state" = 'pending';
CREATE UNIQUE INDEX "role_change_proposals_pending_subject_key" ON "role_change_proposals" USING btree ("workspace_id","subject_sub") WHERE "role_change_proposals"."state" = 'pending';
ALTER TABLE "audit_checkpoints" ADD CONSTRAINT "audit_checkpoints_workspace_sequence" UNIQUE NULLS NOT DISTINCT("workspace_id","sequence_number");
ALTER TABLE "audit_events" ADD CONSTRAINT "audit_events_workspace_sequence" UNIQUE NULLS NOT DISTINCT("workspace_id","sequence_number");

ALTER TABLE agent_versions DROP CONSTRAINT agent_versions_agent_fk;
ALTER TABLE agents DROP CONSTRAINT agents_active_version_fk;
ALTER TABLE conversations DROP CONSTRAINT conversations_agent_fk;
ALTER TABLE inbox_events DROP CONSTRAINT inbox_events_conversation_fk;
ALTER TABLE outbox DROP CONSTRAINT outbox_conversation_fk;
ALTER TABLE tool_runs DROP CONSTRAINT tool_runs_conversation_fk;
ALTER TABLE agent_versions DROP CONSTRAINT agent_versions_pkey;
ALTER TABLE agent_versions DROP CONSTRAINT agent_versions_workspace_id_key;
ALTER TABLE agent_versions ADD CONSTRAINT agent_versions_workspace_id_pk PRIMARY KEY (workspace_id, id);
ALTER TABLE agents DROP CONSTRAINT agents_pkey;
ALTER TABLE agents DROP CONSTRAINT agents_workspace_id_key;
ALTER TABLE agents ADD CONSTRAINT agents_workspace_id_pk PRIMARY KEY (workspace_id, id);
ALTER TABLE conversations DROP CONSTRAINT conversations_pkey;
ALTER TABLE conversations DROP CONSTRAINT conversations_workspace_id_key;
ALTER TABLE conversations ADD CONSTRAINT conversations_workspace_id_pk PRIMARY KEY (workspace_id, id);
ALTER TABLE inbox_events DROP CONSTRAINT inbox_events_pkey;
ALTER TABLE inbox_events ADD CONSTRAINT inbox_events_workspace_id_pk PRIMARY KEY (workspace_id, id);
ALTER TABLE outbox DROP CONSTRAINT outbox_pkey;
ALTER TABLE outbox ADD CONSTRAINT outbox_workspace_id_pk PRIMARY KEY (workspace_id, id);
ALTER TABLE tool_runs DROP CONSTRAINT tool_runs_pkey;
ALTER TABLE tool_runs ADD CONSTRAINT tool_runs_workspace_id_pk PRIMARY KEY (workspace_id, id);
ALTER TABLE agent_versions ADD CONSTRAINT agent_versions_agent_fk FOREIGN KEY (workspace_id, agent_id) REFERENCES agents(workspace_id, id);
ALTER TABLE agents ADD CONSTRAINT agents_active_version_fk FOREIGN KEY (workspace_id, active_version_id) REFERENCES agent_versions(workspace_id, id);
ALTER TABLE conversations ADD CONSTRAINT conversations_agent_fk FOREIGN KEY (workspace_id, agent_id) REFERENCES agents(workspace_id, id);
ALTER TABLE inbox_events ADD CONSTRAINT inbox_events_conversation_fk FOREIGN KEY (workspace_id, conversation_id) REFERENCES conversations(workspace_id, id);
ALTER TABLE outbox ADD CONSTRAINT outbox_conversation_fk FOREIGN KEY (workspace_id, conversation_id) REFERENCES conversations(workspace_id, id);
ALTER TABLE tool_runs ADD CONSTRAINT tool_runs_conversation_fk FOREIGN KEY (workspace_id, conversation_id) REFERENCES conversations(workspace_id, id);

DO $roles$
DECLARE
  access_role name;
BEGIN
  FOREACH access_role IN ARRAY ARRAY['evorra_workspace', 'evorra_identity'] LOOP
    BEGIN
      EXECUTE format('CREATE ROLE %I NOLOGIN NOINHERIT', access_role);
    EXCEPTION WHEN duplicate_object OR unique_violation THEN
      NULL;
    END;
    IF EXISTS (
      SELECT 1 FROM pg_roles WHERE rolname = access_role
        AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolcanlogin OR rolinherit)
    ) OR EXISTS (
      SELECT 1 FROM pg_auth_members WHERE member = access_role::regrole
    ) THEN
      RAISE EXCEPTION '% must be an unprivileged application role', access_role;
    END IF;
    IF NOT pg_has_role(current_user, access_role, 'SET') THEN
      EXECUTE format('GRANT %I TO %I WITH SET TRUE, INHERIT FALSE', access_role, current_user);
    END IF;
  END LOOP;
END
$roles$;

GRANT USAGE ON SCHEMA public TO evorra_workspace;
GRANT SELECT ON workspaces TO evorra_workspace;
GRANT SELECT, INSERT ON audit_events, audit_checkpoints TO evorra_workspace;
GRANT SELECT, UPDATE ON audit_chain_lock TO evorra_workspace;
GRANT SELECT, INSERT, UPDATE ON policy_versions, operator_invites, role_change_proposals,
  operator_memberships, memberships, agents, agent_versions, conversations, inbox_events,
  outbox, tool_runs TO evorra_workspace;
GRANT SELECT (sub, email, provider, active, mfa_required, created_at), INSERT ON operator_accounts TO evorra_workspace;

ALTER TABLE workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspaces FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_visible ON workspaces TO evorra_workspace
  USING (id = nullif(current_setting('evorra.workspace_id', true), '') AND status = 'active');

DO $isolation$
DECLARE
  relation name;
BEGIN
  FOREACH relation IN ARRAY ARRAY[
    'operator_memberships','operator_invites','role_change_proposals','policy_versions',
    'audit_events','audit_checkpoints','memberships','agents','agent_versions',
    'conversations','inbox_events','outbox','tool_runs'
  ] LOOP
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', relation);
    EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', relation);
    EXECUTE format('CREATE POLICY workspace_isolation ON public.%I TO evorra_workspace
      USING (workspace_id = nullif(current_setting(''evorra.workspace_id'', true), '''')
        AND workspace_id IN (SELECT id FROM public.workspaces))
      WITH CHECK (workspace_id = nullif(current_setting(''evorra.workspace_id'', true), '''')
        AND workspace_id IN (SELECT id FROM public.workspaces))', relation);
  END LOOP;
END
$isolation$;

ALTER TABLE operator_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE operator_accounts FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_account_metadata ON operator_accounts FOR SELECT TO evorra_workspace
  USING (EXISTS (SELECT 1 FROM operator_memberships m WHERE m.sub = operator_accounts.sub));
CREATE POLICY workspace_invited_account ON operator_accounts FOR INSERT TO evorra_workspace
  WITH CHECK (roles = '["reviewer"]'::jsonb AND active AND provider = 'password' AND mfa_required AND EXISTS (
    SELECT 1 FROM operator_invites i WHERE i.sub = operator_accounts.sub
      AND i.state = 'pending' AND i.expires_at > clock_timestamp()
  ));

DO $platform$
DECLARE
  relation name;
BEGIN
  FOREACH relation IN ARRAY ARRAY[
    'workspaces','operator_accounts','operator_memberships','operator_invites','role_change_proposals',
    'policy_versions','audit_events','audit_checkpoints','memberships','agents','agent_versions',
    'conversations','inbox_events','outbox','tool_runs'
  ] LOOP
    EXECUTE format('CREATE POLICY platform_access ON public.%I TO %I USING (true) WITH CHECK (true)', relation, current_user);
  END LOOP;
END
$platform$;

CREATE FUNCTION evorra_operator_access(subject text, selected_workspace text DEFAULT NULL)
RETURNS TABLE(workspace_id text, roles jsonb, name text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
AS $access$
  SELECT m.workspace_id, m.roles, w.name
  FROM public.operator_memberships m
  JOIN public.operator_accounts a ON a.sub = m.sub AND a.active
  JOIN public.workspaces w ON w.id = m.workspace_id AND w.status = 'active'
  WHERE m.sub = subject AND m.active AND (selected_workspace IS NULL OR m.workspace_id = selected_workspace)
  ORDER BY m.workspace_id
$access$;

CREATE FUNCTION evorra_invite_workspace(digest bytea)
RETURNS text LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
AS $access$
  SELECT i.workspace_id FROM public.operator_invites i
  JOIN public.workspaces w ON w.id = i.workspace_id AND w.status = 'active'
  WHERE i.token_hash = digest AND i.state = 'pending' AND i.expires_at > now()
$access$;

REVOKE ALL ON FUNCTION evorra_operator_access(text, text), evorra_invite_workspace(bytea) FROM PUBLIC;


GRANT USAGE ON SCHEMA public TO evorra_identity;
GRANT SELECT, INSERT, UPDATE(active) ON operator_accounts TO evorra_identity;
GRANT SELECT, INSERT, UPDATE ON organization_applications TO evorra_identity;
GRANT INSERT ON workspaces TO evorra_identity;
GRANT EXECUTE ON FUNCTION evorra_operator_access(text, text), evorra_invite_workspace(bytea) TO evorra_identity;

CREATE POLICY authenticate ON operator_accounts FOR SELECT TO evorra_identity USING (true);
CREATE POLICY register_identity ON operator_accounts FOR INSERT TO evorra_identity
  WITH CHECK (roles = '["reviewer"]'::jsonb AND active AND NOT mfa_required);
CREATE POLICY lock_identity ON operator_accounts FOR UPDATE TO evorra_identity
  USING (true) WITH CHECK (false);
CREATE POLICY provision_workspace ON workspaces FOR INSERT TO evorra_identity
  WITH CHECK (id = nullif(current_setting('evorra.workspace_id', true), ''));

ALTER TABLE organization_applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE organization_applications FORCE ROW LEVEL SECURITY;
DO $platform$
BEGIN
  EXECUTE format('CREATE POLICY platform_access ON organization_applications TO %I USING (true) WITH CHECK (true)', current_user);
END
$platform$;
CREATE POLICY visible_application ON organization_applications FOR SELECT TO evorra_identity
  USING (applicant = nullif(current_setting('evorra.application_actor', true), '')
    OR current_setting('evorra.application_reviewer', true) = 'yes');
CREATE POLICY submit_application ON organization_applications FOR INSERT TO evorra_identity
  WITH CHECK (applicant = nullif(current_setting('evorra.application_actor', true), '') AND status = 'pending');
CREATE POLICY review_applications ON organization_applications FOR UPDATE TO evorra_identity
  USING (current_setting('evorra.application_reviewer', true) = 'yes')
  WITH CHECK (current_setting('evorra.application_reviewer', true) = 'yes');

ALTER TABLE policy_versions ADD COLUMN policy_ir jsonb;
CREATE OR REPLACE FUNCTION policy_versions_guard_update() RETURNS trigger AS $guard$
BEGIN
  IF (to_jsonb(NEW) - ARRAY['approver_sub','approved_at','signature_key_id','signature_value'])
       IS DISTINCT FROM
     (to_jsonb(OLD) - ARRAY['approver_sub','approved_at','signature_key_id','signature_value']) THEN
    RAISE EXCEPTION 'policy_versions identity columns are immutable';
  END IF;
  IF OLD.approver_sub IS NOT NULL THEN
    RAISE EXCEPTION 'policy_versions approval is final';
  END IF;
  RETURN NEW;
END
$guard$ LANGUAGE plpgsql;
