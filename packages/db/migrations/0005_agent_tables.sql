CREATE TABLE "agent_versions" (
	"id" text PRIMARY KEY NOT NULL,
	"workspace_id" text NOT NULL,
	"agent_id" text NOT NULL,
	"policy_version_number" bigint,
	"model_config" jsonb NOT NULL,
	"config_hash" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT date_trunc('milliseconds', now()) NOT NULL,
	CONSTRAINT "agent_versions_workspace_id_key" UNIQUE("workspace_id","id"),
	CONSTRAINT "agent_versions_id_shape" CHECK ("agent_versions"."id" ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
	CONSTRAINT "agent_versions_agent_id_shape" CHECK ("agent_versions"."agent_id" ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
	CONSTRAINT "agent_versions_config_hash_hex" CHECK ("agent_versions"."config_hash" ~ '^[0-9a-f]{32}$'),
	CONSTRAINT "agent_versions_created_at_ms" CHECK ("agent_versions"."created_at" = date_trunc('milliseconds', "agent_versions"."created_at"))
);
--> statement-breakpoint
CREATE TABLE "agents" (
	"id" text PRIMARY KEY NOT NULL,
	"workspace_id" text NOT NULL,
	"name" text NOT NULL,
	"active_version_id" text,
	"status" text DEFAULT 'draft' NOT NULL,
	"created_at" timestamp with time zone DEFAULT date_trunc('milliseconds', now()) NOT NULL,
	CONSTRAINT "agents_workspace_id_key" UNIQUE("workspace_id","id"),
	CONSTRAINT "agents_workspace_name_key" UNIQUE("workspace_id","name"),
	CONSTRAINT "agents_id_shape" CHECK ("agents"."id" ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
	CONSTRAINT "agents_name_shape" CHECK (length("agents"."name") between 1 and 256
      and "agents"."name" !~ '[[:cntrl:]]'
      and "agents"."name" !~ '[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]'),
	CONSTRAINT "agents_status_known" CHECK ("agents"."status" in ('draft', 'published', 'paused')),
	CONSTRAINT "agents_active_version_shape" CHECK ("agents"."active_version_id" is null
        or "agents"."active_version_id" ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
	CONSTRAINT "agents_created_at_ms" CHECK ("agents"."created_at" = date_trunc('milliseconds', "agents"."created_at"))
);
--> statement-breakpoint
CREATE TABLE "conversations" (
	"id" text PRIMARY KEY NOT NULL,
	"workspace_id" text NOT NULL,
	"agent_id" text NOT NULL,
	"contact_ref" text NOT NULL,
	"state" text DEFAULT 'active' NOT NULL,
	"created_at" timestamp with time zone DEFAULT date_trunc('milliseconds', now()) NOT NULL,
	CONSTRAINT "conversations_workspace_id_key" UNIQUE("workspace_id","id"),
	CONSTRAINT "conversations_id_shape" CHECK ("conversations"."id" ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
	CONSTRAINT "conversations_agent_id_shape" CHECK ("conversations"."agent_id" ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
	CONSTRAINT "conversations_contact_ref_shape" CHECK (length("conversations"."contact_ref") between 1 and 256
      and "conversations"."contact_ref" !~ '[[:cntrl:]]'
      and "conversations"."contact_ref" !~ '[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]'),
	CONSTRAINT "conversations_state_known" CHECK ("conversations"."state" in ('active', 'handoff', 'closed')),
	CONSTRAINT "conversations_created_at_ms" CHECK ("conversations"."created_at" = date_trunc('milliseconds', "conversations"."created_at"))
);
--> statement-breakpoint
CREATE TABLE "inbox_events" (
	"id" text PRIMARY KEY NOT NULL,
	"workspace_id" text NOT NULL,
	"conversation_id" text NOT NULL,
	"provider_event_id" text NOT NULL,
	"state" text DEFAULT 'received' NOT NULL,
	"received_at" timestamp with time zone DEFAULT date_trunc('milliseconds', now()) NOT NULL,
	CONSTRAINT "inbox_events_workspace_provider_key" UNIQUE("workspace_id","provider_event_id"),
	CONSTRAINT "inbox_events_id_shape" CHECK ("inbox_events"."id" ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
	CONSTRAINT "inbox_events_conversation_id_shape" CHECK ("inbox_events"."conversation_id" ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
	CONSTRAINT "inbox_events_provider_event_id_shape" CHECK (length("inbox_events"."provider_event_id") between 1 and 256
      and "inbox_events"."provider_event_id" !~ '[[:cntrl:]]'
      and "inbox_events"."provider_event_id" !~ '[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]'),
	CONSTRAINT "inbox_events_state_known" CHECK ("inbox_events"."state" in ('received', 'processed', 'failed')),
	CONSTRAINT "inbox_events_received_at_ms" CHECK ("inbox_events"."received_at" = date_trunc('milliseconds', "inbox_events"."received_at"))
);
--> statement-breakpoint
CREATE TABLE "memberships" (
	"workspace_id" text NOT NULL,
	"user_sub" text NOT NULL,
	"role" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT date_trunc('milliseconds', now()) NOT NULL,
	CONSTRAINT "memberships_workspace_id_user_sub_pk" PRIMARY KEY("workspace_id","user_sub"),
	CONSTRAINT "memberships_role_known" CHECK ("memberships"."role" in ('owner', 'admin', 'editor', 'operator', 'viewer')),
	CONSTRAINT "memberships_user_sub_canonical" CHECK (length("memberships"."user_sub") between 1 and 256
        and "memberships"."user_sub" = lower("memberships"."user_sub")
        and "memberships"."user_sub" = normalize("memberships"."user_sub", NFC)
        and "memberships"."user_sub" !~ '[[:space:]]'),
	CONSTRAINT "memberships_created_at_ms" CHECK ("memberships"."created_at" = date_trunc('milliseconds', "memberships"."created_at"))
);
--> statement-breakpoint
CREATE TABLE "outbox" (
	"id" text PRIMARY KEY NOT NULL,
	"workspace_id" text NOT NULL,
	"conversation_id" text NOT NULL,
	"idem_key" text NOT NULL,
	"state" text DEFAULT 'pending' NOT NULL,
	"attempts" integer DEFAULT 0 NOT NULL,
	"created_at" timestamp with time zone DEFAULT date_trunc('milliseconds', now()) NOT NULL,
	"updated_at" timestamp with time zone DEFAULT date_trunc('milliseconds', now()) NOT NULL,
	CONSTRAINT "outbox_workspace_idem_key" UNIQUE("workspace_id","idem_key"),
	CONSTRAINT "outbox_id_shape" CHECK ("outbox"."id" ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
	CONSTRAINT "outbox_conversation_id_shape" CHECK ("outbox"."conversation_id" ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
	CONSTRAINT "outbox_idem_key_shape" CHECK (length("outbox"."idem_key") between 1 and 256
      and "outbox"."idem_key" !~ '[[:cntrl:]]'
      and "outbox"."idem_key" !~ '[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]'),
	CONSTRAINT "outbox_state_known" CHECK ("outbox"."state" in ('pending', 'sent', 'failed', 'dead')),
	CONSTRAINT "outbox_attempts_non_negative" CHECK ("outbox"."attempts" >= 0),
	CONSTRAINT "outbox_created_at_ms" CHECK ("outbox"."created_at" = date_trunc('milliseconds', "outbox"."created_at")),
	CONSTRAINT "outbox_updated_at_ms" CHECK ("outbox"."updated_at" = date_trunc('milliseconds', "outbox"."updated_at"))
);
--> statement-breakpoint
CREATE TABLE "tool_runs" (
	"id" text PRIMARY KEY NOT NULL,
	"workspace_id" text NOT NULL,
	"conversation_id" text,
	"trace_id" text NOT NULL,
	"tool_name" text NOT NULL,
	"policy_version_number" bigint,
	"decision" text NOT NULL,
	"outcome" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT date_trunc('milliseconds', now()) NOT NULL,
	CONSTRAINT "tool_runs_id_shape" CHECK ("tool_runs"."id" ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
	CONSTRAINT "tool_runs_conversation_id_shape" CHECK ("tool_runs"."conversation_id" is null
        or "tool_runs"."conversation_id" ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
	CONSTRAINT "tool_runs_trace_id_shape" CHECK ("tool_runs"."trace_id" ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
	CONSTRAINT "tool_runs_tool_name_shape" CHECK ("tool_runs"."tool_name" ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$'),
	CONSTRAINT "tool_runs_decision_known" CHECK ("tool_runs"."decision" in ('allow', 'deny')),
	CONSTRAINT "tool_runs_outcome_known" CHECK ("tool_runs"."outcome" in ('ok', 'denied', 'upstream_error', 'resolver_error')),
	CONSTRAINT "tool_runs_allow_not_denied" CHECK ("tool_runs"."decision" <> 'allow' or "tool_runs"."outcome" <> 'denied'),
	CONSTRAINT "tool_runs_upstream_implies_allow" CHECK ("tool_runs"."outcome" <> 'upstream_error' or "tool_runs"."decision" = 'allow'),
	CONSTRAINT "tool_runs_trace_id_length" CHECK (length("tool_runs"."trace_id") between 1 and 256
      and "tool_runs"."trace_id" !~ '[[:cntrl:]]'
      and "tool_runs"."trace_id" !~ '[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]'),
	CONSTRAINT "tool_runs_created_at_ms" CHECK ("tool_runs"."created_at" = date_trunc('milliseconds', "tool_runs"."created_at"))
);
--> statement-breakpoint
CREATE TABLE "workspaces" (
	"id" text PRIMARY KEY NOT NULL,
	"name" text NOT NULL,
	"status" text DEFAULT 'active' NOT NULL,
	"created_at" timestamp with time zone DEFAULT date_trunc('milliseconds', now()) NOT NULL,
	CONSTRAINT "workspaces_id_slug" CHECK ("workspaces"."id" ~ '^[a-z0-9]+(-[a-z0-9]+)*$' and length("workspaces"."id") <= 63),
	CONSTRAINT "workspaces_name_shape" CHECK (length("workspaces"."name") between 1 and 256
      and "workspaces"."name" !~ '[[:cntrl:]]'
      and "workspaces"."name" !~ '[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]'),
	CONSTRAINT "workspaces_status_known" CHECK ("workspaces"."status" in ('active', 'suspended')),
	CONSTRAINT "workspaces_created_at_ms" CHECK ("workspaces"."created_at" = date_trunc('milliseconds', "workspaces"."created_at"))
);
--> statement-breakpoint
ALTER TABLE "agent_versions" ADD CONSTRAINT "agent_versions_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "agent_versions" ADD CONSTRAINT "agent_versions_policy_version_number_policy_versions_version_number_fk" FOREIGN KEY ("policy_version_number") REFERENCES "public"."policy_versions"("version_number") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "agent_versions" ADD CONSTRAINT "agent_versions_agent_fk" FOREIGN KEY ("workspace_id","agent_id") REFERENCES "public"."agents"("workspace_id","id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "agents" ADD CONSTRAINT "agents_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "conversations" ADD CONSTRAINT "conversations_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "conversations" ADD CONSTRAINT "conversations_agent_fk" FOREIGN KEY ("workspace_id","agent_id") REFERENCES "public"."agents"("workspace_id","id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "inbox_events" ADD CONSTRAINT "inbox_events_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "inbox_events" ADD CONSTRAINT "inbox_events_conversation_fk" FOREIGN KEY ("workspace_id","conversation_id") REFERENCES "public"."conversations"("workspace_id","id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "memberships" ADD CONSTRAINT "memberships_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "outbox" ADD CONSTRAINT "outbox_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "outbox" ADD CONSTRAINT "outbox_conversation_fk" FOREIGN KEY ("workspace_id","conversation_id") REFERENCES "public"."conversations"("workspace_id","id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "tool_runs" ADD CONSTRAINT "tool_runs_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "tool_runs" ADD CONSTRAINT "tool_runs_policy_version_number_policy_versions_version_number_fk" FOREIGN KEY ("policy_version_number") REFERENCES "public"."policy_versions"("version_number") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "tool_runs" ADD CONSTRAINT "tool_runs_conversation_fk" FOREIGN KEY ("workspace_id","conversation_id") REFERENCES "public"."conversations"("workspace_id","id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
-- Hand-written below (not generated by drizzle-kit, which does not represent rules, triggers or
-- hand-added constraints in its snapshot): the append-only guards and the one foreign key that
-- closes a cycle. Same constructions as migrations 0001-0003. A table owner or superuser can
-- disable them, so these make rewriting history detectable and awkward, not impossible.
--
-- agents.active_version_id -> agent_versions: a cycle in the database, so it cannot be declared in
-- the drizzle schema without the two modules importing each other. Composite, so the live version
-- must belong to the same workspace; a composite foreign key with a NULL column is not enforced
-- (MATCH SIMPLE), which is what makes a draft agent without a live version legal.
ALTER TABLE "agents" ADD CONSTRAINT "agents_active_version_fk"
  FOREIGN KEY ("workspace_id","active_version_id")
  REFERENCES "public"."agent_versions"("workspace_id","id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
-- agent_versions: a published configuration is what the agent *was*. Fully append-only, as
-- audit_checkpoints is: an operator asking why an agent behaved that way last week must get the
-- configuration that was live, not the one that replaced it.
CREATE RULE agent_versions_no_update AS ON UPDATE TO agent_versions DO INSTEAD NOTHING;--> statement-breakpoint
CREATE RULE agent_versions_no_delete AS ON DELETE TO agent_versions DO INSTEAD NOTHING;--> statement-breakpoint
CREATE OR REPLACE FUNCTION agent_versions_block_truncate() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'agent_versions is append-only'; END;
$$ LANGUAGE plpgsql;--> statement-breakpoint
CREATE TRIGGER agent_versions_no_truncate BEFORE TRUNCATE ON agent_versions
  FOR EACH STATEMENT EXECUTE FUNCTION agent_versions_block_truncate();--> statement-breakpoint
-- tool_runs: the operational history of decisions. UPDATE and DELETE are swallowed and TRUNCATE
-- raises -- a history that could be edited afterwards would be worth less than no history,
-- because a reader could not tell which one they were looking at.
CREATE RULE tool_runs_no_update AS ON UPDATE TO tool_runs DO INSTEAD NOTHING;--> statement-breakpoint
CREATE RULE tool_runs_no_delete AS ON DELETE TO tool_runs DO INSTEAD NOTHING;--> statement-breakpoint
CREATE OR REPLACE FUNCTION tool_runs_block_truncate() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'tool_runs is append-only'; END;
$$ LANGUAGE plpgsql;--> statement-breakpoint
CREATE TRIGGER tool_runs_no_truncate BEFORE TRUNCATE ON tool_runs
  FOR EACH STATEMENT EXECUTE FUNCTION tool_runs_block_truncate();--> statement-breakpoint
-- inbox_events: the record that an event arrived cannot be removed, but processing has to be able
-- to report its outcome. So DELETE is swallowed, TRUNCATE raises, and UPDATE is allowed for
-- `state` alone -- the shape operator_accounts uses in 0003, with IS DISTINCT FROM instead of <>
-- because a NULL on either side of <> yields NULL and the guard would silently pass.
CREATE RULE inbox_events_no_delete AS ON DELETE TO inbox_events DO INSTEAD NOTHING;--> statement-breakpoint
CREATE OR REPLACE FUNCTION inbox_events_block_truncate() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'inbox_events is append-only'; END;
$$ LANGUAGE plpgsql;--> statement-breakpoint
CREATE TRIGGER inbox_events_no_truncate BEFORE TRUNCATE ON inbox_events
  FOR EACH STATEMENT EXECUTE FUNCTION inbox_events_block_truncate();--> statement-breakpoint
CREATE OR REPLACE FUNCTION inbox_events_guard_update() RETURNS trigger AS $$
BEGIN
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id
     OR NEW.conversation_id IS DISTINCT FROM OLD.conversation_id
     OR NEW.provider_event_id IS DISTINCT FROM OLD.provider_event_id
     OR NEW.received_at IS DISTINCT FROM OLD.received_at THEN
    RAISE EXCEPTION 'inbox_events allows a change to state only';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;--> statement-breakpoint
CREATE TRIGGER inbox_events_state_only BEFORE UPDATE ON inbox_events
  FOR EACH ROW EXECUTE FUNCTION inbox_events_guard_update();--> statement-breakpoint
-- outbox: mutable by nature -- a delivery is attempted, fails, is attempted again. So state,
-- attempts and updated_at are writable and everything that identifies the send is not: an
-- idem_key an UPDATE could rewrite would be an idempotency guarantee with a way around it.
-- DELETE and TRUNCATE are refused: a row that was sent is the evidence that it was sent.
CREATE RULE outbox_no_delete AS ON DELETE TO outbox DO INSTEAD NOTHING;--> statement-breakpoint
CREATE OR REPLACE FUNCTION outbox_block_truncate() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'outbox is append-only'; END;
$$ LANGUAGE plpgsql;--> statement-breakpoint
CREATE TRIGGER outbox_no_truncate BEFORE TRUNCATE ON outbox
  FOR EACH STATEMENT EXECUTE FUNCTION outbox_block_truncate();--> statement-breakpoint
CREATE OR REPLACE FUNCTION outbox_guard_update() RETURNS trigger AS $$
BEGIN
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id
     OR NEW.conversation_id IS DISTINCT FROM OLD.conversation_id
     OR NEW.idem_key IS DISTINCT FROM OLD.idem_key
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'outbox identity columns are immutable';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;--> statement-breakpoint
CREATE TRIGGER outbox_identity_immutable BEFORE UPDATE ON outbox
  FOR EACH ROW EXECUTE FUNCTION outbox_guard_update();
