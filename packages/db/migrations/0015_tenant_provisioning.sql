-- 0015: provisioning a workspace from an application decided by hand, and the record of it.
--
-- The two CHECKs of `audit_events` gain `tenant_provisioned`, an operator kind (no tool name).
-- Drizzle wrote that half from the schema; the rest is grants and policies it cannot represent.
--
-- `evorra_admission` (0014) is the role the provisioning writer runs under, and it needs three
-- things it did not have:
--   * to create the workspace: INSERT on `workspaces`, table-level, and SELECT so the row it wrote
--     can be read back. `workspaces` forces row-level security (0011), so each needs a policy too;
--   * to point the application at it: UPDATE of `provisioned_workspace_id`, the column 0014
--     deliberately left out until this step existed;
--   * to record it in the same transaction: SELECT and INSERT on `audit_events` and UPDATE on
--     `audit_chain_lock`, which `LOCK TABLE ... IN EXCLUSIVE MODE` asks for.
-- The audit policies confine the role to the platform chain, the rows whose `workspace_id` is
-- NULL. Provisioning belongs to no tenant: written into the deciding admin's workspace it would be
-- a record of something that workspace did not do, and the head the appender reads would be that
-- tenant's. The role neither sees nor writes a tenant's chain.

ALTER TABLE "audit_events" DROP CONSTRAINT "audit_events_event_type_known";--> statement-breakpoint
ALTER TABLE "audit_events" DROP CONSTRAINT "audit_events_tool_name_presence";--> statement-breakpoint
ALTER TABLE "audit_events" ADD CONSTRAINT "audit_events_event_type_known" CHECK ("audit_events"."event_type" IN (
        'authorize', 'upstream_ok', 'upstream_error', 'deny_response',
        'operator_login', 'policy_proposed', 'policy_approved', 'policy_deployed',
        'operator_invited', 'operator_activated', 'role_changed', 'operator_deactivated',
        'tenant_provisioned'
      ));--> statement-breakpoint
ALTER TABLE "audit_events" ADD CONSTRAINT "audit_events_tool_name_presence" CHECK (("audit_events"."event_type" IN (
        'operator_login', 'policy_proposed', 'policy_approved', 'policy_deployed',
        'operator_invited', 'operator_activated', 'role_changed', 'operator_deactivated',
        'tenant_provisioned'
      ))
        = ("audit_events"."tool_name" IS NULL));
--> statement-breakpoint
GRANT SELECT, INSERT ON workspaces TO evorra_admission;
--> statement-breakpoint
GRANT UPDATE (provisioned_workspace_id) ON tenant_applications TO evorra_admission;
--> statement-breakpoint
CREATE POLICY admission_provisioner ON workspaces FOR INSERT TO evorra_admission WITH CHECK (true);
--> statement-breakpoint
CREATE POLICY admission_workspace_reader ON workspaces FOR SELECT TO evorra_admission USING (true);
--> statement-breakpoint
GRANT SELECT, INSERT ON audit_events TO evorra_admission;
--> statement-breakpoint
GRANT UPDATE ON audit_chain_lock TO evorra_admission;
--> statement-breakpoint
CREATE POLICY admission_platform_chain_read ON audit_events FOR SELECT TO evorra_admission USING (workspace_id IS NULL);
--> statement-breakpoint
CREATE POLICY admission_platform_chain_write ON audit_events FOR INSERT TO evorra_admission WITH CHECK (workspace_id IS NULL);
