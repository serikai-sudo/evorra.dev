ALTER TABLE "audit_events" DROP CONSTRAINT "audit_events_event_type_known";--> statement-breakpoint
ALTER TABLE "audit_events" DROP CONSTRAINT "audit_events_tool_name_presence";--> statement-breakpoint
ALTER TABLE "audit_events" ADD CONSTRAINT "audit_events_event_type_known" CHECK ("audit_events"."event_type" IN (
        'authorize', 'upstream_ok', 'upstream_error', 'deny_response',
        'operator_login', 'policy_proposed', 'policy_approved', 'policy_deployed',
        'operator_invited', 'operator_activated', 'role_changed', 'operator_deactivated'
      ));--> statement-breakpoint
ALTER TABLE "audit_events" ADD CONSTRAINT "audit_events_tool_name_presence" CHECK (("audit_events"."event_type" IN (
        'operator_login', 'policy_proposed', 'policy_approved', 'policy_deployed',
        'operator_invited', 'operator_activated', 'role_changed', 'operator_deactivated'
      ))
        = ("audit_events"."tool_name" IS NULL));