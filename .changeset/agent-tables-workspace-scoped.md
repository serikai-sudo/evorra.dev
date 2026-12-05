---
"@mcpshield/db": minor
---

Eight workspace-scoped tables for agents, in migration `0005`.

`workspaces`, `memberships`, `agents`, `agent_versions`, `conversations`, `inbox_events`,
`tool_runs` and `outbox`. Every child row carries its tenant and references its parent through a
composite foreign key `(workspace_id, parent_id)`, so PostgreSQL — not a convention in the code —
refuses a conversation in one workspace that names an agent in another.

Deduplication and idempotency are unique constraints rather than checks in the application:
`(workspace_id, provider_event_id)` for inbound events and `(workspace_id, idem_key)` for outbound
messages, both per tenant.

`agent_versions` and `tool_runs` are append-only; `inbox_events` and `outbox` stay writable for
exactly the columns that must move (`state`, and `attempts`/`updated_at`) and raise on anything
that identifies the row. The update guards compare with `IS DISTINCT FROM`, because a nullable
column compared with `<>` yields NULL and the guard would pass silently.

The migration is additive: `audit_events`, `audit_checkpoints`, `operator_accounts`,
`policy_versions`, `organizations` and migrations `0000`-`0004` are untouched, and the audit
chain's event types are not extended — an agent's tool calls are already in that chain under the
event types the server factory's audit sink writes.

No runtime code: this is the schema A1b, A1c and A1d build on.
