---
"@mcpshield/control-plane": patch
---

The agents screen counts the eight tables instead of showing an empty list.

The runtime that fills the agent tables is a later milestone, so there is no agent list to show.
The screen says that, and backs it with the real row count of each of the eight tables from
migration `0005`, plus the guard each one actually carries — append-only for `agent_versions` and
`tool_runs`, one writable column for `inbox_events`, identity frozen for `outbox`, mutable for the
rest. With no database it says the tables are unavailable rather than showing zeros, because a zero
reads as "we looked and there is nothing".
