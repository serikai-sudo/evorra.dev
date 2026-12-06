/**
 * The eight workspace-scoped agent tables, and what is true of each.
 *
 * A1a put the schema in place and tenant-isolated it with composite foreign keys; the runtime that
 * fills it (A1b and after) is a later milestone. This screen says exactly that — the tables, their
 * real row counts, and the guard each one actually carries — rather than an empty agent list a
 * reader could mistake for a live workspace with no traffic.
 */

export const AGENT_TABLE_NAMES = [
  "workspaces",
  "memberships",
  "agents",
  "agent_versions",
  "conversations",
  "inbox_events",
  "tool_runs",
  "outbox",
] as const;

export type AgentTableName = (typeof AGENT_TABLE_NAMES)[number];

/** The guard a table carries, in the words of the migration that added it. */
export type TableGuard = "append-only" | "append-only but state" | "identity frozen" | "mutable";

export type AgentTable = {
  readonly name: AgentTableName;
  readonly guard: TableGuard;
  readonly note: string;
};

/** Each table's guard, read from migration `0005`, not guessed. */
export const AGENT_TABLES: readonly AgentTable[] = [
  { name: "workspaces", guard: "mutable", note: "the tenant root; a slug for an id" },
  { name: "memberships", guard: "mutable", note: "composite key · one identity, one spelling" },
  { name: "agents", guard: "mutable", note: "composite FK to its workspace" },
  { name: "agent_versions", guard: "append-only", note: "a published config cannot be rewritten" },
  { name: "conversations", guard: "mutable", note: "composite FK · state moves to handoff" },
  {
    name: "inbox_events",
    guard: "append-only but state",
    note: "dedup per tenant · only state changes",
  },
  { name: "tool_runs", guard: "append-only", note: "the operational journal of a decision" },
  {
    name: "outbox",
    guard: "identity frozen",
    note: "idempotent per tenant · state and attempts move",
  },
];

/** The count the loader returns per table. */
export type AgentTableCounts = Readonly<Record<AgentTableName, number>>;

export type AgentTableTile = AgentTable & { readonly count: number };

export function agentTableTiles(counts: AgentTableCounts): readonly AgentTableTile[] {
  return AGENT_TABLES.map((table) => ({ ...table, count: counts[table.name] }));
}

/** How a guard reads under its tile. */
export const GUARD_LABEL: Readonly<Record<TableGuard, string>> = {
  "append-only": "append-only",
  "append-only but state": "append-only · state",
  "identity frozen": "identity frozen",
  mutable: "mutable",
};
