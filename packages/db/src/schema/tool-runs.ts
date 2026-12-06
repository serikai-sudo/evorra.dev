import { sql } from "drizzle-orm";
import { bigint, check, foreignKey, pgTable, primaryKey, text } from "drizzle-orm/pg-core";

import { ID_PATTERN, idShape, msPrecision, msTimestamp, oneOf, safeText } from "./agent-columns";
import { conversations } from "./conversations";
import { policyVersions } from "./policy-versions";
import { workspaces } from "./workspaces";

/**
 * The operational journal of decisions: which tool an agent asked for, under which policy version,
 * what the policy decided and how it ended. **Not** the tamper-evident record — that is
 * `audit_events`, which the factory's audit sink already writes for every `tools/call` with its
 * hash chain and its signed checkpoints, and which this step does not touch.
 *
 * This table exists because the chain is not queryable the way a screen needs: it is one global
 * sequence with a canonical JSON payload, no `workspace_id` column and no index on tool names.
 * A row here is the same decision made answerable to `where workspace_id = … and created_at > …`.
 *
 * Append-only all the same (migration 0005): UPDATE and DELETE are swallowed, TRUNCATE raises.
 * An operational history of decisions that could be edited afterwards would be worth less than no
 * history, because a reader could not tell which one they were looking at.
 *
 * `conversation_id` is nullable: a tool run started by an operator from a screen belongs to no
 * conversation. A composite foreign key with a NULL column is not enforced (MATCH SIMPLE), so the
 * tenant check still holds for every run that does name a conversation.
 */
export const toolRuns = pgTable(
  "tool_runs",
  {
    id: text("id").notNull(),
    workspaceId: text("workspace_id")
      .notNull()
      .references(() => workspaces.id),
    /** NULL for a run that belongs to no conversation. */
    conversationId: text("conversation_id"),
    /** Correlates the run with the audit chain's `requestId` and with the model's own trace. */
    traceId: text("trace_id").notNull(),
    toolName: text("tool_name").notNull(),
    /** The signed policy version that decided it; NULL until A1b wires the runtime. */
    policyVersionNumber: bigint("policy_version_number", { mode: "bigint" }),
    legacyPolicyVersionNumber: bigint("legacy_policy_version_number", { mode: "bigint" }),
    decision: text("decision").notNull(),
    outcome: text("outcome").notNull(),
    createdAt: msTimestamp("created_at"),
  },
  (table) => [
    primaryKey({ name: "tool_runs_workspace_id_pk", columns: [table.workspaceId, table.id] }),
    foreignKey({
      name: "tool_runs_workspace_policy_fk",
      columns: [table.workspaceId, table.policyVersionNumber],
      foreignColumns: [policyVersions.workspaceId, policyVersions.versionNumber],
    }),
    foreignKey({
      name: "tool_runs_conversation_fk",
      columns: [table.workspaceId, table.conversationId],
      foreignColumns: [conversations.workspaceId, conversations.id],
    }),
    idShape("tool_runs_id_shape", table.id),
    check(
      "tool_runs_conversation_id_shape",
      sql`${table.conversationId} is null
        or ${table.conversationId} ~ ${sql.raw(`'${ID_PATTERN}'`)}`,
    ),
    idShape("tool_runs_trace_id_shape", table.traceId),
    // The same shape the factory accepts for a tool name before it reaches the policy.
    check(
      "tool_runs_tool_name_shape",
      sql`${table.toolName} ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$'`,
    ),
    check("tool_runs_decision_known", oneOf(table.decision, ["allow", "deny"])),
    check(
      "tool_runs_outcome_known",
      oneOf(table.outcome, ["ok", "denied", "upstream_error", "resolver_error"]),
    ),
    // Two implications that hold whichever way A1b records a failure before the decision:
    // an allowed run is never reported as denied, and only an allowed run reaches an upstream.
    // Deliberately *not* a biconditional — a resolver failure means no decision was reached, and
    // `decision` has no value for that yet, so a stricter constraint would force a false one.
    check(
      "tool_runs_allow_not_denied",
      sql`${table.decision} <> 'allow' or ${table.outcome} <> 'denied'`,
    ),
    check(
      "tool_runs_upstream_implies_allow",
      sql`${table.outcome} <> 'upstream_error' or ${table.decision} = 'allow'`,
    ),
    safeText("tool_runs_trace_id_length", table.traceId, 256),
    msPrecision("tool_runs_created_at_ms", table.createdAt),
  ],
).enableRLS();

export type ToolRunRow = typeof toolRuns.$inferSelect;
export type NewToolRunRow = typeof toolRuns.$inferInsert;
