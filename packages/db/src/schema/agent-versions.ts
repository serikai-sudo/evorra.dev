import { sql } from "drizzle-orm";
import { bigint, check, foreignKey, jsonb, pgTable, primaryKey, text } from "drizzle-orm/pg-core";

import { agents } from "./agents";
import { idShape, msPrecision, msTimestamp } from "./agent-columns";
import { policyVersions } from "./policy-versions";
import { workspaces } from "./workspaces";

/**
 * One immutable configuration of an agent. Append-only by the same rules and trigger as
 * `audit_checkpoints` (migration 0005): a published version is what the agent *was*, and an
 * operator asking why it behaved that way last week must get the configuration that was live,
 * not the one that replaced it.
 *
 * `policy_version_number` is the link to the signed policy register: the version of the agent and
 * the version of the policy it runs under are recorded together, so the evidence for "this agent
 * was allowed to do that" is a join and not a reconstruction. NULL until A1b wires the runtime.
 *
 * `config_hash` is the content address of `model_config` (32 hex, as `contentId` yields), so two
 * versions that differ only in formatting are visibly the same configuration.
 */
export const agentVersions = pgTable(
  "agent_versions",
  {
    id: text("id").notNull(),
    workspaceId: text("workspace_id")
      .notNull()
      .references(() => workspaces.id),
    agentId: text("agent_id").notNull(),
    /** The signed policy version this configuration runs under; NULL until A1b. */
    policyVersionNumber: bigint("policy_version_number", { mode: "bigint" }),
    legacyPolicyVersionNumber: bigint("legacy_policy_version_number", { mode: "bigint" }),
    modelConfig: jsonb("model_config").notNull(),
    /** 32 hex digits: the content address of `model_config`. */
    configHash: text("config_hash").notNull(),
    createdAt: msTimestamp("created_at"),
  },
  (table) => [
    foreignKey({
      name: "agent_versions_workspace_policy_fk",
      columns: [table.workspaceId, table.policyVersionNumber],
      foreignColumns: [policyVersions.workspaceId, policyVersions.versionNumber],
    }),
    // The target of `agents.active_version_id`'s composite foreign key, added by hand in 0005.
    primaryKey({ name: "agent_versions_workspace_id_pk", columns: [table.workspaceId, table.id] }),
    // Composite, not two separate keys: a version cannot belong to an agent in another workspace.
    foreignKey({
      name: "agent_versions_agent_fk",
      columns: [table.workspaceId, table.agentId],
      foreignColumns: [agents.workspaceId, agents.id],
    }),
    idShape("agent_versions_id_shape", table.id),
    idShape("agent_versions_agent_id_shape", table.agentId),
    check("agent_versions_config_hash_hex", sql`${table.configHash} ~ '^[0-9a-f]{32}$'`),
    msPrecision("agent_versions_created_at_ms", table.createdAt),
  ],
).enableRLS();

export type AgentVersionRow = typeof agentVersions.$inferSelect;
export type NewAgentVersionRow = typeof agentVersions.$inferInsert;
