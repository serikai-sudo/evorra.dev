import { agents, conversations, workspaces, type Database } from "@mcpshield/db";
import { contentId } from "@mcpshield/security-ir";
import { eq, sql } from "drizzle-orm";

import { AGENT_IDENTITY } from "./agent-mcp-server";
import { AGENT_LABEL, AGENT_REQUIREMENT, AGENT_TOOL_NAMES } from "./agent-policy";

/**
 * The rows the agent runtime needs before it can record anything: a workspace, a published agent
 * and one immutable version of its configuration. Idempotent, so starting the process twice does
 * not fail and does not create a second agent.
 *
 * Deliberately a seed and not a builder. A1b has no screen to create an agent from, and inventing
 * a half of one would mean guessing at the shape A1d actually needs. What this does give A1d is
 * the thing it cannot add later without a migration: a real `agent_versions` row whose content
 * address is the configuration's, so the journal's rows point at a version that exists.
 */

export const DEMO_WORKSPACE_ID = "demo";
export const DEMO_AGENT_VERSION_ID = "faq-bot-v1";

/**
 * The published configuration of the demo agent. Its content address goes into `config_hash`, so
 * two versions that differ only in formatting are visibly the same configuration.
 */
export const DEMO_AGENT_CONFIG = Object.freeze({
  model: "demo-deterministic",
  requirement: AGENT_REQUIREMENT,
  tools: AGENT_TOOL_NAMES,
  labels: [AGENT_LABEL],
});

/** `contentId` prefixes its 32 hex digits; `agent_versions.config_hash` holds the digits alone. */
function configHash(): string {
  const address = contentId("config", DEMO_AGENT_CONFIG);
  return address.slice(address.indexOf("-") + 1);
}

/**
 * Creates the workspace, the agent and its version if they are not there, then points the agent at
 * that version.
 *
 * `agent_versions` is append-only, so the version row is inserted once and never updated; the
 * pointer on `agents` is an ordinary column and may move when a later version is published. The
 * statements are separate rather than one transaction on purpose: each is idempotent on its own
 * key, so a crash between them leaves a draft agent with no live version — a legal state in this
 * schema (`active_version_id` is nullable, and a composite foreign key with a NULL column is not
 * enforced) which the next call repairs.
 *
 * **The version row cannot use `ON CONFLICT`.** PostgreSQL refuses `INSERT ... ON CONFLICT` on a
 * table carrying an INSERT or UPDATE rule, and migration 0005 gives `agent_versions` and
 * `tool_runs` an `ON UPDATE ... DO INSTEAD NOTHING` rule to make them append-only (measured:
 * `0A000`, `rewriteHandler.c`). `INSERT ... SELECT ... WHERE NOT EXISTS` is idempotent in one
 * statement without the clause, so the guard stays and the seed stays repeatable. `workspaces`,
 * `agents` and `conversations` carry no rules, so those keep `onConflictDoNothing`.
 */
export async function seedDemoAgent(db: Database): Promise<void> {
  await db
    .insert(workspaces)
    .values({ id: DEMO_WORKSPACE_ID, name: "Demo workspace" })
    .onConflictDoNothing();

  await db
    .insert(agents)
    .values({
      id: AGENT_IDENTITY.agentId,
      workspaceId: DEMO_WORKSPACE_ID,
      name: "FAQ bot",
      status: "published",
    })
    .onConflictDoNothing();

  // `policy_version_number` is left out, so it stays NULL: the signed policy register holds the
  // bank's policy and has no entry for the agent's, and a number that is not there would be a
  // false join rather than a missing one.
  await db.execute(sql`
    insert into agent_versions (id, workspace_id, agent_id, model_config, config_hash)
    select ${DEMO_AGENT_VERSION_ID}, ${DEMO_WORKSPACE_ID}, ${AGENT_IDENTITY.agentId},
           ${JSON.stringify(DEMO_AGENT_CONFIG)}::jsonb, ${configHash()}
    where not exists (
      select 1 from agent_versions
      where workspace_id = ${DEMO_WORKSPACE_ID} and id = ${DEMO_AGENT_VERSION_ID}
    )
  `);

  await db
    .update(agents)
    .set({ activeVersionId: DEMO_AGENT_VERSION_ID })
    .where(eq(agents.id, AGENT_IDENTITY.agentId));
}

/** A conversation to run a message against. Idempotent on its id, so a test may call it twice. */
export async function ensureConversation(
  db: Database,
  conversationId: string,
  contactRef: string,
): Promise<void> {
  await db
    .insert(conversations)
    .values({
      id: conversationId,
      workspaceId: DEMO_WORKSPACE_ID,
      agentId: AGENT_IDENTITY.agentId,
      contactRef,
    })
    .onConflictDoNothing();
}
