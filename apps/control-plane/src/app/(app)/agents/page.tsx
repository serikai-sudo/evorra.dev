import { workspacePage } from "@/lib/workspace-request";
import { buttonClassName } from "@mcpshield/ui/components/button";
import { Card } from "@mcpshield/ui/components/card";
import { CosmosPanel } from "@mcpshield/ui/components/cosmos-panel";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { cn } from "@mcpshield/ui/lib/utils";
import type { Metadata } from "next";
import { forbidden } from "next/navigation";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";
import { Unavailable } from "@/components/unavailable";
import { agentTableTiles, GUARD_LABEL, type AgentTableCounts } from "@/lib/agents-view";
import { getBackend } from "@/lib/backend";
import { hasRole, readSession } from "@/lib/session";

export const metadata: Metadata = { title: "Agents" };

/** The table counts are read per request. */
export const dynamic = "force-dynamic";

/**
 * The eight agent tables, and how much is in each.
 *
 * The runtime that fills them is the next milestone (A1b), so there is no agent list to show. The
 * screen says that, and backs it with the real row counts rather than an empty list a reader could
 * mistake for a live workspace with no traffic. `operator` and above may see it.
 */
async function AgentsPage(): Promise<JSX.Element> {
  const state = await readSession();
  const session = state.kind === "signed_in" ? state.session : undefined;
  if (session === undefined || !hasRole(session, "operator")) {
    forbidden();
  }
  const tables = await getBackend().agentTables();

  return (
    <>
      <ScreenHeader
        title="Agents"
        subtitle="The schema is in place and tenant-isolated; the runtime loop is next."
        actions={
          <span
            aria-disabled="true"
            title="The agent runtime arrives in the next step"
            className={cn(
              buttonClassName({ variant: "secondary", size: "sm" }),
              "cursor-not-allowed text-ink-dim hover:border-line-strong",
            )}
          >
            + New agent
          </span>
        }
      />
      <div className="flex flex-col gap-8 px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
        <CosmosPanel className="px-5 py-8 sm:px-8 lg:px-10 lg:py-12">
          <MonoLabel tone="cosmos">next milestone</MonoLabel>
          <h2 className="mt-4 max-w-[24ch] font-display text-h1 font-bold md:text-display">
            Agents arrive in the next step
          </h2>
          <p className="mt-4 max-w-[64ch] text-body-lg text-cosmos-text-muted">
            Every child row names its tenant through a composite foreign key, so the database
            refuses a conversation in one workspace that points at an agent in another. What is
            missing is the loop that turns a message into an audited decision.
          </p>
        </CosmosPanel>

        {tables.source !== "live" ? (
          <Unavailable
            title="The agent tables are unavailable"
            reason={tables.source === "unavailable" ? tables.reason : "not_configured"}
          >
            This screen counts the eight agent tables. It shows nothing rather than zeros: a zero
            reads as &ldquo;we looked and there is nothing&rdquo;, and here it could not look.
          </Unavailable>
        ) : (
          <Tables counts={tables.data} />
        )}
      </div>
    </>
  );
}

function Tables({ counts }: { readonly counts: AgentTableCounts }): JSX.Element {
  return (
    <div>
      <MonoLabel>eight tables · migration 0005</MonoLabel>
      <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {agentTableTiles(counts).map((table) => (
          <Card key={table.name} className="flex flex-col gap-2">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <code className="font-mono text-sm font-medium text-ink-strong">{table.name}</code>
              <StatusPill tone={table.guard === "mutable" ? "neutral" : "accent"} dot={false}>
                {GUARD_LABEL[table.guard]}
              </StatusPill>
            </div>
            <div className="font-display text-h2 font-bold text-ink-strong">
              {table.count.toLocaleString("en-US")}
            </div>
            <p className="text-sm text-ink-soft">{table.note}</p>
          </Card>
        ))}
      </div>
    </div>
  );
}

export default workspacePage(AgentsPage);
