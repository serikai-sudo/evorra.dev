import { Card } from "@mcpshield/ui/components/card";
import { CosmosPanel } from "@mcpshield/ui/components/cosmos-panel";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import type { Metadata } from "next";
import { notFound } from "next/navigation";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";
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
export default async function AgentsPage(): Promise<JSX.Element> {
  const state = await readSession();
  const session = state.kind === "signed_in" ? state.session : undefined;
  if (session === undefined || !hasRole(session, "operator")) {
    notFound();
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
            className="cursor-not-allowed rounded-lg bg-beige-bg px-4 py-2 text-[13.5px] font-medium text-ink-dim"
          >
            + New agent
          </span>
        }
      />
      <div className="flex flex-col gap-8 px-10 py-8">
        <CosmosPanel className="px-10 py-12">
          <MonoLabel tone="cosmos">next milestone</MonoLabel>
          <h2 className="mt-4 max-w-[24ch] font-display text-[32px] leading-[1.1] font-bold md:text-[40px]">
            Agents arrive in the next step
          </h2>
          <p className="mt-4 max-w-[64ch] text-[15px] leading-relaxed text-cosmos-text-muted">
            Every child row names its tenant through a composite foreign key, so the database
            refuses a conversation in one workspace that points at an agent in another. What is
            missing is the loop that turns a message into an audited decision.
          </p>
        </CosmosPanel>

        {tables.source !== "live" ? <Unavailable /> : <Tables counts={tables.data} />}
      </div>
    </>
  );
}

function Unavailable(): JSX.Element {
  return (
    <Card>
      <h2 className="font-display text-[18px] font-semibold text-ink-strong">
        The tables are unavailable
      </h2>
      <p className="mt-2 max-w-[70ch] text-[14px] text-ink-muted">
        This screen counts the eight agent tables, and the database is either not configured or did
        not answer. It shows nothing rather than zeros: a zero reads as &ldquo;we looked and there
        is nothing&rdquo;, and here it could not look.
      </p>
    </Card>
  );
}

function Tables({ counts }: { readonly counts: AgentTableCounts }): JSX.Element {
  return (
    <div>
      <MonoLabel>eight tables · migration 0005</MonoLabel>
      <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {agentTableTiles(counts).map((table) => (
          <Card key={table.name} className="flex flex-col gap-2">
            <div className="flex items-start justify-between gap-2">
              <code className="font-mono text-[13px] font-medium text-ink-strong">
                {table.name}
              </code>
              <StatusPill tone={table.guard === "mutable" ? "neutral" : "accent"} dot={false}>
                {GUARD_LABEL[table.guard]}
              </StatusPill>
            </div>
            <div className="font-display text-[26px] font-bold text-ink-strong">
              {table.count.toLocaleString("en-US")}
            </div>
            <p className="text-[12px] leading-snug text-ink-soft">{table.note}</p>
          </Card>
        ))}
      </div>
    </div>
  );
}
