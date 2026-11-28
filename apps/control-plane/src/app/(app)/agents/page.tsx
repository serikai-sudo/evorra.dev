import { CosmosPanel } from "@mcpshield/ui/components/cosmos-panel";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import type { Metadata } from "next";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";

export const metadata: Metadata = { title: "Agents" };

/**
 * The eight agent tables exist and are tenant isolated; the loop that fills them does not. This
 * screen says that rather than showing an empty list, which a reader could mistake for a live
 * workspace with no traffic. The real empty state and the agent list arrive with the runtime.
 */
export default function AgentsPage(): JSX.Element {
  return (
    <>
      <ScreenHeader title="Agents" subtitle="Workspaces, agents and their tool runs." />
      <div className="px-10 py-8">
        <CosmosPanel className="px-10 py-14">
          <MonoLabel tone="cosmos">next milestone</MonoLabel>
          <h2 className="mt-4 max-w-[22ch] font-display text-[40px] leading-[1.08] font-bold">
            Agents arrive in the next step
          </h2>
          <p className="mt-4 max-w-[62ch] text-[15px] leading-relaxed text-cosmos-text-muted">
            The schema is in place and every child row names its tenant through a composite foreign
            key, so the database refuses a conversation in one workspace that points at an agent in
            another. What is missing is the loop that turns a message into an audited decision.
          </p>
        </CosmosPanel>
      </div>
    </>
  );
}
