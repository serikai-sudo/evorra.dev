import { CosmosPanel } from "@mcpshield/ui/components/cosmos-panel";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import type { JSX } from "react";

import { BrandMark } from "@/components/nav-icons";

/** The claims the left panel makes; each one is a mechanism this deployment actually runs. */
const CLAIMS = ["MFA", "RBAC", "AIR-GAPPED", "FOUR-EYES"];

/**
 * The left half of the sign-in and sign-up pages: the same panel, so the two pages read as one
 * door. Server-rendered; nothing here changes with the mode.
 */
export function SignInPanel(): JSX.Element {
  return (
    <CosmosPanel deep className="flex flex-col justify-between rounded-none border-0 p-10">
      <div className="flex items-center gap-2.5 text-cosmos-star">
        <BrandMark size={24} />
        <span className="font-display text-[20px] font-bold tracking-[-0.02em] text-cosmos-text">
          evorra
        </span>
      </div>
      <div>
        <h2 className="max-w-[16ch] font-display text-[40px] leading-[1.08] font-bold">
          The console that changes your bank&apos;s rules
        </h2>
        <p className="mt-4 max-w-[46ch] text-[15px] leading-relaxed text-cosmos-text-muted">
          Changing a policy needs a person, a second factor and a second operator. Every one of
          those steps is written to the same signed log as the decisions it governs.
        </p>
      </div>
      <div className="flex flex-wrap gap-x-5 gap-y-2">
        {CLAIMS.map((claim) => (
          <MonoLabel key={claim} tone="cosmos">
            {claim}
          </MonoLabel>
        ))}
      </div>
    </CosmosPanel>
  );
}
