import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import type { JSX } from "react";

import { BrandMark } from "@/components/nav-icons";

/** The claims the panel makes; each one is a mechanism this deployment actually runs. */
const CLAIMS = ["MFA", "RBAC", "AIR-GAPPED", "FOUR-EYES"];

/**
 * The blue, drawn in CSS. Three layers and no image: there is no file to ship, nothing to fetch
 * and nothing to miss, which is what an air-gapped install wants, and the two soft lights are the
 * accent of the palette rather than a photo that no longer matches it. `bg-cosmos-bg` stays under
 * it as the flat colour, so a browser that drops the gradient still gets white text on dark blue.
 */
export const COSMOS =
  "radial-gradient(1100px 520px at 12% 8%, rgba(14,134,219,0.30), transparent 62%)," +
  "radial-gradient(820px 520px at 88% 92%, rgba(10,78,128,0.50), transparent 60%)," +
  "linear-gradient(160deg, #0a1b33 0%, #0a2340 55%, #0c2c4d 100%)";

/**
 * The left half of the sign-in pages. Server-rendered; nothing here changes with the mode.
 *
 * Not a heading. The page's one `h1` is the form's title, and a screen reader walking the
 * headings should land there first; the panel's line is the product speaking about itself.
 */
export function SignInPanel(): JSX.Element {
  return (
    <aside
      aria-label="About evorra"
      style={{ backgroundImage: COSMOS }}
      className="flex flex-col justify-between gap-10 bg-cosmos-bg bg-cover bg-center px-5 py-5 text-cosmos-text sm:px-8 lg:min-h-screen lg:p-10"
    >
      <div className="flex items-center gap-2.5 text-cosmos-star">
        <BrandMark size={24} />
        <span className="font-display text-h3 font-bold text-cosmos-text">evorra</span>
      </div>
      <div className="hidden lg:block">
        <p className="max-w-[16ch] font-display text-display font-bold">
          The console that changes your bank&apos;s rules
        </p>
        <p className="mt-4 max-w-[46ch] text-body-lg text-cosmos-text-muted">
          Changing a policy needs a person, a second factor and a second operator. Every one of
          those steps is written to the same signed log as the decisions it governs.
        </p>
      </div>
      <div className="hidden flex-wrap gap-x-5 gap-y-2 lg:flex">
        {CLAIMS.map((claim) => (
          <MonoLabel key={claim} tone="cosmos">
            {claim}
          </MonoLabel>
        ))}
      </div>
    </aside>
  );
}
