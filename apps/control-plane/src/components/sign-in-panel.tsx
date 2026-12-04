import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import type { JSX } from "react";

import { BrandMark } from "@/components/nav-icons";

/** The claims the panel makes; each one is a mechanism this deployment actually runs. */
const CLAIMS = ["MFA", "RBAC", "AIR-GAPPED", "FOUR-EYES"];

/**
 * The photo and the gradient over it. One CSS background, not an image component: nothing is
 * optimised or fetched at build time, which an air-gapped install cannot do, and if the file is
 * missing the `bg-cosmos-bg` colour under it is what shows, with the same white text on it.
 */
const COSMOS =
  "linear-gradient(135deg, rgba(10, 27, 51, 0.72), rgba(12, 64, 102, 0.55)), url(/auth-cosmos.jpg)";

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
