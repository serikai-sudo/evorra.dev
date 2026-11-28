import type { ReactNode } from "react";

import { cn } from "../lib/utils";

/**
 * Star dust and a violet nebula, drawn with two gradients instead of an image. Nothing is
 * fetched, which matters in an air-gapped install, and the layer costs no request at all.
 *
 * `aria-hidden` because it carries no information: a screen reader reading "decorative dots"
 * would only get in the way of the text on top.
 */
export function StarField({ className }: { readonly className?: string }): ReactNode {
  return (
    <div aria-hidden className={cn("pointer-events-none absolute inset-0", className)}>
      <div
        className="absolute inset-0 opacity-45"
        style={{
          backgroundImage: "radial-gradient(rgba(255,255,255,0.14) 1px, transparent 1.3px)",
          backgroundSize: "44px 44px",
        }}
      />
      <div
        className="absolute inset-0"
        style={{
          backgroundImage:
            "radial-gradient(760px 380px at 50% -20%, rgba(157,92,255,0.3), transparent 60%)",
        }}
      />
    </div>
  );
}
