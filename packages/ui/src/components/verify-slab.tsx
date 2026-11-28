import type { ReactNode } from "react";

import { CosmosPanel } from "./cosmos-panel";
import { cn } from "../lib/utils";

/**
 * One line of a verifier's output: what was checked, whether it held, and the value it held for.
 */
export type VerifyLine = {
  readonly label: string;
  readonly status: "ok" | "fail";
  readonly detail: string;
};

/**
 * The output of `evorra verify`, shown the way a regulator would see it in a terminal.
 *
 * Every line has to come from a verifier that actually ran. A screen that printed `OK` from a
 * template would say the same thing on a passport nobody checked, and then the whole page would
 * be worth nothing. `mode="demo"` marks the one place that rule does not apply: the public
 * landing, which has no deployment to verify and says so on the slab itself.
 */
export function VerifySlab({
  lines,
  verdict,
  mode = "live",
  className,
}: {
  readonly lines: readonly VerifyLine[];
  readonly verdict: "VALID" | "REJECTED";
  readonly mode?: "live" | "demo";
  readonly className?: string;
}): ReactNode {
  return (
    <CosmosPanel className={cn("p-6", className)}>
      {mode === "demo" ? (
        <div className="absolute top-0 right-0 font-mono text-[11px] tracking-[0.06em] text-cosmos-text-dim uppercase">
          example output
        </div>
      ) : null}
      <pre className="overflow-x-auto font-mono text-[12.5px] leading-[1.9]">
        {lines.map((line) => (
          <div key={line.label} className="flex gap-3">
            <span className="w-[136px] shrink-0 text-cosmos-text-muted">{line.label}</span>
            <span
              className={cn(
                "w-[44px] shrink-0 font-medium",
                line.status === "ok" ? "text-cosmos-ok" : "text-cosmos-err",
              )}
            >
              {line.status === "ok" ? "OK" : "FAIL"}
            </span>
            <span className="text-cosmos-text">{line.detail}</span>
          </div>
        ))}
        <div className="mt-3 flex gap-3 border-t border-cosmos-line pt-3">
          <span className="w-[136px] shrink-0 text-cosmos-text-muted">verdict</span>
          <span
            className={cn(
              "font-semibold tracking-[0.08em]",
              verdict === "VALID" ? "text-cosmos-star" : "text-cosmos-err",
            )}
          >
            {verdict}
          </span>
        </div>
      </pre>
    </CosmosPanel>
  );
}
