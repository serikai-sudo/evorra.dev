import { cn } from "@mcpshield/ui/lib/utils";
import type { JSX } from "react";

import {
  FIRST_ADMIN_COMMAND,
  FIRST_ADMIN_COMMAND_NOTE,
  FIRST_ADMIN_STEPS,
} from "@/lib/access-view";

/**
 * The first admin, as a procedure.
 *
 * Two elements, both lifted from the reference the user supplied: a list whose steps carry a marked
 * tile and are separated by hairlines, and a terminal panel on a near-black ground. They are here
 * because this is the one block on a public page addressed to somebody who will run something, and
 * a procedure that looks like the prose around it does not read as a procedure.
 *
 * The turquoise appears twice, in two values, because it has to: `step-mark` is 5.5:1 on the tile
 * and 2.8:1 on the panel, so the panel uses `code-accent`. `styles.test.ts` asserts both, and
 * asserts that the first one fails on the panel, so the pair cannot quietly be collapsed into one.
 *
 * No copy button, though the reference has one. `CopyButton` is a ghost `Button` plus a live region
 * in `ink-soft`, which is 2:1 on this panel and cannot be restyled from outside the primitive, so
 * shipping it here would mean an invisible control and an unreadable "Copied". It would also put a
 * client component into both public pages, which this block was already simplified once to avoid.
 * The command is selectable text instead.
 */
/**
 * The command, split where its placeholders start, so the panel colours them without holding a
 * second copy of the text. Written out in JSX it would drift from the constant the test pins.
 */
const PLACEHOLDERS_AT = FIRST_ADMIN_COMMAND.indexOf("<");
const COMMAND_HEAD = FIRST_ADMIN_COMMAND.slice(0, PLACEHOLDERS_AT);
const COMMAND_ARGS = FIRST_ADMIN_COMMAND.slice(PLACEHOLDERS_AT);

export function InstallSteps(): JSX.Element {
  return (
    <div className="mt-6">
      <ol className="rounded-2xl border border-line bg-surface">
        {FIRST_ADMIN_STEPS.map((step, index) => (
          <li
            key={step.n}
            className={cn("flex gap-4 px-5 py-5 sm:px-6", index > 0 && "border-t border-line")}
          >
            <span
              aria-hidden="true"
              className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-step-tile font-mono text-sm text-step-mark"
            >
              {step.n}
            </span>
            <div className="min-w-0">
              <h4 className="font-display text-body-lg font-semibold text-ink-strong">
                {step.title}
              </h4>
              <p className="mt-1 text-sm text-ink-muted">{step.body}</p>
            </div>
          </li>
        ))}
      </ol>

      <div className="mt-4 overflow-hidden rounded-2xl bg-code-bg">
        <div className="flex items-center justify-between gap-3 px-4 py-2.5 sm:px-5">
          <span className="font-mono text-label text-code-dim uppercase">on the server, once</span>
        </div>
        {/*
          The command is wider than a phone, so it scrolls inside its own panel. Letting it widen
          the page instead would put a sideways scrollbar on the whole landing at 360px.
        */}
        <div className="overflow-x-auto px-4 pb-4 sm:px-5">
          <pre className="font-mono text-sm whitespace-pre">
            <code>
              <span className="mr-4 text-code-dim select-none">01</span>
              <span className="text-code-text">{COMMAND_HEAD}</span>
              <span className="text-code-accent">{COMMAND_ARGS}</span>
            </code>
          </pre>
        </div>
      </div>
      <p className="mt-2 text-sm text-ink-dim">{FIRST_ADMIN_COMMAND_NOTE}</p>
    </div>
  );
}
