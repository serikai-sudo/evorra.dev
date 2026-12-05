import { Card } from "@mcpshield/ui/components/card";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { cn } from "@mcpshield/ui/lib/utils";
import type { JSX } from "react";

import {
  ACCESS_FAQ,
  ACCESS_HEADING,
  ACCESS_LEAD,
  ACCESS_STEPS,
  ADMIN_FAQ,
  ADMIN_HEADING,
  ADMIN_LEAD,
  ADMIN_STEPS,
  FIRST_ADMIN_BODY,
  FIRST_ADMIN_HEADING,
  type AccessQuestion,
  type AccessStep,
} from "@/lib/access-view";

/**
 * How somebody gets an account, on the two pages a visitor without one can open.
 *
 * Nothing here links into the console. `/policies`, `/activity`, `/governance`, `/agents` and
 * `/policies/new` all bounce a visitor to sign in, and sending them there from the one block that
 * explains why they cannot sign in yet would be the broken promise both public pages are written
 * to avoid. The Team screen is named in words and not linked for the same reason.
 *
 * `surface` picks the heading sizes and nothing else: `text-display` beside the landing's other
 * section headings, `text-h2` beside the ones the docs page sets for itself.
 *
 * The questions are a plain `<dl>` on both pages, and they are open. Collapsing them on the
 * landing was tried and measured: a `Disclosure` is a client component, a static import of one
 * puts it in the module graph of every page that renders this block, and both `/` and `/docs`
 * gained 10 kB of first-load JavaScript for an accordion only one of them drew. Neither public
 * page ships a line of client JavaScript of its own, and eight short answers are not worth being
 * the first thing that does.
 */
export function GettingAccess({ surface }: { readonly surface: "landing" | "docs" }): JSX.Element {
  // The landing block is as wide as the card grids above and below it, so a single column of
  // questions would leave half the row empty. The docs page is 860px and reads as prose.
  const twoUp = surface === "landing" ? "sm:grid-cols-2" : undefined;
  const subheading = cn(
    "mt-12 font-display font-bold text-ink-strong",
    surface === "landing" ? "text-h2" : "text-h3",
  );
  return (
    <>
      <MonoLabel>getting access</MonoLabel>
      <h2
        className={cn(
          "mt-3 font-display font-bold text-ink-strong",
          surface === "landing" ? "max-w-[18ch] text-display" : "mb-4 text-h2",
        )}
      >
        {ACCESS_HEADING}
      </h2>
      <p className="mt-4 max-w-[64ch] text-body-lg text-ink-muted">{ACCESS_LEAD}</p>

      <Steps steps={ACCESS_STEPS} className="mt-6 sm:grid-cols-2" />
      <Questions questions={ACCESS_FAQ} className={cn("mt-7", twoUp)} />

      <h3 className={subheading}>{ADMIN_HEADING}</h3>
      <p className="mt-3 max-w-[64ch] text-body-lg text-ink-muted">{ADMIN_LEAD}</p>

      <Steps steps={ADMIN_STEPS} className="mt-6 md:grid-cols-3" />
      <h3 className={subheading}>{FIRST_ADMIN_HEADING}</h3>
      {FIRST_ADMIN_BODY.map((paragraph) => (
        <p key={paragraph} className="mt-3 max-w-[64ch] text-body-lg text-ink-muted">
          {paragraph}
        </p>
      ))}

      <Questions questions={ADMIN_FAQ} className={cn("mt-7", twoUp)} />
    </>
  );
}

/**
 * Two across rather than one per step: the docs page is 860px at its widest, where four columns
 * would leave each body eight lines tall, and 2 by 2 reads the same on both pages.
 */
function Steps({
  steps,
  className,
}: {
  readonly steps: readonly AccessStep[];
  readonly className: string;
}): JSX.Element {
  return (
    <div className={cn("grid gap-4", className)}>
      {steps.map((step) => (
        <Card key={step.n} className="px-5 py-5">
          <div className="font-mono text-label text-accent">{step.n}</div>
          <h3 className="mt-2.5 font-display text-body-lg font-semibold text-ink-strong">
            {step.title}
          </h3>
          <p className="mt-2 text-sm text-ink-muted">{step.body}</p>
        </Card>
      ))}
    </div>
  );
}

function Questions({
  questions,
  className,
}: {
  readonly questions: readonly AccessQuestion[];
  readonly className: string;
}): JSX.Element {
  return (
    <dl className={cn("grid gap-x-10 gap-y-6", className)}>
      {questions.map((item) => (
        <div key={item.q}>
          <dt className="font-display text-body-lg font-semibold text-ink-strong">{item.q}</dt>
          <dd className="mt-1.5 max-w-[68ch] text-body text-ink-muted">{item.a}</dd>
        </div>
      ))}
    </dl>
  );
}
