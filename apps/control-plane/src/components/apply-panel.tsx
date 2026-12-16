import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import type { JSX } from "react";

import { BrandMark } from "@/components/nav-icons";
import { COSMOS } from "@/components/sign-in-panel";
import { PANEL_FOOTNOTE, PIPELINE_STEPS } from "@/lib/apply-view";

/**
 * The left half of `/apply`: what happens to an application after it is sent, in the order the
 * pipeline runs it. Server-rendered; nothing here changes with the request.
 *
 * Not a heading, like the sign-in panel: the page's one `h1` is the form's title. The steps are an
 * ordered list, so a screen reader hears "list, four items" and the numbers in the circles are
 * decoration over the list's own order.
 */
export function ApplyPanel(): JSX.Element {
  const last = PIPELINE_STEPS.length - 1;
  return (
    <aside
      aria-label="About the application"
      style={{ backgroundImage: COSMOS }}
      className="flex flex-col justify-between gap-10 bg-cosmos-bg bg-cover bg-center px-5 py-5 text-cosmos-text sm:px-8 lg:min-h-screen lg:p-10"
    >
      <div className="flex flex-col gap-10">
        <div className="flex items-center gap-2.5 text-cosmos-star">
          <BrandMark size={24} />
          <span className="font-display text-h3 font-bold text-cosmos-text">evorra</span>
        </div>
        <div className="hidden flex-col gap-4 lg:flex">
          <MonoLabel tone="cosmos">Tenant application</MonoLabel>
          <p className="font-display text-display font-bold">Apply to run on evorra</p>
          <p className="max-w-[46ch] text-body-lg text-cosmos-text-muted">
            Your company asks for a workspace; the platform decides. Every applicant is screened
            before a person ever sees the request.
          </p>
        </div>
        <div className="hidden flex-col gap-5 lg:flex">
          <MonoLabel tone="cosmos">What happens next</MonoLabel>
          <ol className="flex flex-col" data-testid="apply-steps">
            {PIPELINE_STEPS.map((step, index) => (
              <li key={step.title} className="relative flex gap-3.5 pb-6 last:pb-0">
                {index === last ? null : (
                  <span
                    aria-hidden="true"
                    className="absolute top-7 bottom-0 left-[11px] w-px bg-cosmos-line"
                  />
                )}
                <span
                  aria-hidden="true"
                  className={
                    index === last
                      ? "relative flex size-6 shrink-0 items-center justify-center rounded-full bg-cosmos-ok font-mono text-sm font-bold text-cosmos-bg"
                      : "relative flex size-6 shrink-0 items-center justify-center rounded-full bg-accent font-mono text-sm font-bold text-accent-fg"
                  }
                >
                  {index + 1}
                </span>
                <div className="flex flex-col gap-1">
                  <p className="text-body font-semibold text-cosmos-text">{step.title}</p>
                  <p className="max-w-[48ch] text-sm text-cosmos-text-muted">{step.body}</p>
                </div>
              </li>
            ))}
          </ol>
        </div>
      </div>
      <p className="hidden max-w-[52ch] text-sm text-cosmos-text-muted lg:block">
        {PANEL_FOOTNOTE}
      </p>
    </aside>
  );
}
