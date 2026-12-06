"use client";

import { useId, useState, type ReactNode } from "react";

import { cn, focusRing } from "../lib/utils";

/**
 * One collapsible panel: a heading that is a button, and the region it shows or hides.
 *
 * The APG disclosure pattern, nothing more — a native `<button>` gives Enter and Space for free,
 * `aria-expanded` says which way it is, `aria-controls` names the region and the region names the
 * button back. The panel is hidden with the `hidden` attribute, so a closed panel is out of the
 * tab order and the accessibility tree, not merely off screen. Uncontrolled: the caller says how it
 * starts (`defaultOpen`) and the panel keeps its own state from there.
 *
 * It owns no surface of its own: the caller puts it on a `Card padded={false}` (so the heading row
 * runs edge to edge) and the focus ring is not clipped because the card has no `overflow-hidden`.
 */
export function Disclosure({
  title,
  meta,
  defaultOpen = false,
  headingLevel = 3,
  className,
  children,
}: {
  readonly title: string;
  /** A short line after the title: a count, a version, a verdict. */
  readonly meta?: ReactNode;
  readonly defaultOpen?: boolean;
  /** The heading the button sits in; `3` under a `Section`, `2` when the panel is a section. */
  readonly headingLevel?: 2 | 3;
  readonly className?: string;
  readonly children: ReactNode;
}): ReactNode {
  const [open, setOpen] = useState(defaultOpen);
  const id = useId();
  const buttonId = `${id}-button`;
  const panelId = `${id}-panel`;
  const Heading = headingLevel === 2 ? "h2" : "h3";

  return (
    <div className={className}>
      <Heading className="m-0">
        <button
          type="button"
          id={buttonId}
          aria-expanded={open}
          aria-controls={panelId}
          onClick={() => {
            setOpen((value) => !value);
          }}
          className={cn(
            "flex w-full cursor-pointer items-center gap-3 rounded-2xl px-5 py-4 text-left sm:px-6",
            focusRing,
          )}
        >
          <svg
            aria-hidden="true"
            focusable="false"
            viewBox="0 0 16 16"
            fill="none"
            strokeWidth={1.5}
            strokeLinecap="round"
            strokeLinejoin="round"
            className={cn(
              "size-4 shrink-0 stroke-ink-muted transition-transform motion-reduce:transition-none",
              open && "rotate-90",
            )}
          >
            <path d="M6 4l4 4-4 4" />
          </svg>
          <span className="min-w-0 flex-1 font-display text-h3 font-bold text-ink-strong">
            {title}
          </span>
          {meta === undefined ? null : (
            <span className="shrink-0 text-sm text-ink-muted">{meta}</span>
          )}
        </button>
      </Heading>
      <div
        id={panelId}
        role="region"
        aria-labelledby={buttonId}
        hidden={!open}
        className="border-t border-line-soft px-5 py-4 sm:px-6"
      >
        {children}
      </div>
    </div>
  );
}
