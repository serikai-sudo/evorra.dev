import type { ReactNode } from "react";

/** A titled block of a screen: an `h2`, one line under it, and whatever sits on the right. */
export function Section({
  title,
  note,
  actions,
  className,
  children,
}: {
  readonly title: string;
  readonly note?: string;
  readonly actions?: ReactNode;
  readonly className?: string;
  readonly children: ReactNode;
}): ReactNode {
  return (
    <section className={className}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="font-display text-h3 font-bold text-ink-strong">{title}</h2>
          {note === undefined ? null : (
            <p className="mt-1 max-w-[80ch] text-sm text-ink-muted">{note}</p>
          )}
        </div>
        {actions === undefined ? null : (
          <div className="flex flex-wrap items-center gap-2">{actions}</div>
        )}
      </div>
      <div className="mt-3.5">{children}</div>
    </section>
  );
}
