import { cn } from "@mcpshield/ui/lib/utils";
import type { Route } from "next";
import Link from "next/link";
import type { JSX } from "react";

export type NavSection = "policies" | "servers" | "reports" | "activity";

const NAV: readonly { readonly id: NavSection; readonly label: string; readonly href: Route }[] = [
  { id: "policies", label: "Policies", href: "/policies" },
  // v1 has one live server and one report and no list pages: the nav opens them directly.
  { id: "servers", label: "Live servers", href: "/servers/credit-dossier" },
  { id: "reports", label: "Reports", href: "/evidence/credit-dossier" },
  { id: "activity", label: "Activity", href: "/activity" },
];

export function TopBar({ active }: { readonly active: NavSection }): JSX.Element {
  return (
    <header className="flex items-center justify-between border-b border-beige-line px-12 py-5">
      <div className="flex items-center gap-10">
        <Link
          href="/policies"
          className="font-serif text-[28px] leading-none tracking-[-0.5px] text-swamp-500"
        >
          evorra
        </Link>
        <nav aria-label="Main" className="flex gap-7 text-sm font-medium">
          {NAV.map((item) => (
            <Link
              key={item.id}
              href={item.href}
              aria-current={item.id === active ? "page" : undefined}
              className={cn(
                item.id === active
                  ? "border-b-2 border-swamp-500 pb-1 text-ink-900"
                  : "text-ink-600",
              )}
            >
              {item.label}
            </Link>
          ))}
        </nav>
      </div>
      <div className="flex items-center gap-4">
        <span className="text-[13px] text-ink-600">Security team · Astana HQ</span>
        <div
          aria-hidden="true"
          className="flex size-9 items-center justify-center rounded-full bg-swamp-500 text-[13px] font-semibold text-beige-bg"
        >
          AS
        </div>
      </div>
    </header>
  );
}

/** "Policies / New policy": the trail above a page title. */
export function Breadcrumb({
  parent,
  href,
  current,
}: {
  readonly parent: string;
  readonly href: Route;
  readonly current: string;
}): JSX.Element {
  return (
    <nav aria-label="Breadcrumb" className="px-12 pt-7 text-[13px] text-ink-600">
      <Link href={href} className="text-ink-900 hover:text-swamp-500">
        {parent}
      </Link>
      <span aria-hidden="true">&nbsp;&nbsp;/&nbsp;&nbsp;</span>
      <span className="text-ink-900">{current}</span>
    </nav>
  );
}
