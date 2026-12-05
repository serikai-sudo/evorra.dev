"use client";

import { cn, focusRing } from "@mcpshield/ui/lib/utils";
import Link from "next/link";
import { useSelectedLayoutSegment } from "next/navigation";
import type { JSX } from "react";

import { VERSION_TABS, versionHref } from "@/lib/version-tabs";

import { NavPending } from "./nav-pending";

/**
 * The tab bar of a policy version: eight links, one per route under the version.
 *
 * Links and not buttons, because each tab is a page the server renders, with its own address and
 * its own metadata. The active one is found structurally with `useSelectedLayoutSegment()`, which
 * names the child segment the layout is rendering (`null` for the index), so Rule is never marked
 * active on `/cedar` the way a prefix match on the pathname would mark it. Rendered by the
 * layout: inside a page the hook would see the page's own segment and always answer `null`.
 *
 * At a phone width the strip scrolls inside its own box and the page does not.
 */
export function VersionTabs({ versionNumber }: { readonly versionNumber: number }): JSX.Element {
  const segment = useSelectedLayoutSegment();
  return (
    <nav
      aria-label="Policy version"
      className="-mx-5 -mt-1 overflow-x-auto px-5 pt-1 sm:-mx-8 sm:px-8 lg:-mx-10 lg:px-10"
    >
      <ul className="flex min-w-max gap-5 sm:gap-6">
        {VERSION_TABS.map((tab) => {
          const active = tab.segment === segment;
          return (
            <li key={tab.key}>
              <Link
                href={versionHref(versionNumber, tab.segment)}
                aria-current={active ? "page" : undefined}
                className={cn(
                  "relative inline-flex min-h-10 items-center border-b-2 px-0.5 pt-2 pb-2.5 text-body font-semibold whitespace-nowrap",
                  focusRing,
                  active
                    ? "border-accent text-ink-strong"
                    : "border-transparent text-ink-muted hover:text-ink-strong",
                )}
              >
                {tab.label}
                <NavPending className="inset-x-0 -bottom-0.5 h-[2px]" />
              </Link>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}
