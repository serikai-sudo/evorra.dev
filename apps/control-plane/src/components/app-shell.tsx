"use client";

import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { RoleChip, type OperatorRoleName } from "@mcpshield/ui/components/role-chip";
import { cn } from "@mcpshield/ui/lib/utils";
import type { Route } from "next";
import Link from "next/link";
import { usePathname } from "next/navigation";
import type { JSX, ReactNode } from "react";

import { BrandMark, NavIcon, type NavIconName } from "./nav-icons";

/**
 * The frame every protected screen sits in: navigation on the left, the screen on the right.
 *
 * A client component only because it needs the current path to mark the active item. Nothing
 * here decides access. The server layout reads the session, works out which items this operator
 * may use, and passes the list down, so an item that is missing is missing from the HTML. An
 * item rendered as disabled would still tell a reviewer that a governance screen exists and
 * would still be one devtools edit away from being clicked.
 */

export type NavEntry = {
  readonly id: NavIconName;
  readonly label: string;
  readonly href: Route;
};

export type ShellOperator = {
  readonly email: string;
  readonly role: OperatorRoleName;
};

export function AppShell({
  nav,
  operator,
  children,
}: {
  readonly nav: readonly NavEntry[];
  /** Absent until the visitor signs in. The footer then offers the way in instead of a name. */
  readonly operator: ShellOperator | undefined;
  readonly children: ReactNode;
}): JSX.Element {
  const pathname = usePathname();
  return (
    <div className="flex min-h-screen">
      <aside className="flex w-[248px] shrink-0 flex-col border-r border-beige-line bg-beige-surface">
        <div className="flex items-center gap-2.5 px-5 py-6 text-accent">
          <BrandMark />
          <span className="font-display text-[19px] font-bold tracking-[-0.02em] text-ink-strong">
            evorra
          </span>
        </div>

        <nav aria-label="Main" className="flex flex-1 flex-col gap-0.5 px-3">
          {nav.map((item) => {
            const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
            return (
              <Link
                key={item.id}
                href={item.href}
                aria-current={active ? "page" : undefined}
                className={cn(
                  "relative flex items-center gap-3 rounded-lg px-3 py-2 text-[13.5px] font-medium",
                  active
                    ? "bg-accent-soft text-ink-strong"
                    : "text-ink-muted hover:bg-beige-bg hover:text-ink",
                )}
              >
                {active ? (
                  <span
                    aria-hidden="true"
                    className="absolute top-1.5 bottom-1.5 left-0 w-[3px] rounded-full bg-accent"
                  />
                ) : null}
                <span className={active ? "text-accent" : "text-ink-dim"}>
                  <NavIcon name={item.id} />
                </span>
                {item.label}
              </Link>
            );
          })}
        </nav>

        <div className="border-t border-beige-line px-5 py-4">
          {operator === undefined ? (
            // Nobody can sign in until the next step, so the footer states the fact rather than
            // offering a link to a page that is not there.
            <span className="text-[12.5px] text-ink-soft">Not signed in</span>
          ) : (
            <>
              <div className="flex items-center gap-2.5">
                <span
                  aria-hidden="true"
                  className="flex size-8 items-center justify-center rounded-full bg-accent text-[12px] font-semibold text-beige-surface"
                >
                  {initials(operator.email)}
                </span>
                <span className="min-w-0 flex-1 truncate text-[13px] font-medium text-ink-strong">
                  {operator.email}
                </span>
              </div>
              <div className="mt-2.5 flex items-center justify-between">
                <RoleChip role={operator.role} />
                <Link href="/signout" className="text-[12px] text-ink-soft hover:text-ink">
                  Sign out
                </Link>
              </div>
            </>
          )}
        </div>
      </aside>

      <main className="min-w-0 flex-1">{children}</main>
    </div>
  );
}

/** Two letters from the address, because the deployment stores no display name. */
function initials(email: string): string {
  const local = email.split("@")[0] ?? email;
  const parts = local.split(/[._-]+/).filter((part) => part.length > 0);
  const letters = parts.length >= 2 ? `${parts[0] ?? ""}${parts[1] ?? ""}` : local;
  return letters.slice(0, 2).toUpperCase();
}

/** A screen header: the title, one line under it, and whatever the screen puts on the right. */
export function ScreenHeader({
  title,
  subtitle,
  mono,
  actions,
}: {
  readonly title: string;
  readonly subtitle?: string;
  readonly mono?: string;
  readonly actions?: ReactNode;
}): JSX.Element {
  return (
    <header className="flex flex-wrap items-start justify-between gap-4 border-b border-beige-line px-10 py-7">
      <div>
        <h1 className="font-display text-[28px] leading-[1.1] font-bold text-ink-strong">
          {title}
        </h1>
        {subtitle === undefined ? null : (
          <p className="mt-1.5 text-[14px] text-ink-muted">{subtitle}</p>
        )}
        {mono === undefined ? null : <MonoLabel className="mt-2">{mono}</MonoLabel>}
      </div>
      {actions === undefined ? null : <div className="flex items-center gap-3">{actions}</div>}
    </header>
  );
}
