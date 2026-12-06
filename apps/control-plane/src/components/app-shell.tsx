"use client";

import { buttonClassName } from "@mcpshield/ui/components/button";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { RoleChip, type OperatorRoleName } from "@mcpshield/ui/components/role-chip";
import { Tooltip } from "@mcpshield/ui/components/tooltip";
import { cn, focusRing } from "@mcpshield/ui/lib/utils";
import type { Route } from "next";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useRef, useState, type JSX, type ReactNode } from "react";

import { operatorInitials } from "@/lib/operators";

import { BrandMark, MenuIcon, NavIcon, type NavIconName } from "./nav-icons";
import { NavPending } from "./nav-pending";
import { SignOutButton } from "./sign-out-button";

/**
 * The frame every protected screen sits in: navigation on the left, the screen on the right.
 *
 * A client component only because it needs the current path to mark the active item and a bit
 * of state for the drawer. Nothing here decides access. The server layout reads the session,
 * works out which items this operator may use, and passes the list down, so an item that is
 * missing is missing from the HTML. An item rendered as disabled would still tell a reviewer that
 * a governance screen exists and would still be one devtools edit away from being clicked.
 *
 * One `<nav aria-label="Main">` at every width. Below `lg` the same aside slides in as a drawer
 * over a backdrop; it is never duplicated, so there is one navigation landmark and one list of
 * links for a screen reader and for a test.
 */

export type NavEntry = {
  readonly id: NavIconName;
  readonly label: string;
  readonly href: Route;
};

export type ShellOperator = {
  readonly workspaceName?: string;
  readonly email: string;
  readonly role: OperatorRoleName;
};

const NAV_ID = "app-nav";

function Brand(): JSX.Element {
  return (
    <span className="flex items-center gap-2.5">
      <BrandMark />
      <span className="font-display text-h3 font-bold text-ink-strong">evorra</span>
    </span>
  );
}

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
  const [open, setOpen] = useState(false);
  const toggle = useRef<HTMLButtonElement>(null);
  const closer = useRef<HTMLButtonElement>(null);
  const wasOpen = useRef(false);

  // Escape closes the drawer. Focus goes to its close button when it opens, and back to the
  // toggle when it closes, so a keyboard user is never left on an element that just vanished.
  useEffect(() => {
    if (!open) {
      if (wasOpen.current) {
        toggle.current?.focus();
      }
      wasOpen.current = false;
      return undefined;
    }
    wasOpen.current = true;
    closer.current?.focus();
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === "Escape") {
        setOpen(false);
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  const close = (): void => {
    setOpen(false);
  };

  return (
    <div className="flex min-h-screen flex-col lg:flex-row">
      <a
        href="#main"
        className={cn(
          "sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-[70] focus:rounded-lg focus:bg-accent focus:px-4 focus:py-2 focus:text-body focus:font-medium focus:text-accent-fg",
          focusRing,
        )}
      >
        Skip to content
      </a>

      <header className="sticky top-0 z-30 flex h-14 items-center justify-between border-b border-line bg-surface px-4 lg:hidden">
        <Brand />
        <button
          ref={toggle}
          type="button"
          aria-expanded={open}
          aria-controls={NAV_ID}
          onClick={() => {
            setOpen((previous) => !previous);
          }}
          className={cn(buttonClassName({ variant: "ghost", size: "sm" }), "min-w-10 px-2")}
        >
          <MenuIcon open={open} />
          <span className="sr-only">Menu</span>
        </button>
      </header>

      {open ? (
        <div
          aria-hidden="true"
          onClick={close}
          className="fixed inset-0 z-40 bg-ink-strong/40 lg:hidden"
        />
      ) : null}

      <aside
        id={NAV_ID}
        data-open={open}
        className={cn(
          "fixed inset-y-0 left-0 z-50 flex w-[272px] max-w-[85vw] flex-col border-r border-line bg-surface",
          // Only the transform animates. A transitioned `visibility` computes as `hidden` at the
          // first frame of hidden → visible, and the focus() the effect places on the close button
          // in that frame is refused; so the drawer slides in, and on close it hides at once.
          "motion-safe:transition-transform motion-safe:duration-200",
          open ? "visible translate-x-0" : "invisible -translate-x-full",
          "lg:visible lg:static lg:z-auto lg:w-[248px] lg:max-w-none lg:shrink-0 lg:translate-x-0",
        )}
      >
        <div className="flex items-center justify-between px-5 py-4 lg:py-6">
          <Brand />
          <button
            ref={closer}
            type="button"
            onClick={close}
            className={cn(
              buttonClassName({ variant: "ghost", size: "sm" }),
              "min-w-10 px-2 lg:hidden",
            )}
          >
            <MenuIcon open />
            <span className="sr-only">Close navigation</span>
          </button>
        </div>

        <nav aria-label="Main" className="flex flex-1 flex-col gap-0.5 overflow-y-auto px-3">
          {nav.map((item) => {
            const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
            return (
              <Link
                key={item.id}
                href={item.href}
                aria-current={active ? "page" : undefined}
                onClick={close}
                className={cn(
                  "relative flex min-h-10 items-center gap-3 rounded-lg px-3 py-2 text-body font-medium",
                  focusRing,
                  active
                    ? "bg-accent-soft text-ink-strong"
                    : "text-ink-muted hover:bg-surface-2 hover:text-ink",
                )}
              >
                {active ? (
                  <span
                    aria-hidden="true"
                    className="absolute top-1.5 bottom-1.5 left-0 w-[3px] rounded-full bg-accent"
                  />
                ) : null}
                <span className={active ? "text-accent" : "text-ink-soft"}>
                  <NavIcon name={item.id} />
                </span>
                {item.label}
                <NavPending className="inset-x-3 bottom-1 h-[2px]" />
              </Link>
            );
          })}
        </nav>

        <div className="border-t border-line px-4 py-4">
          {operator === undefined ? (
            <Link
              href="/signin"
              className={buttonClassName({ variant: "secondary", size: "sm", block: true })}
            >
              Sign in
            </Link>
          ) : (
            <>
              {operator.workspaceName ? (
                <Link
                  href="/signin/workspaces"
                  className="mb-3 block truncate text-sm font-medium text-accent-strong hover:underline"
                >
                  Workspace · {operator.workspaceName}
                </Link>
              ) : null}
              <div className="flex items-center gap-2.5">
                <span
                  aria-hidden="true"
                  className="flex size-8 shrink-0 items-center justify-center rounded-full bg-accent text-sm font-semibold text-accent-fg"
                >
                  {operatorInitials(operator.email)}
                </span>
                <Tooltip text={operator.email} className="min-w-0 flex-1">
                  <span
                    data-testid="operator-email"
                    className="block min-w-0 flex-1 truncate text-sm font-medium text-ink-strong"
                  >
                    {operator.email}
                  </span>
                </Tooltip>
              </div>
              <div className="mt-2.5 flex items-center justify-between gap-2">
                <RoleChip role={operator.role} />
                <SignOutButton />
              </div>
            </>
          )}
        </div>
      </aside>

      <main id="main" tabIndex={-1} className="min-w-0 flex-1 outline-none">
        {/*
          The screen settles in instead of appearing in one frame. A CSS animation only plays when
          the element mounts, so the key is the path: a real navigation remounts this wrapper and
          the animation runs, while `router.refresh()` and a `?before=` page keep the same path and
          so keep the same key — the live feed and the attack run still land under the reader
          without the screen blinking at them.

          The wrapper and not `<main>` itself: `#main` is the skip link's target and the element the
          skip link focuses, so its identity has to survive a navigation.

          Not a view transition. `@view-transition { navigation: auto }` governs cross-document
          navigation, and every move inside this group is a same-document one, so the rule would
          never fire; React's `<ViewTransition>` is on the experimental channel, and the react pin
          here is exact.
        */}
        <div key={pathname} className="motion-safe:animate-screen-in">
          {children}
        </div>
      </main>
    </div>
  );
}

export type Crumb = { readonly label: string; readonly href?: Route };

/**
 * A screen header: the title, one line under it, and whatever the screen puts on the right.
 * `breadcrumbs` names the path to a detail screen; `back` is the one-link version of it. `tabs`
 * is a row of section links a hub screen hangs under its title; it is pulled down over the
 * header's padding so an active tab's underline sits on the header's own border.
 */
export function ScreenHeader({
  title,
  subtitle,
  mono,
  actions,
  breadcrumbs,
  back,
  tabs,
}: {
  readonly title: string;
  readonly subtitle?: string;
  readonly mono?: string;
  readonly actions?: ReactNode;
  readonly breadcrumbs?: readonly Crumb[];
  readonly back?: { readonly label: string; readonly href: Route };
  readonly tabs?: ReactNode;
}): JSX.Element {
  return (
    <header className="border-b border-line px-5 py-5 sm:px-8 lg:px-10 lg:py-7">
      {breadcrumbs === undefined ? null : (
        <nav aria-label="Breadcrumb" className="mb-3">
          <ol className="flex flex-wrap items-center gap-1.5 text-sm text-ink-muted">
            {breadcrumbs.map((crumb, index) => {
              const last = index === breadcrumbs.length - 1;
              return (
                <li key={crumb.label} className="flex items-center gap-1.5">
                  {index === 0 ? null : <span aria-hidden="true">/</span>}
                  {crumb.href !== undefined && !last ? (
                    <Link
                      href={crumb.href}
                      className={cn("relative rounded hover:text-ink-strong", focusRing)}
                    >
                      {crumb.label}
                      <NavPending className="inset-x-0 -bottom-0.5 h-[2px]" />
                    </Link>
                  ) : (
                    <span
                      aria-current={last ? "page" : undefined}
                      className={last ? "text-ink-strong" : undefined}
                    >
                      {crumb.label}
                    </span>
                  )}
                </li>
              );
            })}
          </ol>
        </nav>
      )}
      {back === undefined ? null : (
        <Link
          href={back.href}
          className={cn(
            "relative mb-3 inline-flex min-h-8 items-center gap-1.5 rounded text-sm font-medium text-accent hover:text-accent-strong",
            focusRing,
          )}
        >
          <span aria-hidden="true">←</span>
          {back.label}
          <NavPending className="inset-x-0 bottom-1 h-[2px]" />
        </Link>
      )}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <h1 className="font-display text-h1 font-bold text-ink-strong">{title}</h1>
          {subtitle === undefined ? null : (
            <p className="mt-1.5 max-w-[72ch] text-body text-ink-muted">{subtitle}</p>
          )}
          {mono === undefined ? null : <MonoLabel className="mt-2 break-all">{mono}</MonoLabel>}
        </div>
        {actions === undefined ? null : (
          <div className="flex flex-wrap items-center gap-3">{actions}</div>
        )}
      </div>
      {tabs === undefined ? null : <div className="mt-4 -mb-5 lg:-mb-7">{tabs}</div>}
    </header>
  );
}
