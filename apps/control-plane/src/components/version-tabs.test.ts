import { createElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

import { VERSION_TABS, versionHref } from "@/lib/version-tabs";

import { VersionTabs } from "./version-tabs";

/**
 * The tab bar of a policy version is eight links, and the active one is found from the segment the
 * layout is rendering, never from a prefix of the pathname. Rendered here as static markup with the
 * router hooks replaced: they are the only thing the component needs from Next.
 */

const segment = vi.hoisted(() => ({ current: null as string | null }));
/** Shared with `NavPending`, which reads the link status of the tab it sits in. */
const linkStatus = vi.hoisted(() => ({ pending: false }));

vi.mock("next/navigation", () => ({
  useSelectedLayoutSegment: () => segment.current,
}));

vi.mock("next/link", () => ({
  default: ({
    href,
    children,
    ...rest
  }: {
    readonly href: string;
    readonly children: ReactNode;
    readonly [key: string]: unknown;
  }) => createElement("a", { href, ...rest }, children),
  useLinkStatus: () => ({ pending: linkStatus.pending }),
}));

function render(versionNumber: number, active: string | null, pending = false): string {
  segment.current = active;
  linkStatus.pending = pending;
  return renderToStaticMarkup(createElement(VersionTabs, { versionNumber }));
}

function hrefs(markup: string): readonly string[] {
  return [...markup.matchAll(/\shref="([^"]*)"/gu)].flatMap((match) =>
    match[1] === undefined ? [] : [match[1]],
  );
}

function current(markup: string): readonly string[] {
  return [...markup.matchAll(/<a [^>]*aria-current="page"[^>]*>([^<]*)<\/a>/gu)].flatMap((match) =>
    match[1] === undefined ? [] : [match[1]],
  );
}

describe("the version tab bar", () => {
  it("names eight routes in the order of the screen", () => {
    expect(VERSION_TABS.map((tab) => tab.label)).toEqual([
      "Rule",
      "Cedar",
      "Four layers",
      "Attacks",
      "Proof",
      "Coverage",
      "Evidence",
      "History",
    ]);
    expect(versionHref(7, null)).toBe("/policies/7");
    expect(versionHref(7, "attacks")).toBe("/policies/7/attacks");
    expect(Object.isFrozen(VERSION_TABS)).toBe(true);
  });

  it("links every tab of the version it is given", () => {
    const markup = render(12, null);
    expect(hrefs(markup)).toEqual([
      "/policies/12",
      "/policies/12/cedar",
      "/policies/12/layers",
      "/policies/12/attacks",
      "/policies/12/proof",
      "/policies/12/coverage",
      "/policies/12/evidence",
      "/policies/12/history",
    ]);
    expect(markup).toContain('aria-label="Policy version"');
    expect(markup).toMatch(/<nav /u);
    expect(markup).toContain("overflow-x-auto");
  });

  it("marks the index as Rule and a child segment as its tab, and never two at once", () => {
    expect(current(render(3, null))).toEqual(["Rule"]);
    expect(current(render(3, "attacks"))).toEqual(["Attacks"]);
    expect(current(render(3, "history"))).toEqual(["History"]);
    // A segment that is not a tab marks nothing: there is no "closest" tab.
    expect(current(render(3, "nope"))).toEqual([]);
  });

  it("gives the active link the accent underline and the rest a transparent one", () => {
    const markup = render(3, "cedar");
    const links = [...markup.matchAll(/<a [^>]*>/gu)].map((match) => match[0]);
    expect(links).toHaveLength(8);
    const active = links.filter((link) => link.includes('aria-current="page"'));
    expect(active).toHaveLength(1);
    expect(active[0]).toContain("border-accent");
    for (const link of links.filter((link) => !link.includes("aria-current"))) {
      expect(link).toContain("border-transparent");
      expect(link).toContain("focus-visible:ring-accent-ring");
    }
  });

  it("wears the pending bar only while a navigation is in flight", () => {
    // Idle is the resting state of the strip: no extra element at all.
    expect(render(3, null)).not.toContain("animate-pulse");
    // While pending every tab carries one absolutely positioned bar, so the strip does not
    // change size and nothing on the page moves.
    const markup = render(3, null, true);
    const bars = [
      ...markup.matchAll(/<span aria-hidden="true" class="[^"]*animate-pulse[^"]*">/gu),
    ];
    expect(bars).toHaveLength(8);
    expect(bars[0]?.[0]).toContain("absolute");
    expect(bars[0]?.[0]).toContain("bg-accent");
  });
});
