import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

import { NavPending } from "./nav-pending";

/**
 * The pending mark of a link. Two things matter and neither is visible to the design guard: that it
 * renders nothing at all while the link is idle, and that what it renders while pending is one
 * absolutely positioned, decorative element — because a mark that took up space would move the page
 * on every click, which is the jumpiness this whole slice exists to remove.
 *
 * `useLinkStatus` is the only thing the component needs from Next, so that is the only thing
 * replaced here.
 */

const linkStatus = vi.hoisted(() => ({ pending: false }));

vi.mock("next/link", () => ({
  useLinkStatus: () => ({ pending: linkStatus.pending }),
}));

function render(pending: boolean, className?: string): string {
  linkStatus.pending = pending;
  return renderToStaticMarkup(
    createElement(NavPending, className === undefined ? {} : { className }),
  );
}

describe("the pending mark of a link", () => {
  it("renders nothing while the link is idle", () => {
    expect(render(false)).toBe("");
    expect(render(false, "inset-x-3 bottom-1 h-[2px]")).toBe("");
  });

  it("renders one decorative element while the link is pending", () => {
    const markup = render(true);
    expect([...markup.matchAll(/<span/gu)]).toHaveLength(1);
    expect(markup).toContain('aria-hidden="true"');
    // Nothing to read and nothing to click: the browser already announces the navigation.
    expect(markup).toMatch(/^<span [^>]*><\/span>$/u);
    expect(markup).not.toContain("role=");
    expect(markup).toContain("pointer-events-none");
  });

  it("takes no space, in the accent, with the pulse only when motion is welcome", () => {
    const markup = render(true);
    expect(markup).toContain("absolute");
    expect(markup).toContain("bg-accent");
    expect(markup).toContain("motion-safe:animate-pulse");
  });

  it("wears the edge its caller asked for", () => {
    expect(render(true, "inset-x-3 bottom-1 h-[2px]")).toContain("inset-x-3 bottom-1 h-[2px]");
    expect(render(true, "inset-x-0 -bottom-0.5 h-[2px]")).toContain(
      "inset-x-0 -bottom-0.5 h-[2px]",
    );
  });

  it("renders the same bytes for the same input", () => {
    const once = render(true, "inset-x-3 bottom-1 h-[2px]");
    for (let index = 0; index < 10; index += 1) {
      expect(render(true, "inset-x-3 bottom-1 h-[2px]")).toBe(once);
    }
  });
});
