import { describe, expect, it } from "vitest";

import { cn, TYPE_SCALE } from "./utils";

describe("cn", () => {
  it("keeps a type-scale size next to a text colour", () => {
    // Without the extended config tailwind-merge reads `text-body` as a colour and drops it.
    for (const step of TYPE_SCALE) {
      expect(cn(`text-${step}`, "text-ink-muted")).toBe(`text-${step} text-ink-muted`);
    }
  });

  it("lets a later size win over an earlier one", () => {
    expect(cn("text-sm", "text-body")).toBe("text-body");
    expect(cn("text-h1 font-bold", "text-h2")).toBe("font-bold text-h2");
  });

  it("still resolves ordinary conflicts", () => {
    expect(cn("px-4", "px-3")).toBe("px-3");
    expect(cn("bg-accent", false, undefined, "bg-surface")).toBe("bg-surface");
  });
});
