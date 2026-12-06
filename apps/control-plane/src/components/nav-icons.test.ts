import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { BrandMark } from "./nav-icons";

/**
 * The brand mark is a bitmap from `/public`, one file per tone, and decorative: the word next to it
 * names the product, so the image carries an empty `alt` and no label of its own.
 */

function attribute(markup: string, name: string): string | undefined {
  return new RegExp(`\\s${name}="([^"]*)"`, "u").exec(markup)?.[1];
}

describe("BrandMark", () => {
  it("draws the blue bird on a light surface by default", () => {
    const markup = renderToStaticMarkup(createElement(BrandMark, {}));
    // React 19 puts a preload hint for the image ahead of the element itself.
    expect(markup).toMatch(/<img [^>]*\/>$/u);
    expect(attribute(markup, "src")).toBe("/bird-blue.png");
    expect(attribute(markup, "alt")).toBe("");
    expect(attribute(markup, "height")).toBe("22");
    expect(Number(attribute(markup, "width"))).toBeGreaterThan(22);
    expect(Number.isInteger(Number(attribute(markup, "width")))).toBe(true);
    expect(markup).not.toContain("aria-label");
    expect(markup).not.toContain("<svg");
  });

  it("draws the white bird on a dark surface, at the size it is given", () => {
    const markup = renderToStaticMarkup(createElement(BrandMark, { size: 24, tone: "dark" }));
    expect(attribute(markup, "src")).toBe("/bird-white.png");
    expect(attribute(markup, "height")).toBe("24");
    expect(Number.isInteger(Number(attribute(markup, "width")))).toBe(true);
    expect(attribute(markup, "alt")).toBe("");
  });
});
