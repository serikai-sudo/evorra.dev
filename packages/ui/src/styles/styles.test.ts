import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

/**
 * The stylesheets carry two rules that nothing else checks.
 *
 * The first is air-gapped delivery. A single `https://` in a stylesheet means the page tries to
 * reach the internet, and in a bank's closed network that is not a slow font, it is a missing
 * one. The rule is easy to break by pasting a snippet, so it is checked here rather than trusted.
 *
 * The second is that the palette is closed. `--color-*: initial` drops Tailwind's own colors, so
 * a class like `text-ink-dim` only exists if the token exists. A missing token does not fail the
 * build; it renders as no color at all.
 */

function read(name: string): string {
  return readFileSync(fileURLToPath(new URL(`./${name}`, import.meta.url)), "utf8");
}

const TOKENS = read("tokens.css");
const TYPOGRAPHY = read("typography.css");
const INDEX = read("index.css");

describe("the stylesheets", () => {
  it("fetch nothing from the network", () => {
    for (const [name, css] of [
      ["tokens.css", TOKENS],
      ["typography.css", TYPOGRAPHY],
      ["index.css", INDEX],
    ] as const) {
      expect(css, name).not.toMatch(/https?:\/\//);
      expect(css, name).not.toContain("fonts.googleapis.com");
      expect(css, name).not.toContain("cdn.");
    }
  });

  it("load every font face from a package in node_modules", () => {
    const sources = [...TYPOGRAPHY.matchAll(/src: url\("([^"]+)"\)/g)].map((match) => match[1]);
    expect(sources.length).toBeGreaterThan(0);
    for (const source of sources) {
      // `~` is a module request: the app's bundler resolves it from its own dependencies.
      expect(source).toMatch(/^~@fontsource\//);
    }
  });

  it("declare a face for every weight the design asks of each family", () => {
    const expected: readonly [string, readonly number[]][] = [
      ["Space Grotesk", [400, 500, 600, 700]],
      ["Inter", [400, 500, 600, 700]],
      ["JetBrains Mono", [400, 500]],
    ];
    for (const [family, weights] of expected) {
      for (const weight of weights) {
        const face = new RegExp(
          `font-family: "${family}";[\\s\\S]{0,120}?font-weight: ${String(weight)};`,
        );
        expect(TYPOGRAPHY, `${family} ${String(weight)}`).toMatch(face);
      }
    }
  });

  it("name a family in each font token that the stylesheet actually loads", () => {
    for (const [token, family] of [
      ["--font-display", "Space Grotesk"],
      ["--font-body", "Inter"],
      ["--font-mono", "JetBrains Mono"],
    ] as const) {
      expect(TOKENS, token).toContain(token);
      expect(TOKENS, token).toContain(`"${family}"`);
      expect(TYPOGRAPHY, family).toContain(`font-family: "${family}";`);
    }
  });

  it("declare every color the screens use, because the palette is closed", () => {
    const required = [
      "beige-page",
      "beige-surface",
      "beige-line",
      "beige-line-strong",
      "beige-line-soft",
      "ink-strong",
      "ink",
      "ink-muted",
      "ink-soft",
      "ink-dim",
      "accent",
      "accent-strong",
      "accent-soft",
      "accent-ring",
      "accent-glow",
      "cosmos-bg",
      "cosmos-bg-deep",
      "cosmos-line",
      "cosmos-line-strong",
      "cosmos-text",
      "cosmos-text-muted",
      "cosmos-text-dim",
      "cosmos-star",
      "cosmos-ok",
      "cosmos-err",
      "ok-bg",
      "ok-fg",
      "ok-dot",
      "warn-bg",
      "warn-fg",
      "err-bg",
      "err-fg",
      "info-bg",
      "info-fg",
    ];
    for (const name of required) {
      expect(TOKENS, name).toContain(`--color-${name}:`);
    }
  });

  it("keeps the first design's palette until the screens using it are rewritten", () => {
    // Dropping these now would not fail typecheck; it would make live screens colorless. Two
    // screens still need them: the activity stub and the rule cards of the composer, through
    // `rich-text.tsx`. `ochre-*` and the whole `night-*` family went with the evidence screen,
    // which was the only thing that ever used them.
    for (const name of ["swamp-500", "brick-500", "ink-900"]) {
      expect(TOKENS, name).toContain(`--color-${name}:`);
    }
  });

  it("imports typography before tokens, so a token can name a loaded family", () => {
    expect(INDEX.indexOf("typography.css")).toBeLessThan(INDEX.indexOf("tokens.css"));
  });
});
