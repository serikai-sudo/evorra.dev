import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { TYPE_SCALE } from "../lib/utils";

/**
 * The stylesheets carry three rules that nothing else checks.
 *
 * The first is air-gapped delivery. A single `https://` in a stylesheet means the page tries to
 * reach the internet, and in a bank's closed network that is not a slow font, it is a missing
 * one. The rule is easy to break by pasting a snippet, so it is checked here rather than trusted.
 *
 * The second is that the palette is closed. `--color-*: initial` drops Tailwind's own colors, so
 * a class like `text-ink-dim` only exists if the token exists. A missing token does not fail the
 * build; it renders as no color at all. The list below is the brief's set plus the three
 * documented additions, and nothing else.
 *
 * The third is that the type scale is closed the same way: `--text-*: initial` drops `text-xs`
 * and its siblings, so the nine named steps are the only sizes a class can reach.
 */

function read(name: string): string {
  return readFileSync(fileURLToPath(new URL(`./${name}`, import.meta.url)), "utf8");
}

const TOKENS = read("tokens.css");
const TYPOGRAPHY = read("typography.css");
const INDEX = read("index.css");

/** Every colour token the screens may name. */
const PALETTE = [
  "page",
  "surface",
  "surface-2",
  "line",
  "line-strong",
  "line-soft",
  "divider",
  "ink-strong",
  "ink",
  "ink-muted",
  "ink-soft",
  "ink-dim",
  ...["50", "100", "200", "300", "400", "500", "600", "700", "800", "900"].map(
    (step) => `blue-${step}`,
  ),
  "accent",
  "accent-strong",
  "accent-soft",
  "accent-ring",
  "accent-fg",
  "success-fg",
  "success-bg",
  "success-line",
  "warn-fg",
  "warn-bg",
  "warn-line",
  "err-fg",
  "err-bg",
  "err-line",
  "info-fg",
  "info-bg",
  "info-line",
  "cosmos-bg",
  "cosmos-text",
  "cosmos-text-muted",
  "cosmos-star",
  "cosmos-line",
  "cosmos-ok",
  "cosmos-err",
  // The install instruction: a marked step list and a terminal panel. See the comment beside them
  // in tokens.css for why they are named for their role rather than for the hue they happen to be.
  "step-tile",
  "step-mark",
  "code-bg",
  "code-text",
  "code-dim",
  "code-accent",
];

/** The first three designs' names. A class naming one of these would silently render colourless. */
const RETIRED = [
  ...["50", "100", "200", "300", "400", "500", "600", "700", "800", "900"].map(
    (step) => `violet-${step}`,
  ),
  "beige-page",
  "beige-surface",
  "beige-line",
  "beige-line-strong",
  "beige-line-soft",
  "beige-bg",
  "beige-divider",
  "accent-glow",
  "cosmos-bg-deep",
  "cosmos-line-strong",
  "cosmos-text-dim",
  "cosmos-accent-glow",
  "ok-bg",
  "ok-fg",
  "ok-dot",
  "swamp-500",
  "brick-500",
  "night-900",
  "ochre-500",
  "ink-900",
  "ink-600",
];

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

  it("close the palette and declare exactly the agreed set", () => {
    expect(TOKENS).toContain("--color-*: initial;");
    for (const name of PALETTE) {
      expect(TOKENS, name).toContain(`--color-${name}:`);
    }
    const declared = [...TOKENS.matchAll(/^\s*--color-([a-z0-9-]+):/gmu)].flatMap((match) =>
      match[1] === undefined || match[1] === "*" ? [] : [match[1]],
    );
    // The shadcn aliases live in a separate `@theme inline` block and are not utilities' names.
    const aliases = ["background", "foreground", "muted-foreground", "border"];
    expect(new Set(declared.filter((name) => !aliases.includes(name)))).toEqual(new Set(PALETTE));
  });

  it("declare none of the retired names, so a stale class cannot resolve", () => {
    for (const name of RETIRED) {
      expect(TOKENS, name).not.toContain(`--color-${name}:`);
    }
  });

  it("pass AA on white for every foreground token", () => {
    const hex = (name: string): string => {
      const value = new RegExp(`--color-${name}: (#[0-9a-f]{6});`, "u").exec(TOKENS)?.[1];
      if (value === undefined) {
        throw new Error(`no hex for ${name}`);
      }
      return value;
    };
    const luminance = (value: string): number => {
      const channel = (index: number): number => {
        const c = parseInt(value.slice(index, index + 2), 16) / 255;
        return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
      };
      return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
    };
    const contrast = (a: string, b: string): number => {
      const [light, dark] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
      return (light + 0.05) / (dark + 0.05);
    };
    for (const name of [
      "ink-strong",
      "ink",
      "ink-muted",
      "ink-soft",
      "ink-dim",
      "accent",
      "accent-strong",
      "success-fg",
      "warn-fg",
      "err-fg",
      "info-fg",
    ]) {
      expect(contrast(hex(name), "#ffffff"), name).toBeGreaterThanOrEqual(4.5);
    }
    // Each semantic foreground on its own tint, and the two slab colours on the cosmos panel.
    for (const state of ["success", "warn", "err", "info"]) {
      expect(contrast(hex(`${state}-fg`), hex(`${state}-bg`)), state).toBeGreaterThanOrEqual(4.5);
    }
    expect(contrast(hex("accent-fg"), hex("accent"))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(hex("cosmos-ok"), hex("cosmos-bg"))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(hex("cosmos-err"), hex("cosmos-bg"))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(hex("cosmos-text-muted"), hex("cosmos-bg"))).toBeGreaterThanOrEqual(4.5);
    // The pairs the primitives actually draw: accent text on the wells, strong accent on the soft
    // tint (RoleChip, Badge, DomainTile), and the focus ring on the page, which as a non-text
    // indicator needs 3:1 (WCAG 1.4.11).
    expect(contrast(hex("accent"), hex("surface-2"))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(hex("accent-strong"), hex("accent-soft"))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(hex("accent-ring"), hex("page"))).toBeGreaterThanOrEqual(3);
    // The install instruction draws the same turquoise on a light tile and on a near-black panel,
    // so it is two values and both are checked. `step-mark` on `code-bg` is 2.8:1, which is why
    // `code-accent` exists at all; the assertion below is what keeps anyone from merging them.
    expect(contrast(hex("step-mark"), hex("step-tile"))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(hex("step-mark"), hex("page"))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(hex("code-text"), hex("code-bg"))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(hex("code-dim"), hex("code-bg"))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(hex("code-accent"), hex("code-bg"))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(hex("step-mark"), hex("code-bg"))).toBeLessThan(4.5);
  });

  it("close the type scale and declare the nine steps, each with a line height", () => {
    expect(TYPOGRAPHY).toContain("--text-*: initial;");
    for (const step of TYPE_SCALE) {
      expect(TYPOGRAPHY, step).toMatch(new RegExp(`--text-${step}: \\d+px;`, "u"));
      expect(TYPOGRAPHY, step).toMatch(new RegExp(`--text-${step}--line-height: \\d+px;`, "u"));
    }
    // No size below the floor, and `label` is the only 12px step.
    // Single hyphens only: `--text-hero--line-height` is a sub-property, not a step.
    const sizes = [...TYPOGRAPHY.matchAll(/--text-([a-z0-9]+(?:-[a-z0-9]+)*): (\d+)px;/gu)].map(
      (match) => [match[1] ?? "", Number(match[2])] as const,
    );
    expect(sizes).toHaveLength(TYPE_SCALE.length);
    for (const [step, size] of sizes) {
      expect(size, step).toBeGreaterThanOrEqual(step === "label" ? 12 : 13);
    }
  });

  it("draw a focus ring on every focusable element by default", () => {
    expect(TOKENS).toMatch(/:focus-visible \{\s*outline: 2px solid var\(--color-accent-ring\)/u);
  });

  it("imports typography before tokens, so a token can name a loaded family", () => {
    expect(INDEX.indexOf("typography.css")).toBeLessThan(INDEX.indexOf("tokens.css"));
  });
});
