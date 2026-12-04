import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

/**
 * The design rules, held by a test rather than by review.
 *
 * Phase 2A closed the palette and the type scale: `@theme` declares `--color-*: initial` and
 * `--text-*: initial`, so a retired colour or a default Tailwind size silently generates no CSS
 * and the element falls back to whatever it inherits. Nothing in the build fails on that, which is
 * why this file does. It reads every component and screen source of the control-plane and the ui
 * package and refuses: a colour name the palette no longer has; an arbitrary font size, because the
 * scale has no step under 13 px for data and an arbitrary value is how one creeps back in; a
 * default size utility, which the closed scale no longer defines; and a table that is not inside
 * `TableScroll`, because a table in an `overflow-hidden` card loses its last columns on a phone.
 */

const ROOTS = [
  fileURLToPath(new URL("./", import.meta.url)),
  fileURLToPath(new URL("../../../packages/ui/src/", import.meta.url)),
];

/** Colour names Phases 2A and 2B retired and the token that replaced each, for the message. */
const RETIRED_TOKENS: readonly { readonly pattern: RegExp; readonly use: string }[] = [
  { pattern: /\bviolet-\d{2,3}\b/u, use: "blue-* (the accent scale is blue since 2B)" },
  {
    pattern: /\bbeige-(page|surface|line(?:-strong|-soft)?|bg|divider)\b/u,
    use: "page/surface/line/surface-2/divider",
  },
  { pattern: /\bok-(bg|fg|dot)\b/u, use: "success-bg/success-fg" },
  { pattern: /\bcosmos-text-dim\b/u, use: "cosmos-text-muted" },
  { pattern: /\bcosmos-bg-deep\b/u, use: "cosmos-bg" },
  { pattern: /\bcosmos-line-strong\b/u, use: "cosmos-line" },
  { pattern: /\b(?:cosmos-)?accent-glow\b/u, use: "nothing: the glow was removed" },
  { pattern: /\bswamp-500\b/u, use: "accent-strong" },
  { pattern: /\bbrick-500\b/u, use: "err-fg" },
  { pattern: /\bnight-\d{2,3}\b/u, use: "cosmos-*" },
  { pattern: /\bochre-\d{2,3}\b/u, use: "warn-*" },
  { pattern: /\bink-(900|600)\b/u, use: "ink-strong/ink-muted" },
  { pattern: /\bfont-serif\b/u, use: "font-display" },
];

/** `text-[14px]`, `text-[0.8rem]`, `text-[13.5px]/…`: a size outside the scale. */
const ARBITRARY_SIZE = /\btext-\[\d[\d.]*(?:px|rem|em)?\]/u;

/** Tailwind's default size steps, none of which the closed scale defines. */
const DEFAULT_SIZE = /\btext-(?:xs|base|lg|xl|[2-9]xl)\b/u;

type Hit = { readonly file: string; readonly line: number; readonly text: string };

function sources(): readonly { readonly file: string; readonly text: string }[] {
  const out: { file: string; text: string }[] = [];
  const walk = (dir: string, root: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(path, root);
      } else if (entry.name.endsWith(".tsx") && !entry.name.endsWith(".test.tsx")) {
        out.push({ file: relative(root, path), text: readFileSync(path, "utf8") });
      }
    }
  };
  for (const root of ROOTS) {
    walk(root, root);
  }
  return out;
}

function find(pattern: RegExp): readonly Hit[] {
  const hits: Hit[] = [];
  for (const source of sources()) {
    source.text.split("\n").forEach((text, index) => {
      if (pattern.test(text)) {
        hits.push({ file: source.file, line: index + 1, text: text.trim() });
      }
    });
  }
  return hits;
}

function describeHits(hits: readonly Hit[]): string {
  return hits.map((hit) => `${hit.file}:${String(hit.line)}  ${hit.text}`).join("\n");
}

describe("design rules", () => {
  it("scans the screens and the ui components", () => {
    const files = sources().map((source) => source.file);
    expect(files.length).toBeGreaterThan(30);
    expect(files).toContain("components/app-shell.tsx");
    expect(files).toContain("components/button.tsx");
  });

  it("uses no colour the palette retired", () => {
    for (const retired of RETIRED_TOKENS) {
      const hits = find(retired.pattern);
      expect(
        hits,
        `${String(retired.pattern)} → use ${retired.use}\n${describeHits(hits)}`,
      ).toEqual([]);
    }
  });

  it("sets no font size outside the scale", () => {
    const arbitrary = find(ARBITRARY_SIZE);
    expect(arbitrary, `arbitrary sizes:\n${describeHits(arbitrary)}`).toEqual([]);
    const defaults = find(DEFAULT_SIZE);
    expect(defaults, `default size utilities:\n${describeHits(defaults)}`).toEqual([]);
  });

  it("puts every table inside TableScroll", () => {
    const naked = sources()
      .filter((source) => source.text.includes("<table") && !source.text.includes("<TableScroll"))
      .map((source) => source.file);
    expect(naked).toEqual([]);
  });

  it("gives every pill the one geometry", () => {
    // StatusPill and RoleChip are Badge with a vocabulary; nothing else draws a rounded-full chip
    // with its own padding and size.
    const hits = find(/rounded-full[^"`]*\bpx-[\d.]+[^"`]*\btext-(?:label|sm)\b/u).filter(
      (hit) => !hit.file.endsWith("components/badge.tsx"),
    );
    expect(hits, describeHits(hits)).toEqual([]);
  });
});
