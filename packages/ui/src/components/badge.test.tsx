import { describe, expect, it } from "vitest";

import { attribute, render } from "../test-support/render";
import { Badge, SOURCE_LABEL, SourceBadge, type DataSource } from "./badge";
import { RoleChip } from "./role-chip";
import { StatusPill, type StatusTone } from "./status-pill";

const SOURCES: readonly DataSource[] = ["live", "demo", "sample", "unavailable"];

describe("Badge and its vocabularies", () => {
  it("has one geometry for every pill in the product", () => {
    for (const markup of [
      render(<Badge>x</Badge>),
      render(<StatusPill tone="ok">x</StatusPill>),
      render(<RoleChip role="admin" />),
      render(<SourceBadge source="live" />),
    ]) {
      expect(markup).toContain("h-6");
      expect(markup).toContain("rounded-full");
      expect(markup).toContain("text-sm");
    }
  });

  it("labels the four data sources with four words and four tones", () => {
    expect(SOURCE_LABEL).toEqual({
      live: "Live",
      demo: "Demo data",
      sample: "Sample",
      unavailable: "Unavailable",
    });
    const looks = SOURCES.map((source) => {
      const markup = render(<SourceBadge source={source} />);
      expect(attribute(markup, "data-source")).toBe(source);
      expect(markup).toContain(SOURCE_LABEL[source]);
      return attribute(markup, "class");
    });
    expect(new Set(looks).size).toBe(4);
  });

  it("explains a source on hover and focus when given a note", () => {
    const markup = render(<SourceBadge source="demo" note="Built into this build." />);
    expect(markup).toContain('role="tooltip"');
    expect(markup).toContain("Built into this build.");
    expect(render(<SourceBadge source="demo" />)).not.toContain('role="tooltip"');
  });

  it("maps the status tones onto the semantic tokens, ok included", () => {
    const expected: Readonly<Record<StatusTone, string>> = {
      ok: "bg-success-bg",
      warn: "bg-warn-bg",
      err: "bg-err-bg",
      info: "bg-info-bg",
      accent: "bg-accent-soft",
      neutral: "bg-surface-2",
    };
    for (const [tone, token] of Object.entries(expected) as [StatusTone, string][]) {
      expect(render(<StatusPill tone={tone}>x</StatusPill>), tone).toContain(token);
    }
    expect(render(<StatusPill tone="ok">x</StatusPill>)).toContain("bg-success-fg");
    expect(
      render(
        <StatusPill tone="ok" dot={false}>
          x
        </StatusPill>,
      ),
    ).not.toContain("bg-success-fg");
  });

  it("gives the three roles three looks and borrows none from a state", () => {
    const looks = (["admin", "operator", "reviewer"] as const).map((role) => {
      const markup = render(<RoleChip role={role} />);
      expect(markup).toContain(`data-role="${role}"`);
      expect(markup, role).not.toMatch(/warn|err-|success|info-/u);
      return attribute(markup, "class");
    });
    expect(new Set(looks).size).toBe(3);
    expect(looks[0]).toContain("bg-accent ");
    expect(looks[0]).toContain("text-accent-fg");
  });
});
