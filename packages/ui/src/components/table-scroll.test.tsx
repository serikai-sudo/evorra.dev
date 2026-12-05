import { describe, expect, it } from "vitest";

import { attribute, render } from "../test-support/render";
import { Fact, Facts } from "./facts";
import { Section } from "./section";
import { TableScroll } from "./table-scroll";

describe("TableScroll", () => {
  it("is a named, focusable region that scrolls sideways", () => {
    const markup = render(
      <TableScroll label="Policy versions">
        <table>
          <tbody />
        </table>
      </TableScroll>,
    );
    expect(attribute(markup, "role")).toBe("region");
    expect(attribute(markup, "aria-label")).toBe("Policy versions");
    expect(attribute(markup, "tabindex")).toBe("0");
    expect(markup).toContain("overflow-x-auto");
    expect(markup).toContain("focus-visible:ring-accent-ring");
    expect(markup).toContain("<table>");
  });
});

describe("Section and Facts", () => {
  it("titles a block with an h2 on the h3 step", () => {
    const markup = render(
      <Section title="Executors" note="One line" actions={<b>act</b>}>
        body
      </Section>,
    );
    expect(markup).toMatch(/<h2[^>]*text-h3[^>]*>Executors<\/h2>/u);
    expect(markup).toContain("One line");
    expect(markup).toContain("<b>act</b>");
  });

  it("lays facts out inline or as rows, with a copy button when asked", () => {
    const inline = render(
      <Facts>
        <Fact label="Policy address" mono copy="ir-abc">
          ir-abc
        </Fact>
      </Facts>,
    );
    expect(inline).toContain('data-layout="inline"');
    expect(inline).toContain("font-mono");
    expect(inline).toContain(">Copy</button>");

    const rows = render(
      <Facts layout="rows">
        <Fact label="Proposed by" row>
          a@bank.example
        </Fact>
      </Facts>,
    );
    expect(rows).toContain('data-layout="rows"');
    expect(rows).toContain("sm:grid-cols-[220px_minmax(0,1fr)]");
    expect(rows).not.toContain(">Copy</button>");
  });
});
