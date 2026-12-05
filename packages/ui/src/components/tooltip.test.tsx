import { describe, expect, it } from "vitest";

import { attribute, render } from "../test-support/render";
import { Tooltip } from "./tooltip";

describe("Tooltip", () => {
  it("describes plain content through a focusable wrapper", () => {
    const markup = render(<Tooltip text="user@bank.example">user@…</Tooltip>);
    const id = attribute(markup, "aria-describedby");
    expect(id).toBeDefined();
    expect(markup).toContain(`<span role="tooltip" id="${String(id)}"`);
    expect(attribute(markup, "tabindex")).toBe("0");
    expect(markup).toContain("group-hover:opacity-100");
    expect(markup).toContain("group-focus-within:opacity-100");
  });

  it("hands the description to a focusable child instead of adding a second tab stop", () => {
    const markup = render(
      <Tooltip text="Copies the digest">
        {(described) => (
          <button type="button" {...described}>
            Copy
          </button>
        )}
      </Tooltip>,
    );
    const id = attribute(markup, "aria-describedby");
    expect(markup).toMatch(new RegExp(`<button[^>]*aria-describedby="${String(id)}"`, "u"));
    expect(markup).not.toContain('tabindex="0"');
  });

  it("hangs from the start edge unless asked to centre", () => {
    expect(render(<Tooltip text="t">x</Tooltip>)).toContain("left-0");
    expect(
      render(
        <Tooltip text="t" align="center">
          x
        </Tooltip>,
      ),
    ).toContain("left-1/2");
  });
});
