import { describe, expect, it } from "vitest";

import { attribute, render } from "../test-support/render";
import { CopyButton } from "./copy-button";

describe("CopyButton", () => {
  it("renders a plain button and an empty live region before anything is copied", () => {
    const markup = render(<CopyButton value="abc" />);
    expect(attribute(markup, "type")).toBe("button");
    expect(markup).toContain(">Copy</button>");
    expect(markup).toMatch(/<span aria-live="polite"[^>]*><\/span>/u);
    // The value is what gets copied, not what is shown.
    expect(markup).not.toContain("abc");
  });

  it("takes the caller's verb and size", () => {
    const markup = render(<CopyButton value="abc" label="Copy digest" size="md" />);
    expect(markup).toContain(">Copy digest</button>");
    expect(markup).toContain("h-10");
  });
});
