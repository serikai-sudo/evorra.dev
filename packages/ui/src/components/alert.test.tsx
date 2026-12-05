import { describe, expect, it } from "vitest";

import { attribute, render } from "../test-support/render";
import { Alert, type AlertTone } from "./alert";

const TONES: readonly AlertTone[] = ["info", "success", "warn", "err"];

describe("Alert", () => {
  it("interrupts for an error and waits for everything else", () => {
    expect(attribute(render(<Alert tone="err">x</Alert>), "role")).toBe("alert");
    for (const tone of ["info", "success", "warn"] as const) {
      expect(attribute(render(<Alert tone={tone}>x</Alert>), "role")).toBe("status");
    }
  });

  it("gives the four tones four different looks, each with its own line", () => {
    const looks = TONES.map((tone) => attribute(render(<Alert tone={tone}>x</Alert>), "class"));
    expect(new Set(looks).size).toBe(4);
    for (const [index, tone] of TONES.entries()) {
      expect(looks[index], tone).toContain(`border-${tone}-line`);
      expect(looks[index], tone).toContain(`bg-${tone}-bg`);
      expect(looks[index], tone).toContain(`text-${tone}-fg`);
    }
  });

  it("keeps a test id and a caller's role on the element itself", () => {
    const markup = render(
      <Alert tone="err" data-testid="sign-in-problem" role="status">
        Nope
      </Alert>,
    );
    expect(attribute(markup, "data-testid")).toBe("sign-in-problem");
    expect(attribute(markup, "role")).toBe("status");
  });

  it("renders a title as a strong first line", () => {
    const markup = render(
      <Alert tone="warn" title="Heads up">
        Body
      </Alert>,
    );
    expect(markup).toMatch(/<strong[^>]*>Heads up<\/strong>Body/u);
  });
});
