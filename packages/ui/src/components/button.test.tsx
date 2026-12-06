import { describe, expect, it } from "vitest";

import { attribute, render } from "../test-support/render";
import { Button, buttonClassName, type ButtonVariant } from "./button";

const VARIANTS: readonly ButtonVariant[] = ["primary", "secondary", "ghost", "danger"];

describe("Button", () => {
  it("is a plain button by default, so it cannot submit a form by accident", () => {
    expect(attribute(render(<Button>Go</Button>), "type")).toBe("button");
    expect(attribute(render(<Button type="submit">Go</Button>), "type")).toBe("submit");
  });

  it("draws a focus ring and a pointer cursor on every variant and size", () => {
    for (const variant of VARIANTS) {
      for (const size of ["sm", "md"] as const) {
        const classes = buttonClassName({ variant, size });
        expect(classes, `${variant} ${size}`).toContain("focus-visible:ring-2");
        expect(classes, `${variant} ${size}`).toContain("focus-visible:ring-accent-ring");
        expect(classes, `${variant} ${size}`).toContain("cursor-pointer");
      }
    }
  });

  it("gives the four variants four different looks", () => {
    const looks = new Set(VARIANTS.map((variant) => buttonClassName({ variant })));
    expect(looks.size).toBe(4);
    expect(buttonClassName({ variant: "primary" })).toContain("bg-accent ");
    expect(buttonClassName({ variant: "primary" })).toContain("text-accent-fg");
    expect(buttonClassName({ variant: "danger" })).toContain("bg-err-fg");
  });

  it("announces a pending action and disables the control", () => {
    const markup = render(<Button loading>Checking…</Button>);
    expect(attribute(markup, "aria-busy")).toBe("true");
    expect(markup).toContain(" disabled");
    expect(render(<Button>Go</Button>)).not.toContain("aria-busy");
  });

  it("stretches to its container on request and keeps the caller's classes", () => {
    expect(buttonClassName({ block: true })).toContain("w-full");
    expect(render(<Button className="mt-4">Go</Button>)).toContain("mt-4");
  });

  it("places leading and trailing content around the label", () => {
    const markup = render(
      <Button leading={<i>L</i>} trailing={<i>T</i>}>
        Go
      </Button>,
    );
    expect(markup.indexOf("<i>L</i>")).toBeLessThan(markup.indexOf("Go"));
    expect(markup.indexOf("Go")).toBeLessThan(markup.indexOf("<i>T</i>"));
  });
});
