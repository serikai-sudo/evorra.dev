import { describe, expect, it } from "vitest";

import { attribute, render } from "../test-support/render";
import { Card } from "./card";

/**
 * The names four screens already write on a card and that never arrived, because the props were a
 * closed object of three. A hyphenated JSX attribute is not checked against a component's props,
 * so none of this was a type error and none of it reached the DOM.
 */
const DROPPED: readonly string[] = [
  "sandbox-source",
  "stage-attacks",
  "stage-passport",
  "audit-card-wrapper",
];

describe("Card", () => {
  it("keeps a test id and the rest of a caller's attributes on the element itself", () => {
    const markup = render(
      <Card data-testid="sandbox-source" data-source="live" id="showing">
        Body
      </Card>,
    );
    expect(attribute(markup, "data-testid")).toBe("sandbox-source");
    expect(attribute(markup, "data-source")).toBe("live");
    expect(attribute(markup, "id")).toBe("showing");
    expect(markup).toContain("Body");
  });

  it("carries each of the four names that used to be dropped", () => {
    for (const name of DROPPED) {
      expect(attribute(render(<Card data-testid={name}>x</Card>), "data-testid"), name).toBe(name);
    }
  });

  it("pads itself unless the card holds its own rows", () => {
    expect(attribute(render(<Card>x</Card>), "class")).toContain("p-5");
    expect(attribute(render(<Card padded={false}>x</Card>), "class")).not.toContain("p-5");
  });

  it("merges a caller's class rather than replacing the surface", () => {
    const markup = render(<Card className="mt-4">x</Card>);
    const classes = attribute(markup, "class");
    expect(classes).toContain("mt-4");
    expect(classes).toContain("border-line");
    expect(classes).toContain("bg-surface");
  });

  it("does not forward `padded` to the element, which has no such attribute", () => {
    expect(attribute(render(<Card padded={false}>x</Card>), "padded")).toBeUndefined();
  });
});
