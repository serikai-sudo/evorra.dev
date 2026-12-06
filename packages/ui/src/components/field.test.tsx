import { describe, expect, it } from "vitest";

import { attribute, render } from "../test-support/render";
import { Field, Input, Select, Textarea } from "./field";

describe("Field", () => {
  it("points the label at the control", () => {
    const markup = render(
      <Field label="Work email">{(control) => <Input {...control} name="email" />}</Field>,
    );
    const htmlFor = attribute(markup, "for");
    expect(htmlFor).toBeDefined();
    expect(markup).toContain(`id="${String(htmlFor)}"`);
  });

  it("links the hint and the error to the control, and only when they exist", () => {
    const plain = render(<Field label="A">{(control) => <Input {...control} />}</Field>);
    expect(plain).not.toContain("aria-describedby");
    // The class `aria-invalid:border-err-fg` is always there; the attribute must not be.
    expect(plain).not.toContain('aria-invalid="');

    const described = render(
      <Field label="A" hint="One line" error="Too short">
        {(control) => <Input {...control} />}
      </Field>,
    );
    const describedBy = attribute(described, "aria-describedby");
    expect(describedBy).toBeDefined();
    for (const id of String(describedBy).split(" ")) {
      expect(described).toContain(`id="${id}"`);
    }
    expect(described).toContain('role="alert"');
    expect(described).toContain('aria-invalid="true"');
  });

  it("marks a required control and says so visibly without reading the asterisk aloud", () => {
    const markup = render(
      <Field label="A" required>
        {(control) => <Input {...control} />}
      </Field>,
    );
    expect(markup).toContain(" required");
    expect(markup).toContain('aria-hidden="true"');
  });

  it("gives every text control the same box and focus ring", () => {
    for (const markup of [render(<Input />), render(<Textarea />), render(<Select />)]) {
      expect(markup).toContain("border-line-strong");
      expect(markup).toContain("focus-visible:ring-accent-ring");
    }
    expect(render(<Textarea bare />)).toContain("bg-transparent");
    expect(render(<Input invalid />)).toContain('aria-invalid="true"');
  });
});
