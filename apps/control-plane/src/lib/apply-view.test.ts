import { describe, expect, it } from "vitest";

import {
  APPLY_FIELDS,
  EMPTY_VALUES,
  FIELD_ERROR_TEXT,
  fieldsNeedFixTitle,
  fieldTag,
  INITIAL_APPLY_STATE,
  OUTCOME_COPY,
  PANEL_FOOTNOTE,
  PIPELINE_STEPS,
  retryAfterSeconds,
  UNAVAILABLE_COPY,
  valueEcho,
} from "./apply-view";
import type { IntakeFieldError } from "./application-intake";
import { ISO_COUNTRIES } from "./iso-countries";

const ALL_ERRORS: readonly IntakeFieldError[] = [
  "email",
  "legal_name",
  "country",
  "identifier_type",
  "bin_digits",
  "identifier_text",
  "slug",
];

/** Every sentence the page can show, from the panel to the last card. */
function everySentence(): string[] {
  return [
    ...Object.values(FIELD_ERROR_TEXT),
    ...Object.values(OUTCOME_COPY).flatMap((copy) => Object.values(copy)),
    ...PIPELINE_STEPS.flatMap((step) => [step.title, step.body]),
    PANEL_FOOTNOTE,
    UNAVAILABLE_COPY,
  ];
}

describe("apply-view: the words", () => {
  it("has one sentence for every way a field can be wrong, and only those", () => {
    expect(Object.keys(FIELD_ERROR_TEXT).sort()).toEqual([...ALL_ERRORS].sort());
  });

  it("names the fields the form sends, in the artboard's order", () => {
    expect(APPLY_FIELDS).toEqual([
      "applicantSub",
      "orgLegalName",
      "orgCountry",
      "orgIdentifierType",
      "orgIdentifierValue",
      "requestedWorkspaceSlug",
    ]);
  });

  it("does not repeat the three claims of the artboard this deployment cannot keep", () => {
    const text = everySentence().join(" ");
    expect(text).not.toMatch(/tamper-evident chain/i);
    expect(text).not.toMatch(/you'll hear|decision email/i);
    expect(text).not.toMatch(/business register/i);
    expect(text).toMatch(/second-tier banks \(BVU\)/);
    expect(PANEL_FOOTNOTE).toMatch(/append-only register/);
    expect(OUTCOME_COPY.already_applied.footnote).toMatch(/no email/);
  });

  it("labels each outcome with the artboard's class name", () => {
    expect(OUTCOME_COPY.submitted.label).toBe("200 · created");
    expect(OUTCOME_COPY.already_applied.label).toBe("409 · already applied");
    expect(OUTCOME_COPY.rate_limited.label).toBe("429 · slow down");
    expect(OUTCOME_COPY.invalid_input.label).toBe("422 · check the fields");
    expect(OUTCOME_COPY.rate_limited.body).toMatch(/per address and per network/);
  });

  it("tells the steps of the pipeline in the order they run", () => {
    expect(PIPELINE_STEPS.map((step) => step.title)).toEqual([
      "Signals collected",
      "Policy decides",
      "Approved, or a reviewer looks",
      "Workspace provisioned",
    ]);
  });

  it("is frozen", () => {
    expect(Object.isFrozen(FIELD_ERROR_TEXT)).toBe(true);
    expect(Object.isFrozen(OUTCOME_COPY)).toBe(true);
    expect(Object.isFrozen(PIPELINE_STEPS)).toBe(true);
    expect(Object.isFrozen(INITIAL_APPLY_STATE)).toBe(true);
    expect(Object.isFrozen(EMPTY_VALUES)).toBe(true);
  });
});

describe("apply-view: the helpers", () => {
  it("counts the fields that need a fix", () => {
    expect(fieldsNeedFixTitle(1)).toBe("One field needs a fix");
    expect(fieldsNeedFixTitle(2)).toBe("Two fields need a fix");
    expect(fieldsNeedFixTitle(6)).toBe("Six fields need a fix");
    expect(fieldsNeedFixTitle(9)).toBe("9 fields need a fix");
  });

  it("rounds the wait up to whole seconds, and never says zero", () => {
    expect(retryAfterSeconds(46_001)).toBe(47);
    expect(retryAfterSeconds(47_000)).toBe(47);
    expect(retryAfterSeconds(0)).toBe(1);
    expect(retryAfterSeconds(-5)).toBe(1);
    expect(retryAfterSeconds(Number.NaN)).toBe(1);
  });

  it("tags the identifier by its register", () => {
    expect(fieldTag("orgIdentifierValue", "kz_bin")).toBe("BIN");
    expect(fieldTag("orgIdentifierValue", "generic")).toBe("id");
    expect(fieldTag("requestedWorkspaceSlug", "kz_bin")).toBe("slug");
    expect(fieldTag("applicantSub", "kz_bin")).toBe("email");
  });

  it("says back only the two values that explain their error", () => {
    const values = {
      ...EMPTY_VALUES,
      applicantSub: "founder",
      orgIdentifierValue: " 9712400013 ",
      requestedWorkspaceSlug: "Acme_Bank",
    };
    expect(valueEcho("bin_digits", values)).toBe("9712400013 is 10.");
    expect(valueEcho("slug", values)).toBe("Acme_Bank is not allowed.");
    expect(valueEcho("email", values)).toBeUndefined();
    expect(valueEcho("bin_digits", EMPTY_VALUES)).toBeUndefined();
  });
});

describe("iso-countries", () => {
  it("holds the 249 officially assigned codes, once each", () => {
    expect(ISO_COUNTRIES).toHaveLength(249);
    const codes = ISO_COUNTRIES.map((country) => country.code);
    expect(new Set(codes).size).toBe(249);
    for (const code of codes) {
      expect(code).toMatch(/^[A-Z]{2}$/);
    }
    expect(ISO_COUNTRIES.find((country) => country.code === "KZ")?.name).toBe("Kazakhstan");
  });

  it("leaves out user-assigned, reserved and withdrawn codes", () => {
    const codes = new Set(ISO_COUNTRIES.map((country) => country.code));
    for (const code of [
      "AA",
      "QO",
      "QZ",
      "XA",
      "XK",
      "ZZ",
      "EU",
      "UN",
      "UK",
      "AN",
      "CS",
      "YU",
      "SU",
    ]) {
      expect(codes.has(code)).toBe(false);
    }
  });

  it("is ordered by name", () => {
    const collator = new Intl.Collator("en");
    const names = ISO_COUNTRIES.map((country) => country.name);
    expect([...names].sort((a, b) => collator.compare(a, b))).toEqual(names);
  });
});
