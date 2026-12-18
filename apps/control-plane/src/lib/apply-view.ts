import type { IntakeField, IntakeFieldError } from "./application-intake";

/**
 * The words of the public `/apply` form and its five answers.
 *
 * Pure and free of any runtime import: the form is a client component and takes its sentences from
 * here, and `client-graph.test.ts` fails the gate the moment a path from it reaches a server
 * package. The writer's types come in as types only.
 *
 * Three sentences differ from the approved artboard on purpose, because the artboard claimed
 * things this deployment does not do: neither the submission nor the policy's decision is written
 * to the tamper-evident chain (only provisioning is; the register is append-only, which is the
 * true claim), there is no mail in the perimeter to "hear" a decision by, and BVU is the register
 * of Kazakh second-tier banks rather than a business register.
 */

/** The form's field names, which are also the writer's keys. */
export const APPLY_FIELDS = Object.freeze([
  "applicantSub",
  "orgLegalName",
  "orgCountry",
  "orgIdentifierType",
  "orgIdentifierValue",
  "requestedWorkspaceSlug",
] as const satisfies readonly IntakeField[]);

/** The country `<select>` sends this when the applicant types the code themselves. */
export const OTHER_COUNTRY = "other";

/** What the applicant typed, as the form sends it back; strings only, never parsed. */
export type ApplyValues = Readonly<{
  applicantSub: string;
  orgLegalName: string;
  orgCountryChoice: string;
  orgCountryOther: string;
  orgIdentifierType: string;
  orgIdentifierValue: string;
  requestedWorkspaceSlug: string;
}>;

export const EMPTY_VALUES: ApplyValues = Object.freeze({
  applicantSub: "",
  orgLegalName: "",
  orgCountryChoice: "KZ",
  orgCountryOther: "",
  orgIdentifierType: "kz_bin",
  orgIdentifierValue: "",
  requestedWorkspaceSlug: "",
});

export type ApplyState =
  | { readonly status: "idle"; readonly values: ApplyValues }
  | {
      readonly status: "submitted";
      readonly values: ApplyValues;
      readonly applicationId: string;
      /** The signed status link, shown once; absent when this deployment has no session key. */
      readonly statusLink?: string;
    }
  | { readonly status: "already_applied"; readonly values: ApplyValues }
  | { readonly status: "rate_limited"; readonly values: ApplyValues; readonly retryAfterMs: number }
  | {
      readonly status: "invalid_input";
      readonly values: ApplyValues;
      readonly fieldErrors: Readonly<Partial<Record<IntakeField, IntakeFieldError>>>;
    }
  | { readonly status: "unavailable"; readonly values: ApplyValues };

export const INITIAL_APPLY_STATE: ApplyState = Object.freeze({
  status: "idle",
  values: EMPTY_VALUES,
});

/** One short sentence per way a field can be wrong. None of them repeats what was typed. */
export const FIELD_ERROR_TEXT: Readonly<Record<IntakeFieldError, string>> = Object.freeze({
  email: "Must be one email address, like name@company.kz.",
  legal_name: "Must be 1 to 256 characters, with no control or invisible characters.",
  country: "Must be two capital letters from ISO 3166-1.",
  identifier_type: "Must be a Kazakh BIN or another jurisdiction's number.",
  bin_digits: "Must be exactly 12 digits.",
  identifier_text: "Must be 1 to 64 characters, with no control or invisible characters.",
  slug: "Lower-case, digits and single hyphens only, up to 63 characters.",
});

/** The mono tag in front of each error on the 422 card. */
export function fieldTag(field: IntakeField, identifierType: string): string {
  switch (field) {
    case "applicantSub":
      return "email";
    case "orgLegalName":
      return "name";
    case "orgCountry":
      return "country";
    case "orgIdentifierType":
      return "register";
    case "orgIdentifierValue":
      return identifierType === "generic" ? "id" : "BIN";
    case "requestedWorkspaceSlug":
      return "slug";
  }
}

/**
 * The applicant's own value, said back where it explains the error (how many digits a BIN had,
 * which slug was refused), as the artboard does. Only for those two: an email or a name repeated
 * back explains nothing. Shown only to the browser that typed it.
 */
export function valueEcho(error: IntakeFieldError, values: ApplyValues): string | undefined {
  if (error === "bin_digits") {
    const value = values.orgIdentifierValue.trim();
    return value.length === 0 ? undefined : `${value} is ${String(Array.from(value).length)}.`;
  }
  if (error === "slug") {
    const value = values.requestedWorkspaceSlug.trim();
    return value.length === 0 ? undefined : `${value} is not allowed.`;
  }
  return undefined;
}

/** "One field needs a fix", "Two fields need a fix", and so on. */
export function fieldsNeedFixTitle(count: number): string {
  const words = ["No", "One", "Two", "Three", "Four", "Five", "Six"];
  const word = words[count] ?? String(count);
  return count === 1 ? `${word} field needs a fix` : `${word} fields need a fix`;
}

/** Whole seconds, rounded up: "retry after 0s" would be a lie a second early. */
export function retryAfterSeconds(retryAfterMs: number): number {
  return Number.isFinite(retryAfterMs) && retryAfterMs > 0 ? Math.ceil(retryAfterMs / 1000) : 1;
}

/** The outcome cards, keyed by status. The mono label is the artboard's name for each class. */
export const OUTCOME_COPY = Object.freeze({
  submitted: Object.freeze({
    label: "200 · created",
    title: "Application received",
    footnote: "Keep this reference with your status link.",
  }),
  already_applied: Object.freeze({
    label: "409 · already applied",
    title: "You already have a live application",
    footnote:
      "Keep the reference from your first submission; there is no email from this deployment.",
  }),
  rate_limited: Object.freeze({
    label: "429 · slow down",
    title: "Too many attempts",
    body: "Several submissions came from here in a short window. The form is throttled per address and per network to keep the register clean.",
  }),
  invalid_input: Object.freeze({
    label: "422 · check the fields",
    footnote: "Nothing was recorded: the register only accepts a well-formed application.",
  }),
});

export const UNAVAILABLE_COPY =
  "The register did not answer. Nothing was recorded; try again later.";

/** The left panel: four steps, in the order the pipeline runs them. */
export const PIPELINE_STEPS = Object.freeze([
  Object.freeze({
    title: "Signals collected",
    body: "The register of Kazakh second-tier banks (BVU) and the OFAC sanctions list are checked against your identifier.",
  }),
  Object.freeze({
    title: "Policy decides",
    body: "A deny-by-default Cedar policy reads the signals. A clean register match with no sanctions hit is approved on its own.",
  }),
  Object.freeze({
    title: "Approved, or a reviewer looks",
    body: "Anything the policy cannot clear goes to a human admissions reviewer, never silently refused.",
  }),
  Object.freeze({
    title: "Workspace provisioned",
    body: "An approval becomes your live, isolated tenant workspace under the slug you asked for.",
  }),
]);

export const PANEL_FOOTNOTE =
  "Air-gapped, deny-by-default. Your application stays in an append-only register whether it is approved or refused.";
