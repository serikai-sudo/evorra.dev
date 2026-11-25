import { describe, expect, it } from "vitest";

import { explainProposal, type PlainRule } from "./explain";
import { VOCABULARY, type RichText } from "./fixtures";

function plain(text: RichText): string {
  return text.map((part) => (typeof part === "string" ? part : part.strong)).join("");
}

function described(rule: PlainRule | undefined): Extract<PlainRule, { kind: "described" }> {
  if (rule?.kind !== "described") {
    throw new Error("expected a described rule");
  }
  return rule;
}

/** The sample rule's intent, in the model's order (record-level block before request-level). */
const SAMPLE = {
  kind: "policies",
  rules: [
    {
      effect: "permit",
      principalLabels: ["credit_officer"],
      actions: ["invokeTool"],
      resource: { tool: "credit-dossier-read" },
      conditions: { branchMatchesOnBehalfOf: true, hourRange: { from: 9, to: 18 } },
    },
    {
      effect: "forbid",
      actions: ["readData", "writeData"],
      resource: { dataClass: "banking_secrecy" },
    },
    {
      effect: "forbid",
      actions: ["invokeTool"],
      resource: { anyTool: true },
      conditions: { dataClassIn: ["banking_secrecy"] },
    },
  ],
};

describe("explainProposal", () => {
  it("reproduces the design's wording of the sample rule, in the design's order", () => {
    const rules = explainProposal(SAMPLE, VOCABULARY);
    expect(rules?.map((rule) => rule.effect)).toEqual(["allow", "block", "block"]);
    const [allow, request, record] = (rules ?? []).map(described);
    expect(plain(allow?.lead ?? [])).toBe(
      "A Credit Officer may read a client's credit dossier when:",
    );
    expect(allow?.bullets.map(plain)).toEqual([
      "they are acting on behalf of a known bank user,",
      "that user's home branch matches the branch of the request,",
      "and the request comes in between 9:00 and 18:00.",
    ]);
    expect(plain(request?.lead ?? [])).toBe(
      "Any request where the context is tagged banking secrecy is denied, no matter who the user is or what they're trying to do.",
    );
    expect(plain(record?.lead ?? [])).toBe(
      "Reading or writing any record that is itself marked banking secrecy is denied — this catches the record even if the request didn't flag it.",
    );
  });

  it("emphasises the role and the data class like the design", () => {
    const [allow, request] = (explainProposal(SAMPLE, VOCABULARY) ?? []).map(described);
    expect(allow?.lead).toContainEqual({ strong: "Credit Officer", tone: "accent" });
    expect(request?.lead).toContainEqual({ strong: "banking secrecy", tone: "danger" });
  });

  it("is independent of the model's rule order", () => {
    const reversed = { ...SAMPLE, rules: [...SAMPLE.rules].reverse() };
    expect(explainProposal(reversed, VOCABULARY)).toEqual(explainProposal(SAMPLE, VOCABULARY));
  });

  it("marks constructs without a template as unsupported instead of guessing", () => {
    const rules = explainProposal(
      {
        kind: "policies",
        rules: [
          {
            effect: "permit",
            principalLabels: ["payments_team"],
            actions: ["invokeTool"],
            resource: { tool: "payments-list" },
            conditions: { argumentConstraints: [{ name: "accountId", op: "eq", value: "a-1" }] },
          },
          { effect: "forbid", actions: ["invokeTool"], resource: { tool: "journal-close" } },
        ],
      },
      VOCABULARY,
    );
    expect(rules).toEqual([
      { effect: "allow", kind: "unsupported" },
      { effect: "block", kind: "unsupported" },
    ]);
  });

  it("describes a permit without conditions as one sentence", () => {
    const [rule] = (
      explainProposal(
        {
          kind: "policies",
          rules: [
            {
              effect: "permit",
              principalLabels: ["support_desk"],
              actions: ["invokeTool"],
              resource: { tool: "payments-list" },
            },
          ],
        },
        VOCABULARY,
      ) ?? []
    ).map(described);
    expect(plain(rule?.lead ?? [])).toBe("A Support Desk may list payments.");
    expect(rule?.bullets).toEqual([]);
  });

  it.each([
    ["a clarification", { kind: "clarification", questions: ["?"] }],
    ["no rules", { kind: "policies", rules: [] }],
    ["garbage", "permit everything"],
    ["a rule without an effect", { kind: "policies", rules: [{ actions: ["invokeTool"] }] }],
  ])("has no plain-English view for %s", (_name, proposal) => {
    expect(explainProposal(proposal, VOCABULARY)).toBeUndefined();
  });
});
