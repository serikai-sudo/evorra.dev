import { describe, expect, it } from "vitest";

import { ADMISSION_EXAMPLE_POLICY } from "./admission-example-policy";
import { buildAdmissionSchemaV1 } from "./admission-schema-v1";
import { loadCedar } from "./cedar-adapter";
import { createPolicyEngine } from "./engine";

const cedar = await loadCedar();
const engine = await createPolicyEngine();

describe("buildAdmissionSchemaV1", () => {
  it("is deterministic: ten calls return the same text", () => {
    const first = buildAdmissionSchemaV1();
    for (let i = 0; i < 10; i += 1) {
      expect(buildAdmissionSchemaV1()).toBe(first);
    }
  });

  it("parses as a Cedar schema", () => {
    expect(cedar.checkParseSchema(buildAdmissionSchemaV1())).toEqual({ type: "success" });
  });

  it("validates the example policy strictly, with no errors and no warnings", () => {
    expect(
      engine.validate({
        policies: { "admission-0001": ADMISSION_EXAMPLE_POLICY },
        schema: buildAdmissionSchemaV1(),
      }),
    ).toEqual({ valid: true, errors: [], warnings: [] });
  });

  it("declares exactly the admission entities, context and action", () => {
    const schema = buildAdmissionSchemaV1();
    expect(schema).toContain(
      'entity Application = {\n  "bin": String,\n  "country": String,\n' +
        '  "kzBvuOutcome": String,\n  "ofacOutcome": String,\n' +
        '  "emailDomainOutcome": String\n};',
    );
    expect(schema).toContain('entity Platform = {\n  "deploymentId": String\n};');
    expect(schema).toContain('type AdmissionContext = {\n  "snapshotDate": String\n};');
    expect(schema).toContain(
      "action approveAdmission appliesTo {\n  principal: Application,\n" +
        "  resource: Platform,\n  context: AdmissionContext\n};",
    );
    expect(schema.match(/^entity /gm)).toHaveLength(2);
    expect(schema.match(/^action /gm)).toHaveLength(1);
  });

  it("is standalone: none of the tool-call model's declarations appear", () => {
    const schema = buildAdmissionSchemaV1();
    for (const name of [
      "Agent",
      "User",
      "Tool",
      "DataResource",
      "RequestContext",
      "ToolArguments",
      "invokeTool",
      "readData",
      "writeData",
    ]) {
      expect(schema).not.toMatch(new RegExp(`\\b${name}\\b`));
    }
  });

  it("keeps outcomes as String, so an unexpected value reaches the policy instead of the schema", () => {
    expect(buildAdmissionSchemaV1()).not.toMatch(/enum|__cedar/);
  });
});

describe("ADMISSION_EXAMPLE_POLICY", () => {
  it("parses as exactly one static Cedar policy", () => {
    expect(
      cedar.checkParsePolicySet({ staticPolicies: { "admission-0001": ADMISSION_EXAMPLE_POLICY } })
        .type,
    ).toBe("success");
    expect(ADMISSION_EXAMPLE_POLICY.match(/^(permit|forbid)\b/gm)).toEqual(["permit"]);
  });

  it("requires all three outcomes in one conjunction", () => {
    expect(ADMISSION_EXAMPLE_POLICY).toContain(
      'principal.kzBvuOutcome == "match" &&\n  principal.ofacOutcome == "no_match" &&\n' +
        '  principal.emailDomainOutcome == "corporate"',
    );
    expect(ADMISSION_EXAMPLE_POLICY).not.toContain("||");
  });
});
