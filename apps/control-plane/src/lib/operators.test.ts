import { describe, expect, it } from "vitest";

import {
  operatorDisplayName,
  operatorInitials,
  readOperators,
  toOperatorSummary,
  type OperatorAccountRow,
} from "./operators";

/**
 * Shaping a row of `operator_accounts` into a line somebody reads.
 *
 * The register stores no display name, so everything readable is derived from the address. That is
 * deliberate: the address is the identity every audit record names, so a screen that showed a
 * separate name could show a different person from the one in the trail.
 */

function row(overrides: Partial<OperatorAccountRow> = {}): OperatorAccountRow {
  return {
    sub: "a.serik@bank.example",
    email: "a.serik@bank.example",
    roles: ["operator"],
    provider: "password",
    active: true,
    createdAt: new Date("2026-11-01T08:00:00.000Z"),
    ...overrides,
  };
}

describe("a name from an address", () => {
  it("reads the local part as words", () => {
    expect(operatorDisplayName("a.serik@bank.example")).toBe("A Serik");
    expect(operatorDisplayName("aigerim@bank.example")).toBe("Aigerim");
    expect(operatorDisplayName("dauren_k.ospanov@bank.kz")).toBe("Dauren K Ospanov");
    expect(operatorDisplayName("ops-team@bank.example")).toBe("Ops Team");
  });

  it("keeps diacritics, which are a spelling and not a trick", () => {
    // The register accepts a composed address; the rule it enforces is one spelling, not ASCII.
    expect(operatorDisplayName("café@bank.example")).toBe("Café");
  });

  it("shows the address when the local part cannot make a name", () => {
    for (const address of ["@bank.example", "...@bank.example", "---@bank.example"]) {
      expect(operatorDisplayName(address), address).toBe(address);
    }
  });

  it("drops the characters that would hide or reorder what is read", () => {
    // A format character is invisible and a control character is not a word break here, so both
    // go: the register's CHECK constrains the subject columns, and this is a label made from one.
    expect(operatorDisplayName("a‮serik@bank.example")).toBe("Aserik");
    expect(operatorDisplayName("a​.serik@bank.example")).toBe("A Serik");
    expect(operatorDisplayName("a\u0007serik@bank.example")).toBe("Aserik");
  });

  it("takes two letters for the avatar, the same two the shell shows", () => {
    expect(operatorInitials("a.serik@bank.example")).toBe("AS");
    expect(operatorInitials("aigerim@bank.example")).toBe("AI");
    expect(operatorInitials("x@bank.example")).toBe("X");
  });
});

describe("a row the screen can render", () => {
  it("carries the strongest role, which is the one that decides what they may do", () => {
    expect(toOperatorSummary(row({ roles: ["reviewer", "admin", "operator"] }))?.role).toBe(
      "admin",
    );
    expect(toOperatorSummary(row({ roles: ["reviewer", "operator"] }))?.role).toBe("operator");
    expect(toOperatorSummary(row({ roles: ["reviewer"] }))?.role).toBe("reviewer");
  });

  it("leaves out a row whose roles this build does not know", () => {
    // The column's CHECK keeps it a subset of the three known roles, so this means the database
    // holds a role this build has never heard of. Guessing a weaker one would be the console
    // deciding what somebody may do.
    for (const roles of [[], ["root"], "operator", 7, null, [7], ["Operator"]]) {
      expect(toOperatorSummary(row({ roles })), JSON.stringify(roles)).toBeUndefined();
    }
  });

  it("keeps only the roles it recognises in the list it reports", () => {
    // Unreachable through the CHECK, and it costs nothing to not pass an unknown role on.
    expect(toOperatorSummary(row({ roles: ["admin", "root"] }))?.roles).toEqual(["admin"]);
  });

  it("counts what it left out instead of dropping it in silence", () => {
    const read = readOperators([
      row({ sub: "one@bank.example", email: "one@bank.example" }),
      row({ sub: "two@bank.example", email: "two@bank.example", roles: ["root"] }),
      row({ sub: "three@bank.example", email: "three@bank.example", roles: ["admin"] }),
    ]);
    expect(read.operators.map((o) => o.sub)).toEqual(["one@bank.example", "three@bank.example"]);
    expect(read.unreadable).toBe(1);
  });

  it("reports an inactive account as inactive rather than hiding it", () => {
    // Deactivation is the only change the register allows, and an account that was deactivated is
    // part of who has had access. Hiding it would make the list disagree with the audit trail.
    const summary = toOperatorSummary(row({ active: false }));
    expect(summary?.active).toBe(false);
    expect(summary?.sub).toBe("a.serik@bank.example");
  });

  it("is frozen, and names the instant in UTC", () => {
    const summary = toOperatorSummary(row());
    expect(summary?.createdAt).toBe("2026-11-01T08:00:00.000Z");
    expect(Object.isFrozen(summary)).toBe(true);
  });
});
