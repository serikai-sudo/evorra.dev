import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

/**
 * What the sandbox opened, and what it did not.
 *
 * The sandbox is readable by any signed-in role **because** it changes nothing. That is a property
 * of its source, not of its screenshots: the day it imports the register, or the register's screens
 * drop their role gate, the two halves of that sentence stop matching and this file is what notices.
 *
 * It reads source text rather than behaviour because the behaviour it guards against is a
 * deployment-time one (a Server Action reached without the page) that a unit test cannot stage.
 */

/**
 * The file's code, with its comments removed.
 *
 * The rules below are about what the code does, and the prose is where a file explains which gate
 * it is *not* weakening — naming `policyAuthor` in a sentence is the documentation working, not the
 * gate leaking in. None of these files contains a regular expression literal, so dropping comment
 * spans by text is exact here.
 */
function source(path: string): string {
  return readFileSync(fileURLToPath(new URL(path, import.meta.url)), "utf8")
    .replace(/\/\*[\s\S]*?\*\//gu, "")
    .replace(/^\s*\/\/.*$/gmu, "");
}

/** An import that exists at runtime, as opposed to `import type`, which erases. */
function importsAtRuntime(text: string, specifier: string): boolean {
  const escaped = specifier.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
  return new RegExp(`^import\\s+(?!type\\b)[^;]*?from\\s+"${escaped}"`, "mu").test(text);
}

describe("the sandbox is open because it writes nothing", () => {
  it("has no role gate on its page or its actions", () => {
    for (const path of ["./page.tsx", "./actions.ts", "./passport/route.ts"]) {
      const text = source(path);
      expect(text, path).not.toMatch(/\bforbidden\(/u);
      expect(text, path).not.toMatch(/\bhasRole\(/u);
      expect(text, path).not.toMatch(/\bpolicyAuthor\b/u);
    }
  });

  it("asks for a session all the same, in both of its doors", () => {
    expect(source("./actions.ts")).toMatch(/readSession/u);
    expect(source("./passport/route.ts")).toMatch(/readSession/u);
    expect(source("./passport/route.ts")).toMatch(/status: 403/u);
  });

  it("reaches no register, no deployment and no database", () => {
    const touched = [
      source("./actions.ts"),
      source("./page.tsx"),
      source("./passport/route.ts"),
      source("../../../../lib/sandbox.ts"),
    ];
    for (const text of touched) {
      for (const specifier of [
        "./policy-register",
        "@/lib/policy-register",
        "./propose",
        "@/lib/propose",
        "./mcp-server",
        "@/lib/mcp-server",
        "@mcpshield/db",
        "./backend",
        "@/lib/backend",
      ]) {
        expect(importsAtRuntime(text, specifier), specifier).toBe(false);
      }
      expect(text).not.toMatch(/proposePolicyVersion|createPolicyProposer|approvePolicyVersion/u);
    }
  });

  it("leaves the gate on proposing a policy version exactly where it was", () => {
    const page = source("../new/page.tsx");
    expect(page).toMatch(/forbidden\(\)/u);
    expect(page).toMatch(/hasRole\(state\.session, "operator"\)/u);
    const actions = source("../new/actions.ts");
    expect(actions).toMatch(/policyAuthor\(readSession\)/u);
    expect(actions).toMatch(/createPolicyProposer/u);
  });
});
