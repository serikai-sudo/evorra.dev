import { createIdentityKeyPairFromKeys, type IdentityVerifier } from "@mcpshield/identity";
import { canonicalJson } from "@mcpshield/security-ir";
import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import { b64url, openEnvelope, sealEnvelope } from "./signed-envelope";

/**
 * The envelope primitive the OAuth transient and the claim enrolment both ride on.
 *
 * Its behaviour is already pinned twice over, through `google-oauth.test.ts` and
 * `claim-totp.test.ts`. What is pinned *here* is the five properties as properties of this module,
 * so that a change to it cannot be green merely because neither flow happened to exercise the
 * detail that was dropped.
 */

const DOMAIN = "evorra-control-plane/test-envelope-v1\n";
const OTHER_DOMAIN = "evorra-control-plane/other-envelope-v1\n";

const schema = z.strictObject({ who: z.string().min(1).max(64), n: z.int().min(0).max(1_000) });

function keyPair(): {
  readonly signer: Parameters<typeof sealEnvelope>[2];
  readonly verifier: IdentityVerifier;
} {
  const pem = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" });
  const keys = createIdentityKeyPairFromKeys({ privateKey: pem.toString() });
  if (!keys.ok) {
    throw new Error(keys.code);
  }
  return { signer: keys.signer, verifier: keys.verifier };
}

describe("signed envelope", () => {
  it("round trips a payload", () => {
    const { signer, verifier } = keyPair();
    const sealed = sealEnvelope(DOMAIN, { who: "a", n: 1 }, signer);
    expect(sealed).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    const opened = openEnvelope(DOMAIN, sealed, verifier, schema);
    expect(opened).toEqual({ ok: true, payload: { who: "a", n: 1 } });
  });

  it("refuses a payload edited under its own signature", () => {
    const { signer, verifier } = keyPair();
    const sealed = sealEnvelope(DOMAIN, { who: "a", n: 1 }, signer);
    const signature = sealed.split(".")[1] ?? "";
    const forged = `${b64url(Buffer.from(canonicalJson({ who: "b", n: 1 }), "utf8"))}.${signature}`;
    expect(openEnvelope(DOMAIN, forged, verifier, schema)).toEqual({ ok: false });
  });

  it("refuses another deployment's key and another step's domain", () => {
    const mine = keyPair();
    const theirs = keyPair();
    const sealed = sealEnvelope(DOMAIN, { who: "a", n: 1 }, mine.signer);
    expect(openEnvelope(DOMAIN, sealed, theirs.verifier, schema)).toEqual({ ok: false });
    // Same key, same bytes, a different step of a different flow: not open.
    expect(openEnvelope(OTHER_DOMAIN, sealed, mine.verifier, schema)).toEqual({ ok: false });
    const other = sealEnvelope(OTHER_DOMAIN, { who: "a", n: 1 }, mine.signer);
    expect(openEnvelope(DOMAIN, other, mine.verifier, schema)).toEqual({ ok: false });
  });

  it("refuses a signature over the body alone, without the domain", () => {
    const { signer, verifier } = keyPair();
    const body = b64url(Buffer.from(canonicalJson({ who: "a", n: 1 }), "utf8"));
    const bare = `${body}.${b64url(signer.sign(Buffer.from(body, "utf8")))}`;
    expect(openEnvelope(DOMAIN, bare, verifier, schema)).toEqual({ ok: false });
  });

  it("refuses a second spelling of the same bytes", () => {
    const { signer, verifier } = keyPair();
    const sealed = sealEnvelope(DOMAIN, { who: "a", n: 1 }, signer);
    const [body, signature] = sealed.split(".");
    // base64url with padding, and standard base64's alphabet: the same bytes, written otherwise.
    expect(openEnvelope(DOMAIN, `${body ?? ""}=.${signature ?? ""}`, verifier, schema)).toEqual({
      ok: false,
    });
    const padded = Buffer.from(signature ?? "", "base64url").toString("base64");
    expect(openEnvelope(DOMAIN, `${body ?? ""}.${padded}`, verifier, schema)).toEqual({
      ok: false,
    });
  });

  it("refuses a body whose JSON is not canonical, under a valid signature", () => {
    const { signer, verifier } = keyPair();
    // `canonicalJson` sorts keys, so the canonical text is `{"n":1,"who":"a"}`. This is the same
    // object written in the order it was declared in: valid JSON, not the canonical form.
    const text = '{"who":"a","n":1}';
    const body = b64url(Buffer.from(text, "utf8"));
    const sealed = `${body}.${b64url(signer.sign(Buffer.from(`${DOMAIN}${body}`, "utf8")))}`;
    expect(JSON.parse(text)).toEqual({ who: "a", n: 1 });
    expect(openEnvelope(DOMAIN, sealed, verifier, schema)).toEqual({ ok: false });
  });

  it("refuses a payload the schema does not admit, under a valid signature", () => {
    const { signer, verifier } = keyPair();
    for (const payload of [{ who: "a" }, { who: "a", n: 1, extra: 1 }, { who: "", n: 1 }]) {
      const body = b64url(Buffer.from(canonicalJson(payload), "utf8"));
      const sealed = `${body}.${b64url(signer.sign(Buffer.from(`${DOMAIN}${body}`, "utf8")))}`;
      expect(openEnvelope(DOMAIN, sealed, verifier, schema), canonicalJson(payload)).toEqual({
        ok: false,
      });
    }
  });

  it("refuses everything that is not one body and one signature", () => {
    const { verifier } = keyPair();
    const cases: readonly unknown[] = [
      undefined,
      null,
      42,
      "",
      "no-dot",
      "a.b.c",
      ".",
      "a.",
      ".b",
      "a b.c",
      `${"x".repeat(1_100)}.y`,
    ];
    for (const raw of cases) {
      expect(openEnvelope(DOMAIN, raw, verifier, schema), String(raw).slice(0, 20)).toEqual({
        ok: false,
      });
    }
  });

  it("accepts only the literal true, and survives a verifier that rejects a promise", async () => {
    const { signer } = keyPair();
    const sealed = sealEnvelope(DOMAIN, { who: "a", n: 1 }, signer);
    const answers: readonly unknown[] = [
      1,
      "true",
      {},
      [],
      "1",
      Object.create(null),
      new Boolean(true),
      Promise.resolve(true),
      undefined,
    ];
    for (const [index, answer] of answers.entries()) {
      const verifier = {
        algorithm: "ed25519" as const,
        keyId: "k",
        verify: () => answer as boolean,
      };
      // Indexed rather than stringified: one of these answers is a null-prototype object, and
      // `String()` of that throws, which would be the test failing on its own label.
      expect(openEnvelope(DOMAIN, sealed, verifier, schema), `answer ${String(index)}`).toEqual({
        ok: false,
      });
    }
    const thrower = {
      algorithm: "ed25519" as const,
      keyId: "k",
      verify: (): boolean => {
        throw new Error("key service down");
      },
    };
    expect(openEnvelope(DOMAIN, sealed, thrower, schema)).toEqual({ ok: false });

    // A rejected promise from a key service must not become an unhandled rejection, which would
    // exit the process and turn this refusal into a crash. The control rejection proves the
    // listener is live in this very tick, so the assertion is not vacuous.
    const seen: string[] = [];
    const listener = (reason: unknown): void => {
      seen.push(String(reason));
    };
    process.on("unhandledRejection", listener);
    try {
      const rejecting = {
        algorithm: "ed25519" as const,
        keyId: "k",
        verify: () => Promise.reject(new Error("verifier-rejection")) as unknown as boolean,
      };
      expect(openEnvelope(DOMAIN, sealed, rejecting, schema)).toEqual({ ok: false });
      void Promise.reject(new Error("control-rejection"));
      await new Promise((resolve) => setTimeout(resolve, 20));
    } finally {
      process.off("unhandledRejection", listener);
    }
    expect(seen.some((reason) => reason.includes("control-rejection"))).toBe(true);
    expect(seen.some((reason) => reason.includes("verifier-rejection"))).toBe(false);
  });

  it("is deterministic", () => {
    const { signer } = keyPair();
    const first = sealEnvelope(DOMAIN, { who: "a", n: 1 }, signer);
    for (let index = 0; index < 10; index += 1) {
      expect(sealEnvelope(DOMAIN, { who: "a", n: 1 }, signer)).toBe(first);
    }
    // And invariant to the order the payload's keys were written in.
    expect(sealEnvelope(DOMAIN, { n: 1, who: "a" }, signer)).toBe(first);
  });
});
