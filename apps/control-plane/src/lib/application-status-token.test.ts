import { createIdentityKeyPairFromKeys, type IdentityVerifier } from "@mcpshield/identity";
import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";

import {
  APPLICATION_STATUS_DOMAIN,
  mintApplicationStatusToken,
  openApplicationStatusToken,
} from "./application-status-token";
import { CLAIM_TOTP_DOMAIN } from "./claim-totp";
import { TRANSIENT_DOMAIN } from "./google-oauth";
import { b64url, sealEnvelope } from "./signed-envelope";

/**
 * The status-link token.
 *
 * What is pinned: an application id survives the round trip and nothing else does; the token is
 * bound to its own domain in both directions, so a claim enrolment or an OAuth transient cannot be
 * presented as a status link and a status link cannot be presented as either; another key, an
 * edited body or a payload the register could not have produced are all refused; and the same id
 * gives the same token, so a link is a function of the application.
 */

const APP = "app_7Fk3Rb9xQ2m0Td5Lp8Wq1A";
const OTHER_APP = "app_0000000000000000000000";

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

const KEYS = keyPair();

function mint(applicationId = APP, signer = KEYS.signer): string {
  const minted = mintApplicationStatusToken({ applicationId, signer });
  if (!minted.ok) {
    throw new Error("not minted");
  }
  return minted.token;
}

describe("the status token", () => {
  it("carries one application id there and back", () => {
    const token = mint();
    expect(openApplicationStatusToken({ token, verifier: KEYS.verifier })).toEqual({
      ok: true,
      applicationId: APP,
    });
    const other = mint(OTHER_APP);
    expect(other).not.toBe(token);
    expect(openApplicationStatusToken({ token: other, verifier: KEYS.verifier })).toEqual({
      ok: true,
      applicationId: OTHER_APP,
    });
  });

  it("uses a domain of its own, different from every other envelope this console mints", () => {
    expect(APPLICATION_STATUS_DOMAIN).toBe("evorra-control-plane/application-status-v1\n");
    for (const domain of [CLAIM_TOTP_DOMAIN, TRANSIENT_DOMAIN]) {
      expect(APPLICATION_STATUS_DOMAIN).not.toBe(domain);
      expect(APPLICATION_STATUS_DOMAIN.startsWith(domain)).toBe(false);
      expect(domain.startsWith(APPLICATION_STATUS_DOMAIN)).toBe(false);
    }
  });

  it("refuses an envelope of the same shape signed under another domain", () => {
    for (const domain of [CLAIM_TOTP_DOMAIN, TRANSIENT_DOMAIN, "", "evorra-control-plane/"]) {
      const token = sealEnvelope(domain, { applicationId: APP }, KEYS.signer);
      expect(openApplicationStatusToken({ token, verifier: KEYS.verifier }).ok).toBe(false);
    }
  });

  it("is not accepted where a claim enrolment is, in the other direction", async () => {
    const { verifyClaimTotpEnvelope } = await import("./claim-totp");
    const verified = verifyClaimTotpEnvelope(mint(), {
      expectedSub: "a@bank.example",
      expectedTokenHash: "0".repeat(64),
      now: 1,
      verifier: KEYS.verifier,
    });
    expect(verified.ok).toBe(false);
  });

  it("refuses another deployment's key", () => {
    const other = keyPair();
    expect(
      openApplicationStatusToken({ token: mint(APP, other.signer), verifier: KEYS.verifier }),
    ).toEqual({ ok: false });
  });

  it("refuses an edited body under the original signature", () => {
    const token = mint();
    const [, signature] = token.split(".");
    const forged = `${b64url(Buffer.from(JSON.stringify({ applicationId: OTHER_APP })))}.${signature ?? ""}`;
    expect(openApplicationStatusToken({ token: forged, verifier: KEYS.verifier }).ok).toBe(false);
    // The replacement is chosen from the character it replaces, so the token always changes
    // whatever key the run generated.
    const at = token.length - 2;
    const flipped = `${token.slice(0, at)}${token[at] === "A" ? "B" : "A"}${token.slice(at + 1)}`;
    expect(flipped).not.toBe(token);
    expect(openApplicationStatusToken({ token: flipped, verifier: KEYS.verifier }).ok).toBe(false);
  });

  it("refuses a correctly signed payload the register could not have produced", () => {
    for (const payload of [
      { applicationId: "app_short" },
      { applicationId: "inv_7Fk3Rb9xQ2m0Td5Lp8Wq1A" },
      { applicationId: `${APP}x` },
      { applicationId: APP, extra: true },
      { applicationId: 42 },
      {},
      [APP],
      APP,
    ]) {
      const token = sealEnvelope(APPLICATION_STATUS_DOMAIN, payload, KEYS.signer);
      expect(openApplicationStatusToken({ token, verifier: KEYS.verifier }).ok).toBe(false);
    }
  });

  it("will not mint a link for an id the register could not hold", () => {
    for (const applicationId of ["", "app_short", "APP_7Fk3Rb9xQ2m0Td5Lp8Wq1A", `${APP} `]) {
      expect(mintApplicationStatusToken({ applicationId, signer: KEYS.signer })).toEqual({
        ok: false,
      });
    }
    const throwing: Parameters<typeof sealEnvelope>[2] = {
      ...KEYS.signer,
      sign: () => {
        throw new Error("hsm down");
      },
    };
    expect(mintApplicationStatusToken({ applicationId: APP, signer: throwing })).toEqual({
      ok: false,
    });
  });

  it("refuses anything that is not a token", () => {
    for (const token of [undefined, null, 1, "", ".", "a.b", "x".repeat(2000), {}, [mint()]]) {
      expect(openApplicationStatusToken({ token, verifier: KEYS.verifier })).toEqual({ ok: false });
    }
  });

  it("is a function of the application: the same id, the same link", () => {
    const tokens = Array.from({ length: 10 }, () => mint());
    expect(new Set(tokens).size).toBe(1);
  });

  it("fits in one path segment and in what openEnvelope will read", () => {
    const token = mint();
    expect(token).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u);
    expect(token.length).toBeLessThanOrEqual(1024);
  });

  it("answers frozen results", () => {
    expect(
      Object.isFrozen(mintApplicationStatusToken({ applicationId: APP, signer: KEYS.signer })),
    ).toBe(true);
    expect(
      Object.isFrozen(openApplicationStatusToken({ token: mint(), verifier: KEYS.verifier })),
    ).toBe(true);
  });
});
