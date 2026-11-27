import { createPrivateKey, createPublicKey } from "node:crypto";

import { createIdentitySignerFromKeys, createIdentityVerifierFromKeys } from "./signer";
import { signToken } from "./token";
import type { IdentitySigner, IdentityVerifier } from "./types";

/**
 * Test fixtures (not exported by the package). The keys are the published RFC 8032 §7.1 test
 * vectors, not secrets: they exist so that the signature path can be checked against a value
 * computed outside this repository.
 */

// --- RFC 8032 §7.1 test vectors (public) --------------------------------------------------------

/** TEST 1: the token issuer's key. */
export const RFC8032_TEST1 = {
  privateKey: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
  publicKey: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
  /** Signature of the empty message. */
  emptyMessageSignature:
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
} as const;

/** TEST 2: another issuer's key. */
export const RFC8032_TEST2 = {
  privateKey: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
  publicKey: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
} as const;

// --- The reference deployment -------------------------------------------------------------------

/** 2026-11-27T04:30:00Z: 09:30 at UTC+5, inside a 9..18 window, outside it at UTC. */
export const FIXED_NOW = Date.UTC(2026, 10, 27, 4, 30, 0);

export const AUDIENCE = "mcp://credit-dossier";
export const OTHER_AUDIENCE = "mcp://payments";
export const ISSUER = "idp.bank.internal";
export const ALMATY_OFFSET_MINUTES = 300;

export function signerOf(privateKey: string): IdentitySigner {
  const result = createIdentitySignerFromKeys({ privateKey });
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.signer;
}

export function verifierOf(publicKey: string): IdentityVerifier {
  const result = createIdentityVerifierFromKeys({ publicKey });
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.verifier;
}

export const TEST_SIGNER = signerOf(RFC8032_TEST1.privateKey);
export const TEST_VERIFIER = verifierOf(RFC8032_TEST1.publicKey);
export const FOREIGN_SIGNER = signerOf(RFC8032_TEST2.privateKey);
export const FOREIGN_VERIFIER = verifierOf(RFC8032_TEST2.publicKey);

/**
 * A legitimate claim set; overrides may be invalid on purpose. An override of `undefined` drops
 * the claim rather than setting it to `undefined`, which the closed schema would refuse.
 */
export function claimsOf(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const merged: Record<string, unknown> = {
    iss: ISSUER,
    sub: "agent-credit-1",
    aud: AUDIENCE,
    iat: FIXED_NOW - 60_000,
    exp: FIXED_NOW + 120_000,
    scopes: ["dossier.read"],
    onBehalfOf: { userId: "u-42", roles: ["credit_officer"], branch: "almaty" },
    delegationDepth: 1,
    agentLabels: ["credit_officer"],
    jti: "t-1",
    ...overrides,
  };
  return Object.fromEntries(Object.entries(merged).filter(([, value]) => value !== undefined));
}

/** A transport context with exactly the given cells: no default fills an absent one in. */
export function transportWith(token: unknown, requestContext: unknown): Record<string, unknown> {
  return {
    token,
    requestContext,
    mcpReq: { signal: new AbortController().signal, method: "tools/call" },
  };
}

export function tokenOf(
  overrides: Record<string, unknown> = {},
  signer: IdentitySigner = TEST_SIGNER,
): string {
  const result = signToken(claimsOf(overrides), signer);
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.token;
}

export type PrivateKeySpellings = {
  readonly pem: string;
  readonly escapedPem: string;
  readonly derBase64: string;
  readonly rawBase64: string;
  readonly hex: string;
};

export type PublicKeySpellings = PrivateKeySpellings & { readonly rawBase64Url: string };

/** The TEST 1 key in every spelling an environment may carry. */
export function keySpellings(): {
  readonly private: PrivateKeySpellings;
  readonly public: PublicKeySpellings;
} {
  const privateKey = createPrivateKey({
    key: {
      kty: "OKP",
      crv: "Ed25519",
      d: Buffer.from(RFC8032_TEST1.privateKey, "hex").toString("base64url"),
      x: Buffer.from(RFC8032_TEST1.publicKey, "hex").toString("base64url"),
    },
    format: "jwk",
  });
  const publicKey = createPublicKey(privateKey);
  const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const publicPem = publicKey.export({ format: "pem", type: "spki" }).toString();
  return {
    private: {
      pem: privatePem,
      escapedPem: privatePem.replace(/\n/g, "\\n"),
      derBase64: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"),
      rawBase64: Buffer.from(RFC8032_TEST1.privateKey, "hex").toString("base64"),
      hex: RFC8032_TEST1.privateKey,
    },
    public: {
      pem: publicPem,
      escapedPem: publicPem.replace(/\n/g, "\\n"),
      derBase64: publicKey.export({ format: "der", type: "spki" }).toString("base64"),
      rawBase64: Buffer.from(RFC8032_TEST1.publicKey, "hex").toString("base64"),
      rawBase64Url: Buffer.from(RFC8032_TEST1.publicKey, "hex").toString("base64url"),
      hex: RFC8032_TEST1.publicKey,
    },
  };
}

/** A transport context shaped like the SDK's: our two cells plus the SDK's own members. */
export function transportOf(
  token: unknown,
  requestContext: unknown = { branch: "almaty", dataClass: "pii" },
): Record<string, unknown> {
  return {
    token,
    requestContext,
    mcpReq: { signal: new AbortController().signal, method: "tools/call" },
    sendNotification: (): undefined => undefined,
  };
}

export const OPEN_SIGNAL: AbortSignal = new AbortController().signal;

export function abortedSignal(): AbortSignal {
  const controller = new AbortController();
  controller.abort();
  return controller.signal;
}
