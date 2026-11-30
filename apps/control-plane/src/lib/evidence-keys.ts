import type { EnvSource } from "@mcpshield/config/env";
import {
  createEd25519Signer,
  createEd25519Verifier,
  type Signer,
  type SignerErrorCode,
  type Verifier,
} from "@mcpshield/evidence";

/**
 * The deployment's evidence key pair, built once for the process.
 *
 * One key signs five artifacts: the passport, the tool manifest, the audit checkpoint, the policy
 * version and the nested documents of the passport. They are kept apart by their signing domains,
 * not by their keys, so there is one pair to build and one failure to report.
 *
 * Separate from `./mcp-server`, which builds its own pair while composing the endpoint, because
 * approving a policy version must work on a deployment whose endpoint cannot start at all: the
 * worker, the identity keys and the database all have to be right for a composition to exist, and
 * none of them is needed to sign an approval. Reaching through the composition would also mean a
 * press of Approve could be the thing that starts a Cedar worker.
 *
 * A failure is remembered. A deployment with a malformed key must not import it again on every
 * request, and the screen it serves says the same thing each time.
 */

export type EvidenceKeys =
  | { readonly ok: true; readonly signer: Signer; readonly verifier: Verifier }
  | { readonly ok: false; readonly code: SignerErrorCode };

let instance: EvidenceKeys | undefined;

export function getEvidenceKeys(): EvidenceKeys {
  instance ??= createEvidenceKeys(process.env);
  return instance;
}

/** Test seam: a pair built from a given source, without touching the singleton. */
export function createEvidenceKeys(source: EnvSource): EvidenceKeys {
  const signer = createEd25519Signer(source);
  if (!signer.ok) {
    return signer;
  }
  const verifier = createEd25519Verifier(source);
  if (!verifier.ok) {
    return verifier;
  }
  return { ok: true, signer: signer.signer, verifier: verifier.verifier };
}
