import {
  operatorAccounts,
  operatorMemberships,
  policyVersions,
  type Database,
  type DatabaseTransaction,
} from "@mcpshield/db";
import {
  verifyPolicyVersion,
  type PolicyVersionInput,
  type PolicyVersionSealResult,
  type Verifier,
} from "@mcpshield/evidence";
import {
  canonicalDigest,
  decodePolicyVersionSignature,
  type SignedPolicyVersion,
  type SecurityPolicyIR,
} from "@mcpshield/security-ir";
import { and, desc, eq, isNotNull, sql } from "drizzle-orm";

import { requirementHash } from "./policies";
import { sqlStateOf } from "./sql-errors";

/**
 * The only path that writes to the signed policy register.
 *
 * Step 20a built the register and left it read only: nothing in the repository inserted a row.
 * The insert and the approval both live here, because two places would be two sets of rules about
 * who may change what the bank's policy says.
 *
 * Every row the insert writes is **pending**. The author is the operator who proposed it, the
 * database refuses an approver equal to the author, and a half-signed row does not exist, so a
 * proposal carries no approver, no instant and no signature. Approval adds all four of those
 * columns at once, with the Ed25519 signature of a second operator.
 */

/** Lock and statement timeout of the write, ms. Proposals are rare and must not wait long. */
const TIMEOUT_MS = 5_000;
/** `version_number` is a signed JSON number once it reaches a signed artifact. */
const MAX_VERSION = Number.MAX_SAFE_INTEGER;

export type ProposeInput = {
  readonly policyIr?: SecurityPolicyIR;
  readonly requirementText: string;
  /** 32 hex digits, as the column stores it: `ir-` has already been stripped. */
  readonly irHash: string;
  /** 64 hex digits. */
  readonly bundleDigest: string;
  /** Canonical address of the operator proposing; a foreign key into `operator_accounts`. */
  readonly authorSub: string;
};

export type ProposeResult =
  | { readonly ok: true; readonly versionNumber: number }
  /** The input could not have produced a legal row; the register was not touched. */
  | { readonly ok: false; readonly code: "invalid_input" }
  /** The author is not an operator of this deployment, or the register refused the row. */
  | { readonly ok: false; readonly code: "rejected" }
  | { readonly ok: false; readonly code: "unavailable" }
  /** The register has run out of version numbers a signed artifact could carry. */
  | { readonly ok: false; readonly code: "exhausted" };

const HEX_32 = /^[0-9a-f]{32}$/;
const HEX_64 = /^[0-9a-f]{64}$/;
const MAX_REQUIREMENT = 2_000;

/**
 * Checked here as well as by the database.
 *
 * Not duplication for its own sake: a value that cannot make a legal row should be refused before
 * a transaction is opened and a table is locked, and the caller gets a code that says the input
 * was wrong rather than one that says the register is broken.
 */
function invalid(input: ProposeInput): boolean {
  return (
    input.requirementText.length < 1 ||
    input.requirementText.length > MAX_REQUIREMENT ||
    !HEX_32.test(input.irHash) ||
    !HEX_64.test(input.bundleDigest) ||
    input.authorSub.length < 1
  );
}

async function activePolicyOperator(tx: DatabaseTransaction, sub: string): Promise<boolean> {
  const [member] = await tx
    .select({ sub: operatorMemberships.sub })
    .from(operatorMemberships)
    .innerJoin(operatorAccounts, eq(operatorAccounts.sub, operatorMemberships.sub))
    .where(
      and(
        eq(operatorMemberships.sub, sub),
        eq(operatorMemberships.active, true),
        eq(operatorAccounts.active, true),
        sql`${operatorMemberships.roles} ?| array['admin','operator']`,
      ),
    )
    .for("share", { of: operatorMemberships });
  return member !== undefined;
}

/**
 * Appends a pending version and answers its number.
 *
 * The number is assigned here as "last plus one", the way the audit chain assigns its sequence,
 * because a `bigserial` loses values on rollback and a gap in a register of policy versions would
 * read as a deleted version.
 *
 * One SERIALIZABLE transaction whose first statement locks the table. A lock is a utility command
 * and fixes no snapshot, so the SELECT that follows it sees the committed maximum; taking the
 * maximum first and locking afterwards would let two proposals pick the same number. There is no
 * separate lock table to use and this step adds no migration, so the register locks itself:
 * proposals are rare, and `EXCLUSIVE` leaves readers alone.
 *
 * Never throws. Every failure is a code, and no code carries a value from the row.
 */
export async function proposePolicyVersion(
  db: Database,
  input: ProposeInput,
): Promise<ProposeResult> {
  if (invalid(input)) {
    return { ok: false, code: "invalid_input" };
  }
  const timeout = sql.raw(`'${String(TIMEOUT_MS)}ms'`);
  try {
    const versionNumber = await db.transaction(
      async (tx) => {
        await tx.execute(sql`SET LOCAL lock_timeout = ${timeout}`);
        await tx.execute(sql`SET LOCAL statement_timeout = ${timeout}`);
        await tx.execute(sql`LOCK TABLE ${policyVersions} IN EXCLUSIVE MODE`);
        if (!(await activePolicyOperator(tx, input.authorSub))) return undefined;
        const [last] = await tx
          .select({ versionNumber: policyVersions.versionNumber })
          .from(policyVersions)
          .orderBy(desc(policyVersions.versionNumber))
          .limit(1);
        const next = (last?.versionNumber ?? 0n) + 1n;
        if (next > BigInt(MAX_VERSION)) {
          throw new RangeError("version_overflow");
        }
        await tx.insert(policyVersions).values({
          versionNumber: next,
          requirementText: input.requirementText,
          irHash: input.irHash,
          bundleDigest: input.bundleDigest,
          authorSub: input.authorSub,
          policyIr: input.policyIr,
          // The four approval columns stay NULL together: this version is proposed, not approved,
          // and the database refuses any half of that pair on its own.
        });
        return Number(next);
      },
      { isolationLevel: "serializable" },
    );
    if (versionNumber === undefined) return { ok: false, code: "rejected" };
    return { ok: true, versionNumber };
  } catch (error) {
    return { ok: false, code: failureCode(error) };
  }
}

/** The signing half of an approval, injected so the writer can be tested without a key. */
export type SealPolicyVersion = (input: PolicyVersionInput) => PolicyVersionSealResult;

export type ApproveInput = {
  readonly versionNumber: number;
  /** Canonical address of the second operator; a foreign key into `operator_accounts`. */
  readonly approverSub: string;
  readonly seal: SealPolicyVersion;
  /** Epoch milliseconds. Injected so an approval is reproducible in a test. */
  readonly now?: () => number;
};

export type ApproveResult =
  | { readonly ok: true; readonly versionNumber: number; readonly irHash: string }
  /** The input could not have produced a legal approval; the register was not touched. */
  | { readonly ok: false; readonly code: "invalid_input" }
  /** The register answered and has no such version. */
  | { readonly ok: false; readonly code: "not_found" }
  /** Somebody has already approved it. An approval is final, so there is nothing to redo. */
  | { readonly ok: false; readonly code: "already_approved" }
  /** The author may not be the approver. Four eyes means two people. */
  | { readonly ok: false; readonly code: "self_approval" }
  /**
   * The approver's account is deactivated, or is not in the register at all. A session carries
   * its roles for fifteen minutes and does not consult the register, so this is the only place
   * that can tell.
   */
  | { readonly ok: false; readonly code: "approver_inactive" }
  /** The signature could not be produced, so nothing was written: an unsigned row cannot exist. */
  | { readonly ok: false; readonly code: "seal_refused" }
  /** The register refused the update, which includes an approver it does not know. */
  | { readonly ok: false; readonly code: "rejected" }
  | { readonly ok: false; readonly code: "unavailable" };

/**
 * Signs a pending version and records the approval.
 *
 * Four columns move together — approver, instant, key id and signature — because
 * `policy_versions_approval_complete` refuses any half of that set. "Approved but unsigned" and
 * "signed by nobody" are states the schema does not have, and this is the only writer that could
 * have created one.
 *
 * **One transaction, and the row lock is the guard.** The row is read `FOR UPDATE`, the signature
 * is produced from what was read, and the update follows, all while this transaction holds the
 * row. Two operators pressing Approve at the same moment therefore queue: the second waits at the
 * read, sees the approval that landed, and is told the version is already approved — rather than
 * signing a second approval and having the update trigger refuse it, which would report a version
 * that is in fact approved as a register that did not answer.
 *
 * Reading outside the transaction and writing `WHERE approver_sub IS NULL` would also keep the
 * register correct, but only by luck of timing: whether the loser got a useful answer or a
 * confusing one would depend on how the two requests interleaved.
 *
 * The approval instant comes from this clock and goes into both the signed material and the
 * column. `sealPolicyVersion` reads no clock of its own precisely so that the signature covers the
 * instant the register records rather than the moment a signer happened to run. The seal runs
 * while the row is locked, which costs microseconds of Ed25519 and buys the guarantee above.
 *
 * Never throws. Every failure is a code, and no code carries a value from the row.
 */
export async function approvePolicyVersion(
  db: Database,
  input: ApproveInput,
): Promise<ApproveResult> {
  if (!Number.isSafeInteger(input.versionNumber) || input.versionNumber < 1) {
    return { ok: false, code: "invalid_input" };
  }
  if (input.approverSub.length < 1) {
    return { ok: false, code: "invalid_input" };
  }
  const timeout = sql.raw(`'${String(TIMEOUT_MS)}ms'`);
  const version = BigInt(input.versionNumber);
  try {
    return await db.transaction(
      async (tx): Promise<ApproveResult> => {
        await tx.execute(sql`SET LOCAL lock_timeout = ${timeout}`);
        await tx.execute(sql`SET LOCAL statement_timeout = ${timeout}`);
        const rows = await tx
          .select({
            requirementText: policyVersions.requirementText,
            irHash: policyVersions.irHash,
            bundleDigest: policyVersions.bundleDigest,
            authorSub: policyVersions.authorSub,
            approverSub: policyVersions.approverSub,
          })
          .from(policyVersions)
          .where(eq(policyVersions.versionNumber, version))
          .limit(1)
          .for("update");
        const row = rows[0];
        if (row === undefined) {
          return { ok: false, code: "not_found" };
        }
        // Both are refused by the database as well, and both are told apart here: an operator who
        // pressed Approve on their own proposal has made a different mistake from one who pressed
        // it on a version somebody else had already signed, and a constraint violation says
        // neither. Reading under the row lock is what makes these answers reliable rather than
        // likely: a second approver arriving in between waits here, and then reads the approval
        // that landed instead of going on to write a second one.
        if (row.approverSub !== null) {
          return { ok: false, code: "already_approved" };
        }
        if (row.authorSub === input.approverSub) {
          return { ok: false, code: "self_approval" };
        }

        if (!(await activePolicyOperator(tx, input.approverSub))) {
          return { ok: false, code: "approver_inactive" };
        }

        // Whole milliseconds, because `policy_versions_approved_at_ms` refuses anything finer and
        // a microsecond nobody can see in an ISO instant would be a difference nobody could check.
        const instant = Math.trunc((input.now ?? Date.now)());
        if (!Number.isSafeInteger(instant) || instant < 1) {
          return { ok: false, code: "unavailable" };
        }
        const approvedAt = new Date(instant);
        const sealed = input.seal({
          versionNumber: input.versionNumber,
          requirementText: row.requirementText,
          irHash: row.irHash,
          bundleDigest: row.bundleDigest,
          authorSub: row.authorSub,
          approverSub: input.approverSub,
          approvedAt: approvedAt.toISOString(),
        });
        if (!sealed.ok) {
          return { ok: false, code: "seal_refused" };
        }
        const signature = decodePolicyVersionSignature(sealed.signed.signature.value);
        if (signature === undefined) {
          return { ok: false, code: "seal_refused" };
        }

        await tx
          .update(policyVersions)
          .set({
            approverSub: input.approverSub,
            approvedAt,
            signatureKeyId: sealed.signed.signature.keyId,
            signatureValue: signature,
          })
          .where(eq(policyVersions.versionNumber, version));
        return { ok: true, versionNumber: input.versionNumber, irHash: row.irHash };
      },
      // Read committed, which is the default, and the right level here: the row lock provides the
      // mutual exclusion, and nothing else in the transaction depends on a snapshot. Serializable
      // would turn the second approver's wait into a serialization failure, so a version that is
      // in fact approved would be reported as a register that did not answer.
      { isolationLevel: "read committed" },
    );
  } catch (error) {
    const code = failureCode(error);
    // The approval path has no version number to run out of: `exhausted` belongs to the insert.
    return { ok: false, code: code === "exhausted" ? "unavailable" : code };
  }
}

/**
 * How far past a row this key cannot use the reader looks. The same reasoning and the same number
 * as the checkpoint reader in `@mcpshield/audit`: a row with a signature nobody can check is
 * append-only and undeletable, so it must not hide every usable approval beneath it.
 */
const MAX_SIGNED_SCAN = 64;

/**
 * The newest approved version of a given policy, as a document whose signature checks out.
 *
 * The register stores the parts; this puts them back into the envelope `verifyPolicyVersion`
 * takes. The rebuilt record is not trusted for being rebuilt here — a field put back wrongly
 * changes the digest, and the digest is what the signature covers — and the signature is checked
 * before anything is returned, exactly as `readLatestSignedCheckpoint` does with a checkpoint. A
 * caller receiving a document from this never has to wonder whether it verified.
 *
 * `undefined` for no such row, a row this key did not sign, one this process cannot rebuild, or a
 * read that failed. The caller then has no document, which is the honest outcome in all four
 * cases, and failing closed by not having one rather than by throwing.
 */
export async function readSignedPolicyVersion(
  db: Database,
  input: { readonly irHash: string; readonly verifier: Verifier },
): Promise<SignedPolicyVersion | undefined> {
  if (!HEX_32.test(input.irHash)) {
    return undefined;
  }
  try {
    const rows = await db.transaction(
      async (tx) => {
        // A constant, not input: SET takes no bind parameters.
        await tx.execute(sql.raw(`SET LOCAL statement_timeout = ${String(TIMEOUT_MS)}`));
        return tx
          .select({
            versionNumber: policyVersions.versionNumber,
            requirementText: policyVersions.requirementText,
            irHash: policyVersions.irHash,
            bundleDigest: policyVersions.bundleDigest,
            authorSub: policyVersions.authorSub,
            approverSub: policyVersions.approverSub,
            approvedAt: policyVersions.approvedAt,
            signatureKeyId: policyVersions.signatureKeyId,
            signatureValue: policyVersions.signatureValue,
          })
          .from(policyVersions)
          .where(
            and(
              eq(policyVersions.irHash, input.irHash),
              isNotNull(policyVersions.approverSub),
              isNotNull(policyVersions.signatureValue),
            ),
          )
          .orderBy(desc(policyVersions.versionNumber))
          .limit(MAX_SIGNED_SCAN);
      },
      { accessMode: "read only" },
    );
    for (const row of rows) {
      const signed = envelopeOf(row);
      if (signed !== undefined && verifyPolicyVersion(signed, { verifier: input.verifier }).valid) {
        return signed;
      }
    }
    return undefined;
  } catch {
    return undefined;
  }
}

/** One row as the signed envelope, or nothing when the row cannot make one. */
export function envelopeOf(row: {
  readonly versionNumber: bigint;
  readonly requirementText: string;
  readonly irHash: string;
  readonly bundleDigest: string;
  readonly authorSub: string;
  readonly approverSub: string | null;
  readonly approvedAt: Date | null;
  readonly signatureKeyId: string | null;
  readonly signatureValue: Uint8Array | null;
}): SignedPolicyVersion | undefined {
  if (
    row.approverSub === null ||
    row.approvedAt === null ||
    row.signatureKeyId === null ||
    row.signatureValue === null
  ) {
    return undefined;
  }
  const versionNumber = Number(row.versionNumber);
  if (!Number.isSafeInteger(versionNumber)) {
    return undefined;
  }
  const record = {
    version: "policy-version-v1",
    versionNumber,
    requirementHash: requirementHash(row.requirementText),
    irHash: row.irHash,
    bundleDigest: row.bundleDigest,
    authorSub: row.authorSub,
    approverSub: row.approverSub,
    approvedAt: row.approvedAt.toISOString(),
  } as const;
  return {
    record,
    recordDigest: canonicalDigest(record),
    signature: {
      algorithm: "ed25519",
      keyId: row.signatureKeyId,
      value: Buffer.from(row.signatureValue).toString("base64"),
    },
  };
}

/**
 * Which kind of failure happened, without letting the driver's message out. A `DrizzleQueryError`
 * carries the SQL and its parameters, and the driver's `detail` carries the row, so neither is
 * read here: only the SQLSTATE is.
 */
function failureCode(error: unknown): "rejected" | "unavailable" | "exhausted" {
  if (error instanceof RangeError) {
    return "exhausted";
  }
  const state = sqlStateOf(error);
  if (state === undefined) {
    return "unavailable";
  }
  // 23xxx is an integrity violation: a foreign key to an operator who does not exist, a CHECK the
  // row does not satisfy, or a duplicate number. None of those is the register being down.
  return state.startsWith("23") ? "rejected" : "unavailable";
}
