import { policyVersions, type Database } from "@mcpshield/db";
import { desc, sql } from "drizzle-orm";

/**
 * The only path that writes to the signed policy register.
 *
 * Step 20a built the register and left it read only: nothing in the repository inserted a row.
 * This is that insert, and it stays in one place because a second one would be a second set of
 * rules about who may change what the bank's policy says.
 *
 * Every row written here is **pending**. The author is the operator who proposed it, the database
 * refuses an approver equal to the author, and a half-signed row does not exist, so a proposal
 * carries no approver, no instant and no signature. Approval and its Ed25519 signature belong to
 * the second operator, on the governance screen.
 */

/** Lock and statement timeout of the write, ms. Proposals are rare and must not wait long. */
const TIMEOUT_MS = 5_000;
/** `version_number` is a signed JSON number once it reaches a signed artifact. */
const MAX_VERSION = Number.MAX_SAFE_INTEGER;

export type ProposeInput = {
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
          // The four approval columns stay NULL together: this version is proposed, not approved,
          // and the database refuses any half of that pair on its own.
        });
        return Number(next);
      },
      { isolationLevel: "serializable" },
    );
    return { ok: true, versionNumber };
  } catch (error) {
    return { ok: false, code: failureCode(error) };
  }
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
  const state = sqlState(error);
  if (state === undefined) {
    return "unavailable";
  }
  // 23xxx is an integrity violation: a foreign key to an operator who does not exist, a CHECK the
  // row does not satisfy, or a duplicate number. None of those is the register being down.
  return state.startsWith("23") ? "rejected" : "unavailable";
}

function sqlState(error: unknown): string | undefined {
  for (let current: unknown = error, depth = 0; depth < 4; depth += 1) {
    if (typeof current !== "object" || current === null) {
      return undefined;
    }
    const code: unknown = Object.getOwnPropertyDescriptor(current, "code")?.value;
    if (typeof code === "string") {
      return code;
    }
    current = Object.getOwnPropertyDescriptor(current, "cause")?.value;
  }
  return undefined;
}
