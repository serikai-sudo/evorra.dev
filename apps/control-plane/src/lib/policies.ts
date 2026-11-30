import { createHash } from "node:crypto";

/**
 * Shaping a row of `policy_versions` into the line the policy list shows.
 *
 * Pure on purpose. The register holds a requirement written by a person and hashes written by the
 * signer, and everything a screen displays is derived from those here, where it can be tested
 * without a database.
 */

/**
 * What the list knows about one version.
 *
 * `blocked` is in the union because the product means to show it, and it is unreachable today:
 * no attack run is stored anywhere. `policy_versions` has no column for one, no other table holds
 * a `SecurityReport`, and this step adds no migration. The status appears when a run does.
 */
export type PolicyStatus = "approved" | "pending" | "deployed" | "blocked";

export type PolicySummary = {
  readonly versionNumber: number;
  /** The opening words of the requirement, cleaned. Never the whole text. */
  readonly name: string;
  readonly requirementHashPrefix: string;
  readonly irHashPrefix: string;
  readonly bundleDigestPrefix: string;
  readonly status: PolicyStatus;
  readonly authorSub: string;
  readonly approverSub?: string;
  /** ISO 8601, as the register stores the instant of approval. */
  readonly approvedAt?: string;
  /** Named only when this version's IR is the one the live server is enforcing. */
  readonly deployedServer?: string;
};

/** One row of the register, as the query returns it. */
export type PolicyVersionRow = {
  readonly versionNumber: bigint;
  readonly requirementText: string;
  readonly irHash: string;
  readonly bundleDigest: string;
  readonly authorSub: string;
  readonly approverSub: string | null;
  readonly approvedAt: Date | null;
  readonly createdAt: Date;
};

const NAME_WORDS = 9;
const NAME_MAX_CHARS = 76;
const PREFIX_CHARS = 8;
const UNTITLED = "Untitled policy";

/**
 * The requirement is typed by a person and lands on a screen another person reads, so a right to
 * left override in it would reorder the words around it and a zero width space would hide a word
 * break. The register itself does not refuse them: its CHECK constrains the subject columns, not
 * the free text. Stripping rather than refusing is right here, because the row already exists and
 * the operator still has to see which policy it is.
 *
 * Two passes, in this order, because the two classes have to be treated differently.
 *
 * Format characters are invisible and are removed outright, before anything splits the text.
 * U+FEFF is one of them and JavaScript also counts it as whitespace, so splitting first would
 * turn it into a visible space: the opposite of hiding nothing, a character the author never
 * typed appearing on screen.
 *
 * Control characters include the newline and the tab, which are real word boundaries. They are
 * removed per word, after the split, so a line break separates two words instead of joining them.
 */
const FORMAT = /\p{Cf}/gu;
const CONTROL = /\p{Cc}/gu;

/** The opening words of a requirement, safe to render. */
export function policyName(requirementText: unknown): string {
  if (typeof requirementText !== "string") {
    return UNTITLED;
  }
  const words = requirementText
    .replace(FORMAT, "")
    .split(/\s+/u)
    .map((word) => word.replace(CONTROL, ""))
    .filter(Boolean);
  if (words.length === 0) {
    return UNTITLED;
  }
  const opening = words.slice(0, NAME_WORDS).join(" ");
  const truncated = words.length > NAME_WORDS || opening.length > NAME_MAX_CHARS;
  const text = opening.slice(0, NAME_MAX_CHARS).trimEnd();
  return truncated ? `${text}…` : text;
}

/** The first few digits of a digest: enough to compare two by eye, short enough to fit a row. */
export function hashPrefix(hex: unknown): string {
  return typeof hex === "string" ? hex.slice(0, PREFIX_CHARS) : "";
}

/**
 * The digest of the requirement text.
 *
 * Computed rather than read: the register stores the text, and the signed policy version stores
 * `sha256(requirement_text)`. Showing the same digest here lets an operator match a row against
 * the artifact a regulator holds.
 */
export function requirementHash(requirementText: string): string {
  return createHash("sha256").update(requirementText, "utf8").digest("hex");
}

/**
 * Which state a version is in.
 *
 * Deployed wins over approved: a version the live server is enforcing is approved by definition,
 * and the more specific fact is the one worth showing. Without an approver it is pending, which
 * is what four eyes means before the second operator acts.
 */
export function policyStatus(row: {
  readonly approverSub: string | null;
  readonly irHash: string;
  readonly deployedIrHash?: string | undefined;
}): PolicyStatus {
  if (row.deployedIrHash !== undefined && row.deployedIrHash === row.irHash) {
    return "deployed";
  }
  return row.approverSub === null ? "pending" : "approved";
}

/**
 * The register's IR hash is 32 hex digits; the live composition names its IR `ir-<32 hex>`. One
 * spelling has to be chosen to compare them, and the bare digits are the one the table stores.
 */
export function bareIrHash(irId: unknown): string | undefined {
  if (typeof irId !== "string") {
    return undefined;
  }
  const bare = irId.startsWith("ir-") ? irId.slice("ir-".length) : irId;
  return /^[0-9a-f]{32}$/.test(bare) ? bare : undefined;
}

export function toPolicySummary(
  row: PolicyVersionRow,
  deployed: { readonly irHash: string; readonly serverLabel: string } | undefined,
): PolicySummary {
  const status = policyStatus({
    approverSub: row.approverSub,
    irHash: row.irHash,
    deployedIrHash: deployed?.irHash,
  });
  return Object.freeze({
    versionNumber: Number(row.versionNumber),
    name: policyName(row.requirementText),
    requirementHashPrefix: hashPrefix(requirementHash(row.requirementText)),
    irHashPrefix: hashPrefix(row.irHash),
    bundleDigestPrefix: hashPrefix(row.bundleDigest),
    status,
    authorSub: row.authorSub,
    ...(row.approverSub === null ? {} : { approverSub: row.approverSub }),
    ...(row.approvedAt === null ? {} : { approvedAt: row.approvedAt.toISOString() }),
    ...(status === "deployed" && deployed !== undefined
      ? { deployedServer: deployed.serverLabel }
      : {}),
  });
}

/** The four numbers above the table. */
export type PolicyCounts = {
  readonly deployed: number;
  readonly drafts: number;
  readonly blocked: number;
};

/** Takes only what it reads, so a caller does not have to build a whole row to count one. */
export function countPolicies(
  policies: readonly { readonly status: PolicyStatus }[],
): PolicyCounts {
  let deployed = 0;
  let drafts = 0;
  let blocked = 0;
  for (const policy of policies) {
    if (policy.status === "deployed") {
      deployed += 1;
    }
    if (policy.status === "pending") {
      drafts += 1;
    }
    if (policy.status === "blocked") {
      blocked += 1;
    }
  }
  return { deployed, drafts, blocked };
}
