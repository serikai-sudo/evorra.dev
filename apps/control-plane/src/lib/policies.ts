import type { StatusTone } from "@mcpshield/ui/components/status-pill";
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

/** One row of the register, as the list query returns it. */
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
 * Which state a version is in. `deployed` needs both an approver and a matching IR.
 *
 * The IR match on its own is not enough, and that is not a nicety. In this version the endpoint
 * compiles its policy from the application's own sample rule, not from the register, so a version
 * an operator has only just proposed can carry the very IR address the endpoint is serving while
 * nobody has approved it. Calling that "deployed" would have the register state that four eyes
 * was satisfied when it was not, on the one screen whose job is to say whether it was.
 *
 * The match itself is still shown, as `deployedServer`, because it is true and worth seeing: it
 * says the endpoint is already enforcing these rules. What it is not is a deployment of this row.
 */
export function policyStatus(row: {
  readonly approverSub: string | null;
  readonly irHash: string;
  readonly deployedIrHash?: string | undefined;
}): PolicyStatus {
  if (row.approverSub === null) {
    return "pending";
  }
  return row.deployedIrHash === row.irHash ? "deployed" : "approved";
}

/** The server enforcing this version's IR, whether or not anybody has approved the version. */
function withServer(
  irHash: string,
  deployed: { readonly irHash: string; readonly serverLabel: string } | undefined,
): { readonly deployedServer?: string } {
  return deployed !== undefined && deployed.irHash === irHash
    ? { deployedServer: deployed.serverLabel }
    : {};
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
    ...withServer(row.irHash, deployed),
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

/**
 * The register's own columns for one version, plus whether a signature is there.
 *
 * `signed` is derived from the key id and the signature bytes rather than from the approver: the
 * schema keeps those four columns all null or all set, so either answer is the same fact, and
 * reading the signature columns is reading the fact the screen actually claims.
 */
export type PolicyVersionDetailRow = PolicyVersionRow & {
  readonly signatureKeyId: string | null;
  readonly signatureValue: Uint8Array | null;
};

/** One version, in full. The requirement text is shown here, unlike in the list. */
export type PolicyDetail = {
  readonly versionNumber: number;
  readonly name: string;
  /** As the operator submitted it, with format and control characters removed. */
  readonly requirementText: string;
  readonly requirementHash: string;
  readonly irHash: string;
  readonly bundleDigest: string;
  readonly status: PolicyStatus;
  readonly authorSub: string;
  readonly createdAt: string;
  readonly approverSub?: string;
  readonly approvedAt?: string;
  readonly signed: boolean;
  readonly signatureKeyId?: string;
  readonly deployedServer?: string;
};

/**
 * The requirement as a screen may render it.
 *
 * Same two passes as `policyName`, with the difference that line breaks are kept: a rule is often
 * written as several sentences and collapsing them would change how it reads. Every other control
 * character goes, and so does every invisible format character, because the register's CHECK
 * constrains the subject columns and not this free text.
 */
export function safeRequirementText(requirementText: unknown): string {
  if (typeof requirementText !== "string") {
    return "";
  }
  return requirementText
    .replace(FORMAT, "")
    .split(/\r\n|\r|\n/u)
    .map((line) => line.replace(CONTROL, "").trimEnd())
    .join("\n")
    .trim();
}

/**
 * The version number out of a URL.
 *
 * Only the spelling the register uses is accepted. A leading zero, a sign, a decimal point or a
 * value past 2^53 is either a second spelling of one version or no version at all, and a screen
 * that answered to several spellings would make two links that look different point at one row.
 */
export function parseVersionNumber(value: unknown): number | undefined {
  if (typeof value !== "string" || !/^[1-9][0-9]{0,15}$/.test(value)) {
    return undefined;
  }
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? parsed : undefined;
}

export function toPolicyDetail(
  row: PolicyVersionDetailRow,
  deployed: { readonly irHash: string; readonly serverLabel: string } | undefined,
): PolicyDetail {
  const status = policyStatus({
    approverSub: row.approverSub,
    irHash: row.irHash,
    deployedIrHash: deployed?.irHash,
  });
  const signed = row.signatureKeyId !== null && row.signatureValue !== null;
  return Object.freeze({
    versionNumber: Number(row.versionNumber),
    name: policyName(row.requirementText),
    requirementText: safeRequirementText(row.requirementText),
    requirementHash: requirementHash(row.requirementText),
    irHash: row.irHash,
    bundleDigest: row.bundleDigest,
    status,
    authorSub: row.authorSub,
    createdAt: row.createdAt.toISOString(),
    ...(row.approverSub === null ? {} : { approverSub: row.approverSub }),
    ...(row.approvedAt === null ? {} : { approvedAt: row.approvedAt.toISOString() }),
    signed,
    ...(signed ? { signatureKeyId: row.signatureKeyId } : {}),
    ...withServer(row.irHash, deployed),
  });
}

/**
 * How a status reads and which colour it carries. Here rather than on each screen, so the list
 * and the detail of one version cannot disagree about what "approved" looks like.
 */
export const POLICY_STATUS_TONE: Readonly<Record<PolicyStatus, StatusTone>> = {
  deployed: "ok",
  approved: "accent",
  pending: "warn",
  blocked: "err",
};

export const POLICY_STATUS_LABEL: Readonly<Record<PolicyStatus, string>> = {
  deployed: "deployed",
  approved: "approved",
  pending: "awaiting approval",
  blocked: "blocked by gate",
};

/** The one server this deployment serves; a registry of servers arrives with deploy. */
export const LIVE_SERVER_ID = "credit-dossier";

/**
 * An instant to the second, in UTC. An auditor comparing a row with a signed artifact works in
 * the instant the artifact carries, so no local time and no locale formatting.
 */
export function utcInstant(iso: string | undefined): string {
  if (iso === undefined) {
    return "—";
  }
  const at = new Date(iso);
  return Number.isNaN(at.getTime())
    ? "—"
    : `${at.toISOString().slice(0, 19).replace("T", " ")} UTC`;
}
