import type { CompilerContext } from "@mcpshield/policy-compiler";
import type { DataClass } from "@mcpshield/policy-engine";

/**
 * Demo data of the approved design. Every name and number here is taken from the design
 * artboards; nothing is a real person, key or hash (the fingerprint is a display-only
 * truncated string). Screens label pages that show this data as "Demo data".
 */

/** Text with emphasised fragments, rendered as `<b>`; `tone` colours the fragment. */
export type RichText = readonly (
  string | { readonly strong: string; readonly tone?: "accent" | "danger" }
)[];

// --- Vocabulary ----------------------------------------------------------------------------

export type VocabularyEntry = { readonly id: string; readonly label: string };

export type ToolEntry = VocabularyEntry & {
  readonly arguments: CompilerContext["tools"][number]["arguments"];
  /** Attributes of the Tool entity (authorization model v1). */
  readonly server: string;
  readonly sensitivity: string;
  /** Verb phrase for plain-English rules, e.g. "read a client's credit dossier". */
  readonly rulePhrase: string;
};

export type DataClassEntry = {
  readonly id: DataClass;
  readonly label: string;
  readonly sensitive: boolean;
};

export type Vocabulary = {
  readonly actions: readonly ToolEntry[];
  readonly roles: readonly VocabularyEntry[];
  readonly branches: { readonly named: readonly VocabularyEntry[]; readonly total: number };
  readonly dataClasses: readonly DataClassEntry[];
};

export const VOCABULARY: Vocabulary = {
  actions: [
    {
      id: "credit-dossier-read",
      label: "Read credit dossier",
      arguments: { clientId: { type: "string", required: true } },
      server: "core-banking",
      sensitivity: "high",
      rulePhrase: "read a client's credit dossier",
    },
    {
      id: "payments-list",
      label: "List payments",
      arguments: { accountId: { type: "string", required: true } },
      server: "payments",
      sensitivity: "high",
      rulePhrase: "list payments",
    },
    {
      id: "ledger-query",
      label: "Query ledger",
      arguments: { accountId: { type: "string", required: true } },
      server: "ledger",
      sensitivity: "high",
      rulePhrase: "query the ledger",
    },
    {
      id: "fx-rates",
      label: "FX rates",
      arguments: { currencyPair: { type: "string", required: true } },
      server: "treasury",
      sensitivity: "critical",
      rulePhrase: "change FX rates",
    },
    {
      id: "journal-close",
      label: "Close journal",
      arguments: { journalId: { type: "string", required: true } },
      server: "ledger",
      sensitivity: "critical",
      rulePhrase: "close a journal",
    },
  ],
  roles: [
    { id: "credit_officer", label: "Credit Officer" },
    { id: "payments_team", label: "Payments Team" },
    { id: "support_desk", label: "Support Desk" },
  ],
  branches: {
    named: [
      { id: "astana-hq", label: "Astana HQ" },
      { id: "almaty-satbayev", label: "Almaty Satbayev" },
      { id: "shymkent-centre", label: "Shymkent Centre" },
    ],
    total: 42,
  },
  dataClasses: [
    { id: "public", label: "Public", sensitive: false },
    { id: "pii", label: "Personal data", sensitive: false },
    { id: "banking_secrecy", label: "Banking secrecy", sensitive: true },
    { id: "internal", label: "Other regulated", sensitive: false },
  ],
};

/** The rule shown in the design's "Your rule" box; the demo model knows only this one. */
export const SAMPLE_REQUIREMENT =
  "Credit officers may read the credit dossier of clients in their own branch between 9am and 6pm, provided they are acting on behalf of a known user. No one may touch records flagged as banking secrecy.";

// --- Audit chain ---------------------------------------------------------------------------

export type AuditHead = {
  readonly entries: bigint;
  /** Display form only: first and last 8 hex digits. */
  readonly fingerprint: string;
};

// --- Evidence pack -------------------------------------------------------------------------

export type EvidenceIcon =
  "file-text" | "file-check" | "file-down" | "lock" | "shield" | "terminal";

export type EvidenceFile = {
  readonly icon: EvidenceIcon;
  readonly title: string;
  readonly description: string;
  readonly file: string;
};

export type EvidencePack = {
  readonly id: string;
  readonly policyTitle: string;
  readonly headline: string;
  readonly files: readonly EvidenceFile[];
  readonly filename: string;
  readonly about: {
    readonly policy: string;
    readonly version: string;
    readonly decisions: string;
    readonly period: string;
    readonly preparedBy: string;
  };
  /** The regulator's console session; `$` lines are commands, `✓` lines are checks. */
  readonly terminal: {
    readonly commands: readonly { readonly command: string; readonly flag?: string }[];
    readonly checks: readonly string[];
    readonly verdict: string;
  };
};

export const EVIDENCE_PACKS: readonly EvidencePack[] = [
  {
    id: "credit-dossier",
    policyTitle: "Credit dossier · branch officers",
    headline: "Six documents · 184 KB · digitally signed",
    files: [
      {
        icon: "file-text",
        title: "The policy, as you wrote it",
        description: "Plain-English rule with author's name and the date it was approved",
        file: "policy.md · 4 KB",
      },
      {
        icon: "file-check",
        title: "The exact rules the system enforced",
        description: "Three allow rules and two block rules, in machine-checkable form",
        file: "rules.json · 13 KB",
      },
      {
        icon: "file-down",
        title: "One-page summary (printable)",
        description: "The key facts on a single page your regulator can print or sign",
        file: "summary.pdf · 142 KB",
      },
      {
        icon: "lock",
        title: "Latest audit entry, signed",
        description: "Covers 14,392 decisions · fingerprint from your signing key",
        file: "audit-root.json · 1 KB",
      },
      {
        icon: "shield",
        title: "Security test results",
        description: "Twenty known attack types tried against the server · none got through",
        file: "security.json · 8 KB",
      },
      {
        icon: "terminal",
        title: "The check-it-yourself script",
        description:
          "Runs on any Linux or Mac — your regulator doesn't need to install anything from us",
        file: "verify.sh · 16 KB",
      },
    ],
    filename: "credit-dossier-2026-11-25.zip",
    about: {
      policy: "Credit dossier · branch officers",
      version: "(version 3)",
      decisions: "All 14,392 entries, from first to latest",
      period: "11 Nov 2026 — 25 Nov 2026",
      preparedBy: "A. Serik · Security team",
    },
    terminal: {
      commands: [
        { command: "unzip credit-dossier-2026-11-25.zip" },
        { command: "cd credit-dossier-2026-11-25/" },
        { command: "bash verify.sh", flag: "--public-key ops.evorra.local.pub" },
      ],
      checks: [
        "the signature on the report is valid",
        "all 14,392 decisions line up, none missing or changed",
        "the rules enforced match the policy you wrote",
        "20 attacks were tried · all 20 were stopped",
      ],
      verdict: "REPORT VERIFIED",
    },
  },
];
