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

// --- Policies ------------------------------------------------------------------------------

export type PolicyIcon = "diamonds" | "check-circle" | "alert-circle" | "warning";

export type PolicyState =
  | {
      readonly status: "in_production";
      readonly allowed: number;
      readonly blocked: number;
      readonly testsPassed: number;
      readonly testsTotal: number;
      readonly decisions: number;
    }
  | { readonly status: "needs_answer"; readonly openQuestions: number }
  | {
      readonly status: "blocked";
      readonly allowed: number;
      readonly blocked: number;
      readonly testsPassed: number;
      readonly testsTotal: number;
    };

export type PolicySummary = {
  readonly id: string;
  readonly title: string;
  readonly icon: PolicyIcon;
  readonly summary: string;
  readonly updated: string;
  readonly state: PolicyState;
};

export const POLICIES: readonly PolicySummary[] = [
  {
    id: "credit-dossier",
    title: "Credit dossier · branch officers",
    icon: "diamonds",
    summary:
      "Credit officers may read dossiers of clients in their own branch between 9am and 6pm, provided they are acting on behalf of a known user. No one may touch records flagged as banking secrecy.",
    updated: "Updated 12 min ago",
    state: {
      status: "in_production",
      allowed: 3,
      blocked: 2,
      testsPassed: 20,
      testsTotal: 20,
      decisions: 14_392,
    },
  },
  {
    id: "payments-reconciliation",
    title: "Payments reconciliation",
    icon: "check-circle",
    summary:
      "Reconciliation agents may look up payments and submit findings, but may not change FX rates or close journals. Large exports (more than 10,000 rows) require a supervisor to co-sign.",
    updated: "Updated 2 h ago",
    state: {
      status: "in_production",
      allowed: 2,
      blocked: 3,
      testsPassed: 20,
      testsTotal: 20,
      decisions: 3_041,
    },
  },
  {
    id: "aml-alerts",
    title: "AML alerts triage",
    icon: "alert-circle",
    summary:
      'Compliance analysts may view and resolve alerts in their queue, but only for cases assigned to them. We could not tell from your rule how "assigned to them" is decided — two short questions to answer.',
    updated: "Updated yesterday",
    state: { status: "needs_answer", openQuestions: 2 },
  },
  {
    id: "loans-export",
    title: "Loans portfolio export",
    icon: "warning",
    summary:
      "Analysts may export loan portfolios for reporting. Two of our 20 security tests found ways to work around this rule — we won't put it into production until they're fixed.",
    updated: "Updated 3 days ago",
    state: { status: "blocked", allowed: 4, blocked: 1, testsPassed: 18, testsTotal: 20 },
  },
];

export type PolicyFilter = {
  readonly label: string;
  readonly count: number;
  readonly tone: "active" | "neutral" | "danger";
};

/** Organisation-wide counts from the design (the list shows the most recent four). */
export const POLICY_FILTERS: readonly PolicyFilter[] = [
  { label: "All", count: 12, tone: "active" },
  { label: "In production", count: 8, tone: "neutral" },
  { label: "Draft", count: 3, tone: "neutral" },
  { label: "Needs your answer", count: 1, tone: "neutral" },
  { label: "Can't deploy yet", count: 1, tone: "danger" },
];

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

// --- Live server ---------------------------------------------------------------------------

export type ActivityEntry = {
  readonly time: string;
  readonly agent: string;
  readonly onBehalfOf: string;
  /** Why it was blocked, shown to the security team only. */
  readonly note?: string;
  readonly action: string;
  readonly decision: "allowed" | "blocked";
  readonly tookMs: number;
};

export type BlockReason = { readonly entry: number; readonly text: RichText };

export type ServerDetail = {
  readonly id: string;
  readonly name: string;
  readonly policyTitle: string;
  readonly runningFor: string;
  readonly deployedAt: string;
  /** What the server shows to agents; everything else is hidden. */
  readonly exposure: string;
  readonly metrics: {
    readonly requestsPerMinute: number;
    readonly trend: string;
    readonly allowedPercent: number;
    readonly allowed: number;
    readonly total: number;
    readonly blockedPercent: number;
    readonly blocked: number;
    readonly typicalMs: number;
  };
  readonly activity: readonly ActivityEntry[];
  readonly blockReasons: readonly BlockReason[];
};

const READ_DOSSIER = "Read a credit dossier";

export const SERVERS: readonly ServerDetail[] = [
  {
    id: "credit-dossier",
    name: "Credit dossier",
    policyTitle: "Credit dossier · branch officers",
    runningFor: "running for 14 min",
    deployedAt: "today 14:35",
    exposure: "Only reads of credit dossiers are exposed — all other actions are hidden.",
    metrics: {
      requestsPerMinute: 142,
      trend: "8% busier than 15 min ago",
      allowedPercent: 89,
      allowed: 1_247,
      total: 1_394,
      blockedPercent: 11,
      blocked: 147,
      typicalMs: 4,
    },
    activity: [
      {
        time: "14:49:31",
        agent: "Credit bot",
        onBehalfOf: "U. Kaldybek",
        action: READ_DOSSIER,
        decision: "allowed",
        tookMs: 3,
      },
      {
        time: "14:49:30",
        agent: "Credit bot",
        onBehalfOf: "U. Kaldybek",
        action: READ_DOSSIER,
        decision: "allowed",
        tookMs: 3,
      },
      {
        time: "14:49:28",
        agent: "Dossier bot",
        onBehalfOf: "U. Nurlan",
        note: "record marked banking secrecy",
        action: READ_DOSSIER,
        decision: "blocked",
        tookMs: 1,
      },
      {
        time: "14:49:27",
        agent: "Credit bot",
        onBehalfOf: "U. Aigerim",
        action: READ_DOSSIER,
        decision: "allowed",
        tookMs: 5,
      },
      {
        time: "14:49:24",
        agent: "Credit bot",
        onBehalfOf: "U. Sanzhar",
        note: "from a different branch",
        action: READ_DOSSIER,
        decision: "blocked",
        tookMs: 1,
      },
      {
        time: "14:49:22",
        agent: "Credit bot",
        onBehalfOf: "U. Aigerim",
        action: READ_DOSSIER,
        decision: "allowed",
        tookMs: 4,
      },
      {
        time: "14:49:19",
        agent: "Credit bot",
        onBehalfOf: "U. Kaldybek",
        action: READ_DOSSIER,
        decision: "allowed",
        tookMs: 4,
      },
    ],
    blockReasons: [
      {
        entry: 14_390,
        text: [
          "The record is marked ",
          { strong: "banking secrecy" },
          " — rule 2 blocks all access.",
        ],
      },
      {
        entry: 14_388,
        text: [
          "The user's branch is ",
          { strong: "Astana HQ" },
          ", but the request came from ",
          { strong: "Almaty Satbayev" },
          ".",
        ],
      },
    ],
  },
];

// --- Audit chain ---------------------------------------------------------------------------

export type AuditHead = {
  readonly entries: bigint;
  /** Display form only: first and last 8 hex digits. */
  readonly fingerprint: string;
};

export const AUDIT_HEAD_FIXTURE: AuditHead = {
  entries: 14_392n,
  fingerprint: "8f3a2c91…e7bd4091",
};

/** Demo-only facts the v1 chain cannot back yet (no signing key, no stored checks). */
export const AUDIT_DEMO_FACTS = {
  signedBy: "Your ops key",
  signedByHost: "ops.evorra.local",
  lastChecked: "Last checked 3 min ago",
} as const;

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
