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
