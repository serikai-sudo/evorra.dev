/**
 * A pinned snapshot of Kazakhstan's licensed second-tier banks, keyed by BIN.
 *
 * The register of second-tier banks is published by the Agency for Regulation and Development of
 * the Financial Market (ARDFM) and holds twenty-three entries. This file holds four of them. That
 * is not an oversight and not a placeholder: every entry here was checked against a public source
 * before it was written down, and the entries that could not be checked are listed below instead of
 * being guessed at. A register that is short is a register that answers `no_match` too often, which
 * an admission policy can be written around; a register that holds a number nobody verified answers
 * `match` for the wrong company, which it cannot.
 *
 * `verification` records how each number was established, so the file can be audited by reading it:
 *
 * - `first_party` — the bank itself publishes the number (its own requisites page or PDF), in one
 *   case alongside a filed state re-registration certificate.
 * - `directory_consensus` — the bank does not publish it in a place that could be read, and several
 *   independent commercial directories agree on one value with no conflicting value anywhere.
 *
 * Neither grade is the state register itself. `egov.kz`, `stat.gov.kz` and `kgd.gov.kz` are not
 * reachable from the environment this file was written in, so no entry here carries the authority of
 * a direct register lookup, and a `match` means "this BIN is the one the bank publishes for itself",
 * not "the state register confirms this BIN today". Closing that gap means fetching the register
 * once from a machine that can reach it and re-grading every row.
 *
 * Not seeded, with the reason for each:
 *
 * - **Alatau City Bank** (formerly First Heartland Jusan Bank) — re-registered under the new name by
 *   state certificate of 16 June 2025. The number `920140000084` appears in a pre-rename exchange
 *   filing, and whether it carried over to the renamed entity was not established. A register of
 *   licensed banks that lists a bank under a dead name is wrong even when the number happens to be
 *   right, and listing the new name against an unverified number is worse.
 * - **Eurasian Bank** — no BIN found. The searches returned its LEI, its SWIFT code and its
 *   registered address, and no business identification number.
 * - **Freedom Bank Kazakhstan** — three conflicting candidates across sources, one of which belongs
 *   to a different entity entirely. No value is trustworthy while they disagree.
 *
 * The remaining sixteen banks were not researched in this step at all.
 *
 * Everything that reads this map is independent of how many entries it holds, so adding the rest is
 * an edit to this one file: the collector, its result shape and its tests do not change.
 */

export type KzBankVerification = "first_party" | "directory_consensus";

export type KzBank = Readonly<{
  /** Twelve digits, matching `^[0-9]{12}$`. */
  bin: string;
  /** The legal name as the source states it. */
  name: string;
  verification: KzBankVerification;
}>;

/**
 * The day the entries below were last checked against their sources, written into every reading as
 * `payload.snapshot_date` so a decision names the version of the register it was made against.
 *
 * It is a verification date, not an ARDFM publication date: no publication date was established for
 * any of these entries, and claiming one would make the field say something nobody checked.
 */
export const KZ_BVU_SNAPSHOT_DATE = "2026-12-12" as const;

const ENTRIES: readonly KzBank[] = [
  { bin: "971240001315", name: 'АО "Kaspi Bank"', verification: "first_party" },
  { bin: "990740000683", name: 'АО "ForteBank"', verification: "first_party" },
  { bin: "980640000093", name: 'АО "Банк ЦентрКредит"', verification: "first_party" },
  {
    bin: "940140000385",
    name: 'АО "Народный Банк Казахстана"',
    verification: "directory_consensus",
  },
];

/**
 * Each entry is frozen, because the collector copies the matched name into a row that a decision is
 * later reconstructed from, and a caller able to rename a bank in place could change what a past
 * reading appears to have said. The map handle itself is only `ReadonlyMap`: that stops `set` and
 * `delete` at compile time and not at runtime, since `Object.freeze` does not close a `Map`'s own
 * mutators. Sealing the collection would need a wrapper, and the entries are the part a reading
 * copies.
 */
export const KZ_BVU_REGISTRY: ReadonlyMap<string, KzBank> = new Map(
  ENTRIES.map((bank) => [bank.bin, Object.freeze(bank)] as const),
);
