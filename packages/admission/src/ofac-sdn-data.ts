import { normalizeNameForScreening } from "./name-normalization";
import type { SdnEntry } from "./types";

/**
 * A pinned snapshot of the Treasury's Specially Designated Nationals list, indexed by normalised name.
 *
 * The real list holds on the order of seventeen thousand entries. This file holds seven. Unlike the
 * Kazakh bank register, where a short snapshot fails closed, **a short snapshot of this list fails
 * open**, and that asymmetry is the single most important thing to understand before reading a
 * reading taken against it:
 *
 * - `kz_bvu_registry` answers `no_match` for a bank it has not been told about, and the admission
 *   policy reads `no_match` as "not a licensed bank" — so an incomplete register refuses applicants
 *   it should have approved. Annoying, and safe.
 * - `ofac_sdn` answers `no_match` for a sanctioned entity it has not been told about, and the policy
 *   reads `no_match` as "not sanctioned" — so an incomplete snapshot **approves** an applicant it
 *   should have stopped. That is the direction that matters, and no amount of care in the collector
 *   changes it.
 *
 * Nothing here pretends otherwise. `payload.snapshot_entry_count` goes into every reading next to
 * `snapshot_date` precisely so that a `no_match` says which list it was taken against, and a reviewer
 * reading the row a month later can see it was seven entries and not seventeen thousand. Closing the
 * gap means ingesting OFAC's published `SDN.CSV` on a machine that can reach `treasury.gov` —
 * `ofac.treasury.gov` is not reachable from the air-gapped environment this file was written in —
 * and that ingestion is a step of its own, not a line in this file.
 *
 * **Every field of every entry was checked against the Treasury's own record before it was written
 * down.** Each `sdnUid` below addresses a live page at
 * `https://sanctionssearch.ofac.treas.gov/Details.aspx?id=<sdnUid>`, and the primary name, the alias
 * list, the programs and the country on that page are what this file states. Nothing was inferred
 * from a news article or an aggregator: aggregator mirrors were read only as corroboration, and in
 * two cases they disagreed with the official page about the programs and the dates, which is why
 * they are not a source here.
 *
 * **Weak aliases are excluded on purpose.** OFAC marks low-quality aliases by wrapping them in
 * quotation marks — Sberbank's record carries `"SBERBANK INDIA"` and `"SBERBANK MUMBAI"` that way.
 * Screening on those is how a compliant bank with an unlucky name gets frozen, and a false positive
 * here cannot be argued with by the person it blocks, while a false negative is caught by the next,
 * fuller snapshot. Only aliases the record rates strong are transcribed.
 *
 * Not seeded, with the reason:
 *
 * - **Sovcombank** — named in the specification for this collector and left out. Its designation is
 *   not in doubt (24 February 2022 under E.O. 14024, together with 22 subsidiaries, and 17 board
 *   members a month later), but its SDN UID could not be established from any acceptable source. An
 *   entry carrying a number nobody verified answers `match` for whichever listing really holds that
 *   number, and a wrong `match` is the error this collector must not make.
 * - **The rest of the list** — about seventeen thousand entries, none of them researched. See the
 *   fail-open note above; this is the gap, and it is the whole gap.
 *
 * Entity names, SDN UIDs, programs and countries are published by the Treasury. What is not here,
 * though OFAC publishes it too, is each listing's address, and for the individual its date and place
 * of birth and its identity-document numbers: none of them changes the answer to "is this name on
 * the list", and a signal payload is read by people with no reason to see them.
 */

/**
 * The day every entry below was last checked against `sanctionssearch.ofac.treas.gov`, written into
 * each reading as `payload.snapshot_date`.
 *
 * A verification date, not a publication date. OFAC amends this list continuously — Sberbank's alias
 * set was last administratively updated on 8 January 2026 — so the date that matters to a reader
 * reconstructing a decision is the day these values were confirmed, not the day the Treasury first
 * published any of them.
 */
export const OFAC_SDN_SNAPSHOT_DATE = "2026-12-13" as const;

const ENTRIES: readonly SdnEntry[] = [
  {
    sdnUid: "17018",
    primaryName: "PUBLIC JOINT STOCK COMPANY SBERBANK OF RUSSIA",
    // The Cyrillic form is the Treasury's own, not a transliteration of ours. It is the only
    // Cyrillic key in the snapshot, and it is why an applicant writing `ПАО Сбербанк` is screened
    // while one writing `Сбербанк` alone is not.
    aliases: ["SBERBANK OF RUSSIA", "SBERBANK ROSSII", "PJSC SBERBANK", "ПАО СБЕРБАНК"],
    entityType: "entity",
    programs: ["UKRAINE-EO13662", "RUSSIA-EO14024"],
    country: "RU",
  },
  {
    sdnUid: "17013",
    primaryName: "VTB BANK PUBLIC JOINT STOCK COMPANY",
    aliases: ["VTB BANK PJSC", "VTB BANK OPEN JOINT STOCK COMPANY"],
    entityType: "entity",
    // Three programs, and only the official page lists the Iran one; every mirror read showed two.
    programs: ["UKRAINE-EO13662", "RUSSIA-EO14024", "IRAN-EO13902"],
    country: "RU",
  },
  {
    sdnUid: "34656",
    primaryName: "PROMSVYAZBANK PUBLIC JOINT STOCK COMPANY",
    aliases: [
      "PROMSVYAZBANK PJSC",
      "OJSC PROMSVYAZBANK",
      "PROMSVYAZBANK PAO",
      "PUBLICHNOE AKTSIONERNOE OBSHCHESTVO PROMSVYAZBANK",
    ],
    entityType: "entity",
    programs: ["RUSSIA-EO14024", "UKRAINE-EO13662"],
    country: "RU",
  },
  {
    sdnUid: "34682",
    primaryName: "JOINT STOCK COMPANY ALFA-BANK",
    aliases: ["ALFA-BANK", "JSC ALFA-BANK", "AO ALFA-BANK", "OPEN JOINT STOCK COMPANY ALFA-BANK"],
    entityType: "entity",
    programs: ["RUSSIA-EO14024", "UKRAINE-EO13662"],
    country: "RU",
  },
  {
    /**
     * The one Kazakhstan listing, and the reason this snapshot is worth anything to a Kazakh
     * admission path at all. A bank licensed in Kazakhstan, registered in Almaty, on the SDN list:
     * the State Department's 2026 investment-climate report states it was the only locally licensed
     * SDN-listed financial institution as of 1 January 2026. Without it, every applicant this
     * deployment could plausibly screen answers `no_match`, and the `match` branch is unreachable
     * outside a test.
     */
    sdnUid: "18723",
    primaryName: "BANK VTB KAZAKHSTAN JOINT STOCK COMPANY",
    aliases: [
      "BANK VTB KAZAKHSTAN JSC",
      "SUBSIDIARY JSC BANK VTB KAZAKHSTAN",
      "JOINT STOCK COMPANY VTB BANK KAZAKHSTAN",
    ],
    entityType: "entity",
    programs: ["UKRAINE-EO13662", "RUSSIA-EO14024"],
    country: "KZ",
  },
  {
    sdnUid: "17022",
    primaryName: "OPEN JOINT-STOCK COMPANY ROSNEFT OIL COMPANY",
    // Five aliases, every one rated strong on the record. `NK ROSNEFT` is a common spelling and
    // appears on no acceptable source, so it is not here.
    aliases: [
      "OJSC ROSNEFT OIL COMPANY",
      "ROSNEFT OIL COMPANY",
      "OAO ROSNEFT OIL COMPANY",
      "OIL COMPANY ROSNEFT",
      "ROSNEFT",
    ],
    entityType: "entity",
    programs: ["UKRAINE-EO13662", "RUSSIA-EO14024"],
    country: "RU",
  },
  {
    /**
     * The one `individual` listing, present so that `entityType` has both of its values backed by a
     * real record rather than by a fixture. The list's own split is between a person and an
     * organisation, and an admission path that screens only organisations would still read a
     * person's listing if an applicant stated one as its legal name.
     */
    sdnUid: "16692",
    primaryName: "SECHIN, Igor Ivanovich",
    aliases: ["SECHIN, Igor"],
    entityType: "individual",
    programs: ["UKRAINE-EO13661", "RUSSIA-EO14024"],
    country: "RU",
  },
];

/**
 * Deep-freezes one entry, both arrays included.
 *
 * The collector copies the matched listing into a row that a decision is later reconstructed from and
 * hands the same object back to its caller, so a caller able to push an alias or rename a listing in
 * place could change what a past reading appears to have said.
 */
function freezeEntry(entry: SdnEntry): SdnEntry {
  Object.freeze(entry.aliases);
  Object.freeze(entry.programs);
  return Object.freeze(entry);
}

/** Exported for the integration test and for whatever reads the snapshot as a whole. */
export const OFAC_SDN_ENTRIES: readonly SdnEntry[] = Object.freeze(ENTRIES.map(freezeEntry));

/**
 * The number of listings the snapshot holds, written into every reading as
 * `payload.snapshot_entry_count`.
 *
 * Derived, never stated: a count typed by hand goes stale the first time an entry is added, and a
 * stale count in a payload is worse than none — it is a number a reviewer would trust.
 */
export const OFAC_SDN_ENTRY_COUNT: number = OFAC_SDN_ENTRIES.length;

/**
 * Every normalised spelling of every listing, mapped to the listing itself.
 *
 * Built at module load, and it throws there rather than returning a damaged index. Two failures are
 * possible and both are defects in the data above, not in any input:
 *
 * - a seed name that normalises to nothing would put the empty string in the index, and the
 *   collector refuses an empty-normalised input, so the key could never be reached — but a key that
 *   can never be reached in an index whose whole job is matching is a silent hole;
 * - two different listings under one normalised name would make the match depend on declaration
 *   order, and a reading would name whichever one happened to be written second.
 *
 * Several keys pointing at the *same* listing is the ordinary case: that is what an alias is.
 */
export const OFAC_SDN_INDEX: ReadonlyMap<string, SdnEntry> = buildIndex(OFAC_SDN_ENTRIES);

function buildIndex(entries: readonly SdnEntry[]): ReadonlyMap<string, SdnEntry> {
  const index = new Map<string, SdnEntry>();
  for (const entry of entries) {
    for (const name of [entry.primaryName, ...entry.aliases]) {
      const key = normalizeNameForScreening(name);
      if (key === "") {
        throw new Error(
          `OFAC_SDN seed: entry ${entry.sdnUid} has a name that normalises to nothing: "${name}"`,
        );
      }
      const existing = index.get(key);
      if (existing !== undefined && existing.sdnUid !== entry.sdnUid) {
        throw new Error(
          `OFAC_SDN seed: "${name}" (normalised "${key}") maps to both ${existing.sdnUid} and ${entry.sdnUid}`,
        );
      }
      index.set(key, entry);
    }
  }
  return index;
}
