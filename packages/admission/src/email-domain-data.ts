import type { EmailDomainOutcome } from "./types";

/**
 * A pinned, curated snapshot of two lists of mail domains: providers anybody can open a mailbox at
 * for free, and providers that hand out throwaway inboxes.
 *
 * The `email_domain` collector reads an applicant's contact domain against these two lists and
 * nothing else. That is the air-gapped form of a question the roadmap first wrote as `domain_whois`
 * and `email_mx`: both of those are live network lookups at decision time, which no collector here
 * makes. A pinned list answers a narrower question — "is this a domain anybody can get an address
 * at?" — and answers it the same way on every run.
 *
 * **`corporate` is the absence of a finding, not a finding.** A domain on neither list reads
 * `corporate`, and the admission policy reads `corporate` as permission to approve on its own. So a
 * short list fails the way a short sanctions list does — **open**: a free provider this file was
 * never told about reads `corporate`, and a bank that applied from it is approved without a person
 * looking. The two lists below are the large providers and the well-known throwaway services, not
 * every one of the thousands that exist, and nothing in the collector closes that gap.
 *
 * What the collector does about it is put the size of both lists, the snapshot date and the domain
 * it looked up into **every** payload, the `corporate` ones included. A reading then states what it
 * was taken against, and a `corporate` row read months later cannot pass for "we checked and this
 * company owns its domain" — it says "this domain was on neither of two lists", and gives their sizes.
 *
 * Rules for the lists themselves:
 *
 * - **Lower case, exact domains.** The collector lowercases and NFC-normalises the part after the
 *   last `@`, and looks it up with `Set.has`. No suffix matching: `mail.ru` does not cover
 *   `corp.mail.ru`, which is somebody's own subdomain.
 * - **Internationalised domains as stored.** An IDN would be written here in whichever form an
 *   applicant types it; punycode is not converted either way. None is listed today.
 * - **No reserved test names.** `.example`, `.test`, `.invalid` and `.localhost` are never listed:
 *   they read `corporate`, which is what keeps every test fixture's applicant approvable.
 * - **The two lists do not overlap.** A domain on both would read `disposable`, because that list
 *   is consulted first; a test keeps them disjoint so the order never decides anything.
 *
 * Kept as frozen arrays with private sets beside them, rather than exported sets: `Object.freeze`
 * does not stop `Set.prototype.add`, so an exported set would be a list any caller could extend at
 * runtime and change what a later reading says.
 */

/** The day these lists were last curated, `YYYY-MM-DD`. Goes into every reading. */
export const EMAIL_DOMAIN_SNAPSHOT_DATE = "2026-12-17";

/** Mailbox providers anybody can sign up to at no cost: international, then the CIS ones. */
export const FREE_WEBMAIL_DOMAINS: readonly string[] = Object.freeze([
  "gmail.com",
  "googlemail.com",
  "yahoo.com",
  "yahoo.co.uk",
  "ymail.com",
  "rocketmail.com",
  "outlook.com",
  "hotmail.com",
  "hotmail.co.uk",
  "live.com",
  "msn.com",
  "icloud.com",
  "me.com",
  "mac.com",
  "aol.com",
  "gmx.com",
  "gmx.net",
  "gmx.de",
  "web.de",
  "zoho.com",
  "proton.me",
  "protonmail.com",
  "protonmail.ch",
  "pm.me",
  "tutanota.com",
  "tuta.io",
  "fastmail.com",
  "hey.com",
  "mail.com",
  "email.com",
  "163.com",
  "qq.com",
  "inbox.lv",
  "mail.ru",
  "bk.ru",
  "inbox.ru",
  "list.ru",
  "internet.ru",
  "mail.kz",
  "yandex.ru",
  "yandex.kz",
  "yandex.com",
  "yandex.by",
  "yandex.ua",
  "ya.ru",
  "rambler.ru",
  "live.ru",
  "ukr.net",
]);

/** Services whose whole purpose is an inbox that is thrown away after one use. */
export const DISPOSABLE_DOMAINS: readonly string[] = Object.freeze([
  "mailinator.com",
  "mailinator.net",
  "guerrillamail.com",
  "guerrillamail.net",
  "guerrillamail.org",
  "guerrillamail.de",
  "guerrillamailblock.com",
  "grr.la",
  "sharklasers.com",
  "10minutemail.com",
  "10minutemail.net",
  "temp-mail.org",
  "temp-mail.io",
  "tempmail.com",
  "tempmailo.com",
  "tempinbox.com",
  "throwaway.email",
  "yopmail.com",
  "yopmail.net",
  "yopmail.fr",
  "getnada.com",
  "trashmail.com",
  "trashmail.de",
  "maildrop.cc",
  "dispostable.com",
  "mailnesia.com",
  "mintemail.com",
  "mohmal.com",
  "emailondeck.com",
  "fakeinbox.com",
  "spamgourmet.com",
  "mytemp.email",
]);

export const FREE_WEBMAIL_COUNT: number = FREE_WEBMAIL_DOMAINS.length;
export const DISPOSABLE_COUNT: number = DISPOSABLE_DOMAINS.length;

const FREE_WEBMAIL = new Set(FREE_WEBMAIL_DOMAINS);
const DISPOSABLE = new Set(DISPOSABLE_DOMAINS);

/**
 * The classification of one already-normalised domain. Disposable first, then free webmail, then
 * `corporate` — which, as the module comment says, means only "on neither list".
 */
export function classifyEmailDomain(domain: string): EmailDomainOutcome {
  if (DISPOSABLE.has(domain)) return "disposable";
  if (FREE_WEBMAIL.has(domain)) return "free_webmail";
  return "corporate";
}
