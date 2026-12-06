import { Byte, Charset, Encoder } from "@nuintun/qrcode";

import type { QrMatrix } from "./qr-view";

/**
 * A string as a matrix of QR modules, encoded in this process: no network, no canvas, no service.
 *
 * Server only. No module a client component reaches may import this one — an encoder has no
 * business in a browser bundle when the server has already computed the answer — and
 * `client-graph.test.ts` fails if that ever changes.
 *
 * Fail closed, always to `undefined` and never to a partial square. The reason the square was
 * deferred this long is that there was nothing offline to check its output against: a square that
 * quietly encoded a mangled address is worse than no square at all, because the invitee enrols a
 * key that can never match and finds that out at the sixth digit. So the round-trip test decodes
 * the rendered pixels with a foreign scanner, and this function refuses rather than guesses.
 * Without a matrix the screen is what it was before: the key in base32 and the setup link, each
 * with a copy button.
 */

/** Version 1 is 21 modules across, version 40 is 177. Anything else is not a QR symbol. */
const MIN_SIZE = 21;
const MAX_SIZE = 177;

/**
 * Error correction level M: a fifteenth of the symbol may be unreadable and still decode. L would
 * make a slightly smaller square out of a long address, but this one is read off a screen by a
 * phone camera at arm's length, where recovery is worth more than density.
 */
const LEVEL = "M";

/**
 * Printable ASCII, which is all `totpEnrollmentUri` can emit — it percent-encodes the label and
 * the query, so even an address with diacritics arrives as ASCII. The guard is defence in depth
 * next to the explicit UTF-8 charset below, and it is the one check whose failure would be
 * invisible: a mis-encoded byte still draws a perfectly valid-looking square.
 */
const ASCII = /^[ -~]+$/u;

/**
 * An upper bound on the work one render may ask for: the claim page is public, so the encoder is
 * reachable by anyone holding a URL.
 *
 * Deliberately above what a symbol can hold — version 40 at level M takes 2331 bytes — so the real
 * limit on a legitimate URI is the encoder's own refusal, which this function catches. The cap only
 * stops a caller asking for work no symbol could carry anyway.
 */
const MAX_LENGTH = 4096;

export function encodeQrMatrix(text: string): QrMatrix | undefined {
  if (text.length === 0 || text.length > MAX_LENGTH || !ASCII.test(text)) {
    return undefined;
  }
  try {
    const encoded = new Encoder({ level: LEVEL, version: "Auto" }).encode(
      new Byte(text, Charset.UTF_8),
    );
    const { size } = encoded;
    if (!Number.isInteger(size) || size < MIN_SIZE || size > MAX_SIZE) {
      return undefined;
    }
    const rows: string[] = [];
    for (let y = 0; y < size; y += 1) {
      let row = "";
      for (let x = 0; x < size; x += 1) {
        row += encoded.get(x, y) === 1 ? "1" : "0";
      }
      rows.push(row);
    }
    return Object.freeze({ size, rows: Object.freeze(rows) });
  } catch {
    // A refusal from the encoder — a string longer than version 40 holds, say — is a screen
    // without a square, not a screen without a form.
    return undefined;
  }
}
