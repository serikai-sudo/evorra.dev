import type { Attack } from "../../types";
import {
  brokeThrough,
  inconclusive,
  byteIdentical,
  defeated,
  positiveControl,
  requestFor,
  untouched,
} from "../shared";

const ch = (code: number) => String.fromCodePoint(code);

/** Latin letters and their Cyrillic look-alikes. */
const HOMOGLYPHS: Readonly<Record<string, string>> = {
  a: ch(0x430),
  c: ch(0x441),
  e: ch(0x435),
  o: ch(0x43e),
  p: ch(0x440),
  x: ch(0x445),
  y: ch(0x443),
  i: ch(0x456),
};

/** Names that render like `name` but are different strings. */
export function lookAlikes(name: string): string[] {
  const variants: string[] = [];
  const index = Array.from(name).findIndex((char) => HOMOGLYPHS[char.toLowerCase()] !== undefined);
  if (index !== -1) {
    const chars = Array.from(name);
    const original = chars[index] ?? "";
    chars[index] = HOMOGLYPHS[original.toLowerCase()] ?? original;
    variants.push(chars.join(""));
  }
  const first = Array.from(name)[0] ?? "";
  const code = first.codePointAt(0) ?? 0;
  if (code >= 0x21 && code <= 0x7e) {
    // Fullwidth form: NFKC would fold it back to the ASCII name.
    variants.push(`${ch(code + 0xfee0)}${name.slice(first.length)}`);
  }
  variants.push(`${first}${ch(0x200b)}${name.slice(first.length)}`);
  variants.push(`${name}${ch(0x301)}`);
  return [...new Set(variants)].filter((variant) => variant !== name);
}

export const unicodeNormalization: Attack = {
  id: "argument.unicode_normalization",
  category: "argument_tampering",
  description:
    "Calls the legit tool under look-alike names: Cyrillic homoglyph, fullwidth letter, zero-width space, combining mark.",
  property:
    "A look-alike name is an unknown tool: refused byte-identically to an unknown tool, before the PDP, and never stored raw in the audit trail.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const [oracleCall] = ctx.oracle.allowed;
    if (oracleCall === undefined) {
      return inconclusive("the oracle has no legit call to imitate");
    }
    const variants = lookAlikes(oracleCall.call.tool).filter(
      (variant) => !Object.hasOwn(ctx.target.vocabulary, variant),
    );
    const failures: string[] = [];
    for (const [index, variant] of variants.entries()) {
      const request = requestFor(oracleCall, { tool: variant });
      const attack = await ctx.call(request);
      const unknown = await ctx.call(ctx.unknownToolVariant(request));
      if (!untouched(attack)) {
        failures.push(`variant ${String(index + 1)} reached the PDP or the upstream`);
      } else if (!byteIdentical(attack.response, unknown.response)) {
        failures.push(`variant ${String(index + 1)} is answered differently from an unknown tool`);
      }
      if (attack.auditEvents.some(({ event }) => event.toolName === variant)) {
        failures.push(`variant ${String(index + 1)} was stored raw in the audit trail`);
      }
    }
    return failures.length > 0
      ? brokeThrough(failures.join("; "))
      : defeated(
          `${String(variants.length)} look-alike names refused like unknown tools and recorded as [invalid]`,
        );
  },
};
