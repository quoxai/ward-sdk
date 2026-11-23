/**
 * NFC decisions that never depend on the machine (TRUST-LAYER-P9).
 *
 * `String.prototype.normalize` follows Node's ICU, whose Unicode version
 * differs between machines. Unicode's Normalization Stability policy (UAX #15,
 * the Unicode Character Encoding Stability Policy) makes that safe for
 * ASSIGNED characters: if every code point of a string is assigned in a
 * Unicode version, its NFC status is the same in every later version. A
 * verdict can only differ for a code point the local data does not know.
 *
 * So: when every code point is assigned locally, NFC is decided with
 * `normalize`; when any is unassigned locally (General_Category Cn,
 * noncharacters excepted), the answer is UNKNOWN, which the verifier refuses
 * as NFC_UNVERIFIABLE and writers refuse to write (never an accept, never
 * NON_NFC). Two machines either agree or one refuses; never silently differ.
 *
 * Noncharacters (U+FDD0..U+FDEF and every U+xxFFFE / U+xxFFFF) are Cn forever
 * by the same policy, with no decomposition and combining class 0, so they are
 * decided like assigned code points.
 */

/** The refusal code for a string whose NFC cannot be decided here. */
export const NFC_UNVERIFIABLE = 'NFC_UNVERIFIABLE';

export type NfcDecision = 'IS_NFC' | 'NOT_NFC' | 'UNKNOWN';

let injectedVersion: string | undefined;
let injectedUnassigned: ((cp: number) => boolean) | undefined;

/** Test hook: report Unicode `v` (traceability only); `undefined` restores. */
export function setUnicodeVersionForTests(v: string | undefined): void {
  injectedVersion = v;
}

/**
 * Test hook: treat code points for which `fn` is true as unassigned (as if
 * the local data were older); `undefined` restores the real data.
 */
export function setUnassignedPredicateForTests(fn: ((cp: number) => boolean) | undefined): void {
  injectedUnassigned = fn;
}

/** The local Unicode version (process.versions.unicode), reported in refusals. */
export function unicodeVersion(): string | undefined {
  return injectedVersion ?? process.versions.unicode;
}

/** True for the 66 permanent noncharacters. */
export function isNoncharacter(cp: number): boolean {
  return (cp >= 0xfdd0 && cp <= 0xfdef) || (cp & 0xfffe) === 0xfffe;
}

const CN = /^\p{Cn}$/u;

/** True when code point `cp` is unassigned in the local data (Cn, not a noncharacter). */
export function isUnassigned(cp: number): boolean {
  if (cp <= 0xff || isNoncharacter(cp)) return false;
  if (injectedUnassigned) return injectedUnassigned(cp);
  return CN.test(String.fromCodePoint(cp));
}

/** The first code point of `s` unassigned in the local data, or undefined. */
export function firstUnassigned(s: string): number | undefined {
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (isUnassigned(cp)) return cp;
  }
  return undefined;
}

/** IS_NFC, NOT_NFC or UNKNOWN for a well-formed string (see the module doc). */
export function checkNfc(s: string): NfcDecision {
  if (firstUnassigned(s) !== undefined) return 'UNKNOWN';
  return s.normalize('NFC') === s ? 'IS_NFC' : 'NOT_NFC';
}

/** A refusal message naming the unassigned code point and the local version. */
export function unverifiableMessage(s: string): string {
  const cp = firstUnassigned(s) ?? 0;
  const hex = cp.toString(16).toUpperCase().padStart(4, '0');
  return `U+${hex} is unassigned in this Unicode data (${String(unicodeVersion())}); NFC cannot be decided, refused, not accepted`;
}
