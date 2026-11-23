/**
 * NFC decisions pinned to a tested Unicode version (TRUST-LAYER-P9).
 *
 * `String.prototype.normalize` follows Node's ICU, so a full NFC decision can
 * differ between machines. A verifier's verdict must not: NFC is decided
 * fully only when `process.versions.unicode` is in NFC_TESTED_UNICODE. On any
 * other version this falls back to what the Go verifier decides with no
 * Unicode data (verifiers/go/wardcanon in the WARD spec repo):
 *   - a string made only of U+0000..U+00FF is NFC;
 *   - an ASCII base immediately followed by a combining mark listed in
 *     LATIN1_NFD_PAIRS is NOT NFC;
 *   - anything else is UNKNOWN, which callers refuse as NFC_UNVERIFIABLE
 *     (never an accept, never NON_NFC).
 * So two machines either agree or one refuses; they never silently differ.
 */

/** Unicode versions whose full NFC decisions generate the shared vectors. */
export const NFC_TESTED_UNICODE: readonly string[] = Object.freeze(['17.0']);

/** The refusal code for a string whose NFC cannot be decided here. */
export const NFC_UNVERIFIABLE = 'NFC_UNVERIFIABLE';

export type NfcDecision = 'IS_NFC' | 'NOT_NFC' | 'UNKNOWN';

let injectedVersion: string | undefined;

/**
 * Test hook: decide as if Node reported Unicode `v`; `undefined` restores the
 * running version. Not exported from the package entry point.
 */
export function setUnicodeVersionForTests(v: string | undefined): void {
  injectedVersion = v;
}

/** The Unicode version NFC decisions follow (process.versions.unicode). */
export function unicodeVersion(): string | undefined {
  return injectedVersion ?? process.versions.unicode;
}

/** True when the running Unicode version is a tested one. */
export function nfcDecidable(): boolean {
  const v = unicodeVersion();
  return v !== undefined && NFC_TESTED_UNICODE.includes(v);
}

/**
 * (ASCII base, combining mark, composed Latin-1 letter) for every Latin-1
 * letter with a canonical decomposition; equal to the Go verifier's
 * Latin1NFDPairs and the vectors' nfc_tables.latin1_nfd_pairs.
 */
export const LATIN1_NFD_PAIRS: ReadonlyArray<readonly [number, number, number]> = Object.freeze(
  (
    [
      ['A', 0x300, 0xc0], ['A', 0x301, 0xc1], ['A', 0x302, 0xc2], ['A', 0x303, 0xc3], ['A', 0x308, 0xc4], ['A', 0x30a, 0xc5],
      ['C', 0x327, 0xc7],
      ['E', 0x300, 0xc8], ['E', 0x301, 0xc9], ['E', 0x302, 0xca], ['E', 0x308, 0xcb],
      ['I', 0x300, 0xcc], ['I', 0x301, 0xcd], ['I', 0x302, 0xce], ['I', 0x308, 0xcf],
      ['N', 0x303, 0xd1],
      ['O', 0x300, 0xd2], ['O', 0x301, 0xd3], ['O', 0x302, 0xd4], ['O', 0x303, 0xd5], ['O', 0x308, 0xd6],
      ['U', 0x300, 0xd9], ['U', 0x301, 0xda], ['U', 0x302, 0xdb], ['U', 0x308, 0xdc],
      ['Y', 0x301, 0xdd],
      ['a', 0x300, 0xe0], ['a', 0x301, 0xe1], ['a', 0x302, 0xe2], ['a', 0x303, 0xe3], ['a', 0x308, 0xe4], ['a', 0x30a, 0xe5],
      ['c', 0x327, 0xe7],
      ['e', 0x300, 0xe8], ['e', 0x301, 0xe9], ['e', 0x302, 0xea], ['e', 0x308, 0xeb],
      ['i', 0x300, 0xec], ['i', 0x301, 0xed], ['i', 0x302, 0xee], ['i', 0x308, 0xef],
      ['n', 0x303, 0xf1],
      ['o', 0x300, 0xf2], ['o', 0x301, 0xf3], ['o', 0x302, 0xf4], ['o', 0x303, 0xf5], ['o', 0x308, 0xf6],
      ['u', 0x300, 0xf9], ['u', 0x301, 0xfa], ['u', 0x302, 0xfb], ['u', 0x308, 0xfc],
      ['y', 0x301, 0xfd], ['y', 0x308, 0xff],
    ] as const
  ).map(([b, m, c]) => Object.freeze([b.charCodeAt(0), m, c] as const)),
);

const COMPOSES = new Set(LATIN1_NFD_PAIRS.map(([b, m]) => (b << 16) | m));

/** IS_NFC, NOT_NFC or UNKNOWN for a well-formed string (see the module doc). */
export function checkNfc(s: string): NfcDecision {
  if (nfcDecidable()) return s.normalize('NFC') === s ? 'IS_NFC' : 'NOT_NFC';
  let out: NfcDecision = 'IS_NFC';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c <= 0xff) continue;
    if (i > 0 && COMPOSES.has((s.charCodeAt(i - 1) << 16) | c)) return 'NOT_NFC';
    out = 'UNKNOWN';
  }
  return out;
}
