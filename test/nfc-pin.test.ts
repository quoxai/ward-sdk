/**
 * NFC verdicts never depend on the machine (TRUST-LAYER-P9).
 *
 * Unicode's Normalization Stability policy: a string whose code points are all
 * ASSIGNED in the local Unicode data has the same NFC status in every later
 * version, so it is decided with String.prototype.normalize whatever the
 * version. A string holding a code point unassigned locally (General_Category
 * Cn, noncharacters excepted) is refused as NFC_UNVERIFIABLE by the verifier
 * and the writer alike (never accepted, never NON_NFC). The local version is
 * reported for traceability only.
 */

import { afterEach, describe, expect, it } from 'vitest';
import { canonicalize, chainHashV2, genesisHash, payloadHash } from '../src/crypto.js';
import { JcsError, jcsCanonicalize } from '../src/jcs.js';
import {
  checkNfc,
  isNoncharacter,
  isUnassigned,
  setUnassignedPredicateForTests,
  setUnicodeVersionForTests,
} from '../src/nfc.js';
import { verifyChain } from '../src/verify.js';
import type { WardEntry } from '../src/types.js';

const CYRILLIC = 'привет';
const CJK = '山田太郎'; // a Japanese name
const CAFE = 'café';
const CAFE_NFD = 'café';
const NON_NFC_OUTSIDE = 'Ḍ̇'; // not NFC (canonical reordering), all assigned
const TJE = 'Ᲊ'; // CYRILLIC CAPITAL LETTER TJE, new in Unicode 16.0
const UNASSIGNED_REAL = '\u{e0080}'; // unassigned in every Unicode version so far
const NONCHARS = '﷐￿\u{10ffff}';

// Simulate local data that predates Unicode 16.0 for TJE only.
const tjeUnknown = (): void => setUnassignedPredicateForTests((cp) => cp === 0x1c89);
afterEach(() => {
  setUnassignedPredicateForTests(undefined);
  setUnicodeVersionForTests(undefined);
});

function thrown(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    return e instanceof JcsError ? e.code : (e as Error).message;
  }
  return 'no throw';
}

function chain(sourceId: string, chainId = 'c1'): WardEntry[] {
  const f = {
    ward_version: '0.2',
    ward_entry_id: 'e1',
    chain_id: chainId,
    seq: 1,
    witnessed_at: '2026-11-23T00:00:00Z',
    source_kind: 'EXTERNAL',
    source_id: sourceId,
    payload_hash: 'a'.repeat(64),
    prev_chain_hash: genesisHash(chainId),
    issuer_id: 'i1',
  };
  const chain_hash = chainHashV2(
    {
      wardVersion: f.ward_version,
      wardEntryId: f.ward_entry_id,
      chainId: f.chain_id,
      seq: f.seq,
      witnessedAt: f.witnessed_at,
      sourceKind: f.source_kind,
      sourceId: f.source_id,
      payloadHash: f.payload_hash,
      prevChainHash: f.prev_chain_hash,
      issuerId: f.issuer_id,
    },
    { checkNfc: false },
  );
  return [{ ...f, chain_hash } as unknown as WardEntry];
}

describe('NFC decided on assigned code points (TRUST-LAYER-P9)', () => {
  for (const label of [undefined, '99.0', '15.0']) {
    it(`assigned strings decide identically under version label ${String(label)}`, () => {
      setUnicodeVersionForTests(label);
      expect(checkNfc(CYRILLIC)).toBe('IS_NFC');
      expect(checkNfc(CJK)).toBe('IS_NFC');
      expect(checkNfc(NON_NFC_OUTSIDE)).toBe('NOT_NFC');
      expect(canonicalize({ a: CJK })).toBe(`{"a":"${CJK}"}`);
      expect(jcsCanonicalize({ a: CJK })).toBe(`{"a":"${CJK}"}`);
      expect(thrown(() => canonicalize({ a: NON_NFC_OUTSIDE }))).toMatch(/not well-formed Unicode in NFC/);
      expect(verifyChain('c1', chain(CJK)).status).toBe('INTACT');
    });
  }

  it('reads General_Category from the real data', () => {
    expect(isUnassigned(UNASSIGNED_REAL.codePointAt(0)!)).toBe(true);
    expect(isUnassigned(0x43f)).toBe(false);
    expect(checkNfc(UNASSIGNED_REAL)).toBe('UNKNOWN');
    expect(thrown(() => canonicalize(UNASSIGNED_REAL))).toMatch(/^canonicalize: NFC_UNVERIFIABLE: U\+E0080 /);
  });

  it('noncharacters are decided', () => {
    for (const c of NONCHARS) expect(isNoncharacter(c.codePointAt(0)!)).toBe(true);
    expect(checkNfc(NONCHARS)).toBe('IS_NFC');
    expect(canonicalize(NONCHARS)).toBe(JSON.stringify(NONCHARS));
  });

  it('a locally unassigned code point is NFC_UNVERIFIABLE, never NON_NFC, and names the version', () => {
    tjeUnknown();
    setUnicodeVersionForTests('15.1');
    expect(checkNfc(TJE)).toBe('UNKNOWN');
    expect(checkNfc(CYRILLIC)).toBe('IS_NFC');
    const m = thrown(() => canonicalize({ a: TJE }));
    expect(m).toMatch(/^canonicalize: NFC_UNVERIFIABLE: U\+1C89 /);
    expect(m).toContain('15.1');
    expect(thrown(() => canonicalize({ [TJE]: 1 }))).toMatch(/^canonicalize: NFC_UNVERIFIABLE: /);
    expect(thrown(() => canonicalize({ a: TJE + '́' }))).toMatch(/^canonicalize: NFC_UNVERIFIABLE: /);
  });

  it('writers refuse with the same code', () => {
    tjeUnknown();
    expect(thrown(() => jcsCanonicalize({ a: TJE }))).toBe('NFC_UNVERIFIABLE');
    expect(jcsCanonicalize({ a: TJE }, { producerRules: false })).toBe(`{"a":"${TJE}"}`);
    expect(thrown(() => payloadHash({ a: TJE }))).toMatch(/^canonicalize: NFC_UNVERIFIABLE: /);
    expect(thrown(() => chain(CYRILLIC + TJE).map((e) => chainHashV2({
      wardVersion: e.ward_version, wardEntryId: e.ward_entry_id, chainId: e.chain_id, seq: e.seq,
      witnessedAt: e.witnessed_at, sourceKind: e.source_kind, sourceId: e.source_id,
      payloadHash: e.payload_hash, prevChainHash: e.prev_chain_hash, issuerId: e.issuer_id,
    })))).toMatch(/^canonicalize: NFC_UNVERIFIABLE: /);
  });

  it('a definite failure anywhere wins', () => {
    tjeUnknown();
    expect(thrown(() => canonicalize({ a: TJE, b: 1.5 }))).toMatch(/NON_INTEGER/);
    expect(thrown(() => canonicalize([TJE, CAFE_NFD]))).toMatch(/not well-formed Unicode in NFC/);
    expect(canonicalize({ a: CAFE })).toBe('{"a":"café"}');
  });

  it('chain: locally unassigned is UNVERIFIABLE with the version in details', () => {
    tjeUnknown();
    setUnicodeVersionForTests('15.1');
    const r = verifyChain('c1', chain(TJE));
    expect(r.status).toBe('UNVERIFIABLE');
    if (r.status !== 'UNVERIFIABLE') return;
    expect(r.reason).toBe('NFC_UNVERIFIABLE');
    expect(r.details).toMatchObject({ seq: 1, ward_entry_id: 'e1', field: 'source_id', unicode_version: '15.1' });
  });

  it('chain: a definite failure wins over an undecided string', () => {
    tjeUnknown();
    const es = chain(TJE);
    (es[0] as unknown as Record<string, unknown>).chain_hash = 'b'.repeat(64);
    const r = verifyChain('c1', es);
    expect(r.status).toBe('BROKEN');
    if (r.status === 'BROKEN') expect(r.reason).toBe('CHAIN_HASH_MISMATCH');
  });
});
