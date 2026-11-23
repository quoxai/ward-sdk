/**
 * NFC is decided fully only on a tested Unicode version (TRUST-LAYER-P9).
 *
 * String.prototype.normalize follows Node's ICU, so a full NFC decision can
 * differ between machines. On any version outside NFC_TESTED_UNICODE a string
 * with a code point above U+00FF is refused as NFC_UNVERIFIABLE (never
 * accepted, never NON_NFC), the way the Go verifier behaves; Latin-1-only
 * strings and the Latin-1 NFD pairs are decided everywhere.
 */

import { afterEach, describe, expect, it } from 'vitest';
import { canonicalize, chainHashV2, genesisHash } from '../src/crypto.js';
import { JcsError, jcsCanonicalize } from '../src/jcs.js';
import {
  NFC_TESTED_UNICODE,
  LATIN1_NFD_PAIRS,
  checkNfc,
  nfcDecidable,
  setUnicodeVersionForTests,
} from '../src/nfc.js';
import { verifyChain } from '../src/verify.js';
import type { WardEntry } from '../src/types.js';

const CYRILLIC = 'привет'; // NFC on every version
const CAFE = 'café';
const CAFE_NFD = 'café'; // a Latin-1 NFD pair: NOT NFC everywhere
const NON_NFC_OUTSIDE = 'Ḍ̇'; // not NFC, outside the Latin-1 tables

const untested = (): void => setUnicodeVersionForTests('99.0');
afterEach(() => setUnicodeVersionForTests(undefined));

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

describe('NFC pinned to a tested Unicode version (TRUST-LAYER-P9)', () => {
  it('pins the tested set and runs on a tested version', () => {
    expect([...NFC_TESTED_UNICODE]).toEqual(['17.0']);
    expect(NFC_TESTED_UNICODE).toContain(process.versions.unicode);
    expect(nfcDecidable()).toBe(true);
  });

  it('decides fully on the tested version', () => {
    expect(checkNfc(CYRILLIC)).toBe('IS_NFC');
    expect(checkNfc(NON_NFC_OUTSIDE)).toBe('NOT_NFC');
    expect(canonicalize({ a: CYRILLIC })).toBe(`{"a":"${CYRILLIC}"}`);
    expect(thrown(() => canonicalize({ a: NON_NFC_OUTSIDE }))).toMatch(/not well-formed Unicode in NFC/);
  });

  it('Latin-1 pair table matches normalize', () => {
    expect(LATIN1_NFD_PAIRS).toHaveLength(53);
    for (const [b, m, c] of LATIN1_NFD_PAIRS) {
      expect(String.fromCodePoint(b, m).normalize('NFC')).toBe(String.fromCodePoint(c));
    }
  });

  it('untested version refuses outside Latin-1 as NFC_UNVERIFIABLE, never NON_NFC', () => {
    untested();
    expect(nfcDecidable()).toBe(false);
    expect(checkNfc(CYRILLIC)).toBe('UNKNOWN');
    expect(thrown(() => canonicalize({ a: CYRILLIC }))).toMatch(/^canonicalize: NFC_UNVERIFIABLE: /);
    expect(thrown(() => canonicalize({ [CYRILLIC]: 1 }))).toMatch(/^canonicalize: NFC_UNVERIFIABLE: /);
    expect(thrown(() => canonicalize({ a: NON_NFC_OUTSIDE }))).toMatch(/^canonicalize: NFC_UNVERIFIABLE: /);
  });

  it('untested version still decides Latin-1', () => {
    untested();
    expect(canonicalize({ a: CAFE })).toBe('{"a":"café"}');
    expect(thrown(() => canonicalize({ a: CAFE_NFD }))).toMatch(/not well-formed Unicode in NFC/);
  });

  it('untested version: a definite failure anywhere wins', () => {
    untested();
    expect(thrown(() => canonicalize({ a: CYRILLIC, b: 1.5 }))).toMatch(/NON_INTEGER/);
    expect(thrown(() => canonicalize([CYRILLIC, CAFE_NFD]))).toMatch(/not well-formed Unicode in NFC/);
  });

  it('untested version: jcs producer rules', () => {
    untested();
    expect(thrown(() => jcsCanonicalize({ a: CYRILLIC }))).toBe('NFC_UNVERIFIABLE');
    expect(thrown(() => jcsCanonicalize({ a: CAFE_NFD }))).toBe('NON_NFC');
    expect(jcsCanonicalize({ a: CAFE })).toBe('{"a":"café"}');
    expect(jcsCanonicalize({ a: CYRILLIC }, { producerRules: false })).toBe(`{"a":"${CYRILLIC}"}`);
  });

  it('chain: tested version INTACT', () => {
    expect(verifyChain('c1', chain(CYRILLIC)).status).toBe('INTACT');
  });

  it('chain: untested version UNVERIFIABLE (NFC_UNVERIFIABLE)', () => {
    untested();
    const r = verifyChain('c1', chain(CYRILLIC));
    expect(r.status).toBe('UNVERIFIABLE');
    if (r.status !== 'UNVERIFIABLE') return;
    expect(r.reason).toBe('NFC_UNVERIFIABLE');
    expect(r.details).toMatchObject({ seq: 1, ward_entry_id: 'e1', field: 'source_id' });
  });

  it('chain: untested version, Latin-1 still INTACT', () => {
    untested();
    expect(verifyChain('c1', chain(CAFE)).status).toBe('INTACT');
  });

  it('chain: untested version, a definite failure wins', () => {
    untested();
    const es = chain(CYRILLIC);
    (es[0] as unknown as Record<string, unknown>).chain_hash = 'b'.repeat(64);
    const r = verifyChain('c1', es);
    expect(r.status).toBe('BROKEN');
    if (r.status === 'BROKEN') expect(r.reason).toBe('CHAIN_HASH_MISMATCH');
  });
});
