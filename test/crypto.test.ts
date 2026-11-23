import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { sha256, genesisHash, chainHash, chainHashV2, canonicalize, payloadHash } from '../src/crypto.js';
import { jcsCanonicalize } from '../src/jcs.js';

describe('crypto — SPEC §3.2, §4', () => {
  it('sha256 returns 64-char lowercase hex', () => {
    const h = sha256('hello');
    expect(h).toMatch(/^[0-9a-f]{64}$/);
    expect(h).toBe(createHash('sha256').update('hello', 'utf8').digest('hex'));
  });

  it('genesisHash = SHA-256("WARD-GENESIS|" + chain_id) — SPEC §4.3', () => {
    const chainId = 'ward:org/quox/env/staging';
    const expected = createHash('sha256')
      .update(`WARD-GENESIS|${chainId}`, 'utf8')
      .digest('hex');
    expect(genesisHash(chainId)).toBe(expected);
  });

  it('chainHash uses the exact pipe-separated preimage — SPEC §4.4', () => {
    const input = {
      prevChainHash: 'p'.repeat(64),
      chainId: 'ward:org/quox/env/staging',
      seq: 1,
      wardEntryId: '01WARD-STG-E001',
      timestamp: '2026-03-05T15:00:00.000Z',
      sourceKind: 'AEE',
      sourceId: 'aee-env-001',
      payloadHash: 'a'.repeat(64),
    };
    const preimage = [
      input.prevChainHash,
      input.chainId,
      '1',
      input.wardEntryId,
      input.timestamp,
      input.sourceKind,
      input.sourceId,
      input.payloadHash,
    ].join('|');
    expect(chainHash(input)).toBe(sha256(preimage));
  });

  it('chainHash is deterministic and seq-sensitive', () => {
    const base = {
      prevChainHash: 'p'.repeat(64),
      chainId: 'c',
      seq: 1,
      wardEntryId: 'e',
      timestamp: 't',
      sourceKind: 'AEE',
      sourceId: 's',
      payloadHash: 'a'.repeat(64),
    };
    expect(chainHash(base)).toBe(chainHash(base));
    expect(chainHash(base)).not.toBe(chainHash({ ...base, seq: 2 }));
  });

  it('canonicalize sorts keys at every nesting level, no whitespace', () => {
    const c = canonicalize({ b: 1, a: { d: 2, c: 3 } });
    expect(c).toBe('{"a":{"c":3,"d":2},"b":1}');
  });

  it('canonicalize is order-independent (payloadHash stable)', () => {
    expect(payloadHash({ x: 1, y: 2 })).toBe(payloadHash({ y: 2, x: 1 }));
  });

  // SPEC 3.2 rule 4 and its scope note: WARD-CANON-1 defines no serialisation
  // for non-integer numbers, so canonicalize rejects them (finding
  // FND_01M84HWG1A6KESWYMXY2XP0RDM; vectors num_1_5, num_0_1, num_1e-7).
  it('canonicalize rejects non-integer numbers (NON_INTEGER)', () => {
    expect(() => canonicalize(1.5)).toThrow(/NON_INTEGER/);
    expect(() => canonicalize(0.1)).toThrow(/NON_INTEGER/);
    expect(() => canonicalize(1e-7)).toThrow(/NON_INTEGER/);
    expect(() => canonicalize({ a: [1, 2, -0.5] })).toThrow(/NON_INTEGER/);
    expect(canonicalize(-0)).toBe('0');
  });

  // CANON.md section 3: the 128 nesting limit applies to ward-canon-1; the
  // container counts ([] is depth 1). Vector depth_129.
  it('canonicalize accepts nesting depth 128 and rejects 129 (DEPTH_EXCEEDED)', () => {
    const nest = (depth: number, container: 'array' | 'object', leaf: unknown): unknown => {
      let x = leaf;
      for (let d = 0; d < depth; d++) x = container === 'array' ? [x] : { a: x };
      return x;
    };
    expect(canonicalize(nest(128, 'array', 0))).toBe('['.repeat(128) + '0' + ']'.repeat(128));
    expect(() => canonicalize(nest(128, 'object', 0))).not.toThrow();
    expect(() => canonicalize(nest(127, 'array', []))).not.toThrow();
    expect(() => canonicalize(nest(129, 'array', 0))).toThrow(/DEPTH_EXCEEDED/);
    expect(() => canonicalize(nest(129, 'object', 0))).toThrow(/DEPTH_EXCEEDED/);
    expect(() => canonicalize(nest(128, 'array', []))).toThrow(/DEPTH_EXCEEDED/);
  });

  // SPEC 3.2 scope note: WARD-CANON-1 has no non-integer form because WARD's
  // own hash bodies hold none; a source-event payload_hash is the caller's
  // opaque commitment. payloadHash therefore keeps accepting finite
  // non-integers, written in the RFC 8785 / ES6 number form (src/jcs.ts).
  it('payloadHash accepts finite non-integers in the RFC 8785 number form and equals sha256(jcs(payload))', () => {
    const payload = { price: 19.99, rate: 0.1, tiny: 1e-7, n: 3, name: 'invoice', items: [{ q: 2, unit: 9.5 }] };
    const h = payloadHash(payload);
    expect(h).toBe(payloadHash(JSON.parse(JSON.stringify(payload))));
    expect(h).toBe(sha256(jcsCanonicalize(payload)));
    expect(payloadHash({ x: 19.99 })).toBe(sha256('{"x":19.99}'));
    expect(payloadHash({ x: 0.1 })).toBe(sha256('{"x":0.1}'));
  });

  it('payloadHash still rejects NaN and Infinity', () => {
    expect(() => payloadHash({ x: NaN })).toThrow();
    expect(() => payloadHash({ x: Infinity })).toThrow();
    expect(() => payloadHash({ x: -Infinity })).toThrow();
  });

  it('payloadHash sets no depth limit (the spec sets none for caller payloads)', () => {
    let x: unknown = 0;
    for (let d = 0; d < 129; d++) x = [x];
    expect(() => payloadHash(x)).not.toThrow();
  });

  it('WARD hash bodies still reject non-integers (chainHashV2 seq 1.5, canonicalize 19.99)', () => {
    const body = {
      wardVersion: '0.2', wardEntryId: 'e1', chainId: 'c', seq: 1.5, witnessedAt: '2026-01-01T00:00:00.000Z',
      sourceKind: 'AEE', sourceId: 's', payloadHash: 'a'.repeat(64), prevChainHash: 'b'.repeat(64), issuerId: 'i',
    };
    expect(() => chainHashV2(body)).toThrow(/NON_INTEGER/);
    expect(() => canonicalize({ x: 19.99 })).toThrow(/NON_INTEGER/);
  });
});
