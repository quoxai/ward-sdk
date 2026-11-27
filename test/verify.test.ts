import { describe, it, expect } from 'vitest';
import { appendEntry, computeTip } from '../src/chain.js';
import { verifyChain } from '../src/verify.js';
import { generateKeypair, signTipHash, deriveKeyId } from '../src/sign.js';
import { chainHash as legacyChainHash, genesisHash } from '../src/crypto.js';
import type { WardEntry } from '../src/types.js';

const CHAIN = 'ward:org/quox/env/staging';
const ISSUER = 'ward-issuer-stg-01';

function build3(): WardEntry[] {
  const entries: WardEntry[] = [];
  entries.push(appendEntry(entries, { chainId: CHAIN, issuerId: ISSUER, sourceKind: 'AEE', sourceId: 's1', payloadHash: 'a'.repeat(64) }));
  entries.push(appendEntry(entries, { chainId: CHAIN, issuerId: ISSUER, sourceKind: 'AOCL', sourceId: 's2', payloadHash: 'b'.repeat(64) }));
  entries.push(appendEntry(entries, { chainId: CHAIN, issuerId: ISSUER, sourceKind: 'VOLT', sourceId: 's3', payloadHash: 'c'.repeat(64) }));
  return entries;
}

const clone = (e: WardEntry[]): WardEntry[] => JSON.parse(JSON.stringify(e));

describe('verifyChain — VERIFICATION.md §3-§5', () => {
  it('a writer-built chain verifies INTACT', () => {
    const r = verifyChain(CHAIN, build3());
    expect(r.status).toBe('INTACT');
    if (r.status === 'INTACT') {
      expect(r.entry_count).toBe(3);
      expect(r.head_seq).toBe(3);
      expect(r.genesis_verified).toBe(true);
    }
  });

  it('an empty chain is INTACT', () => {
    const r = verifyChain(CHAIN, []);
    expect(r.status).toBe('INTACT');
  });

  it('GENESIS_MISMATCH when seq=1 prev is wrong', () => {
    const e = clone(build3());
    e[0]!.prev_chain_hash = 'a'.repeat(64);
    const r = verifyChain(CHAIN, e);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'GENESIS_MISMATCH' });
  });

  it('CHAIN_HASH_MISMATCH when an entry field is modified', () => {
    const e = clone(build3());
    e[1]!.payload_hash = '0'.repeat(64);
    const r = verifyChain(CHAIN, e);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'CHAIN_HASH_MISMATCH' });
  });

  it('CHAIN_LINK_BROKEN when a link is severed', () => {
    const e = clone(build3());
    e[2]!.prev_chain_hash = 'f'.repeat(64);
    const r = verifyChain(CHAIN, e);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'CHAIN_LINK_BROKEN' });
  });

  it('SEQ_INVALID when a middle entry is deleted', () => {
    const e = clone(build3());
    e.splice(1, 1);
    const r = verifyChain(CHAIN, e);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'SEQ_INVALID' });
  });

  it('DUPLICATE_SOURCE when the same source repeats', () => {
    const e: WardEntry[] = [];
    e.push(appendEntry(e, { chainId: CHAIN, issuerId: ISSUER, sourceKind: 'AEE', sourceId: 'dup', payloadHash: 'a'.repeat(64) }));
    e.push(appendEntry(e, { chainId: CHAIN, issuerId: ISSUER, sourceKind: 'AEE', sourceId: 'dup', payloadHash: 'b'.repeat(64) }));
    const r = verifyChain(CHAIN, e);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'DUPLICATE_SOURCE' });
  });

  it('TIP_MISMATCH when a tip hash does not match the chain', () => {
    const entries = build3();
    const tip = computeTip(CHAIN, entries, 3);
    tip.tip_chain_hash = '0'.repeat(64);
    const r = verifyChain(CHAIN, entries, { tips: [tip] });
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'TIP_MISMATCH' });
  });

  it('signed tip verifies and counts a signature', () => {
    const entries = build3();
    const kp = generateKeypair();
    const sig = signTipHash(entries[2]!.chain_hash, kp.privateKey);
    const tip = computeTip(CHAIN, entries, 3, { sig, keyId: kp.keyId });
    const r = verifyChain(CHAIN, entries, { tips: [tip], publicKey: kp.publicKey });
    expect(r.status).toBe('INTACT');
    if (r.status === 'INTACT') {
      expect(r.tips_verified).toBe(1);
      expect(r.signatures_verified).toBe(1);
    }
  });

  it('TIP_SIGNATURE_INVALID when the signature is forged', () => {
    const entries = build3();
    const kp = generateKeypair();
    const other = generateKeypair();
    const sig = signTipHash(entries[2]!.chain_hash, other.privateKey);
    const tip = computeTip(CHAIN, entries, 3, { sig, keyId: kp.keyId });
    const r = verifyChain(CHAIN, entries, { tips: [tip], publicKey: kp.publicKey });
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'TIP_SIGNATURE_INVALID' });
  });

  it('PARTIAL when a tip references a seq beyond the chain', () => {
    const entries = build3();
    const tip = computeTip(CHAIN, entries, 3);
    tip.tip_seq = 99;
    const r = verifyChain(CHAIN, entries, { tips: [tip] });
    expect(r).toMatchObject({ status: 'PARTIAL', reason: 'INCOMPLETE_CHAIN' });
  });

  it('warns when a signed tip has no public key', () => {
    const entries = build3();
    const kp = generateKeypair();
    const sig = signTipHash(entries[2]!.chain_hash, kp.privateKey);
    const tip = computeTip(CHAIN, entries, 3, { sig, keyId: kp.keyId });
    const r = verifyChain(CHAIN, entries, { tips: [tip] });
    expect(r.status).toBe('INTACT');
    if (r.status === 'INTACT') {
      expect(r.warnings.length).toBe(1);
      expect(r.signatures_verified).toBe(0);
    }
  });
});

describe('key_id binding (audit finding 1)', () => {
  it('deriveKeyId reproduces the keyId minted by generateKeypair', () => {
    const kp = generateKeypair();
    expect(deriveKeyId(kp.publicKey)).toBe(kp.keyId);
  });

  it('KEY_ID_MISMATCH when tip.key_id differs from the verifying key fingerprint', () => {
    const entries = build3();
    const kp = generateKeypair();
    // Valid signature by kp, but the tip claims some other key_id.
    const sig = signTipHash(entries[2]!.chain_hash, kp.privateKey);
    const tip = computeTip(CHAIN, entries, 3, { sig, keyId: 'DEADBEEFDEADBEEF' });
    const r = verifyChain(CHAIN, entries, { tips: [tip], publicKey: kp.publicKey });
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'KEY_ID_MISMATCH' });
  });

  it('KEY_ID_MISMATCH when opts.expectedKeyId does not match tip.key_id', () => {
    const entries = build3();
    const kp = generateKeypair();
    const sig = signTipHash(entries[2]!.chain_hash, kp.privateKey);
    const tip = computeTip(CHAIN, entries, 3, { sig, keyId: kp.keyId });
    const r = verifyChain(CHAIN, entries, {
      tips: [tip],
      publicKey: kp.publicKey,
      expectedKeyId: 'did:example:someone-else',
    });
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'KEY_ID_MISMATCH' });
  });

  it('INTACT when tip.key_id matches the verifying key fingerprint', () => {
    const entries = build3();
    const kp = generateKeypair();
    const sig = signTipHash(entries[2]!.chain_hash, kp.privateKey);
    const tip = computeTip(CHAIN, entries, 3, { sig, keyId: kp.keyId });
    const r = verifyChain(CHAIN, entries, { tips: [tip], publicKey: kp.publicKey });
    expect(r.status).toBe('INTACT');
    if (r.status === 'INTACT') expect(r.signatures_verified).toBe(1);
  });

  it('opts.expectedKeyId asserts identity even without a public key', () => {
    const entries = build3();
    const kp = generateKeypair();
    const sig = signTipHash(entries[2]!.chain_hash, kp.privateKey);
    const tip = computeTip(CHAIN, entries, 3, { sig, keyId: kp.keyId });
    const r = verifyChain(CHAIN, entries, { tips: [tip], expectedKeyId: 'other' });
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'KEY_ID_MISMATCH' });
  });
});

describe('external anchor (audit finding 2)', () => {
  it('INTACT when the anchored tip matches the computed head', () => {
    const entries = build3();
    const tip = computeTip(CHAIN, entries, 3);
    const r = verifyChain(CHAIN, entries, {
      anchor: { expectedTip: tip, expectedHeadSeq: 3 },
    });
    expect(r.status).toBe('INTACT');
  });

  it('accepts a bare tip_chain_hash string as the anchor', () => {
    const entries = build3();
    const r = verifyChain(CHAIN, entries, {
      anchor: { expectedTip: entries[2]!.chain_hash },
    });
    expect(r.status).toBe('INTACT');
  });

  it('TRUNCATED_BEHIND_ANCHOR when the tail was dropped below the anchor seq', () => {
    const entries = build3();
    const anchorTip = computeTip(CHAIN, entries, 3);
    const truncated = entries.slice(0, 2); // drop seq=3
    const r = verifyChain(CHAIN, truncated, {
      anchor: { expectedTip: anchorTip, expectedHeadSeq: 3 },
    });
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'TRUNCATED_BEHIND_ANCHOR' });
  });

  it('TIP_MISMATCH (anchor context) when a rewritten chain diverges from the pinned tip', () => {
    const original = build3();
    const anchorTip = computeTip(CHAIN, original, 3);
    // Attacker rewrites the chain into a different-but-internally-valid chain.
    const rewritten: WardEntry[] = [];
    rewritten.push(appendEntry(rewritten, { chainId: CHAIN, issuerId: ISSUER, sourceKind: 'AEE', sourceId: 'x1', payloadHash: 'd'.repeat(64) }));
    rewritten.push(appendEntry(rewritten, { chainId: CHAIN, issuerId: ISSUER, sourceKind: 'AOCL', sourceId: 'x2', payloadHash: 'e'.repeat(64) }));
    rewritten.push(appendEntry(rewritten, { chainId: CHAIN, issuerId: ISSUER, sourceKind: 'VOLT', sourceId: 'x3', payloadHash: 'f'.repeat(64) }));
    const r = verifyChain(CHAIN, rewritten, { anchor: { expectedTip: anchorTip, expectedHeadSeq: 3 } });
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'TIP_MISMATCH' });
    expect((r as { details?: { anchor?: boolean } }).details?.anchor).toBe(true);
  });
});

describe('requireSignatures (audit finding 3)', () => {
  it('SIGNATURE_REQUIRED when a tip has no signature', () => {
    const entries = build3();
    const tip = computeTip(CHAIN, entries, 3); // unsigned
    const r = verifyChain(CHAIN, entries, { tips: [tip], requireSignatures: true });
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'SIGNATURE_REQUIRED' });
  });

  it('SIGNATURE_REQUIRED when a signed tip cannot be verified (no public key)', () => {
    const entries = build3();
    const kp = generateKeypair();
    const sig = signTipHash(entries[2]!.chain_hash, kp.privateKey);
    const tip = computeTip(CHAIN, entries, 3, { sig, keyId: kp.keyId });
    const r = verifyChain(CHAIN, entries, { tips: [tip], requireSignatures: true });
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'SIGNATURE_REQUIRED' });
  });

  it('INTACT when requireSignatures is met by a verified tip', () => {
    const entries = build3();
    const kp = generateKeypair();
    const sig = signTipHash(entries[2]!.chain_hash, kp.privateKey);
    const tip = computeTip(CHAIN, entries, 3, { sig, keyId: kp.keyId });
    const r = verifyChain(CHAIN, entries, { tips: [tip], publicKey: kp.publicKey, requireSignatures: true });
    expect(r.status).toBe('INTACT');
  });

  it('warns (not fails) on a signature downgrade when requireSignatures is false', () => {
    const entries = build3();
    const kp = generateKeypair();
    // A tip that declares a key_id (signed-capable) but arrives without a sig.
    const tip = computeTip(CHAIN, entries, 3, { keyId: kp.keyId });
    const r = verifyChain(CHAIN, entries, { tips: [tip] });
    expect(r.status).toBe('INTACT');
    if (r.status === 'INTACT') {
      expect(r.warnings.length).toBe(1);
      expect(r.warnings[0]).toMatch(/downgrade/);
    }
  });
});

describe('per-entry hash-scheme selection (SPEC §16.1, VERIFICATION.md §3 Step 2)', () => {
  const clone2 = (e: WardEntry[]): WardEntry[] => JSON.parse(JSON.stringify(e));

  it('a v0.2 writer-built chain verifies INTACT under the canonical scheme', () => {
    const r = verifyChain(CHAIN, build3());
    expect(r.status).toBe('INTACT');
    if (r.status === 'INTACT') expect(r.ward_version).toBe('0.2');
  });

  it('a legacy v0.1 entry still verifies INTACT under Appendix A (verify-only)', () => {
    // Build a v0.1 entry directly with the legacy pipe-concatenation preimage,
    // since the writer refuses to create new v0.1 entries.
    const genesis = genesisHash(CHAIN);
    const legacyEntry: WardEntry = {
      ward_version: '0.1',
      ward_entry_id: 'legacy-e1',
      chain_id: CHAIN,
      seq: 1,
      witnessed_at: '2026-01-01T00:00:00.000Z',
      source_kind: 'AEE',
      source_id: 'legacy-s1',
      payload_hash: 'a'.repeat(64),
      prev_chain_hash: genesis,
      chain_hash: '',
      issuer_id: ISSUER,
    };
    legacyEntry.chain_hash = legacyChainHash({
      prevChainHash: genesis,
      chainId: CHAIN,
      seq: 1,
      wardEntryId: legacyEntry.ward_entry_id,
      timestamp: legacyEntry.witnessed_at,
      sourceKind: legacyEntry.source_kind,
      sourceId: legacyEntry.source_id,
      payloadHash: legacyEntry.payload_hash,
    });
    const r = verifyChain(CHAIN, [legacyEntry]);
    expect(r.status).toBe('INTACT');
  });

  it('CHAIN_HASH_MISMATCH with a detail naming the version for an unrecognized ward_version', () => {
    const e = clone2(build3());
    (e[0]! as WardEntry & { ward_version: string }).ward_version = '9.9';
    const r = verifyChain(CHAIN, e);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'CHAIN_HASH_MISMATCH' });
    if (r.status === 'BROKEN') {
      expect(JSON.stringify(r.details)).toMatch(/9\.9/);
    }
  });

  it('warns when a v0.1 entry ward_entry_id contains the delimiter "|" (Appendix A)', () => {
    const genesis = genesisHash(CHAIN);
    const wardEntryId = 'legacy|injected';
    const chainHashValue = legacyChainHash({
      prevChainHash: genesis,
      chainId: CHAIN,
      seq: 1,
      wardEntryId,
      timestamp: '2026-01-01T00:00:00.000Z',
      sourceKind: 'AEE',
      sourceId: 'legacy-s1',
      payloadHash: 'a'.repeat(64),
    });
    const legacyEntry: WardEntry = {
      ward_version: '0.1',
      ward_entry_id: wardEntryId,
      chain_id: CHAIN,
      seq: 1,
      witnessed_at: '2026-01-01T00:00:00.000Z',
      source_kind: 'AEE',
      source_id: 'legacy-s1',
      payload_hash: 'a'.repeat(64),
      prev_chain_hash: genesis,
      chain_hash: chainHashValue,
      issuer_id: ISSUER,
    };
    const r = verifyChain(CHAIN, [legacyEntry]);
    expect(r.status).toBe('INTACT');
    if (r.status === 'INTACT') {
      expect(r.warnings.some((w) => /\|/.test(w))).toBe(true);
    }
  });
});

describe('Step 0 — entry well-formedness (VERIFICATION.md §3 Step 0)', () => {
  const clone3 = (e: WardEntry[]): WardEntry[] => JSON.parse(JSON.stringify(e));

  it('SCHEMA_INVALID when a required field is missing', () => {
    const e = clone3(build3()) as Array<Partial<WardEntry>>;
    delete e[0]!.issuer_id;
    const r = verifyChain(CHAIN, e as WardEntry[]);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'SCHEMA_INVALID' });
  });

  it('SCHEMA_INVALID when a hash field is not 64-char lowercase hex', () => {
    const e = clone3(build3());
    e[0]!.payload_hash = 'not-a-hash';
    const r = verifyChain(CHAIN, e);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'SCHEMA_INVALID' });
  });

  it('SCHEMA_INVALID when seq is not an integer >= 1', () => {
    const e = clone3(build3()) as Array<WardEntry & { seq: unknown }>;
    e[0]!.seq = 0;
    const r = verifyChain(CHAIN, e as WardEntry[]);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'SCHEMA_INVALID' });
  });

  it('SCHEMA_INVALID when seq exceeds 2^53 - 1', () => {
    const e = clone3(build3());
    e[0]!.seq = Number.MAX_SAFE_INTEGER + 2;
    const r = verifyChain(CHAIN, e);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'SCHEMA_INVALID' });
  });

  it('SCHEMA_INVALID when a hash-body member is null', () => {
    const e = clone3(build3());
    (e[0] as unknown as { issuer_id: unknown }).issuer_id = null;
    const r = verifyChain(CHAIN, e);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'SCHEMA_INVALID' });
  });

  it('SCHEMA_INVALID when chain_id contains the reserved "::" sequence', () => {
    const e = clone3(build3());
    e[0]!.chain_id = 'ward:org/quox::env/staging';
    const r = verifyChain('ward:org/quox::env/staging', e);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'SCHEMA_INVALID' });
  });

  it('SCHEMA_INVALID when a hash-body string is not well-formed NFC', () => {
    const e = clone3(build3());
    e[0]!.ward_entry_id = 'é'; // "e" + combining acute (NFD, not NFC)
    const r = verifyChain(CHAIN, e);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'SCHEMA_INVALID' });
  });

  it('SCHEMA_INVALID when source_kind is not a recognized enum value', () => {
    const e = clone3(build3());
    (e[0] as unknown as { source_kind: string }).source_kind = 'BOGUS';
    const r = verifyChain(CHAIN, e);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'SCHEMA_INVALID' });
  });

  it('a well-formed chain still verifies INTACT (Step 0 does not false-positive)', () => {
    expect(verifyChain(CHAIN, build3()).status).toBe('INTACT');
  });
});

describe('version monotonicity (SPEC §16.1, VERIFICATION.md §3 Step 2.4)', () => {
  it('VERSION_DOWNGRADE when a v0.1 entry follows a v0.2 entry', () => {
    const v02 = appendEntry([], { chainId: CHAIN, issuerId: ISSUER, sourceKind: 'AEE', sourceId: 's1', payloadHash: 'a'.repeat(64) });
    const v01: WardEntry = {
      ward_version: '0.1',
      ward_entry_id: 'legacy-e2',
      chain_id: CHAIN,
      seq: 2,
      witnessed_at: '2026-01-01T00:00:01.000Z',
      source_kind: 'AEE',
      source_id: 'legacy-s2',
      payload_hash: 'b'.repeat(64),
      prev_chain_hash: v02.chain_hash,
      chain_hash: '',
      issuer_id: ISSUER,
    };
    v01.chain_hash = legacyChainHash({
      prevChainHash: v01.prev_chain_hash,
      chainId: CHAIN,
      seq: v01.seq,
      wardEntryId: v01.ward_entry_id,
      timestamp: v01.witnessed_at,
      sourceKind: v01.source_kind,
      sourceId: v01.source_id,
      payloadHash: v01.payload_hash,
    });
    const r = verifyChain(CHAIN, [v02, v01]);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'VERSION_DOWNGRADE' });
  });
});

// SPEC Appendix A: "v0.1 entries predate those rules and MUST NOT fail
// SCHEMA_INVALID for a non-NFC identifier or a legacy chain_id containing
// '::'; a verifier MUST append a warning instead". v0.2 keeps rejecting.
// Finding FND_01M84HWMC22NNQB885BQC3PRAV.
describe('Step 0 scoping for legacy v0.1 entries (SPEC Appendix A)', () => {
  function legacy1(chainId: string, over: Partial<WardEntry> = {}): WardEntry {
    const e: WardEntry = {
      ward_version: '0.1',
      ward_entry_id: 'legacy-e1',
      chain_id: chainId,
      seq: 1,
      witnessed_at: '2026-01-01T00:00:00.000Z',
      source_kind: 'AEE',
      source_id: 'legacy-s1',
      payload_hash: 'a'.repeat(64),
      prev_chain_hash: genesisHash(chainId),
      chain_hash: '',
      issuer_id: ISSUER,
      ...over,
    };
    e.chain_hash = legacyChainHash({
      prevChainHash: e.prev_chain_hash,
      chainId,
      seq: e.seq,
      wardEntryId: e.ward_entry_id,
      timestamp: e.witnessed_at,
      sourceKind: e.source_kind,
      sourceId: e.source_id,
      payloadHash: e.payload_hash,
    });
    return e;
  }
  const nfcWarning = (seq: number, field: string) =>
    `entry seq ${seq} is ward_version 0.1 and its ${field} is not well-formed Unicode in NFC; accepted under the legacy hash scheme, where a v0.2 entry is SCHEMA_INVALID (SPEC Appendix A)`;
  const colonWarning = (seq: number) =>
    `entry seq ${seq} is ward_version 0.1 and its chain_id contains the reserved "::"; accepted under the legacy hash scheme, where a v0.2 entry is SCHEMA_INVALID, and meta-chain references to this chain are ambiguous to parse (SPEC Appendix A)`;

  it('a v0.1 entry with a non-NFC source_id verifies INTACT with a named warning', () => {
    const e = legacy1(CHAIN, { source_id: 'café' });
    const r = verifyChain(CHAIN, [e]);
    expect(r.status).toBe('INTACT');
    if (r.status === 'INTACT') expect(r.warnings).toEqual([nfcWarning(1, 'source_id')]);
  });

  it('the same non-NFC data declared v0.2 is SCHEMA_INVALID (nfc-well-formed)', () => {
    const e = { ...legacy1(CHAIN, { source_id: 'café' }), ward_version: '0.2' } as WardEntry;
    const r = verifyChain(CHAIN, [e]);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'SCHEMA_INVALID', details: { field: 'source_id', rule: 'nfc-well-formed' } });
  });

  it('a v0.1 entry with an unpaired surrogate in ward_entry_id verifies INTACT with a named warning', () => {
    const e = legacy1(CHAIN, { ward_entry_id: 'legacy-\ud800' });
    const r = verifyChain(CHAIN, [e]);
    expect(r.status).toBe('INTACT');
    if (r.status === 'INTACT') expect(r.warnings).toEqual([nfcWarning(1, 'ward_entry_id')]);
  });

  it('a v0.1 entry whose chain_id contains "::" verifies INTACT with a named warning', () => {
    const cid = 'ward:org/quox::env/staging';
    const r = verifyChain(cid, [legacy1(cid)]);
    expect(r.status).toBe('INTACT');
    if (r.status === 'INTACT') expect(r.warnings).toEqual([colonWarning(1)]);
  });

  it('the same "::" chain_id declared v0.2 is SCHEMA_INVALID (reserved-delimiter)', () => {
    const cid = 'ward:org/quox::env/staging';
    const e = { ...legacy1(cid), ward_version: '0.2' } as WardEntry;
    const r = verifyChain(cid, [e]);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'SCHEMA_INVALID', details: { field: 'chain_id', rule: 'reserved-delimiter' } });
  });

  it('warnings keep entry order, "::" first, then each failing field in hash-body order', () => {
    const cid = 'ward:org/quox::env/staging';
    const e1 = legacy1(cid, { source_id: 'café', ward_entry_id: 'Zoë' });
    const r = verifyChain(cid, [e1]);
    expect(r.status).toBe('INTACT');
    if (r.status === 'INTACT') {
      expect(r.warnings).toEqual([colonWarning(1), nfcWarning(1, 'ward_entry_id'), nfcWarning(1, 'source_id')]);
    }
  });

  it('a hard Step 0 failure later in the chain still wins over v0.1 warnings', () => {
    const e1 = legacy1(CHAIN, { source_id: 'café' });
    const e2 = { ...legacy1(CHAIN), seq: 2, source_kind: 'BOGUS' } as unknown as WardEntry;
    const r = verifyChain(CHAIN, [e1, e2]);
    expect(r).toMatchObject({ status: 'BROKEN', reason: 'SCHEMA_INVALID', details: { rule: 'enum' } });
  });
});

describe('exported window (first seq > 1)', () => {
  function build5(): WardEntry[] {
    const entries: WardEntry[] = [];
    for (let i = 1; i <= 5; i++) {
      entries.push(appendEntry(entries, { chainId: CHAIN, issuerId: ISSUER, sourceKind: 'AEE', sourceId: `w${i}`, payloadHash: String(i).repeat(64) }));
    }
    return entries;
  }

  it('a valid window is PARTIAL WINDOWED naming its unanchored start, never BROKEN', () => {
    const all = build5();
    const r = verifyChain(CHAIN, all.slice(2));
    expect(r).toMatchObject({ status: 'PARTIAL', reason: 'WINDOWED' });
    if (r.status === 'PARTIAL') {
      expect(r.details).toMatchObject({
        window_from: 3,
        window_to: 5,
        unanchored_seq: 3,
        unanchored_prev_chain_hash: all[1]!.chain_hash,
        head_chain_hash: all[4]!.chain_hash,
        genesis_verified: false,
      });
    }
  });

  it('a tamper inside a window is still BROKEN with that reason', () => {
    const w = clone(build5().slice(2));
    w[1]!.payload_hash = '0'.repeat(64);
    expect(verifyChain(CHAIN, w)).toMatchObject({ status: 'BROKEN', reason: 'CHAIN_HASH_MISMATCH', details: { seq: 4 } });
  });

  it('a gap inside a window is BROKEN SEQ_INVALID', () => {
    const w = clone(build5().slice(2));
    w.splice(1, 1);
    expect(verifyChain(CHAIN, w)).toMatchObject({ status: 'BROKEN', reason: 'SEQ_INVALID', details: { expected_seq: 4, found_seq: 5 } });
  });

  it('verifies in-window tips and lists the others without failing', () => {
    const all = build5();
    const kp = generateKeypair();
    const tip = (seq: number) =>
      computeTip(CHAIN, all, seq, { tipId: `t${seq}`, keyId: kp.keyId, sig: signTipHash(all[seq - 1]!.chain_hash, kp.privateKey) });
    const r = verifyChain(CHAIN, all.slice(2), { tips: [tip(2), tip(4)], publicKey: kp.publicKey });
    expect(r).toMatchObject({ status: 'PARTIAL', reason: 'WINDOWED', details: { tips_verified: 1, signatures_verified: 1, tips_outside_window: [2] } });
  });
});
