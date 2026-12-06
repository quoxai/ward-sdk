/**
 * Unit edges for the TRUST-LAYER P1 modules that the shared vectors do not
 * reach: COSE sign/verify round trip with a fresh key, strict CBOR decoding,
 * JCS producer defaults and the legacy profile stubs. The vectors themselves
 * are asserted in conformance/trust-vectors.test.ts.
 */

import { describe, it, expect } from 'vitest';
import { generateKeyPairSync, sign as edSign } from 'node:crypto';
import { cborDecode, cborEncode, CborError, CborTag, signCoseSign1, verifyCoseSign1 } from '../src/cose.js';
import { jcsCanonicalize, JcsError } from '../src/jcs.js';
import { KeysetError, keyIdFromRawPublicKey, keysetSignedBytes, rawPublicKey, verifyKeyset } from '../src/keyset.js';
import { canonicalizeForProfile, ProfileNotImplementedError } from '../src/profiles.js';
import { signJsonEnvelope, verifyJsonEnvelope } from '../src/verify-artifact.js';

function freshKeyset() {
  const root = generateKeyPairSync('ed25519');
  const art = generateKeyPairSync('ed25519');
  const rootRaw = rawPublicKey(root.publicKey);
  const artRaw = rawPublicKey(art.publicKey);
  const body = {
    type: 'quox-keyset',
    version: 1,
    issuer: 'quox:org/unit',
    seq: 1,
    issued_at: '2026-11-21T00:00:00Z',
    keys: [
      {
        key_id: keyIdFromRawPublicKey(artRaw),
        alg: 'Ed25519',
        public_key: artRaw.toString('base64url'),
        purposes: ['report'],
        not_before: '2026-01-01T00:00:00Z',
        not_after: null,
        status: 'active',
        revoked_at: null,
        revocation_reason: null,
      },
    ],
  };
  const sig = edSign(null, keysetSignedBytes(body), root.privateKey).toString('base64url');
  const rootId = keyIdFromRawPublicKey(rootRaw);
  return {
    art,
    artId: keyIdFromRawPublicKey(artRaw),
    ctx: {
      keyset: { ...body, set_signatures: [{ key_id: rootId, alg: 'Ed25519', sig }] },
      pinnedRoots: [{ key_id: rootId, alg: 'Ed25519' as const, public_key: rootRaw.toString('base64url') }],
      purpose: 'report',
      claimedTime: '2026-11-21T00:00:00Z',
    },
  };
}

describe('COSE_Sign1 round trip', () => {
  it('a fresh key set and key sign and verify VALID in both envelopes', () => {
    const { art, artId, ctx } = freshKeyset();
    const message = { hello: 'world', n: 1.5 };
    const cose = signCoseSign1({ message, keyId: artId, privateKey: art.privateKey, contentType: 'application/vnd.quox.test+json' });
    expect(verifyCoseSign1(cose, ctx).result).toBe('VALID');
    expect(verifyJsonEnvelope(signJsonEnvelope(message, { keyId: artId, privateKey: art.privateKey }), ctx).result).toBe('VALID');
  });

  it('refuses to sign under a key_id that is not the private key', () => {
    const { art } = freshKeyset();
    expect(() => signCoseSign1({ message: {}, keyId: '0000000000000000', privateKey: art.privateKey, contentType: 'x' })).toThrow();
  });

  it('garbage and a flipped signature byte are COSE_MALFORMED and SIGNATURE_INVALID', () => {
    const { art, artId, ctx } = freshKeyset();
    expect(verifyCoseSign1(Buffer.from('ff', 'hex'), ctx).result).toBe('COSE_MALFORMED');
    const cose = signCoseSign1({ message: { a: 1 }, keyId: artId, privateKey: art.privateKey, contentType: 'x' });
    cose[cose.length - 1] ^= 1;
    expect(verifyCoseSign1(cose, ctx).result).toBe('SIGNATURE_INVALID');
  });
});

describe('CBOR codec', () => {
  it('round trips the supported model deterministically', () => {
    const v = new CborTag(18, [Buffer.from('a1', 'hex'), new Map<number | string, never>(), -8, 'x', null, true, false, 1_000_000]);
    const bytes = cborEncode(v);
    expect(cborEncode(cborDecode(bytes))).toEqual(bytes);
  });
  it('sorts map keys by encoded bytes', () => {
    expect(cborEncode(new Map<number | string, number>([['canon', 1], [4, 2], [1, 3]])).toString('hex')).toBe('a301030402' + '6563616e6f6e01');
  });
  it('rejects trailing bytes, indefinite lengths, duplicate keys and floats', () => {
    expect(() => cborDecode(Buffer.from('0000', 'hex'))).toThrow(CborError);
    expect(() => cborDecode(Buffer.from('9fff', 'hex'))).toThrow(CborError);
    expect(() => cborDecode(Buffer.from('a201000101', 'hex'))).toThrow(CborError);
    expect(() => cborDecode(Buffer.from('f93c00', 'hex'))).toThrow(CborError);
  });
});

describe('JCS defaults and profile stubs', () => {
  it('producer rules are on by default and off on request', () => {
    expect(() => jcsCanonicalize({ s: 'é' })).toThrow(JcsError);
    expect(jcsCanonicalize({ s: 'é' }, { producerRules: false })).toBe('{"s":"é"}');
  });
  it('undefined members are refused, not dropped', () => {
    expect(() => jcsCanonicalize({ a: undefined })).toThrow(JcsError);
  });
  it('ward-canon-1 dispatches to the existing canonicaliser; legacy sortkeys is a stub', () => {
    expect(canonicalizeForProfile('ward-canon-1', { b: 1, a: 2 })).toBe('{"a":2,"b":1}');
    expect(() => canonicalizeForProfile('quox-sortkeys-v1', {})).toThrow(ProfileNotImplementedError);
    expect(() => canonicalizeForProfile('ward-pipe-v0.1', {})).toThrow(ProfileNotImplementedError);
  });
});

// FND_01M94FSW3660KZSME43G4ZJ9K4: KEYSET.md says a rotation set is signed by the
// old root AND the new root, so every pinned root must have a valid set
// signature; signatures by keys that are not pinned are ignored.
describe('verifyKeyset: every pinned root must sign the set', () => {
  const mkRoot = () => {
    const kp = generateKeyPairSync('ed25519');
    const raw = rawPublicKey(kp.publicKey);
    return { priv: kp.privateKey, pin: { key_id: keyIdFromRawPublicKey(raw), alg: 'Ed25519' as const, public_key: raw.toString('base64url') } };
  };
  const setup = () => {
    const { ctx } = freshKeyset();
    const { set_signatures: _s, ...body } = ctx.keyset as Record<string, unknown>;
    return { body, root: mkRoot(), next: mkRoot(), outsider: mkRoot() };
  };
  type R = ReturnType<typeof mkRoot>;
  const signedBy = (body: Record<string, unknown>, ...signers: Array<[R, R?]>) => {
    const bytes = keysetSignedBytes(body);
    return {
      ...body,
      set_signatures: signers.map(([s, as]) => ({ key_id: (as ?? s).pin.key_id, alg: 'Ed25519', sig: edSign(null, bytes, s.priv).toString('base64url') })),
    };
  };
  const sigError = (doc: unknown, pins: R['pin'][]): string => {
    try {
      verifyKeyset(doc, { pinnedRoots: pins });
    } catch (e) {
      expect(e).toBeInstanceOf(KeysetError);
      expect((e as KeysetError).code).toBe('KEYSET_SIGNATURE_INVALID');
      return (e as Error).message;
    }
    throw new Error('expected KEYSET_SIGNATURE_INVALID');
  };

  it('a single pinned root signing its set passes', () => {
    const { body, root } = setup();
    expect(verifyKeyset(signedBy(body, [root]), { pinnedRoots: [root.pin] }).seq).toBe(1);
  });
  it('two pinned roots, both signing, passes', () => {
    const { body, root, next } = setup();
    expect(verifyKeyset(signedBy(body, [root], [next]), { pinnedRoots: [root.pin, next.pin] }).seq).toBe(1);
  });
  it('the second root signature stripped fails, naming the root', () => {
    const { body, root, next } = setup();
    expect(sigError(signedBy(body, [root]), [root.pin, next.pin])).toContain(`pinned root ${next.pin.key_id} has no valid set signature`);
  });
  it('the first root signature stripped fails', () => {
    const { body, root, next } = setup();
    expect(sigError(signedBy(body, [next]), [root.pin, next.pin])).toContain(root.pin.key_id);
  });
  it('a pinned root signature present but invalid fails', () => {
    const { body, root, next } = setup();
    expect(sigError(signedBy(body, [root], [root, next]), [root.pin, next.pin])).toContain(next.pin.key_id);
  });
  it('a signature by a key that is not pinned is ignored', () => {
    const { body, root, next, outsider } = setup();
    expect(verifyKeyset(signedBy(body, [root], [next]), { pinnedRoots: [root.pin] }).seq).toBe(1);
    expect(verifyKeyset(signedBy(body, [outsider], [root]), { pinnedRoots: [root.pin] }).seq).toBe(1);
  });
  it('a set signed only by unpinned keys fails', () => {
    const { body, root, outsider } = setup();
    sigError(signedBy(body, [outsider]), [root.pin]);
  });
  it('no pinned roots still fails', () => {
    const { body, root } = setup();
    sigError(signedBy(body, [root]), []);
  });
});
