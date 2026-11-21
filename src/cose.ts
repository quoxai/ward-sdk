/**
 * COSE_Sign1 envelopes (RFC 9052), Ed25519 only (TRUST-LAYER P1 draft section 5).
 *
 * Shape: tag 18 [protected bstr, unprotected map, payload bstr, signature bstr]
 *   protected = {1: -8 (EdDSA), 3: content type, 4: kid (8 raw key_id bytes),
 *                "canon": "jcs-rfc8785"}
 *   payload   = the JCS bytes of the message (attached, not detached)
 *   signed    = Sig_structure ["Signature1", protected, h'', payload]
 *
 * The verifier accepts alg and kid ONLY from the protected header; an
 * unprotected alg (1) or kid (4) is COSE_HEADER_INVALID. Verification then
 * runs the same draft section 4 rules as the JSON envelope (verifyArtifact).
 *
 * A tiny internal CBOR codec (RFC 8949) covers exactly the types these shapes
 * use: unsigned and negative integers, byte and text strings, arrays, maps,
 * tags and the simple values false/true/null. Definite lengths only; the
 * encoder is deterministic (RFC 8949 4.2.1 map key order). Zero dependencies.
 */

import { sign as edSign, type KeyObject } from 'node:crypto';
import { jcsBytes, parseJcsJson, JcsError } from './jcs.js';
import { keyIdFromRawPublicKey, rawPublicKey } from './keyset.js';
import { verifyArtifact, type EnvelopeVerifyOptions, type TrustResult } from './verify-artifact.js';

// ---------------------------------------------------------------------------
// CBOR
// ---------------------------------------------------------------------------

export class CborTag {
  constructor(
    readonly tag: number,
    readonly value: CborValue,
  ) {}
}
export type CborValue = number | string | Buffer | boolean | null | CborValue[] | Map<number | string, CborValue> | CborTag;

function head(major: number, n: number): Buffer {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error(`cbor: bad length/value ${n}`);
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 0x100) return Buffer.from([(major << 5) | 24, n]);
  if (n < 0x10000) {
    const b = Buffer.alloc(3);
    b[0] = (major << 5) | 25;
    b.writeUInt16BE(n, 1);
    return b;
  }
  if (n < 0x100000000) {
    const b = Buffer.alloc(5);
    b[0] = (major << 5) | 26;
    b.writeUInt32BE(n, 1);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = (major << 5) | 27;
  b.writeBigUInt64BE(BigInt(n), 1);
  return b;
}

/** Deterministic CBOR encoding (RFC 8949 4.2.1) of the supported value model. */
export function cborEncode(v: CborValue): Buffer {
  if (v === false) return Buffer.from([0xf4]);
  if (v === true) return Buffer.from([0xf5]);
  if (v === null) return Buffer.from([0xf6]);
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error('cbor: only safe integers are supported');
    return v >= 0 ? head(0, v) : head(1, -1 - v);
  }
  if (typeof v === 'string') {
    const b = Buffer.from(v, 'utf8');
    return Buffer.concat([head(3, b.length), b]);
  }
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(cborEncode)]);
  if (v instanceof Map) {
    const pairs = [...v].map(([k, val]) => [cborEncode(k), cborEncode(val)] as const);
    pairs.sort((a, b) => Buffer.compare(a[0], b[0]));
    return Buffer.concat([head(5, v.size), ...pairs.flat()]);
  }
  if (v instanceof CborTag) return Buffer.concat([head(6, v.tag), cborEncode(v.value)]);
  throw new Error('cbor: unsupported value');
}

export class CborError extends Error {}

/**
 * Strict UTF-8 for CBOR text strings (draft Addendum 2 rule 4): invalid UTF-8
 * throws, and a leading U+FEFF is KEPT as a character (WHATWG TextDecoder
 * strips it unless ignoreBOM is set). Other languages keep it by default.
 */
const STRICT_UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/** Strict decode of the supported subset. Throws CborError on anything else or trailing bytes. */
export function cborDecode(bytes: Uint8Array): CborValue {
  const buf = Buffer.from(bytes);
  let i = 0;
  const fail = (m: string): never => {
    throw new CborError(`cbor: ${m} at ${i}`);
  };
  const need = (n: number): void => {
    if (i + n > buf.length) fail('truncated');
  };
  const arg = (info: number): number => {
    if (info < 24) return info;
    if (info === 24) {
      need(1);
      return buf[i++]!;
    }
    if (info === 25) {
      need(2);
      const v = buf.readUInt16BE(i);
      i += 2;
      return v;
    }
    if (info === 26) {
      need(4);
      const v = buf.readUInt32BE(i);
      i += 4;
      return v;
    }
    if (info === 27) {
      need(8);
      const v = buf.readBigUInt64BE(i);
      i += 8;
      if (v > BigInt(Number.MAX_SAFE_INTEGER)) fail('integer too large');
      return Number(v);
    }
    return fail('indefinite or reserved length');
  };
  const item = (depth: number): CborValue => {
    if (depth > 16) fail('nesting too deep');
    need(1);
    const ib = buf[i++]!;
    const major = ib >> 5;
    const info = ib & 0x1f;
    if (major === 7) {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      return fail('unsupported simple/float');
    }
    const n = arg(info);
    switch (major) {
      case 0:
        return n;
      case 1:
        return -1 - n;
      case 2:
        need(n);
        i += n;
        return Buffer.from(buf.subarray(i - n, i));
      case 3: {
        need(n);
        i += n;
        try {
          return STRICT_UTF8.decode(buf.subarray(i - n, i));
        } catch {
          return fail('invalid UTF-8 text string');
        }
      }
      case 4: {
        const a: CborValue[] = [];
        for (let k = 0; k < n; k++) a.push(item(depth + 1));
        return a;
      }
      case 5: {
        const m = new Map<number | string, CborValue>();
        for (let k = 0; k < n; k++) {
          const key = item(depth + 1);
          if (typeof key !== 'number' && typeof key !== 'string') fail('map key must be int or text');
          if (m.has(key as number | string)) fail('duplicate map key');
          m.set(key as number | string, item(depth + 1));
        }
        return m;
      }
      case 6:
        return new CborTag(n, item(depth + 1));
      default:
        return fail('unsupported major type');
    }
  };
  const v = item(0);
  if (i !== buf.length) fail('trailing bytes');
  return v;
}

// ---------------------------------------------------------------------------
// COSE_Sign1
// ---------------------------------------------------------------------------

export const COSE_SIGN1_TAG = 18;
const H_ALG = 1;
const H_CONTENT_TYPE = 3;
const H_KID = 4;
const H_CANON = 'canon';
const ALG_EDDSA = -8;

function sigStructure(protectedBytes: Buffer, payload: Buffer): Buffer {
  return cborEncode(['Signature1', protectedBytes, Buffer.alloc(0), payload]);
}

export interface CoseSignOptions {
  message: unknown;
  keyId: string;
  privateKey: KeyObject;
  /** e.g. "application/vnd.quox.report+json". */
  contentType: string;
}

/** Produce a COSE_Sign1 over jcs-rfc8785(message) (producer rules on). */
export function signCoseSign1(opts: CoseSignOptions): Buffer {
  if (!/^[0-9a-f]{16}$/.test(opts.keyId)) throw new Error('keyId must be 16 lowercase hex');
  if (keyIdFromRawPublicKey(rawPublicKey(opts.privateKey)) !== opts.keyId) throw new Error('keyId does not match the private key');
  const payload = jcsBytes(opts.message);
  const prot = cborEncode(
    new Map<number | string, CborValue>([
      [H_ALG, ALG_EDDSA],
      [H_CONTENT_TYPE, opts.contentType],
      [H_KID, Buffer.from(opts.keyId, 'hex')],
      [H_CANON, 'jcs-rfc8785'],
    ]),
  );
  const sig = edSign(null, sigStructure(prot, payload), opts.privateKey);
  return cborEncode(new CborTag(COSE_SIGN1_TAG, [prot, new Map(), payload, sig]));
}

const fail = (result: TrustResult['result'], detail: string): TrustResult => ({ result, notes: [], warnings: [], detail });

/** Verify a COSE_Sign1 with the shared rules. Never throws. */
export function verifyCoseSign1(bytes: Uint8Array, opts: EnvelopeVerifyOptions): TrustResult {
  let outer: CborValue;
  try {
    outer = cborDecode(bytes);
  } catch (e) {
    return fail('COSE_MALFORMED', (e as Error).message);
  }
  if (!(outer instanceof CborTag) || outer.tag !== COSE_SIGN1_TAG || !Array.isArray(outer.value) || outer.value.length !== 4) {
    return fail('COSE_MALFORMED', 'not a tagged COSE_Sign1 array of four');
  }
  const [protBytes, unprot, payload, signature] = outer.value;
  if (!Buffer.isBuffer(protBytes) || !(unprot instanceof Map) || !Buffer.isBuffer(payload) || !Buffer.isBuffer(signature)) {
    return fail('COSE_MALFORMED', 'element types');
  }
  let prot: CborValue;
  try {
    prot = protBytes.length === 0 ? new Map() : cborDecode(protBytes);
  } catch (e) {
    return fail('COSE_MALFORMED', `protected header: ${(e as Error).message}`);
  }
  if (!(prot instanceof Map)) return fail('COSE_MALFORMED', 'protected header is not a map');

  if (prot.get(H_ALG) !== ALG_EDDSA) return fail('UNSUPPORTED_ALG', `protected alg ${String(prot.get(H_ALG))}`);
  if (unprot.has(H_ALG) || unprot.has(H_KID)) return fail('COSE_HEADER_INVALID', 'alg/kid in the unprotected header');
  const kid = prot.get(H_KID);
  if (!Buffer.isBuffer(kid) || kid.length !== 8) return fail('COSE_HEADER_INVALID', 'protected kid (8 bytes) required');
  if (prot.get(H_CANON) !== 'jcs-rfc8785') return fail('CANON_UNKNOWN', `canon ${String(prot.get(H_CANON))}`);

  try {
    const text = STRICT_UTF8.decode(payload);
    if (!jcsBytes(parseJcsJson(text), { producerRules: false }).equals(payload)) {
      return fail('CANON_MISMATCH', 'payload is not its own JCS form');
    }
  } catch (e) {
    if (e instanceof JcsError || e instanceof TypeError) return fail('CANON_MISMATCH', (e as Error).message);
    throw e;
  }

  return verifyArtifact(
    {
      alg: 'Ed25519',
      keyId: kid.toString('hex'),
      purpose: opts.purpose,
      sig: signature.toString('base64url'),
      signedBytes: sigStructure(protBytes, payload),
      claimedTime: opts.claimedTime,
      embeddedPublicKey: opts.embeddedPublicKey,
      timeProof: opts.timeProof,
    },
    opts,
  );
}
