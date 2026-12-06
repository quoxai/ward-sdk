/**
 * Key set documents (TRUST-LAYER P1 draft sections 2 and 3).
 *
 * A key set lists every signing key a deployment uses, each with purposes,
 * a validity window and a status (active | retired | revoked). It is signed
 * by a ROOT key pinned out of band; the signed bytes are
 * jcs-rfc8785(document minus set_signatures). A verifier never accepts a set
 * whose seq is lower than one it has already seen (caller-supplied
 * `lastSeenSeq`).
 *
 * key_id = hex(raw_public_key[0:8]). It is a lookup hint, never an authority:
 * a resolved key must re-derive to the key_id it was found under.
 *
 * Ed25519 only; node:crypto only.
 */

import { createPublicKey, verify as edVerify, type KeyObject } from 'node:crypto';
import { jcsBytes } from './jcs.js';

export type KeyStatus = 'active' | 'retired' | 'revoked';

export interface KeysetKey {
  key_id: string;
  alg: 'Ed25519';
  /** base64url (no padding) raw 32-byte public key. */
  public_key: string;
  purposes: string[];
  not_before: string;
  not_after: string | null;
  status: KeyStatus;
  revoked_at: string | null;
  revocation_reason: string | null;
}

export interface KeysetSignature {
  key_id: string;
  alg: 'Ed25519';
  sig: string;
}

export interface Keyset {
  type: 'quox-keyset';
  version: 1;
  issuer: string;
  seq: number;
  issued_at: string;
  keys: KeysetKey[];
  set_signatures: KeysetSignature[];
}

/** A key pinned out of band (a root) or trusted directly (a time authority). */
export interface PinnedKey {
  key_id: string;
  alg: 'Ed25519';
  public_key: string;
}

export type KeysetErrorCode = 'KEYSET_INVALID' | 'KEYSET_SIGNATURE_INVALID' | 'KEYSET_ROLLBACK';

export class KeysetError extends Error {
  readonly code: KeysetErrorCode;
  constructor(code: KeysetErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'KeysetError';
    this.code = code;
  }
}

const B64URL = /^[A-Za-z0-9_-]*$/;
const HEX16 = /^[0-9a-f]{16}$/;
const RFC3339_UTC = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z$/;
const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

/** Strict base64url (no padding) decode; returns null on any malformed input. */
export function decodeBase64Url(s: unknown): Buffer | null {
  if (typeof s !== 'string' || !B64URL.test(s) || s.length % 4 === 1) return null;
  const b = Buffer.from(s, 'base64url');
  return b.toString('base64url') === s ? b : null;
}

/** Days since 1970-01-01 in the proleptic Gregorian calendar (H. Hinnant). */
function daysFromCivil(y: number, m: number, d: number): number {
  const yy = m <= 2 ? y - 1 : y;
  const era = Math.floor(yy / 400);
  const yoe = yy - era * 400;
  const doy = Math.floor((153 * ((m + 9) % 12) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

/**
 * Parse a time under the strict RFC 3339 UTC profile (draft Addendum 2 rule 1)
 * to nanoseconds since the epoch, or null.
 *
 * Profile: `YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z`, ASCII digits, uppercase T and Z,
 * no other offset, a real calendar day (no rollover), hour 00..23, second
 * 00..59. The result keeps the full given precision (never truncated to
 * milliseconds), so compare results as bigints. Date.parse is NOT used: its
 * leniency (rollover, 24:00, ms truncation) is not reproducible elsewhere.
 */
export function parseUtcTime(s: unknown): bigint | null {
  if (typeof s !== 'string') return null;
  const m = RFC3339_UTC.exec(s);
  if (!m) return null;
  const [y, mo, d, hh, mi, ss] = m.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  if (mo < 1 || mo > 12 || d < 1 || hh > 23 || mi > 59 || ss > 59) return null;
  const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
  const dim = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1]!;
  if (d > dim) return null;
  const secs = ((daysFromCivil(y, mo, d) * 24 + hh) * 60 + mi) * 60 + ss;
  const nanos = m[7] ? BigInt(m[7].padEnd(9, '0')) : BigInt(0);
  return BigInt(secs) * BigInt(1_000_000_000) + nanos;
}

/** key_id for an Ed25519 raw public key: hex of its first 8 bytes (draft section 2). */
export function keyIdFromRawPublicKey(raw: Uint8Array): string {
  return Buffer.from(raw).subarray(0, 8).toString('hex');
}

/** KeyObject for a raw 32-byte Ed25519 public key. */
export function ed25519PublicKeyFromRaw(raw: Uint8Array): KeyObject {
  if (raw.length !== 32) throw new Error('Ed25519 public key must be 32 bytes');
  return createPublicKey({ key: Buffer.concat([SPKI_ED25519_PREFIX, Buffer.from(raw)]), format: 'der', type: 'spki' });
}

/** Raw 32-byte public key of an Ed25519 KeyObject. */
export function rawPublicKey(key: KeyObject): Buffer {
  const pub = key.type === 'public' ? key : createPublicKey(key);
  return (pub.export({ format: 'der', type: 'spki' }) as Buffer).subarray(-32);
}

/** Verify an Ed25519 signature (base64url) over bytes with a raw public key. Never throws. */
export function verifyEd25519(rawPub: Uint8Array, bytes: Uint8Array, sigB64u: unknown): boolean {
  const sig = decodeBase64Url(sigB64u);
  if (!sig || sig.length !== 64 || rawPub.length !== 32) return false;
  try {
    return edVerify(null, Buffer.from(bytes), ed25519PublicKeyFromRaw(rawPub), sig);
  } catch {
    return false;
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const nullableTime = (v: unknown): boolean => v === null || parseUtcTime(v) !== null;
/** Draft Addendum 2 rule 2: these key fields must be present, null when unset. */
const REQUIRED_NULLABLE = ['not_after', 'revoked_at', 'revocation_reason'] as const;

/** Structural validation. Throws KeysetError('KEYSET_INVALID'). Does NOT check signatures. */
export function parseKeyset(doc: unknown): Keyset {
  const bad = (m: string): never => {
    throw new KeysetError('KEYSET_INVALID', m);
  };
  if (!isObj(doc)) return bad('not an object');
  if (doc.type !== 'quox-keyset') bad('type must be "quox-keyset"');
  if (doc.version !== 1) bad('version must be 1');
  if (typeof doc.issuer !== 'string' || !doc.issuer) bad('issuer required');
  if (typeof doc.seq !== 'number' || !Number.isSafeInteger(doc.seq) || doc.seq < 0) bad('seq must be a non-negative integer');
  if (parseUtcTime(doc.issued_at) === null) bad('issued_at must be RFC 3339 UTC');
  if (!Array.isArray(doc.keys)) bad('keys must be an array');
  for (const k of doc.keys as unknown[]) {
    if (!isObj(k)) bad('key entry must be an object');
    const e = k as Record<string, unknown>;
    if (typeof e.key_id !== 'string' || !HEX16.test(e.key_id)) bad('key_id must be 16 lowercase hex');
    if (e.alg !== 'Ed25519') bad(`unsupported key alg ${String(e.alg)}`);
    const pub = decodeBase64Url(e.public_key);
    if (!pub || pub.length !== 32) bad('public_key must be base64url of 32 bytes');
    if (!Array.isArray(e.purposes) || !(e.purposes as unknown[]).every((p) => typeof p === 'string')) bad('purposes must be strings');
    for (const f of REQUIRED_NULLABLE) if (!Object.prototype.hasOwnProperty.call(e, f)) bad(`${f} must be present (null when unset)`);
    if (parseUtcTime(e.not_before) === null) bad('not_before must be RFC 3339 UTC');
    if (!nullableTime(e.not_after)) bad('not_after must be RFC 3339 UTC or null');
    if (e.status !== 'active' && e.status !== 'retired' && e.status !== 'revoked') bad('status must be active|retired|revoked');
    if (!nullableTime(e.revoked_at)) bad('revoked_at must be RFC 3339 UTC or null');
    if (e.status === 'revoked' && e.revoked_at === null) bad('revoked key needs revoked_at');
    if (e.revocation_reason !== null && typeof e.revocation_reason !== 'string') bad('revocation_reason must be a string or null');
  }
  if (!Array.isArray(doc.set_signatures) || doc.set_signatures.length === 0) bad('set_signatures required');
  for (const s of doc.set_signatures as unknown[]) {
    if (!isObj(s) || typeof s.key_id !== 'string' || s.alg !== 'Ed25519' || typeof s.sig !== 'string') bad('malformed set signature');
  }
  return doc as unknown as Keyset;
}

/** The exact bytes a key set's root signs: jcs-rfc8785(document minus set_signatures). */
export function keysetSignedBytes(doc: Record<string, unknown>): Buffer {
  const { set_signatures: _omit, ...body } = doc;
  return jcsBytes(body, { producerRules: false });
}

export interface VerifyKeysetOptions {
  /** Root keys pinned out of band. Every one must have signed the set; signatures by unpinned keys are ignored. */
  pinnedRoots: PinnedKey[];
  /** Highest seq this verifier has accepted before; a lower seq is a rollback. */
  lastSeenSeq?: number | null;
}

/**
 * Verify a key set: structure, a valid set signature by EVERY pinned root
 * (each root must re-derive to its key_id; signatures by keys that are not
 * pinned are ignored), and seq monotonicity. Throws KeysetError.
 */
export function verifyKeyset(doc: unknown, opts: VerifyKeysetOptions): Keyset {
  const ks = parseKeyset(doc);
  let bytes: Buffer;
  try {
    bytes = keysetSignedBytes(ks as unknown as Record<string, unknown>);
  } catch (e) {
    throw new KeysetError('KEYSET_INVALID', `not canonicalisable: ${(e as Error).message}`);
  }
  const roots = Array.isArray(opts.pinnedRoots) ? opts.pinnedRoots : [];
  if (roots.length === 0) throw new KeysetError('KEYSET_SIGNATURE_INVALID', 'no set signature verifies against a pinned root');
  // EVERY pinned root must have a valid set signature (KEYSET.md: a rotation set is signed by the old
  // root AND the new root). Signatures by keys that are not pinned are ignored.
  for (const root of roots) {
    const raw = root && root.alg === 'Ed25519' ? decodeBase64Url(root.public_key) : null;
    const key = raw && raw.length === 32 && keyIdFromRawPublicKey(raw) === root.key_id ? raw : null;
    const signed = key !== null && ks.set_signatures.some((s) => s.key_id === root.key_id && verifyEd25519(key, bytes, s.sig));
    if (!signed) throw new KeysetError('KEYSET_SIGNATURE_INVALID', `pinned root ${String(root?.key_id)} has no valid set signature`);
  }
  if (opts.lastSeenSeq != null && ks.seq < opts.lastSeenSeq) {
    throw new KeysetError('KEYSET_ROLLBACK', `seq ${ks.seq} is lower than last seen ${opts.lastSeenSeq}`);
  }
  return ks;
}

export type ResolveResult =
  | { status: 'found'; candidates: Array<{ key: KeysetKey; raw: Buffer }> }
  | { status: 'UNKNOWN_KEY' }
  | { status: 'KEY_ID_MISMATCH' };

/**
 * Resolve a key_id in a verified key set. Returns every entry listed under
 * that key_id whose public key re-derives to it (a 64-bit collision yields
 * more than one; the caller tries each). Purpose is checked by the caller so
 * that the rule order of draft section 4 stays in one place.
 */
export function resolveKey(ks: Keyset, keyId: string): ResolveResult {
  const listed = ks.keys.filter((k) => k.key_id === keyId);
  if (listed.length === 0) return { status: 'UNKNOWN_KEY' };
  const candidates = listed
    .map((key) => ({ key, raw: decodeBase64Url(key.public_key)! }))
    .filter((c) => keyIdFromRawPublicKey(c.raw) === keyId);
  if (candidates.length === 0) return { status: 'KEY_ID_MISMATCH' };
  return { status: 'found', candidates };
}
