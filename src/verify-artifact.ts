/**
 * Artifact verification rule engine (TRUST-LAYER P1 draft section 4) and the
 * JSON envelope (draft section 5). Every verifier in every language follows
 * the same rule order, so the first failing rule names the result and the
 * shared vectors (vectors/trust/keyset, vectors/trust/envelope) pass and
 * fail identically everywhere.
 *
 * Rule order (vectors/trust/README.md "Rule order"):
 *  1. alg must be Ed25519, else UNSUPPORTED_ALG.
 *  2. Claimed time in the strict time profile, else ARTIFACT_INVALID.
 *  3. No key set: embedded key gives at most INTEGRITY_ONLY; none is UNKNOWN_KEY.
 *  4. Key set structure (KEYSET_INVALID), signature by a pinned root, seq not below last seen.
 *  5. Resolve key_id (UNKNOWN_KEY, KEY_ID_MISMATCH); try each re-deriving candidate.
 *  6. Purpose (KEY_PURPOSE). 7. Embedded key equality (EMBEDDED_KEY_MISMATCH).
 *  8. Signature (SIGNATURE_INVALID). 9. Time proof (bad proof ignored, TIME_PROOF_INVALID warning).
 * 10. Revocation (KEY_REVOKED unless a proof predates revoked_at: note SIGNED_BEFORE_REVOCATION).
 * 11. Window (KEY_OUTSIDE_WINDOW); retired without proof warns TIME_UNCORROBORATED.
 * Times are compared at full precision (bigint nanoseconds).
 */

import { createHash, sign as edSign, type KeyObject } from 'node:crypto';
import { jcsBytes, JcsError } from './jcs.js';
import {
  decodeBase64Url,
  keyIdFromRawPublicKey,
  parseUtcTime,
  rawPublicKey,
  resolveKey,
  verifyEd25519,
  verifyKeyset,
  KeysetError,
  type Keyset,
  type KeysetKey,
  type PinnedKey,
} from './keyset.js';

export type TrustResultCode =
  | 'VALID'
  | 'INTEGRITY_ONLY'
  | 'UNKNOWN_KEY'
  | 'KEY_PURPOSE'
  | 'EMBEDDED_KEY_MISMATCH'
  | 'KEY_REVOKED'
  | 'KEY_OUTSIDE_WINDOW'
  | 'KEY_ID_MISMATCH'
  | 'SIGNATURE_INVALID'
  | 'UNSUPPORTED_ALG'
  | 'ARTIFACT_INVALID'
  | 'KEYSET_INVALID'
  | 'KEYSET_SIGNATURE_INVALID'
  | 'KEYSET_ROLLBACK'
  | 'COSE_MALFORMED'
  | 'COSE_HEADER_INVALID'
  | 'CANON_UNKNOWN'
  | 'CANON_MISMATCH';

export type TrustNote = 'SIGNED_BEFORE_REVOCATION';
export type TrustWarning = 'TIME_UNCORROBORATED' | 'TIME_PROOF_INVALID';

export interface TrustResult {
  result: TrustResultCode;
  notes: TrustNote[];
  warnings: TrustWarning[];
  /** The key set entry the result was decided against, when one was resolved. */
  keyId?: string;
  detail?: string;
}

/**
 * Test time proof (`test-time-statement-v0`): a trusted time authority signs
 * jcs({digest_alg: "sha-256", digest: hex sha256(signed bytes), time}). This
 * is the P1 stand-in for an RFC 3161 TSR (P4) or log inclusion proof (P6).
 */
export interface TimeProof {
  type: 'test-time-statement-v0';
  tsa_key_id: string;
  statement: { digest_alg: 'sha-256'; digest: string; time: string };
  sig: string;
}

export interface ArtifactSignature {
  alg: string;
  keyId: string;
  purpose: string;
  /** base64url Ed25519 signature. */
  sig: string;
  signedBytes: Uint8Array;
  /** The time the artifact claims (strict RFC 3339 UTC profile, else ARTIFACT_INVALID). Never trusted for revocation. */
  claimedTime: string;
  /** base64url raw public key carried inside the artifact, if any. */
  embeddedPublicKey?: string;
  timeProof?: TimeProof | unknown;
}

export interface TrustContext {
  /** Key set document (unverified; verified here) or null when none is available. */
  keyset: unknown | null;
  pinnedRoots: PinnedKey[];
  lastSeenSeq?: number | null;
  trustedTimeAuthorities?: PinnedKey[];
}

const res = (result: TrustResultCode, extra: Partial<TrustResult> = {}): TrustResult => ({
  result,
  notes: [],
  warnings: [],
  ...extra,
});

/** Verify a time proof; returns the corroborated time (epoch ns) or null. */
function checkTimeProof(proof: unknown, signedBytes: Uint8Array, tsas: PinnedKey[]): bigint | null {
  if (typeof proof !== 'object' || proof === null) return null;
  const p = proof as Partial<TimeProof>;
  if (p.type !== 'test-time-statement-v0' || !p.statement || typeof p.statement !== 'object') return null;
  const tsa = tsas.find((t) => t.alg === 'Ed25519' && t.key_id === p.tsa_key_id);
  const raw = tsa ? decodeBase64Url(tsa.public_key) : null;
  if (!tsa || !raw || raw.length !== 32 || keyIdFromRawPublicKey(raw) !== tsa.key_id) return null;
  const st = p.statement;
  if (st.digest_alg !== 'sha-256') return null;
  if (st.digest !== createHash('sha256').update(signedBytes).digest('hex')) return null;
  const t = parseUtcTime(st.time);
  if (t === null) return null;
  let stBytes: Buffer;
  try {
    stBytes = jcsBytes(st, { producerRules: false });
  } catch {
    return null;
  }
  return verifyEd25519(raw, stBytes, p.sig) ? t : null;
}

function evaluateCandidate(
  key: KeysetKey,
  raw: Buffer,
  a: ArtifactSignature,
  tsas: PinnedKey[],
): TrustResult {
  const base = { keyId: key.key_id };
  if (!key.purposes.includes(a.purpose)) return res('KEY_PURPOSE', { ...base, detail: `purpose ${a.purpose} not in [${key.purposes.join(', ')}]` });
  if (a.embeddedPublicKey !== undefined) {
    const emb = decodeBase64Url(a.embeddedPublicKey);
    if (!emb || !emb.equals(raw)) return res('EMBEDDED_KEY_MISMATCH', base);
  }
  if (!verifyEd25519(raw, a.signedBytes, a.sig)) return res('SIGNATURE_INVALID', base);

  const warnings: TrustWarning[] = [];
  const notes: TrustNote[] = [];
  let proven: bigint | null = null;
  if (a.timeProof !== undefined && a.timeProof !== null) {
    proven = checkTimeProof(a.timeProof, a.signedBytes, tsas);
    if (proven === null) warnings.push('TIME_PROOF_INVALID');
  }

  if (key.status === 'revoked') {
    const revokedAt = parseUtcTime(key.revoked_at);
    if (proven === null || revokedAt === null || !(proven < revokedAt)) {
      return res('KEY_REVOKED', { ...base, warnings });
    }
    notes.push('SIGNED_BEFORE_REVOCATION');
  }

  const t = proven ?? parseUtcTime(a.claimedTime);
  const nb = parseUtcTime(key.not_before);
  const na = key.not_after === null ? null : parseUtcTime(key.not_after);
  if (t === null || nb === null || t < nb || (na !== null && t > na)) {
    return res('KEY_OUTSIDE_WINDOW', { ...base, warnings, notes });
  }
  if (key.status === 'retired' && proven === null) warnings.push('TIME_UNCORROBORATED');
  return res('VALID', { ...base, warnings, notes });
}

/** Apply the draft section 4 rules to one artifact signature. Never throws. */
export function verifyArtifact(a: ArtifactSignature, ctx: TrustContext): TrustResult {
  if (a.alg !== 'Ed25519') return res('UNSUPPORTED_ALG', { detail: `alg ${a.alg}` });
  if (parseUtcTime(a.claimedTime) === null) {
    return res('ARTIFACT_INVALID', { detail: `claimed time ${JSON.stringify(a.claimedTime)} is not strict RFC 3339 UTC` });
  }

  if (ctx.keyset === null || ctx.keyset === undefined) {
    if (a.embeddedPublicKey === undefined) return res('UNKNOWN_KEY', { detail: 'no key set and no embedded key' });
    const emb = decodeBase64Url(a.embeddedPublicKey);
    if (!emb || emb.length !== 32) return res('SIGNATURE_INVALID', { detail: 'malformed embedded key' });
    return verifyEd25519(emb, a.signedBytes, a.sig)
      ? res('INTEGRITY_ONLY', { detail: 'embedded key only: integrity, not identity' })
      : res('SIGNATURE_INVALID');
  }

  let ks: Keyset;
  try {
    ks = verifyKeyset(ctx.keyset, { pinnedRoots: ctx.pinnedRoots, lastSeenSeq: ctx.lastSeenSeq });
  } catch (e) {
    if (e instanceof KeysetError) return res(e.code, { detail: e.message });
    throw e;
  }

  const r = resolveKey(ks, a.keyId);
  if (r.status !== 'found') return res(r.status);
  const tsas = ctx.trustedTimeAuthorities ?? [];
  const results = r.candidates.map((c) => evaluateCandidate(c.key, c.raw, a, tsas));
  return results.find((x) => x.result === 'VALID') ?? results[0]!;
}

// ---------------------------------------------------------------------------
// JSON envelope (draft section 5): { message, signature: {canon, alg, key_id, sig} }
// ---------------------------------------------------------------------------

export interface JsonEnvelope {
  message: unknown;
  signature: { canon: string; alg: string; key_id: string; sig: string };
}

export interface EnvelopeVerifyOptions extends TrustContext {
  purpose: string;
  claimedTime: string;
  embeddedPublicKey?: string;
  timeProof?: unknown;
}

/** Sign a message as a JSON envelope (jcs-rfc8785 with producer rules). */
export function signJsonEnvelope(message: unknown, opts: { keyId: string; privateKey: KeyObject }): JsonEnvelope {
  if (keyIdFromRawPublicKey(rawPublicKey(opts.privateKey)) !== opts.keyId) throw new Error('keyId does not match the private key');
  const sig = edSign(null, jcsBytes(message), opts.privateKey).toString('base64url');
  return { message, signature: { canon: 'jcs-rfc8785', alg: 'Ed25519', key_id: opts.keyId, sig } };
}

/** Verify a JSON envelope with the shared rules. Never throws. */
export function verifyJsonEnvelope(env: JsonEnvelope, opts: EnvelopeVerifyOptions): TrustResult {
  const s = env?.signature;
  if (!s || typeof s !== 'object') return res('SIGNATURE_INVALID', { detail: 'no signature object' });
  if (s.canon !== 'jcs-rfc8785') return res('CANON_UNKNOWN', { detail: `canon ${String(s.canon)}` });
  let bytes: Buffer;
  try {
    bytes = jcsBytes(env.message, { producerRules: false });
  } catch (e) {
    if (e instanceof JcsError) return res('CANON_MISMATCH', { detail: e.message });
    throw e;
  }
  return verifyArtifact(
    {
      alg: s.alg,
      keyId: s.key_id,
      purpose: opts.purpose,
      sig: s.sig,
      signedBytes: bytes,
      claimedTime: opts.claimedTime,
      embeddedPublicKey: opts.embeddedPublicKey,
      timeProof: opts.timeProof,
    },
    opts,
  );
}
