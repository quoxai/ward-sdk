/**
 * TRUST-LAYER P1 shared vectors (draft sections 1 to 5 and 7).
 *
 * Every file under conformance/fixtures/trust/ is a verbatim copy of the WARD
 * spec repo's vectors/trust/ (synced by conformance/sync-trust-vectors.mjs,
 * hashes pinned in MANIFEST.json). This suite loads EVERY vector file and
 * asserts the SDK returns exactly the recorded result. A file with no handler
 * fails the suite, so a new vector group can never be skipped silently.
 */

import { describe, it, expect } from 'vitest';
import { createHash, createPrivateKey, createPublicKey, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { jcsCanonicalize, parseJcsJson, JcsError } from '../src/jcs.js';
import { verifyKeyset, KeysetError } from '../src/keyset.js';
import {
  verifyArtifact,
  verifyJsonEnvelope,
  signJsonEnvelope,
  type TrustContext,
  type TrustResult,
} from '../src/verify-artifact.js';
import { signCoseSign1, verifyCoseSign1 } from '../src/cose.js';
import { canonicalizeForProfile, legacyChainHash, ProfileNotImplementedError } from '../src/profiles.js';
import { genesisHash, chainHashV2, sha256 } from '../src/crypto.js';

const DIR = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'trust');
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const load = (rel: string): Any => JSON.parse(readFileSync(join(DIR, rel), 'utf8'));
const manifest = load('MANIFEST.json') as { commit: string | null; files: Record<string, string> };

// --- tagged input decoding (README "canon/jcs format") -----------------------
function untag(v: Any): Any {
  if (Array.isArray(v)) return v.map(untag);
  if (v && typeof v === 'object') {
    const ks = Object.keys(v);
    if (ks.length === 1 && ks[0] === '$f64') return Buffer.from(v.$f64, 'hex').readDoubleBE(0);
    if (ks.length === 1 && ks[0] === '$utf16') return String.fromCharCode(...(v.$utf16 as number[]));
    if (ks.length === 1 && ks[0] === '$nest') {
      // {"$nest": {depth, container: "array" | "object", leaf}}: leaf wrapped in depth containers
      let x: Any = untag(v.$nest.leaf);
      for (let d = 0; d < v.$nest.depth; d++) {
        if (v.$nest.container === 'array') x = [x];
        else {
          const o: Any = Object.create(null);
          o.a = x;
          x = o;
        }
      }
      return x;
    }
    const o: Any = Object.create(null);
    for (const k of ks) o[k] = untag(v[k]);
    return o;
  }
  return v;
}

function runJcs(vec: Any, producerRules: boolean): Any {
  try {
    const value = vec.input_json_text !== undefined ? parseJcsJson(vec.input_json_text) : untag(vec.input);
    const output = jcsCanonicalize(value, { producerRules });
    return { output, utf8_hex: Buffer.from(output, 'utf8').toString('hex') };
  } catch (e) {
    if (e instanceof JcsError) return { reject: e.code };
    throw e;
  }
}

// --- keyset / envelope inputs -> SDK calls -----------------------------------
function ctxOf(inputs: Any): TrustContext {
  return {
    keyset: inputs.keyset,
    pinnedRoots: inputs.pinned_roots,
    lastSeenSeq: inputs.last_seen_seq,
    trustedTimeAuthorities: inputs.trusted_time_authorities,
  };
}
const summary = (r: TrustResult) => ({ result: r.result, notes: r.notes, warnings: r.warnings });
const expected = (v: Any) => ({ result: v.expected_result_code, notes: v.expected_notes, warnings: v.expected_warnings });

function runKeysetCase(v: Any): TrustResult {
  const a = v.inputs.artifact;
  return verifyArtifact(
    {
      alg: a.alg,
      keyId: a.key_id,
      purpose: a.purpose,
      sig: a.sig,
      signedBytes: Buffer.from(a.signed_bytes_hex, 'hex'),
      claimedTime: a.claimed_time,
      embeddedPublicKey: a.embedded_public_key,
      timeProof: a.time_proof,
    },
    ctxOf(v.inputs),
  );
}

function runEnvelopeCase(v: Any): TrustResult {
  const env = v.inputs.envelope;
  const opts = { ...ctxOf(v.inputs), purpose: v.inputs.purpose, claimedTime: v.inputs.claimed_time };
  if (env.form === 'json') return verifyJsonEnvelope(env.json, opts);
  if (env.form === 'cose_sign1') return verifyCoseSign1(Buffer.from(env.cose_hex, 'hex'), opts);
  throw new Error(`unknown envelope form ${env.form}`);
}

// --- handlers: one per vector file -------------------------------------------
const handlers: Array<[RegExp, (rel: string) => void]> = [
  [
    /^canon\/jcs\/.+\.json$/,
    (rel) => {
      const f = load(rel);
      expect(f.profile).toBe('jcs-rfc8785');
      for (const v of f.vectors) {
        it(`${v.name}: plain RFC 8785`, () => expect(runJcs(v, false)).toEqual(v.jcs));
        it(`${v.name}: producer rules`, () => {
          const r = runJcs(v, true);
          if (v.producer.accept) expect(r).toEqual(v.jcs);
          else expect(r).toEqual({ reject: v.producer.reject });
        });
        it(`${v.name}: canonicalizeForProfile("jcs-rfc8785") agrees`, () => {
          if (v.producer.accept) {
            const value = v.input_json_text !== undefined ? parseJcsJson(v.input_json_text) : untag(v.input);
            expect(canonicalizeForProfile('jcs-rfc8785', value)).toBe(v.jcs.output);
          }
        });
      }
    },
  ],
  [
    /^canon\/legacy\/ward-pipe-v0\.1\.json$/,
    (rel) => {
      const f = load(rel);
      for (const g of f.genesis) {
        it(`genesis ${g.chain_id}`, () => expect(genesisHash(g.chain_id)).toBe(g.genesis_hash));
      }
      for (const p of f.payloads) {
        it(`payload ${p.name}: payload_hash = sha256(captured canonical)`, () =>
          expect(sha256(p.canonical)).toBe(p.payload_hash));
      }
      for (const e of [...f.chain.entries, ...f.entries]) {
        it(`chain entry ${e.name} (ward-pipe-v0.1)`, () => {
          expect(legacyChainHash('ward-pipe-v0.1', e.input)).toBe(e.chain_hash);
          expect(sha256(e.preimage)).toBe(e.chain_hash);
        });
      }
      for (const d of f.delimiter_injection) {
        it(`delimiter injection ${d.name}: v0.1 collides, ward-canon-1 differs`, () => {
          const a = legacyChainHash('ward-pipe-v0.1', d.tuple_a);
          const b = legacyChainHash('ward-pipe-v0.1', d.tuple_b);
          expect([a, b]).toEqual([d.v0_1.chain_hash_a, d.v0_1.chain_hash_b]);
          expect(a).toBe(b);
          const v2 = (t: Any) =>
            chainHashV2({ ...t, wardVersion: '0.2', issuerId: d.v0_2_ward_canon_1.extra_fields.issuer_id, witnessedAt: t.timestamp });
          expect([v2(d.tuple_a), v2(d.tuple_b)]).toEqual([d.v0_2_ward_canon_1.chain_hash_a, d.v0_2_ward_canon_1.chain_hash_b]);
        });
      }
      it.todo('payload_canonicalize: dashboard crypto.js canonicalize is not implemented in ward-sdk (legacy producer only)');
    },
  ],
  [
    /^canon\/legacy\/(quox-sortkeys-v1|volt-canonical-src|volt-sdk-canonical)\.json$/,
    (rel) => {
      const f = load(rel);
      it(`${f.profile ?? rel}: dispatch is a stub that refuses (not yet implemented in ward-sdk)`, () => {
        expect(() => canonicalizeForProfile('quox-sortkeys-v1', {})).toThrow(ProfileNotImplementedError);
      });
      it.todo(`${rel}: ${f.vectors.length} byte-exact legacy vectors (quox-sortkeys-v1 verify path lands with the dashboard work)`);
    },
  ],
  [
    /^keyset\/test-keys\.json$/,
    (rel) => {
      const f = load(rel);
      it('test keys are marked TEST ONLY and re-derive from their seeds', () => {
        expect(f.warning).toMatch(/TEST KEYS ONLY/);
        for (const k of f.keys) {
          const priv = createPrivateKey({
            key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(k.seed_hex, 'hex')]),
            format: 'der',
            type: 'pkcs8',
          });
          const raw = rawPublicKey(priv);
          expect(raw.toString('base64url')).toBe(k.public_key);
          expect(raw.subarray(0, 8).toString('hex')).toBe(k.key_id);
        }
      });
    },
  ],
  [
    /^keyset\/keyset-valid\.json$/,
    (rel) => {
      const f = load(rel);
      it('valid key set verifies against the pinned root', () => {
        const ks = verifyKeyset(f.keyset, { pinnedRoots: f.pinned_roots });
        expect(ks.seq).toBe(f.keyset.seq);
      });
      it('signed bytes are jcs(set minus set_signatures)', () => {
        const { set_signatures: _s, ...body } = f.keyset;
        expect(Buffer.from(jcsCanonicalize(body), 'utf8').toString('hex')).toBe(f.signed_bytes_hex);
      });
      it('rollback below last seen seq throws KEYSET_ROLLBACK', () => {
        try {
          verifyKeyset(f.keyset, { pinnedRoots: f.pinned_roots, lastSeenSeq: f.keyset.seq + 1 });
          throw new Error('expected rollback');
        } catch (e) {
          expect(e).toBeInstanceOf(KeysetError);
          expect((e as KeysetError).code).toBe('KEYSET_ROLLBACK');
        }
      });
    },
  ],
  [
    /^keyset\/cases\.json$/,
    (rel) => {
      for (const v of load(rel).vectors) {
        it(`${v.name} -> ${v.expected_result_code}`, () => expect(summary(runKeysetCase(v))).toEqual(expected(v)));
      }
    },
  ],
  [
    // FND_01M94FSW3660KZSME43G4ZJ9K4: every pinned root must sign the set; same shape and rule engine as cases.json.
    /^keyset\/root-rotation-cases\.json$/,
    (rel) => {
      const vs = load(rel).vectors;
      it('root rotation vectors are present', () => expect(vs.length).toBeGreaterThan(0));
      for (const v of vs) {
        it(`${v.name} -> ${v.expected_result_code}`, () => expect(summary(runKeysetCase(v))).toEqual(expected(v)));
      }
    },
  ],
  [
    /^envelope\/cases\.json$/,
    (rel) => {
      const f = load(rel);
      for (const v of f.vectors) {
        it(`${v.name} -> ${v.expected_result_code}`, () => expect(summary(runEnvelopeCase(v))).toEqual(expected(v)));
      }
      // The SDK's own producers must reproduce the VALID vectors byte for byte.
      const keys = load('keyset/test-keys.json').keys as Any[];
      const active = keys.find((k) => k.name === 'active');
      const priv = createPrivateKey({
        key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(active.seed_hex, 'hex')]),
        format: 'der',
        type: 'pkcs8',
      });
      it('signCoseSign1 reproduces COSE_VALID exactly', () => {
        const v = f.vectors.find((x: Any) => x.name === 'COSE_VALID');
        const bytes = signCoseSign1({ message: f.message, keyId: active.key_id, privateKey: priv, contentType: f.content_type });
        expect(Buffer.from(bytes).toString('hex')).toBe(v.inputs.envelope.cose_hex);
      });
      it('signJsonEnvelope reproduces JSON_VALID exactly', () => {
        const v = f.vectors.find((x: Any) => x.name === 'JSON_VALID');
        expect(signJsonEnvelope(f.message, { keyId: active.key_id, privateKey: priv })).toEqual(v.inputs.envelope.json);
      });
    },
  ],
  [
    // WARD-CANON-1 vectors are generated by running this SDK (ward build-chain-vectors.mjs, vendored ward-sdk);
    // this conformance file only checks they load.
    /^canon\/ward-canon-1\/cases\.json$/,
    (rel) => it(`${rel}: WARD-CANON-1 vectors load`, () => expect(load(rel).vectors.length).toBeGreaterThan(0)),
  ],
  [/^README\.md$/, () => it('README present', () => expect(readFileSync(join(DIR, 'README.md'), 'utf8')).toMatch(/Trust vectors/))],
];

function rawPublicKey(priv: KeyObject): Buffer {
  return (createPublicKey(priv).export({ format: 'der', type: 'spki' }) as Buffer).subarray(-32);
}

describe('trust vectors: fixture copy integrity (MANIFEST.json)', () => {
  it('every fixture file matches its pinned sha256', () => {
    for (const [rel, hash] of Object.entries(manifest.files)) {
      expect(createHash('sha256').update(readFileSync(join(DIR, rel))).digest('hex'), rel).toBe(hash);
    }
  });
  it('every fixture file has a handler', () => {
    for (const rel of Object.keys(manifest.files)) {
      expect(handlers.some(([re]) => re.test(rel)), rel).toBe(true);
    }
  });
});

for (const rel of Object.keys(manifest.files)) {
  const h = handlers.find(([re]) => re.test(rel));
  if (h) describe(`trust vectors: ${rel}`, () => h[1](rel));
}
