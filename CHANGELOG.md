# Changelog

All notable changes to `@quox/ward` are documented here. This project adheres
to the WARD protocol version it implements (currently v0.2).

## [Unreleased]

### TRUST-LAYER: WARD-CANON-1 conformance fixes

#### Changed (accepts more, v0.1 only)
- `verifyChain` Step 0: for entries with `ward_version` "0.1" ONLY, a
  non-NFC or not well-formed hash-body string and a `chain_id` containing
  "::" are now warnings (verification continues, INTACT lists them) instead
  of BROKEN SCHEMA_INVALID, as WARD SPEC Appendix A requires (finding
  FND_01M84HWMC22NNQB885BQC3PRAV). v0.2 entries still reject.

#### Changed (stricter)
- `canonicalize` (and so `payloadHash` and `chainHashV2`) now rejects
  non-integer numbers (`NON_INTEGER`) and nesting deeper than 128
  (`DEPTH_EXCEEDED`), as WARD SPEC §3.2 and the ward CANON.md section 3 limit
  require (finding FND_01M84HWG1A6KESWYMXY2XP0RDM). Previously a non-integer
  was rendered without an exponent and depth was unbounded.
- `payloadHash` is NOT affected by those rejects: per the SPEC §3.2 scope note
  the payload form is the caller's, so it keeps accepting finite non-integers,
  now in the documented RFC 8785 / ES6 number form (exponent forms such as
  `1e-7`, previously refused, are accepted), with no depth limit.

### TRUST-LAYER P1: key sets, JCS, rule engine, COSE (additive API)

#### Added
- `jcsCanonicalize` / `jcsBytes` / `parseJcsJson`: profile `jcs-rfc8785`
  (RFC 8785) with the P1 producer rules (refuse non-NFC) on by default;
  verifiers pass `{ producerRules: false }`.
- `verifyKeyset` / `parseKeyset` / `resolveKey`: key set documents signed by a
  pinned root over jcs(set minus set_signatures), seq rollback refused via the
  caller's `lastSeenSeq`, key_id re-derivation enforced.
- `verifyArtifact`: the shared rule engine (VALID, INTEGRITY_ONLY, UNKNOWN_KEY,
  KEY_PURPOSE, EMBEDDED_KEY_MISMATCH, KEY_REVOKED, KEY_OUTSIDE_WINDOW, ...)
  with SIGNED_BEFORE_REVOCATION and TIME_UNCORROBORATED. Time proofs are the
  P1 test stand-in (`test-time-statement-v0`); RFC 3161 arrives in P4.
- `signJsonEnvelope` / `verifyJsonEnvelope` and `signCoseSign1` /
  `verifyCoseSign1` (RFC 9052, Ed25519 only, internal CBOR codec).
- `canonicalizeForProfile` / `legacyChainHash`: profile dispatch;
  `quox-sortkeys-v1` is a stub that refuses (not yet implemented).
- `conformance/fixtures/trust/`: copy of the WARD spec repo's vectors/trust,
  synced by `npm run vectors:sync`, checked by `npm run vectors:check` and by
  MANIFEST.json hashes on every test run.

### WARD v0.2 protocol support (breaking hash scheme, additive API)

Implements the WARD v0.2 spec revision: canonical-JSON chain hashing
(SPEC §4.4) under canonicalization profile **WARD-CANON-1** (SPEC §3.2),
replacing v0.1's pipe-delimited concatenation to close a delimiter-injection
gap (a crafted `ward_entry_id`/`source_id` containing `|` could make two
distinct field tuples hash identically). Existing v0.1 chains remain
verifiable; the writer will not create new v0.1 entries.

#### Added
- `chainHashV2` (exported): SHA-256 of the canonical JSON of an entry's 10
  required hash-body fields (SPEC §4.4). Throws if any of the 10 fields is
  absent or null (the hash body must contain exactly these members).
- `buildEntry`/`appendEntry` default `ward_version` to `"0.2"`; `buildEntry`
  throws if asked to create a `"0.1"` entry, or a `chain_id` containing `"::"`
  (SPEC §5.2, §16.1).
- `verifyChain` selects the hash scheme **per entry** from its own
  `ward_version` (VERIFICATION.md §3 Step 2): `"0.2"` canonical-JSON, `"0.1"`
  legacy concatenation (SPEC Appendix A, verify-only), any other value is
  `BROKEN`/`CHAIN_HASH_MISMATCH` with a detail naming the unrecognized
  version. A v0.1 entry whose `ward_entry_id`/`source_id` contains `"|"` now
  adds a warning (delimiter-injection exposure).
- New **Step 0** (VERIFICATION.md §3): validates every entry's
  well-formedness before any hash is recomputed — all 11 required fields
  present and correctly typed, 64-hex hash fields, `seq` in
  `[1, 2^53 - 1]`, no null hash-body members, well-formed-NFC hash-body
  strings, no `"::"` in `chain_id`. Failure is `BROKEN`/`SCHEMA_INVALID`
  (new reason code) with a detail naming the failing field and rule.
- **Version monotonicity** (SPEC §16.1): once any entry declares `"0.2"`, a
  later entry declaring `"0.1"` is `BROKEN`/`VERSION_DOWNGRADE` (new reason
  code).
- `canonicalize` now implements canonicalization profile WARD-CANON-1 in
  full: object keys sorted by **UTF-8 byte order** (`isWellFormedNfc` +
  `Buffer.compare`, not JS's default UTF-16 code-unit sort — these differ for
  supplementary-plane characters), strings must already be well-formed
  Unicode in NFC (rejected, never silently normalized), integers bounded to
  `+/-(2^53 - 1)`, non-finite numbers rejected. `isWellFormedNfc` is exported.
- `parseStrictJson` (new module `src/strict-json.ts`, exported): a
  dependency-free hand-written JSON parser that rejects duplicate object
  member names (SPEC §3.2 rule 5). Wired into `FileStore`'s NDJSON reads and
  the `ward-verify` CLI's chain-export/anchor-file reads — the two places
  untrusted WARD bytes enter the SDK. `verifyChain` itself takes
  already-parsed objects, which cannot represent a duplicate key, so this
  rule is enforced at the parse boundary, not inside the verifier.
- `conformance/fixtures/spec-v0.2/` and `conformance/spec-v0.2-vectors.test.ts`:
  vendors the WARD spec repo's own `examples/single-chain` and
  `examples/meta-chain` fixtures verbatim (every hash, payload_hash, and
  signature is real, generated by `ward/tools/gen-examples.mjs`) and
  recomputes all of them independently, anchoring the v0.2 scheme against a
  source outside this repo.

#### Changed
- `WARD_VERSION` is now `"0.2"`. `LEGACY_WARD_VERSION` (`"0.1"`) is exported
  for callers that need to name the retired scheme explicitly.
- The verifier's INTACT result `ward_version` field now reports the **head
  entry's own declared version**, not a hardcoded constant — a chain may
  contain v0.1 entries followed by v0.2 entries if the writer upgraded
  mid-chain.
- Vendored JSON schemas (`schemas/*.json`) updated to the spec repo's current
  v0.2 versions: `chain_id` pattern rejecting `"::"`, `seq` maximum
  `9007199254740991`, the WARD meta-chain `source_id` grammar, and the two
  new BROKEN reason codes.
- Existing v0.1 fixtures (`conformance/fixtures/*.json`,
  `test/writer-verifier.test.ts`) are unchanged as data, but now exercise the
  Appendix A legacy-scheme path explicitly rather than the writer's default.

#### Previous pass: adversarial-audit hardening

Closes key-binding, anchoring, downgrade, and torn-write findings; anchors the
hash math against independently-computed vectors.

### Added
- Key binding: `deriveKeyId(publicKey)` (exported) and verifier binding of a
  tip's `key_id` to the verifying key, with `verifyChain(..., { expectedKeyId })`
  for opaque/DID key_ids. New reason code `KEY_ID_MISMATCH`.
- External anchor: `verifyChain(..., { anchor: { expectedTip, expectedHeadSeq } })`
  to defeat tail-rewrite, plus `ward-verify --anchor <tip.json>`. New reason
  code `TRUNCATED_BEHIND_ANCHOR`; anchor breaches also surface `TIP_MISMATCH`
  with `details.anchor: true`.
- Signature enforcement: `verifyChain(..., { requireSignatures: true })` and
  `ward-verify --require-signed`. New reason code `SIGNATURE_REQUIRED`; a
  signed-capable tip that arrives unsigned now emits a warning.
- External conformance vectors (`conformance/external-vectors.test.ts`):
  SPEC §4 genesis + entry hashes recomputed with `node:crypto` only and pinned
  as hex literals, breaking the SDK-generated-fixture circularity.

### Fixed
- `FileStore` recovers from a torn final line (crash mid-append) via
  `getWarnings`, instead of making the whole chain unreadable. A parse failure
  on any non-final line still throws (real corruption).

### Changed
- README documents the out-of-band anchor workflow and a full reason-code table.
- SPEC-POINTERS documents the `key_id` derivation spec gap.

## [0.1.0] 2026-07-25

Initial standalone release. WARD v0.1 chain math + verification, packaged as a
zero-dependency library.

### Added
- Crypto primitives (`sha256`, `genesisHash`, `chainHash`, `canonicalize`,
  `payloadHash`), SPEC §3.2, §4.
- Chain math writer helpers (`buildEntry`, `appendEntry`, `headOf`,
  `chainDescriptor`, `computeTip`), SPEC §4, §11.
- Verifier (`verifyChain`) returning a spec-conformant
  `ward_verification_result` with all seven reason codes, VERIFICATION.md
  §3-§5.
- Ed25519 tip signing (`generateKeypair`, `signTipHash`, `verifyTipSignature`,
  PEM helpers) via `node:crypto`, SPEC §4.5, §12.2.
- Pluggable storage: `WardStore` interface, `InMemoryStore`, and file NDJSON
  `FileStore` (both enforce gap-free seq + source uniqueness).
- `ward-verify` CLI: verify a chain export file, exit `0/1/2/3`.
- Conformance fixture corpus (valid + signed-tip + one tamper per reason code)
  and a Vitest suite validating outputs against the four spec JSON schemas.

### Not included (out of core, by design)
- CMS / X.509 tip anchoring (needs `pkijs`/`asn1js`), use `ward-service`.
- SQLite-backed store, a future optional peer; implement `WardStore` to add it.
