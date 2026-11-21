/**
 * Canonical profile dispatch (TRUST-LAYER P1 draft section 1). Every signed or
 * hashed artifact names the profile it was produced under; verifiers dispatch
 * on that name and never guess.
 *
 * - `jcs-rfc8785`: RFC 8785 (src/jcs.ts), current for new signed messages.
 * - `ward-canon-1`: the existing WARD v0.2 hash-body canonicaliser (crypto.ts).
 * - `ward-pipe-v0.1`: the frozen v0.1 pipe chain hash; it is a chain-hash
 *   preimage, not a JSON canonicaliser, so it is reached via `legacyChainHash`.
 * - `quox-sortkeys-v1`: frozen VOLT/report canonicaliser. STUB: not yet
 *   implemented in this SDK; dispatch refuses with ProfileNotImplementedError.
 */

import { canonicalize, chainHash, type ChainHashInput } from './crypto.js';
import { jcsCanonicalize, type JcsOptions } from './jcs.js';

export const CANON_PROFILES = ['ward-pipe-v0.1', 'ward-canon-1', 'quox-sortkeys-v1', 'jcs-rfc8785'] as const;
export type CanonProfileId = (typeof CANON_PROFILES)[number];

export function isCanonProfileId(s: unknown): s is CanonProfileId {
  return typeof s === 'string' && (CANON_PROFILES as readonly string[]).includes(s);
}

export class ProfileNotImplementedError extends Error {
  readonly profile: string;
  constructor(profile: string, message: string) {
    super(message);
    this.name = 'ProfileNotImplementedError';
    this.profile = profile;
  }
}

/** Canonical JSON text of `value` under a named profile. */
export function canonicalizeForProfile(profile: CanonProfileId, value: unknown, options?: JcsOptions): string {
  switch (profile) {
    case 'jcs-rfc8785':
      return jcsCanonicalize(value, options);
    case 'ward-canon-1':
      return canonicalize(value);
    case 'quox-sortkeys-v1':
      throw new ProfileNotImplementedError(
        profile,
        'quox-sortkeys-v1 is frozen verify-only and not yet implemented in @quox/ward (vectors: canon/legacy/quox-sortkeys-v1.json)',
      );
    case 'ward-pipe-v0.1':
      throw new ProfileNotImplementedError(profile, 'ward-pipe-v0.1 is a chain-hash preimage, not a JSON canonicaliser; use legacyChainHash');
    default:
      throw new ProfileNotImplementedError(String(profile), `unknown canon profile ${JSON.stringify(profile)}`);
  }
}

/** Chain hash under a legacy chain profile (only `ward-pipe-v0.1` exists). */
export function legacyChainHash(profile: 'ward-pipe-v0.1', input: ChainHashInput): string {
  if (profile !== 'ward-pipe-v0.1') throw new ProfileNotImplementedError(profile, `unknown chain profile ${profile}`);
  return chainHash(input);
}
