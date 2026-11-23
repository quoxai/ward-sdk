/**
 * Canonical profile `jcs-rfc8785` (TRUST-LAYER P1 draft section 1): RFC 8785
 * JSON Canonicalization Scheme, plus the P1 producer rules.
 *
 * - Plain RFC 8785 (`producerRules: false`) is what a verifier computes and
 *   what any third-party JCS implementation produces: ES Number::toString
 *   number form, object members sorted by UTF-16 code unit, lone surrogates
 *   and non-finite numbers refused.
 * - Producer rules (`producerRules: true`, the default) additionally refuse
 *   strings and member names that are not NFC (decided by src/nfc.ts: fully
 *   on a tested Unicode version, else NFC_UNVERIFIABLE outside Latin-1). The
 *   bytes of anything accepted are unchanged, so third-party JCS verifiers still interoperate.
 *
 * Duplicate member names (I-JSON, RFC 7493 2.3) cannot exist in a parsed JS
 * object, so they are refused at the parse boundary by `parseJcsJson`.
 *
 * Zero runtime dependencies.
 */

import { NFC_TESTED_UNICODE, checkNfc, unicodeVersion } from './nfc.js';

export type JcsErrorCode =
  | 'DUPLICATE_KEY'
  | 'NON_FINITE'
  | 'LONE_SURROGATE'
  | 'NON_NFC'
  | 'NFC_UNVERIFIABLE'
  | 'UNSUPPORTED_VALUE'
  | 'PARSE_ERROR'
  | 'DEPTH_EXCEEDED';

/** Thrown for any input the profile refuses; `code` is the shared vector code. */
export class JcsError extends Error {
  readonly code: JcsErrorCode;
  constructor(code: JcsErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'JcsError';
    this.code = code;
  }
}

/**
 * Maximum JSON nesting depth for parse and canonicalise (draft Addendum 2
 * rule 3). Depth counts enclosing arrays and objects, the container itself
 * included: a scalar is 0, `[]` is 1, `[[]]` is 2. Deeper is DEPTH_EXCEEDED.
 */
export const JCS_MAX_DEPTH = 128;

const tooDeep = (): never => {
  throw new JcsError('DEPTH_EXCEEDED', `nesting deeper than ${JCS_MAX_DEPTH}`);
};

export interface JcsOptions {
  /** Apply the P1 producer rules (refuse non-NFC). Default true. Verifiers pass false. */
  producerRules?: boolean;
}

function isWellFormedUtf16(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function serializeString(s: string, producer: boolean): string {
  if (!isWellFormedUtf16(s)) throw new JcsError('LONE_SURROGATE', 'string contains an unpaired surrogate');
  if (producer) {
    const d = checkNfc(s);
    if (d === 'NOT_NFC') {
      throw new JcsError('NON_NFC', `string is not NFC (refused, never repaired): ${JSON.stringify(s)}`);
    }
    if (d === 'UNKNOWN') {
      throw new JcsError(
        'NFC_UNVERIFIABLE',
        `NFC is decided only on Unicode ${NFC_TESTED_UNICODE.join(', ')} (running ${String(unicodeVersion())}); a string outside U+0000..U+00FF is refused: ${JSON.stringify(s)}`,
      );
    }
  }
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += '\\\\';
    else if (c === 0x08) out += '\\b';
    else if (c === 0x09) out += '\\t';
    else if (c === 0x0a) out += '\\n';
    else if (c === 0x0c) out += '\\f';
    else if (c === 0x0d) out += '\\r';
    else if (c < 0x20) out += '\\u' + c.toString(16).padStart(4, '0');
    else out += s[i];
  }
  return out + '"';
}

/** RFC 8785 3.2.3: compare member names as arrays of UTF-16 code units. */
function compareUtf16(a: string, b: string): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const d = a.charCodeAt(i) - b.charCodeAt(i);
    if (d !== 0) return d;
  }
  return a.length - b.length;
}

function serialize(v: unknown, producer: boolean, depth: number): string {
  if (v !== null && typeof v === 'object' && depth + 1 > JCS_MAX_DEPTH) tooDeep();
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new JcsError('NON_FINITE', `number ${v} is not permitted`);
    if (Object.is(v, -0)) return '0';
    return String(v); // ECMA-262 Number::toString, adopted by RFC 8785 3.2.2.3
  }
  if (typeof v === 'string') return serializeString(v, producer);
  if (Array.isArray(v)) return '[' + v.map((e) => serialize(e, producer, depth + 1)).join(',') + ']';
  if (typeof v === 'object') {
    const rec = v as Record<string, unknown>;
    const keys = Object.keys(rec);
    for (const k of keys) {
      if (rec[k] === undefined) throw new JcsError('UNSUPPORTED_VALUE', `member ${JSON.stringify(k)} is undefined; omit it`);
    }
    const parts = keys.map((k) => [k, serializeString(k, producer)] as const);
    parts.sort((a, b) => compareUtf16(a[0], b[0]));
    return '{' + parts.map(([k, ks]) => ks + ':' + serialize(rec[k], producer, depth + 1)).join(',') + '}';
  }
  throw new JcsError('UNSUPPORTED_VALUE', `type ${typeof v} is not JSON`);
}

/** Canonical JSON text under `jcs-rfc8785`. Throws `JcsError`. */
export function jcsCanonicalize(value: unknown, options: JcsOptions = {}): string {
  return serialize(value, options.producerRules ?? true, 0);
}

/** UTF-8 bytes of `jcsCanonicalize(value, options)`. */
export function jcsBytes(value: unknown, options: JcsOptions = {}): Buffer {
  return Buffer.from(jcsCanonicalize(value, options), 'utf8');
}

/**
 * Strict JSON text parser for JCS inputs: RFC 8259 grammar, duplicate member
 * names refused (`DUPLICATE_KEY`) at every level after unescaping, escaped
 * lone surrogates preserved (so the serialiser can refuse them), objects
 * created without a prototype so `"__proto__"` is ordinary data, nesting
 * deeper than JCS_MAX_DEPTH refused (`DEPTH_EXCEEDED`).
 */
export function parseJcsJson(text: string): unknown {
  let i = 0;
  const n = text.length;
  const fail = (m: string): never => {
    throw new JcsError('PARSE_ERROR', `${m} at offset ${i}`);
  };
  const ws = (): void => {
    while (i < n && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')) i++;
  };
  const str = (): string => {
    i++;
    let out = '';
    for (;;) {
      if (i >= n) fail('unterminated string');
      const c = text[i++]!;
      if (c === '"') return out;
      if (c === '\\') {
        const e = text[i++];
        if (e === '"' || e === '\\' || e === '/') out += e;
        else if (e === 'b') out += '\b';
        else if (e === 'f') out += '\f';
        else if (e === 'n') out += '\n';
        else if (e === 'r') out += '\r';
        else if (e === 't') out += '\t';
        else if (e === 'u') {
          const h = text.slice(i, i + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(h)) fail('invalid \\u escape');
          out += String.fromCharCode(parseInt(h, 16));
          i += 4;
        } else fail('invalid escape');
      } else if (c.charCodeAt(0) < 0x20) fail('unescaped control character');
      else out += c;
    }
  };
  const value = (depth: number): unknown => {
    ws();
    const c = text[i];
    if ((c === '{' || c === '[') && depth + 1 > JCS_MAX_DEPTH) tooDeep();
    if (c === '{') {
      i++;
      const o: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
      const seen = new Set<string>();
      ws();
      if (text[i] === '}') {
        i++;
        return o;
      }
      for (;;) {
        ws();
        if (text[i] !== '"') fail('expected member name');
        const k = str();
        if (seen.has(k)) throw new JcsError('DUPLICATE_KEY', `duplicate member name ${JSON.stringify(k)}`);
        seen.add(k);
        ws();
        if (text[i++] !== ':') fail('expected ":"');
        o[k] = value(depth + 1);
        ws();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === '}') {
          i++;
          return o;
        }
        fail('expected "," or "}"');
      }
    }
    if (c === '[') {
      i++;
      const a: unknown[] = [];
      ws();
      if (text[i] === ']') {
        i++;
        return a;
      }
      for (;;) {
        a.push(value(depth + 1));
        ws();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === ']') {
          i++;
          return a;
        }
        fail('expected "," or "]"');
      }
    }
    if (c === '"') return str();
    if (text.startsWith('true', i)) {
      i += 4;
      return true;
    }
    if (text.startsWith('false', i)) {
      i += 5;
      return false;
    }
    if (text.startsWith('null', i)) {
      i += 4;
      return null;
    }
    const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(i));
    if (!m) return fail('unexpected token');
    i += m[0].length;
    return Number(m[0]);
  };
  const v = value(0);
  ws();
  if (i !== n) fail('trailing data');
  return v;
}
