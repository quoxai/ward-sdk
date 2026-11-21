#!/usr/bin/env node
// Copies the shared TRUST-LAYER vectors from the WARD spec repo
// (vectors/trust/) into conformance/fixtures/trust/, so the conformance test
// never reads an absolute or sibling path at test time.
//
//   node conformance/sync-trust-vectors.mjs [--ward <dir>]           # copy + write MANIFEST.json
//   node conformance/sync-trust-vectors.mjs [--ward <dir>] --check   # exit 1 if the copy differs
//
// --ward defaults to ../ward beside this repo. Only vector data is copied
// (*.json under canon/, keyset/, envelope/ and README.md); the generators in
// tools/ stay in the spec repo. MANIFEST.json records the source commit and a
// sha256 per file; test/trust-fixtures.test.ts re-hashes the copy against it
// on every test run, and --check compares the copy with the spec repo.

import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DEST = join(ROOT, 'conformance', 'fixtures', 'trust')
const args = process.argv.slice(2)
const CHECK = args.includes('--check')
const wi = args.indexOf('--ward')
const WARD = wi >= 0 ? resolve(args[wi + 1]) : resolve(ROOT, '..', 'ward')
const SRC = join(WARD, 'vectors', 'trust')

if (!existsSync(SRC)) {
  console.error(`no vectors at ${SRC} (pass --ward <ward checkout>)`)
  process.exit(2)
}

function walk(dir) {
  const out = []
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) out.push(...walk(p))
    else out.push(p)
  }
  return out
}
const wanted = (rel) => rel === 'README.md' || (/^(canon|keyset|envelope)\//.test(rel) && rel.endsWith('.json'))
const files = walk(SRC).map((p) => relative(SRC, p).split('\\').join('/')).filter(wanted)
const sha = (b) => createHash('sha256').update(b).digest('hex')

if (CHECK) {
  const manifest = JSON.parse(readFileSync(join(DEST, 'MANIFEST.json'), 'utf8'))
  let drift = 0
  const listed = new Set(Object.keys(manifest.files))
  for (const rel of files) {
    const src = readFileSync(join(SRC, rel))
    const dst = existsSync(join(DEST, rel)) ? readFileSync(join(DEST, rel)) : null
    if (!dst || !src.equals(dst)) { drift++; console.error(`DRIFT ${rel}`) }
    if (manifest.files[rel] !== sha(src)) { drift++; console.error(`MANIFEST ${rel}`) }
    listed.delete(rel)
  }
  for (const rel of listed) { drift++; console.error(`EXTRA ${rel} (not in the spec repo)`) }
  if (drift) { console.error(`check FAILED: ${drift} difference(s); run node conformance/sync-trust-vectors.mjs`); process.exit(1) }
  console.log(`check OK: ${files.length} files match ${SRC}`)
  process.exit(0)
}

let commit = null
try { commit = execFileSync('git', ['-C', WARD, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim() } catch { /* not a git checkout */ }
rmSync(DEST, { recursive: true, force: true })
const manifest = { source: 'github.com/quoxai/ward vectors/trust', commit, files: {} }
for (const rel of files) {
  const buf = readFileSync(join(SRC, rel))
  mkdirSync(dirname(join(DEST, rel)), { recursive: true })
  writeFileSync(join(DEST, rel), buf)
  manifest.files[rel] = sha(buf)
}
writeFileSync(join(DEST, 'MANIFEST.json'), JSON.stringify(manifest, null, 2) + '\n')
console.log(`synced ${files.length} files from ${SRC} @ ${commit ?? 'unknown'}`)
