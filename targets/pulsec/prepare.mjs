// Prepares the pulsec spike inputs from an exported pulsec tree (read as data; nothing in it is
// executed except pulsec's own scripts/native-simd-source.mjs, which writes the patched parser).
//
//   node spikes/pulsec/prepare.mjs <pulsec-export> <out-dir>
//
// Writes <out-dir>/parser.path (the patched fallback parser, as pulsec's fuzz script builds it)
// and <out-dir>/seeds/<n> (one flags byte, then a TypeScript source), like
// pulsec/scripts/fuzz-compiler-native.mjs: 0x29 for .ts sources, 0x31 for .tsx.
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [root, out] = process.argv.slice(2).map(path => resolve(path));
const scratch = join(out, 'gen');
mkdirSync(scratch, { recursive: true });
const { coldSource, simdSource } = await import(pathToFileURL(join(root, 'scripts/native-simd-source.mjs')));
const parser = simdSource(root, coldSource(root, 'native/compiler/generated/Custard.c', scratch), scratch, false);
writeFileSync(join(out, 'parser.path'), resolve(root, parser) + '\n');

const limit = 8192;
const sources = new Map(); // text -> flags byte

// Three-way fixtures: TypeScript files of multi-file cases.
const fixtures = join(root, 'test/fixtures/three-way');
for (const suite of readdirSync(fixtures, { withFileTypes: true }).filter(entry => entry.isDirectory())) {
  for (const name of readdirSync(join(fixtures, suite.name)).filter(name => name.endsWith('.json'))) {
    const fixture = JSON.parse(readFileSync(join(fixtures, suite.name, name), 'utf8'));
    for (const [file, text] of Object.entries(fixture.files ?? {})) {
      if (typeof text === 'string' && /\.(?:[cm]?tsx?)$/.test(file)) sources.set(text, /x$/.test(file) ? 0x31 : 0x29);
    }
  }
}

// Single-quoted, double-quoted and template literals of the compiler tests that look like
// TypeScript (a type annotation, a declaration keyword or an assertion).
const unescape = body => body.replace(/\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)/gs, (_, esc) => {
  if (esc[0] === 'u') return String.fromCodePoint(parseInt(esc.replace(/[u{}]/g, ''), 16));
  if (esc[0] === 'x') return String.fromCharCode(parseInt(esc.slice(1), 16));
  return { n: '\n', r: '\r', t: '\t', 0: '\0', b: '\b', f: '\f', v: '\v' }[esc] ?? esc;
});
const typescriptLike = /:\s*[A-Za-z{[(]|\binterface\b|\btype\s+\w+\s*=|\benum\b|\bnamespace\b|\bdeclare\b|\bas\s+\w|\bsatisfies\b|<\w+>/;
for (const name of readdirSync(join(root, 'test')).filter(name => /^compiler.*\.test\.mjs$/.test(name))) {
  const text = readFileSync(join(root, 'test', name), 'utf8');
  for (const [, , body] of text.matchAll(/(['"`])((?:[^\\\n]|\\.)*?)\1/g)) {
    if (body.length < 12 || body.includes('${')) continue;
    const source = unescape(body);
    if (typescriptLike.test(source) && !sources.has(source)) sources.set(source, 0x29);
  }
}

const seeds = join(out, 'seeds');
mkdirSync(seeds, { recursive: true });
let count = 0;
for (const [text, flags] of sources) {
  const bytes = Buffer.from(text);
  if (bytes.length === 0 || bytes.length > limit) continue;
  writeFileSync(join(seeds, String(count++).padStart(5, '0')), Buffer.concat([Buffer.from([flags]), bytes]));
}
console.log(JSON.stringify({ parser: resolve(root, parser), seeds: count }));
