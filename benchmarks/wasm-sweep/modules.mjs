// Emit small core modules directly, then evaluate only the generated valid
// functions with the local V8 runtime. No packages or input modules needed.
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';

const out = process.argv[2];
mkdirSync(out);
const u = n => n < 128 ? [n] : [128 | (n & 127), ...u(n >>> 7)];
const span = bytes => [...u(bytes.length), ...bytes];
const string = s => span(Buffer.from(s, 'utf8'));
const vector = items => [...u(items.length), ...items.flat()];
const section = (tag, items) => [tag, ...span(vector(items))];
const core = [0, 97, 115, 109, 1, 0, 0, 0];
const types = section(1, [[0x60, 1, 0x7f, 1, 0x7f]]);
const imports = section(2, [[...string('env'), ...string('adjust'), 0, 0]]);
const adjust = x => x ^ 0x15a27c18;
const inputs = [0, 1, -1, 0x7fffffff, -0x80000000,
  ...Array.from({ length: 64 }, (_, n) => Math.imul(n + 1, 0x9e3779b1))];

function fixture(count, broken = false) {
  const exports = Array.from({ length: count }, (_, i) => [...string('f' + i), 0, ...u(i + 1)]);
  // Export aliases extend beyond the last page of the function table.
  if (count > 1) {
    for (let i = 0; i < 41; ++i) exports.push([...string('alias' + i), 0, ...u(1 + i % count)]);
  }
  const ops = Array.from({ length: count }, (_, i) => {
    if (broken && i === 1) return [[0x6a], [11]]; // missing both operands
    const rows = [[0x20, 0], [0x41, i % 60], [0x6a], [0x10, 0]];
    if (!i) {
      for (let n = 0; n < 48; ++n) rows.push([0x41, n], [0x73]);
    }
    return [...rows, [11]];
  });
  const bytes = [...core, ...types, ...imports, ...section(3, ops.map(() => [0])),
    ...section(7, exports), ...section(10, ops.map(rows => span([0, ...rows.flat()])))];
  return { bytes, ops };
}

const samples = {
  'Empty': {bytes: core, ops: []},
  'Imports': {bytes: [...core, ...types, ...imports], ops: []},
  'Module': fixture(130),
  'Broken': fixture(3, true),
  'Component': {bytes: [0,97,115,109,13,0,1,0], ops: []},
};
const report = {node:process.version, v8:process.versions.v8, inputs, cases:{}};
for (const [name, {bytes,ops}] of Object.entries(samples)) {
  const buffer = Buffer.from(bytes);
  const path = join(out, name + '.wasm');
  writeFileSync(path, buffer, {flag:'wx'});
  const validCore = WebAssembly.validate(buffer);
  assert.equal(validCore, name !== 'Broken' && name !== 'Component');
  const results = [];
  if (validCore) {
    const module = new WebAssembly.Module(buffer);
    const instance = new WebAssembly.Instance(module, {env:{adjust}});
    for (let i = 0; i < ops.length; ++i) {
      results.push(inputs.map(x => instance.exports['f'+i](x)));
    }
    if (name === 'Module') {
      for (let i = 0; i < 41; ++i) assert.equal(instance.exports['alias'+i], instance.exports['f'+i]);
    }
  }
  report.cases[name] = {binary_id:createHash('sha256').update(buffer).digest('hex'),
    validCore, results, ops:ops.map(rows => rows.map(r => Buffer.from(r).toString('hex')))};
  console.log(name, validCore, ops.length, results.length * inputs.length);
}
writeFileSync(join(out,'oracle.json'), JSON.stringify(report) + '\n',{flag:'wx'});
