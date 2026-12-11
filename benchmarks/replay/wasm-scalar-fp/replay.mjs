import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fixture, moduleWat } from './fixture.mjs';
import { Trap, checkResult, execute } from './model.mjs';

const [cli, wabtDirectory] = process.argv.slice(2);
if (!cli || !wabtDirectory) {
  console.error('Usage: node replay.mjs /path/to/cuts /path/to/wabt/bin');
  process.exit(2);
}

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'cuts-wasm-scalar-fp-'));
console.error(`Replay files in ${scratch}`);
const store = path.join(scratch, 'store');
const wat = path.join(scratch, 'scalar-fp.wat');
const wasm = path.join(scratch, 'scalar-fp.wasm');
const invoke = (file, args) => execFileSync(file, args, { encoding: 'utf8' });
const wabt = (tool, ...args) => invoke(path.resolve(wabtDirectory, tool), args);
const cuts = (...args) => JSON.parse(invoke(path.resolve(cli), [...args, '--store', store]));
const sha256 = (value) => createHash('sha256').update(value).digest('hex');

function disassemble() {
  const listing = wabt('wasm-objdump', '-d', wasm);
  fs.writeFileSync(path.join(scratch, 'disassembly.txt'), listing);
  const functions = new Map();
  let current;
  for (const line of listing.split('\n')) {
    const header = line.match(/^[0-9a-f]+ func\[(\d+)\] <([^>]+)>:$/);
    if (header) {
      const [, index, name] = header;
      assert.ok(!functions.has(name), name);
      current = { index: +index, operators: [] };
      functions.set(name, current);
      continue;
    }
    const operator = line.match(/^\s+([0-9a-f]+): ((?:[0-9a-f]{2} )+)\s*\|\s*(\S+)/);
    if (operator) {
      const [, offset, encoded, mnemonic] = operator;
      if (mnemonic.startsWith('local[')) continue;
      const bytes = encoded.replaceAll(' ', '');
      current.operators.push({ byte_offset: parseInt(offset, 16), byte_size: bytes.length / 2, bytes, mnemonic });
    }
  }
  return functions;
}

function readPages(artifacts, binary, binaryId) {
  let operatorCount = 0;
  const mnemonics = new Set();
  for (const entry of artifacts) {
    const { name, index, operators, artifact, lines } = entry;
    let cursor = 0;
    do {
      const page = cuts('wasm-read-decompilation', binaryId, `${index}`, artifact.artifact_id,
        '--offset', `${cursor}`, '--limit', '3');
      assert.deepEqual(page.artifact, artifact, name);
      assert.equal(page.offset, cursor, name);
      assert.equal(page.lines.length, Math.min(3, operators.length - cursor), name);
      for (const row of page.lines) {
        const { byte_offset, byte_size, bytes, mnemonic } = operators[cursor];
        const context = `${name}:${cursor} (${mnemonic})`;
        assert.equal(row.operator_index, cursor, context);
        assert.equal(row.modeled, true, context);
        assert.deepEqual(row.source, { byte_offset, byte_size }, context);
        assert.equal(row.bytes, bytes, context);
        assert.equal(binary.subarray(byte_offset, byte_offset + byte_size).toString('hex'), bytes, context);
        if (/^f(32|64)\.const$/.test(mnemonic)) {
          const width = Number(mnemonic.slice(1, 3));
          const immediate = Buffer.from(bytes.slice(2), 'hex');
          const bits = width === 32 ? BigInt(immediate.readUInt32LE()) : immediate.readBigUInt64LE();
          const literal = bits.toString(16).padStart(width / 4, '0');
          assert.equal(row.text, `push(f${width}_bits(0x${literal}));`, context);
        } else if (/^[fi](32|64)\./.test(mnemonic)) {
          assert.ok(row.text.includes(`${mnemonic.replace('.', '_')}(`), context);
        }
        lines.push(row);
        mnemonics.add(mnemonic);
        cursor++;
      }
      assert.equal(page.next_offset, cursor < operators.length ? cursor : null, name);
    } while (cursor < operators.length);
    operatorCount += lines.length;
  }
  return { operatorCount, mnemonics: [...mnemonics].sort() };
}

function initialMemories() {
  const primary = Buffer.alloc(65536).map((_, index) => (11 + 13 * index) & 255);
  const secondary = Buffer.alloc(65536).map((_, index) => (67 + 37 * index) & 255);
  primary.writeUInt32LE(0x80000000, 19);
  primary.writeUInt32LE(0x7f812345, 32);
  primary.writeUInt32LE(0xffc12345, primary.length - 4);
  secondary.writeBigUInt64LE(0x8000000000000000n, 257);
  secondary.writeBigUInt64LE(0x7ff0123456789abcn, 270);
  secondary.writeBigUInt64LE(0xfff8123456789abcn, secondary.length - 8);
  return [primary, secondary];
}

function runtimeOutcome(instance, name, params, result, args) {
  const inputs = args.map((bits, index) => params[index] === 'i32' ? Number(bits) | 0 : BigInt.asIntN(64, bits));
  try {
    const returned = instance.exports[name](...inputs);
    return { values: result ? [BigInt.asUintN(Number(result.slice(1)), BigInt(returned))] : [] };
  } catch (error) {
    if (!(error instanceof WebAssembly.RuntimeError)) throw error;
    if (/memory access out of bounds/i.test(error.message)) return { trap: 'memory' };
    if (/float unrepresentable in integer range/i.test(error.message)) return { trap: 'conversion' };
    throw error;
  }
}

function modelOutcome(lines, args, memories) {
  try {
    return { values: execute(lines, args, memories) };
  } catch (error) {
    if (error instanceof Trap) return { trap: error.message };
    throw error;
  }
}

fs.writeFileSync(wat, moduleWat());
wabt('wat2wasm', '--enable-multi-memory', '--debug-names', wat, '-o', wasm);
wabt('wasm-validate', '--enable-multi-memory', wasm);
const binary = fs.readFileSync(wasm);
const functions = disassemble();
assert.equal(functions.size, fixture.length);
const snapshot = cuts('import', wasm);
assert.equal(snapshot.binary_id, sha256(binary));
assert.equal(snapshot.size, binary.length);

const artifacts = fixture.map(({ name, body }) => {
  const { index, operators } = functions.get(name);
  assert.deepEqual(operators.map(({ mnemonic }) => mnemonic), [...body.map((line) => line.split(' ', 1)[0]), 'end'], name);
  const artifact = cuts('wasm-decompile', snapshot.binary_id, `${index}`);
  assert.equal(artifact.binary_id, snapshot.binary_id, name);
  assert.equal(artifact.index, index, name);
  assert.equal(artifact.semantic_format, 'wasm_pseudocode', name);
  assert.equal(artifact.status, 'complete', name);
  assert.equal(artifact.function_body_validated, true, name);
  assert.equal(artifact.unmodeled_operator_count, 0, name);
  assert.equal(artifact.operator_count, operators.length, name);
  assert.match(artifact.artifact_id, /^[0-9a-f]{64}$/, name);
  return { name, index, operators, artifact, lines: [] };
});

// Every read starts a new process and must work while the imported bytes are outside store lookup.
fs.renameSync(snapshot.path, path.join(scratch, 'sidecar.wasm'));
const evidence = readPages(artifacts, binary, snapshot.binary_id);
const records = artifacts.map(({ name, artifact, lines }) => ({ name, artifact, lines }));
const encodedRecords = JSON.stringify(records);
fs.writeFileSync(path.join(scratch, 'artifacts.json'), encodedRecords);

const { instance } = await WebAssembly.instantiate(binary);
const originalMemories = initialMemories();
const runtimeMemories = ['primary', 'secondary'].map((name) => Buffer.from(instance.exports[name].buffer));
const modelMemories = originalMemories.map((memory) => new DataView(new ArrayBuffer(memory.length)));
const modelBytes = modelMemories.map((memory) => Buffer.from(memory.buffer));
let cases = 0;
let deterministicResults = 0;
let canonicalNanResults = 0;
let arithmeticNanResults = 0;
let voidResults = 0;
let memoryChecks = 0;
const trapCounts = { conversion: 0, memory: 0 };
for (const [index, entry] of fixture.entries()) {
  const { name, params, result, inputs } = entry;
  const touchesMemory = entry.body.some((line) => /^f(?:32|64)\.(?:load|store)\b/.test(line));
  for (const args of inputs) {
    const context = `${name}(${args.map((bits) => `0x${bits.toString(16)}`).join(', ')})`;
    if (touchesMemory) {
      for (const [index, memory] of originalMemories.entries()) {
        memory.copy(runtimeMemories[index]);
        memory.copy(modelBytes[index]);
      }
    }
    const runtime = runtimeOutcome(instance, name, params, result, args);
    const model = modelOutcome(artifacts[index].lines, args, modelMemories);
    assert.equal(runtime.trap, model.trap, context);
    if (runtime.trap) {
      trapCounts[runtime.trap]++;
    } else {
      assert.equal(runtime.values.length, model.values.length, context);
      if (!model.values.length) voidResults++;
      for (const [index, expected] of model.values.entries()) {
        checkResult(runtime.values[index], expected, context);
        if (expected.nan === 'canonical') canonicalNanResults++;
        else if (expected.nan === 'arithmetic') arithmeticNanResults++;
        else deterministicResults++;
      }
    }
    if (touchesMemory) {
      for (const [index, runtime] of runtimeMemories.entries()) {
        assert.equal(Buffer.compare(runtime, modelBytes[index]), 0, `${context} memory[${index}]`);
      }
      memoryChecks++;
    }
    cases++;
  }
}

const report = {
  cuts_sha256: sha256(fs.readFileSync(cli)),
  node: process.version,
  wabt: wabt('wat2wasm', '--version').trim(),
  fixture_sha256: snapshot.binary_id,
  module_bytes: binary.length,
  complete_functions: artifacts.length,
  modeled_lines_checked: evidence.operatorCount,
  scalar_float_mnemonics: evidence.mnemonics.filter((name) => /^[fi](32|64)\./.test(name)),
  artifact_records_sha256: sha256(encodedRecords),
  runtime_cases: cases,
  deterministic_results: deterministicResults,
  void_results: voidResults,
  canonical_nan_results: canonicalNanResults,
  arithmetic_nan_results: arithmeticNanResults,
  memory_checks: memoryChecks,
  traps: trapCounts,
};
const reportText = `${JSON.stringify(report, null, 2)}\n`;
fs.writeFileSync(path.join(scratch, 'report.json'), reportText);
console.log(JSON.stringify({ scratch, ...report }, null, 2));
