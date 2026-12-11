import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { entries, moduleWat } from './fixture.mjs';
import { MemoryTrap, execute } from './model.mjs';

const [cli, wabtDirectory, baseline] = process.argv.slice(2);
if (!cli || !wabtDirectory) {
  console.error('Usage: node replay.mjs /path/to/cuts /path/to/wabt/bin [/path/to/v2/cuts]');
  process.exit(2);
}

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'cuts-wasm-bulk-control-'));
console.error(`Replay files in ${scratch}`);
const wat = path.join(scratch, 'bulk-control.wat');
const wasm = path.join(scratch, 'bulk-control.wasm');
const invoke = (tool, args) => execFileSync(path.resolve(tool), args, { encoding: 'utf8' });
const wabt = (tool, ...args) => invoke(path.join(wabtDirectory, tool), args);
const client = (binary, store) => (...args) => JSON.parse(invoke(binary, [...args, '--store', path.join(scratch, store)]));
const cuts = client(cli, 'store');
const sha256 = (value) => createHash('sha256').update(value).digest('hex');

function parseListing(listing) {
  const functions = new Map();
  let current;
  for (const line of listing.split('\n')) {
    const header = line.match(/^[0-9a-f]+ func\[(\d+)\] <([^>]+)>:$/);
    if (header) {
      current = { index: +header[1], operators: [] };
      assert.ok(!functions.has(header[2]), header[2]);
      functions.set(header[2], current);
      continue;
    }
    const row = line.match(/^\s+([0-9a-f]+): ((?:[0-9a-f]{2} )+)\s*\|(.*)$/);
    if (!row) continue;
    const [, offset, encoded, instruction] = row;
    const byteOffset = parseInt(offset, 16);
    const bytes = encoded.replaceAll(' ', '');
    const text = instruction.trim();
    if (text) {
      current.operators.push({ offset: byteOffset, bytes, text });
    } else {
      // WABT prints the encoded bytes of long instructions on continuation rows.
      const previous = current.operators.at(-1);
      assert.equal(byteOffset, previous.offset + previous.bytes.length / 2);
      previous.bytes += bytes;
    }
  }
  return functions;
}

function readPages(query, artifact) {
  const lines = [];
  let cursor = 0;
  do {
    const page = query('wasm-read-decompilation', artifact.binary_id, `${artifact.index}`, artifact.artifact_id,
      '--offset', `${cursor}`, '--limit', '3');
    assert.deepEqual(page.artifact, artifact);
    assert.equal(page.offset, cursor);
    assert.equal(page.lines.length, Math.min(3, artifact.operator_count - cursor));
    lines.push(...page.lines);
    cursor += page.lines.length;
    assert.equal(page.next_offset, cursor < artifact.operator_count ? cursor : null);
  } while (cursor < artifact.operator_count);
  return lines;
}

function checkSource(binary, entry, operators, artifact, lines) {
  assert.equal(artifact.operator_count, operators.length, entry.name);
  assert.deepEqual(operators.map(({ text }) => text.split(' ', 1)[0]),
    [...entry.body.map((text) => text.split(' ', 1)[0]), 'end'], entry.name);
  for (const [index, { offset, bytes, text }] of operators.entries()) {
    const size = bytes.length / 2;
    const context = `${entry.name}:${index}`;
    const row = lines[index];
    const opaqueTable = entry.targets?.length === 513 && text.startsWith('br_table ');
    assert.equal(row.operator_index, index, context);
    assert.deepEqual(row.source, { byte_offset: offset, byte_size: size }, context);
    assert.equal(row.bytes, size <= 32 ? bytes : null, context);
    assert.equal(binary.subarray(offset, offset + size).toString('hex'), bytes, context);
    assert.equal(row.modeled, !opaqueTable, context);
    if (text.startsWith('memory.copy ')) {
      const [, destination, source] = text.split(' ');
      assert.equal(row.text,
        `memory_copy(memory[${destination}], memory[${source}], top(2), top(1), top(0)); pop_n(3);`, context);
    } else if (text.startsWith('memory.fill ')) {
      const [, memory] = text.split(' ');
      assert.equal(row.text, `memory_fill(memory[${memory}], top(2), top(1), top(0)); pop_n(3);`, context);
    } else if (text.startsWith('br_table ')) {
      const depths = text.split(' ').slice(1).map(Number);
      const defaultDepth = depths.pop();
      assert.deepEqual(depths, entry.targets, context);
      assert.equal(defaultDepth, entry.defaultDepth, context);
      if (opaqueTable) {
        assert.match(row.text, /^opaque\(BrTable/);
        assert.equal(artifact.diagnostic.byte_offset, offset, context);
      } else if (depths.length > 64) {
        assert.equal(row.text, `branch_table_depths(pop(), [${depths.join(', ')}], ${defaultDepth});`, context);
      } else {
        const labels = ['L1', 'L0', 'F'];
        assert.equal(row.text, `branch_table(pop(), [${depths.map((depth) => labels[depth]).join(', ')}], ${labels[defaultDepth]});`, context);
      }
    }
  }
}

function runtimeOutcome(instance, entry, args) {
  try {
    const value = instance.exports[entry.name](...args);
    return { values: entry.result ? [value >>> 0] : [] };
  } catch (error) {
    if (!(error instanceof WebAssembly.RuntimeError) || !/memory access out of bounds/i.test(error.message)) throw error;
    return { trap: 'memory' };
  }
}

function modelOutcome(lines, args, memories) {
  try {
    return { values: execute(lines, args, memories) };
  } catch (error) {
    if (!(error instanceof MemoryTrap)) throw error;
    return { trap: 'memory' };
  }
}

fs.writeFileSync(wat, moduleWat());
wabt('wat2wasm', '--enable-multi-memory', '--debug-names', wat, '-o', wasm);
wabt('wasm-validate', '--enable-multi-memory', wasm);
const binary = fs.readFileSync(wasm);
const listing = wabt('wasm-objdump', '-d', wasm);
fs.writeFileSync(path.join(scratch, 'disassembly.txt'), listing);
const functions = parseListing(listing);
assert.equal(functions.size, entries.length);
const snapshot = cuts('import', wasm);
assert.equal(snapshot.binary_id, sha256(binary));
assert.equal(snapshot.size, binary.length);

const artifacts = entries.map((entry) => {
  const { index } = functions.get(entry.name);
  const artifact = cuts('wasm-decompile', snapshot.binary_id, `${index}`);
  const partial = entry.targets?.length === 513;
  assert.equal(artifact.binary_id, snapshot.binary_id, entry.name);
  assert.equal(artifact.index, index, entry.name);
  assert.equal(artifact.status, partial ? 'partial' : 'complete', entry.name);
  assert.equal(artifact.function_body_validated, true, entry.name);
  assert.equal(artifact.unmodeled_operator_count, partial ? 1 : 0, entry.name);
  assert.match(artifact.artifact_id, /^[0-9a-f]{64}$/, entry.name);
  return artifact;
});

// Read all pages in new processes with the source snapshot outside store lookup.
fs.renameSync(snapshot.path, path.join(scratch, 'sidecar.wasm'));
const records = entries.map((entry, index) => {
  const artifact = artifacts[index];
  const lines = readPages(cuts, artifact);
  checkSource(binary, entry, functions.get(entry.name).operators, artifact, lines);
  return { name: entry.name, artifact, lines };
});
const encodedRecords = JSON.stringify(records);
fs.writeFileSync(path.join(scratch, 'artifacts.json'), encodedRecords);

if (baseline) {
  const previous = client(baseline, 'baseline');
  const imported = previous('import', wasm);
  const current = records.find((record) => record.name === 'branch_64');
  const artifact = previous('wasm-decompile', imported.binary_id, `${current.artifact.index}`);
  assert.deepEqual(artifact, current.artifact, '64-target artifact is stable');
  assert.deepEqual(readPages(previous, artifact), current.lines, '64-target rendering is stable');
}

const { instance } = await WebAssembly.instantiate(binary);
const runtimeMemories = ['primary', 'secondary'].map((name) => new Uint8Array(instance.exports[name].buffer));
const modelMemories = runtimeMemories.map((memory) => new Uint8Array(memory.length));
const originalMemories = runtimeMemories.map((memory, index) => Uint8Array.from({ length: memory.length },
  (_, offset) => (offset * (13 + index * 8) + 11 + index * 29) & 255));

let memoryCases = 0;
let memoryTraps = 0;
let branchCases = 0;
for (const [index, entry] of entries.entries()) {
  if (artifacts[index].status !== 'complete') continue;
  for (const args of entry.inputs) {
    const context = `${entry.name}(${args.join(', ')})`;
    if (!entry.result) {
      for (const [memoryIndex, original] of originalMemories.entries()) {
        runtimeMemories[memoryIndex].set(original);
        modelMemories[memoryIndex].set(original);
      }
    }
    const runtime = runtimeOutcome(instance, entry, args);
    assert.deepEqual(modelOutcome(records[index].lines, args, modelMemories), runtime, context);
    if (entry.result) {
      branchCases++;
    } else {
      for (const [memoryIndex, memory] of runtimeMemories.entries()) {
        assert.equal(Buffer.compare(modelMemories[memoryIndex], memory), 0, `${context} memory[${memoryIndex}]`);
        if (runtime.trap) {
          assert.equal(Buffer.compare(originalMemories[memoryIndex], memory), 0, `${context} trap effects`);
        }
      }
      if (runtime.trap) memoryTraps++;
      memoryCases++;
    }
  }
}

const report = {
  cli_sha256: sha256(fs.readFileSync(cli)),
  baseline_cli_sha256: baseline ? sha256(fs.readFileSync(baseline)) : null,
  node: process.version,
  wabt: wabt('wat2wasm', '--version').trim(),
  fixture_sha256: snapshot.binary_id,
  fixture_bytes: binary.length,
  artifact_records_sha256: sha256(encodedRecords),
  complete_functions: artifacts.filter((artifact) => artifact.status === 'complete').length,
  partial_functions: artifacts.filter((artifact) => artifact.status === 'partial').length,
  verified_source_lines: records.reduce((total, record) => total + record.lines.length, 0),
  branch_cases: branchCases,
  memory_cases: memoryCases,
  memory_traps: memoryTraps,
};
fs.writeFileSync(path.join(scratch, 'report.json'), `${JSON.stringify(report, null, 2)}\n`);
console.log(JSON.stringify({ scratch, ...report }, null, 2));
