import assert from 'node:assert/strict';

export class MemoryTrap extends Error {}

function checkRange(memory, start, count) {
  assert.ok(memory instanceof Uint8Array);
  // The sum of two unsigned i32 values is represented exactly by Number.
  if (start + count > memory.byteLength) throw new MemoryTrap();
}

export function execute(lines, args, memories) {
  const stack = [];
  const frames = [];
  const matchingEnd = new Map();
  const openings = [];

  for (const [index, { text }] of lines.entries()) {
    if (text.startsWith('block ')) openings.push(index);
    if (text === '}') {
      assert.ok(openings.length);
      matchingEnd.set(openings.pop(), index);
    }
  }
  assert.equal(openings.length, 0);

  function take(count) {
    assert.ok(stack.length >= count, 'operand stack underflow');
    return stack.splice(stack.length - count, count);
  }

  function exitFrame(frame) {
    const results = take(frame.results);
    assert.ok(stack.length >= frame.height);
    stack.length = frame.height;
    stack.push(...results);
  }

  for (let pc = 0; pc < lines.length; pc++) {
    const { text } = lines[pc];
    const block = text.match(/^block (L\d+)\(0, (\d+)\) \{$/);
    const local = text.match(/^push\(local\[(\d+)\]\);$/);
    const literal = text.match(/^push\(u32\((0x[0-9a-f]{8})\)\);$/);
    const branch = text.match(/^branch_table(_depths)?\(pop\(\), \[([^\]]+)\], (\w+)\);$/);
    const copy = text.match(/^memory_copy\(memory\[(\d+)\], memory\[(\d+)\], top\(2\), top\(1\), top\(0\)\); pop_n\(3\);$/);
    const fill = text.match(/^memory_fill\(memory\[(\d+)\], top\(2\), top\(1\), top\(0\)\); pop_n\(3\);$/);
    const returned = text.match(/^return_values\((\d+)\);$/);

    if (block) {
      frames.push({ label: block[1], results: +block[2], height: stack.length, end: matchingEnd.get(pc) });
    } else if (text === '}') {
      const frame = frames.pop();
      assert.equal(frame.end, pc);
      exitFrame(frame);
    } else if (local) {
      assert.ok(+local[1] < args.length);
      stack.push(args[+local[1]] >>> 0);
    } else if (literal) {
      stack.push(Number(literal[1]));
    } else if (text === 'replace(2, i32_add(top(1), top(0)));') {
      const [left, right] = take(2);
      stack.push((left + right) >>> 0);
    } else if (branch) {
      const [, numeric, targets, defaultTarget] = branch;
      const [selector] = take(1);
      const target = targets.split(', ')[selector] ?? defaultTarget;
      let depth = frames.length;
      if (numeric) depth = Number(target);
      else if (target !== 'F') {
        const frameIndex = frames.findLastIndex((frame) => frame.label === target);
        assert.ok(frameIndex >= 0, target);
        depth = frames.length - 1 - frameIndex;
      }
      assert.ok(Number.isInteger(depth) && depth >= 0 && depth <= frames.length);
      if (depth === frames.length) return take(1);
      const frameIndex = frames.length - depth - 1;
      const frame = frames[frameIndex];
      exitFrame(frame);
      frames.length = frameIndex;
      pc = frame.end;
    } else if (copy) {
      const [destination, source] = copy.slice(1).map((index) => memories[+index]);
      const [destinationAddress, sourceAddress, count] = take(3);
      checkRange(destination, destinationAddress, count);
      checkRange(source, sourceAddress, count);
      // Capture the source bytes first so overlapping ranges work in either direction.
      destination.set(source.slice(sourceAddress, sourceAddress + count), destinationAddress);
    } else if (fill) {
      const memory = memories[+fill[1]];
      const [address, byte, count] = take(3);
      checkRange(memory, address, count);
      memory.fill(byte & 255, address, address + count);
    } else if (returned) {
      assert.equal(frames.length, 0);
      assert.equal(stack.length, +returned[1]);
      return take(+returned[1]);
    } else {
      assert.fail(`unsupported fixture pseudocode ${text}`);
    }
  }
  assert.fail('function ended without a modeled return');
}
