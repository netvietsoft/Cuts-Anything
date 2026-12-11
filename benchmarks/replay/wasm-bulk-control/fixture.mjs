const memoryBytes = 65536;

const sharedCopy = [
  [13, 29, 211], [29, 13, 211], [13, 13, 211], [13, 224, 211], [224, 13, 211],
  [memoryBytes - 13, 31, 13], [31, memoryBytes - 13, 13],
  [memoryBytes, memoryBytes, 0], [memoryBytes, 1, 0], [1, memoryBytes, 0],
  [memoryBytes + 1, 0, 0], [0, memoryBytes + 1, 0],
  [memoryBytes - 3, 0, 4], [0, memoryBytes - 3, 4],
  [0xffffffff, 0, 1], [0, 0xffffffff, 1], [0, 0, 0xffffffff],
];

const crossCopy = [
  [13, 29, 211], [29, 13, 211], [13, 13, 211], [memoryBytes - 13, 31, 13],
  [31, memoryBytes - 13, 13], [memoryBytes, memoryBytes, 0],
  [memoryBytes + 1, 0, 0], [0, memoryBytes + 1, 0],
  [memoryBytes - 3, 0, 4], [0, memoryBytes - 3, 4],
  [0, 0, 0xffffffff],
];

const fill = [
  [13, 0x1234, 211], [29, 0xffffffff, 211], [13, 0, 211], [memoryBytes - 13, 0x3456, 13],
  [memoryBytes, 0x1234, 0], [memoryBytes + 1, 0x1234, 0],
  [memoryBytes - 3, 0x1234, 4], [0xffffffff, 0x1234, 1], [0, 0x1234, 0xffffffff],
];

const memories = ['(memory $primary (export "primary") 1)', '(memory $secondary (export "secondary") 1)'];

export const entries = [
  ['copy_primary', 'memory.copy $primary $primary', sharedCopy],
  ['copy_secondary', 'memory.copy $secondary $secondary', sharedCopy],
  ['copy_primary_to_secondary', 'memory.copy $secondary $primary', crossCopy],
  ['copy_secondary_to_primary', 'memory.copy $primary $secondary', crossCopy],
  ['fill_primary', 'memory.fill $primary', fill],
  ['fill_secondary', 'memory.fill $secondary', fill],
].map(([name, operation, inputs]) => ({ name, params: 3, result: false,
  body: ['local.get 0', 'local.get 1', 'local.get 2', operation], inputs }));

for (const count of [64, 65, 512, 513]) {
  const name = `branch_${count}`;
  const targets = Array.from({ length: count }, (_, selector) => (selector * 17 + (selector >>> 2)) % 3);
  // End with each depth in a different position in the largest supported table.
  targets.splice(count - 3, 3, 2, 1, 0);
  const defaultDepth = count === 65 ? 1 : 2;
  const inputs = [...Array.from({ length: count }, (_, selector) => [selector]),
    [count], [count + 1], [0x7fffffff], [0xffffffff]];
  entries.push({ name, params: 1, result: true, targets, defaultDepth, inputs,
    body: ['block (result i32)', 'block (result i32)', 'i32.const 33', 'local.get 0',
      `br_table ${[...targets, defaultDepth].join(' ')}`, 'end', 'i32.const 1', 'i32.add',
      'end', 'i32.const 2', 'i32.add'] });
}

export function moduleWat() {
  const functions = entries.map(({ name, params, result, body }) => {
    const signature = `(param${' i32'.repeat(params)})${result ? ' (result i32)' : ''}`;
    return `  (func $${name} (export "${name}") ${signature}\n    ${body.join('\n    ')}\n  )`;
  });
  return `(module\n${memories.map((line) => `  ${line}`).join('\n')}\n${functions.join('\n')}\n)\n`;
}
