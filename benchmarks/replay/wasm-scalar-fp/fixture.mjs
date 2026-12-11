const buffer = new DataView(new ArrayBuffer(8));

export function floatBits(width, number) {
  if (width === 32) {
    buffer.setFloat32(0, number, true);
    return BigInt(buffer.getUint32(0, true));
  }
  buffer.setFloat64(0, number, true);
  return buffer.getBigUint64(0, true);
}

export const fixture = [];

const add = (name, params, result, body, inputs) => {
  fixture.push({ name, params, result, body, inputs });
};

const int = (width) => `i${width}`;
const flt = (width) => `f${width}`;
const fromBits = (width, local) => [`local.get ${local}`, `f${width}.reinterpret_i${width}`];
const toBits = (width) => `i${width}.reinterpret_f${width}`;

const numbers = [0, -0, -0.1, 0.1, -0.5, 0.5, -1.5, 1.5, -2.5, 2.5, -3.5, 3.5,
  -9.75, 7.125, -Infinity, Infinity];
const numericPairs = [[0, -0], [-0, 0], [-0, -0], [0, 0], [7.125, -9.75], [-9.75, 7.125],
  [7.125, 7.125], [-2.5, -0], [7.125, 0], [-9.75, 0], [Infinity, -Infinity],
  [Infinity, Infinity], [-Infinity, 0], [0, Infinity], [Infinity, 2], [1, 3]];
const bitCases = {
  32: { quiet: 0x7fc00000n, quietPayload: 0xffc12345n, signaling: 0x7f812345n,
    negativeSignaling: 0xff800001n, smallest: 1n, maxSubnormal: 0x007fffffn,
    minNormal: 0x00800000n, largest: 0x7f7fffffn, nearOne: 0x3f800001n },
  64: { quiet: 0x7ff8000000000000n, quietPayload: 0xfff8123456789abcn,
    signaling: 0x7ff0123456789abcn, negativeSignaling: 0xfff0000000000001n,
    smallest: 1n, maxSubnormal: 0x000fffffffffffffn, minNormal: 0x0010000000000000n,
    largest: 0x7fefffffffffffffn, nearOne: 0x3ff0000000000001n },
};

const unary = (width) => [...numbers.map((x) => floatBits(width, x)), ...Object.values(bitCases[width])];

for (const width of [32, 64]) {
  const f = flt(width);
  const i = int(width);
  const values = unary(width).map((x) => [x]);
  const { quiet, quietPayload, signaling, negativeSignaling, smallest, maxSubnormal, minNormal,
    largest, nearOne } = bitCases[width];
  const bits = (x) => floatBits(width, x);
  const halfUlpAtOne = bits(2 ** (width === 32 ? -24 : -53));
  const sign = 1n << BigInt(width - 1);
  const pairs = [...numericPairs.map(([x, y]) => [bits(x), bits(y)]),
    [quiet, bits(1)], [bits(1), quiet], [quiet, signaling], [quietPayload, negativeSignaling],
    [negativeSignaling, quietPayload], [signaling, bits(-1)], [bits(-1), negativeSignaling],
    [smallest, smallest], [smallest | sign, bits(2)], [minNormal, maxSubnormal],
    [largest, largest], [largest, bits(2)], [bits(1), halfUlpAtOne], [nearOne, halfUlpAtOne]];

  for (const operation of ['abs', 'neg', 'ceil', 'floor', 'trunc', 'nearest', 'sqrt']) {
    add(`${f}_${operation}`, [i], i, [...fromBits(width, 0), `${f}.${operation}`, toBits(width)], values);
  }
  for (const operation of ['add', 'sub', 'mul', 'div', 'min', 'max', 'copysign',
    'eq', 'ne', 'lt', 'le', 'gt', 'ge']) {
    const compare = ['eq', 'ne', 'lt', 'le', 'gt', 'ge'].includes(operation);
    const body = [...fromBits(width, 0), ...fromBits(width, 1), `${f}.${operation}`];
    if (!compare) body.push(toBits(width));
    add(`${f}_${operation}`, [i, i], compare ? 'i32' : i, body, pairs);
  }

  for (const [tag, literal] of [
    ['negative_zero', '-0'], ['positive_zero', '0'], ['exact', '-0x1.8p+2'],
    ['infinity', 'inf'], ['smallest_subnormal', width === 32 ? '0x1p-149' : '0x1p-1074'],
    ['negative_signaling_nan', '-nan:0x1234'], ['canonical_nan', 'nan'],
  ]) {
    add(`${f}_const_${tag}`, [], i, [`${f}.const ${literal}`, toBits(width)], [[]]);
  }

  add(`${f}_reinterpret_roundtrip`, [i], i, [...fromBits(width, 0), toBits(width)], values);

  for (const integerWidth of [32, 64]) {
    const integer = int(integerWidth);
    const signedLimit = 1n << BigInt(integerWidth - 1);
    const unsignedLimit = 2n * signedLimit;
    const integerInputs = [0n, 1n, -1n, signedLimit - 1n, signedLimit, signedLimit + 1n,
      unsignedLimit - 2n, unsignedLimit - 1n, (1n << 24n) + 1n, (1n << 24n) + 3n];
    if (integerWidth === 64) {
      integerInputs.push((1n << 53n) + 1n, (1n << 53n) + 3n,
        (1n << 62n) + (1n << 38n), (1n << 62n) + (1n << 38n) + 1n,
        -((1n << 62n) + (1n << 38n) + 1n));
    }
    const bounds = [bits(Number(signedLimit)), bits(Number(unsignedLimit))];
    const rangeInputs = [...unary(width), bits(-0.9999999), bits(-1), bits(-2147483648.75)];
    for (const bound of bounds) {
      rangeInputs.push(bound - 1n, bound, bound + 1n,
        (bound - 1n) | sign, bound | sign, (bound + 1n) | sign);
    }
    for (const signedness of ['s', 'u']) {
      add(`${f}_convert_${integer}_${signedness}`, [integer], i,
        ['local.get 0', `${f}.convert_${integer}_${signedness}`, toBits(width)],
        integerInputs.map((x) => [BigInt.asUintN(integerWidth, x)]));
      for (const operation of ['trunc', 'trunc_sat']) {
        add(`${integer}_${operation}_${f}_${signedness}`, [i], integer,
          [...fromBits(width, 0), `${integer}.${operation}_${f}_${signedness}`],
          rangeInputs.map((x) => [x]));
      }
    }
  }

  const offset = width === 32 ? 19 : 257;
  const memory = width === 32 ? '$primary' : '$secondary';
  const lastAddress = 65536 - width / 8 - offset;
  const access = `${memory} offset=${offset} align=1`;
  const memoryValues = [bits(-0), bits(12.625), quietPayload, signaling, smallest];
  const addresses = [0n, 13n, BigInt(lastAddress), BigInt(lastAddress + 1), 0xffffffffn];
  add(`${f}_load`, ['i32'], i, ['local.get 0', `${f}.load ${access}`, toBits(width)],
    addresses.map((x) => [x]));
  add(`${f}_store`, ['i32', i], null, ['local.get 0', ...fromBits(width, 1), `${f}.store ${access}`],
    addresses.flatMap((address) => memoryValues.map((value) => [address, value])));
  add(`${f}_load_large_offset`, ['i32'], i,
    ['local.get 0', `${f}.load ${memory} offset=4294967295 align=1`, toBits(width)],
    [[0n], [1n], [2n], [0xffffffffn]]);
}

add('f64_promote_f32', ['i32'], 'i64', [...fromBits(32, 0), 'f64.promote_f32', toBits(64)],
  unary(32).map((x) => [x]));

const demotionBoundaries = [1 + 2 ** -24, 1 + 3 * 2 ** -24, 2 ** -150, -(2 ** -150),
  3 * 2 ** -150, 2 ** 128 - 2 ** 103];
const demotionInputs = [...unary(64), ...demotionBoundaries.flatMap((x) => {
  const midpoint = floatBits(64, x);
  return [midpoint - 1n, midpoint, midpoint + 1n];
})];
add('f32_demote_f64', ['i64'], 'i32', [...fromBits(64, 0), 'f32.demote_f64', toBits(32)],
  demotionInputs.map((x) => [x]));

export function moduleWat() {
  const memories = ['(memory $primary (export "primary") 1)',
    '(memory $secondary (export "secondary") 1)'];
  const functions = fixture.map(({ name, params, result, body }) => {
    const signature = `${params.length ? ` (param ${params.join(' ')})` : ''}${result ? ` (result ${result})` : ''}`;
    return `  (func $${name} (export "${name}")${signature}\n    ${body.join('\n    ')}\n  )`;
  });
  return `(module\n${memories.map((line) => `  ${line}`).join('\n')}\n${functions.join('\n')}\n)\n`;
}
