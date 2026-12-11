import assert from 'node:assert/strict';
import { floatBits } from './fixture.mjs';

const view = new DataView(new ArrayBuffer(8));

function floatNumber(width, bits) {
  if (width === 32) {
    view.setUint32(0, Number(bits), true);
    return view.getFloat32(0, true);
  }
  view.setBigUint64(0, bits, true);
  return view.getFloat64(0, true);
}

function floatFormat(width) {
  const fractionWidth = width === 32 ? 23n : 52n;
  return {
    fractionWidth,
    fractionMask: (1n << fractionWidth) - 1n,
    quietBit: 1n << (fractionWidth - 1n),
    signBit: 1n << BigInt(width - 1),
    bias: width === 32 ? 127n : 1023n,
    infinity: width === 32 ? 0x7f800000n : 0x7ff0000000000000n,
  };
}

function nanClass(width, bits) {
  const { infinity, fractionMask, quietBit } = floatFormat(width);
  if ((bits & infinity) !== infinity) return null;
  const payload = bits & fractionMask;
  if (payload === 0n) return null;
  if (payload === quietBit) return 'canonical';
  return (payload & quietBit) ? 'arithmetic' : 'signaling';
}

function arithmeticResult(width, result, sourceWidth, operands) {
  if (!Number.isNaN(result)) return floatBits(width, result);
  const classes = operands.map((operand) => nanClass(sourceWidth, operand));
  return { width, nan: classes.every((kind) => !kind || kind === 'canonical') ? 'canonical' : 'arithmetic' };
}

export function checkResult(actual, expected, context) {
  if (typeof expected !== 'object') {
    assert.equal(actual, expected, context);
    return;
  }
  const kind = nanClass(expected.width, actual);
  assert.ok(kind === 'canonical' || (expected.nan === 'arithmetic' && kind === 'arithmetic'),
    `${context} requires ${expected.nan} NaN but returned 0x${actual.toString(16)}`);
}

// Integer rounding is exact even for i64 -> f32 inputs just above a halfway value.
function convertFromInteger(width, sourceWidth, signedness, bits) {
  const integer = signedness === 's' ? BigInt.asIntN(sourceWidth, bits) : bits;
  if (!integer) return 0n;
  const negative = integer < 0n;
  const magnitude = negative ? -integer : integer;
  const { fractionWidth, fractionMask, signBit, bias } = floatFormat(width);
  let exponent = BigInt(magnitude.toString(2).length - 1);
  const shift = exponent - fractionWidth;
  let significand = magnitude >> shift;
  if (shift > 0n) {
    const remainder = magnitude - (significand << shift);
    const halfway = 1n << (shift - 1n);
    if (remainder > halfway || (remainder === halfway && (significand & 1n))) {
      significand++;
      if (significand === (2n << fractionWidth)) {
        significand >>= 1n;
        exponent++;
      }
    }
  }
  return (negative ? signBit : 0n) | ((exponent + bias) << fractionWidth) | (significand & fractionMask);
}

function convertToInteger(width, sourceWidth, signedness, saturating, bits) {
  const x = floatNumber(sourceWidth, bits);
  const bound = 1n << BigInt(width - (signedness === 's' ? 1 : 0));
  const minimum = signedness === 's' ? -bound : 0n;
  const maximum = bound - 1n;
  let integer;
  if (Number.isNaN(x)) integer = 0n;
  else if (x === Infinity) integer = maximum + 1n;
  else if (x === -Infinity) integer = minimum - 1n;
  else integer = BigInt(Math.trunc(x));

  if (!saturating && (Number.isNaN(x) || integer < minimum || integer > maximum)) {
    throw new Trap('conversion');
  }
  if (integer < minimum) integer = minimum;
  if (integer > maximum) integer = maximum;
  return BigInt.asUintN(width, integer);
}

function nearestEven(number) {
  if (!Number.isFinite(number) || number === 0) return number;
  const magnitude = Math.abs(number);
  const floor = Math.floor(magnitude);
  const rest = magnitude - floor;
  const result = rest > 0.5 || (rest === 0.5 && floor % 2 === 1) ? floor + 1 : floor;
  return number < 0 ? -result : result;
}

const arithmetic = {
  add: (a, b) => a + b,
  sub: (a, b) => a - b,
  mul: (a, b) => a * b,
  div: (a, b) => a / b,
  min: Math.min,
  max: Math.max,
  ceil: Math.ceil,
  floor: Math.floor,
  trunc: Math.trunc,
  nearest: nearestEven,
  sqrt: Math.sqrt,
};

const comparisons = {
  eq: (a, b) => a === b,
  ne: (a, b) => a !== b,
  lt: (a, b) => a < b,
  le: (a, b) => a <= b,
  gt: (a, b) => a > b,
  ge: (a, b) => a >= b,
};

function floating(width, operation, operands) {
  const { signBit } = floatFormat(width);
  const [left, right] = operands;
  if (operation === 'abs') return left & ~signBit;
  if (operation === 'neg') return left ^ signBit;
  if (operation === 'copysign') return (left & ~signBit) | (right & signBit);
  const values = operands.map((bits) => floatNumber(width, bits));
  if (Object.hasOwn(comparisons, operation)) return BigInt(comparisons[operation](...values));
  assert.ok(Object.hasOwn(arithmetic, operation), operation);
  return arithmeticResult(width, arithmetic[operation](...values), width, operands);
}

export class Trap extends Error {}

function memoryAccess(width, access, [memory, address, offset, value]) {
  const start = BigInt.asUintN(32, address) + offset;
  if (start + BigInt(width / 8) > BigInt(memory.byteLength)) throw new Trap('memory');
  const index = Number(start);
  // Access raw integer bits so host-language float conversions cannot quiet a NaN.
  if (access === 'load') {
    return width === 32 ? BigInt(memory.getUint32(index, true)) : memory.getBigUint64(index, true);
  }
  if (width === 32) memory.setUint32(index, Number(value), true);
  else memory.setBigUint64(index, value, true);
}

function applyIntrinsic(name, operands) {
  const [value] = operands;
  if (/^[fi](32|64)_reinterpret_[fi](32|64)$/.test(name)) return value;

  const fpWidth = name.match(/^f(32|64)_(promote|demote)_f(32|64)$/);
  if (fpWidth) {
    const [, target, , source] = fpWidth;
    return arithmeticResult(+target, floatNumber(+source, value), +source, operands);
  }

  const toInteger = name.match(/^i(32|64)_trunc(_sat)?_f(32|64)_([su])$/);
  if (toInteger) {
    const [, target, saturating, source, signedness] = toInteger;
    return convertToInteger(+target, +source, signedness, Boolean(saturating), value);
  }

  const fromInteger = name.match(/^f(32|64)_convert_i(32|64)_([su])$/);
  if (fromInteger) {
    const [, target, source, signedness] = fromInteger;
    return convertFromInteger(+target, +source, signedness, value);
  }

  const memory = name.match(/^f(32|64)_(load|store)$/);
  if (memory) return memoryAccess(+memory[1], memory[2], operands);

  const scalar = name.match(/^f(32|64)_([a-z]+)$/);
  assert.ok(scalar, `unrecognized intrinsic ${name}`);
  return floating(+scalar[1], scalar[2], operands);
}

function argumentsOf(text) {
  if (!text) return [];
  let start = 0;
  let depth = 0;
  const args = [];
  for (let index = 0; index < text.length; index++) {
    if (text[index] === '(') depth++;
    if (text[index] === ')') depth--;
    if (text[index] === ',' && depth === 0) {
      args.push(text.slice(start, index).trim());
      start = index + 1;
    }
  }
  assert.equal(depth, 0, text);
  args.push(text.slice(start).trim());
  return args;
}

export function execute(lines, locals, memories) {
  const stack = [];

  function take(count) {
    assert.ok(stack.length >= count, 'operand stack underflow');
    return stack.splice(stack.length - count, count);
  }

  function evaluate(text) {
    const literal = text.match(/^(?:u32|u64|f32_bits|f64_bits)\((0x[0-9a-f]+)\)$/);
    if (literal) return BigInt(literal[1]);
    const local = text.match(/^local\[(\d+)\]$/);
    if (local) {
      assert.ok(+local[1] < locals.length, text);
      return locals[+local[1]];
    }
    const memory = text.match(/^memory\[(\d+)\]$/);
    if (memory) {
      assert.ok(+memory[1] < memories.length, text);
      return memories[+memory[1]];
    }
    const top = text.match(/^top\((\d+)\)$/);
    if (top) {
      assert.ok(+top[1] < stack.length, text);
      return stack.at(-1 - +top[1]);
    }
    const call = text.match(/^(\w+)\((.*)\)$/);
    assert.ok(call, text);
    return applyIntrinsic(call[1], argumentsOf(call[2]).map(evaluate));
  }

  for (const line of lines) {
    for (const statement of line.text.split(';').map((part) => part.trim()).filter(Boolean)) {
      const call = statement.match(/^(\w+)\((.*)\)$/);
      assert.ok(call, statement);
      const [, operation, argumentsText] = call;
      const [count, expression] = argumentsOf(argumentsText);
      switch (operation) {
        case 'push': stack.push(evaluate(argumentsText)); break;
        case 'replace': {
          const result = evaluate(expression);
          take(+count);
          stack.push(result);
          break;
        }
        case 'pop_n': take(+count); break;
        case 'return_values': {
          const values = take(+count);
          assert.equal(stack.length, 0, 'surplus operands at function exit');
          return values;
        }
        default: evaluate(statement);
      }
    }
  }
  assert.fail('function ended without a modeled return');
}
