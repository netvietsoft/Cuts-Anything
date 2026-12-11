"""Bit-level AArch64 floating-point expectations with FPCR.AH=0."""

from fractions import Fraction
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "aarch64-fp-rounding"))
from model import DN, FZ, IOC, LAYOUT, FPCR_ROUNDING, decode_float, encode_finite
from model import expected as convert
from model import infinity, power_of_two


def sign_bit(width):
    return 1 << (width - 1)


def quiet_bit(width):
    return 1 << (LAYOUT[width][1] - 1)


def default_nan(width):
    return infinity(width) | quiet_bit(width)


def expected_lane(mnemonic, width, inputs, fpcr):
    """Return lane bits and raised FPSR flags, with exact arithmetic before rounding."""
    if mnemonic == "fneg":
        return inputs[0] ^ sign_bit(width), 0
    if mnemonic == "fcvtns":
        return convert("fcvtns", width, width, inputs[0], fpcr)
    if mnemonic in {"fcvtn", "fcvtn2"}:
        return convert("fcvt", 2 * width, width, inputs[0], fpcr)

    # Classify every input first, including denormals in a NaN-producing operation.
    decoded = [decode_float(word, width, bool(fpcr & FZ)) for word in inputs]
    kinds, signs, values, input_flags = zip(*decoded, strict=True)
    flags = 0
    for raised in input_flags:
        flags |= raised
    zeros = [kind == "finite" and not value for kind, value in zip(kinds, values, strict=True)]
    infs = [kind == "infinity" for kind in kinds]
    invalid_product = len(inputs) == 3 and ((infs[1] and zeros[2]) or (zeros[1] and infs[2]))
    if invalid_product and kinds[0] == "nan" and not input_flags[0] & IOC:
        return default_nan(width), flags | IOC

    nan_indices = [i for i, kind in enumerate(kinds) if kind == "nan"]
    if nan_indices:
        index = next((i for i in nan_indices if input_flags[i] & IOC), nan_indices[0])
        if not (mnemonic.endswith("nm") and len(nan_indices) == 1 and not flags & IOC):
            result = default_nan(width) if fpcr & DN else inputs[index] | quiet_bit(width)
            return result, flags
        # The other operand is numeric. A flushed subnormal contributes signed zero.
        chosen = 1 - index
        return (int(signs[chosen]) << (width - 1) if zeros[chosen] else inputs[chosen]), flags

    rounding = FPCR_ROUNDING[(fpcr >> 22) & 3]
    negative_zero = rounding == "negative_infinity"
    if mnemonic in {"fmin", "fmax", "fminnm", "fmaxnm"}:
        minimum = mnemonic.startswith("fmin")
        if all(zeros):
            negative = any(signs) if minimum else all(signs)
            return int(negative) << (width - 1), flags
        order = [-1 if inf and neg else 1 if inf else 0 for inf, neg in zip(infs, signs, strict=True)]
        chosen = (min if minimum else max)(range(2), key=lambda i: (order[i], values[i]))
        return (int(signs[chosen]) << (width - 1) if zeros[chosen] else inputs[chosen]), flags
    if mnemonic == "fadd":
        if all(infs) and signs[0] != signs[1]:
            return default_nan(width), flags | IOC
        if any(infs):
            return infinity(width, signs[infs.index(True)]), flags
        result = sum(values)
        if all(zeros) and signs[0] == signs[1]:
            negative_zero = signs[0]
    elif mnemonic == "fmul":
        product_sign = signs[0] ^ signs[1]
        if any(infs) and any(zeros):
            return default_nan(width), flags | IOC
        if any(infs):
            return infinity(width, product_sign), flags
        result = values[0] * values[1]
        negative_zero = product_sign
    else:
        assert mnemonic == "fmla", mnemonic
        product_sign = signs[1] ^ signs[2]
        product_inf = infs[1] or infs[2]
        if invalid_product or (infs[0] and product_inf and signs[0] != product_sign):
            return default_nan(width), flags | IOC
        if infs[0] or product_inf:
            return infinity(width, signs[0] if infs[0] else product_sign), flags
        result = values[0] + values[1] * values[2]
        if zeros[0] and any(zeros[1:]) and signs[0] == product_sign:
            negative_zero = product_sign
    bits, rounded_flags = encode_finite(result, width, rounding, negative_zero, flush=bool(fpcr & FZ))
    return bits, flags | rounded_flags


def scenarios(mnemonic, width):
    """Yield FPCR, sticky FPSR, and distinct per-lane operand tuples."""
    source = 2 * width if mnemonic in {"fcvtn", "fcvtn2"} else width
    exp_bits, fraction_bits = LAYOUT[source]
    digit = lambda x: encode_finite(Fraction(x), source)[0]
    minimum_normal = 1 << fraction_bits
    largest = infinity(source) - 1
    plus_inf, minus_inf = infinity(source), infinity(source, True)
    snan, qnan = plus_inf | 0x42, default_nan(source) | 0x85
    other_qnan = (default_nan(source) | 0x9B) ^ sign_bit(source)
    neg_zero = sign_bit(source)
    small = power_of_two(-((1 << (exp_bits - 1)) - 2))
    half = digit(Fraction(1, 2))
    halfway = digit(power_of_two(-fraction_bits - 1))
    # Rotate the basic inputs across lanes, with an exceptional case sharing
    # a vector with a different exception to test cumulative FPSR updates.
    if mnemonic in {"fadd", "fmul", "fmla"}:
        fused_delta = power_of_two(-(fraction_bits // 2 + 2))
        data = {
            "fadd": [
                [(digit(2), digit(-3)), (digit(4), digit(9)), (digit(-1), digit(1)), (neg_zero, neg_zero)],
                [(plus_inf, minus_inf), (largest, largest), (digit(1), halfway), (digit(1), digit(-1))],
                [(digit(-1), halfway ^ neg_zero), (digit(1), halfway), (neg_zero, 0), (0, neg_zero)],
                [(snan, qnan), (qnan, other_qnan), (other_qnan, digit(1)), (digit(1), other_qnan)],
                [(1, 0), (1 ^ neg_zero, neg_zero), (minimum_normal, (minimum_normal - 1) ^ neg_zero)],
            ],
            "fmul": [
                [(digit(2), digit(-3)), (digit(4), digit(9)), (digit(2), digit(2)), (neg_zero, digit(1))],
                [(plus_inf, 0), (largest, digit(2)), (digit(3), half), (minus_inf, digit(-1))],
                [(minimum_normal, digit(Fraction(7, 8))), (1, half), (neg_zero, digit(-2)), (0, digit(-2))],
                [(snan, qnan), (qnan, other_qnan), (other_qnan, digit(1)), (digit(1), other_qnan)],
                [(1, digit(2)), (1 ^ neg_zero, digit(1)), (minimum_normal, half)],
            ],
            "fmla": [
                [(digit(-1), digit(1 + fused_delta), digit(1 - fused_delta)),
                 (digit(10), digit(2), digit(-3)), (digit(3), digit(4), digit(4)), (neg_zero, neg_zero, digit(1))],
                [(digit(5), plus_inf, 0), (digit(0), largest, digit(2)),
                 (minus_inf, plus_inf, digit(1)), (qnan, plus_inf, 0)],
                [(digit(1), halfway, digit(-1)), (digit(1), halfway, digit(1)),
                 (neg_zero, 0, digit(-1)), (digit(-1), digit(1), digit(1))],
                [(snan, qnan, other_qnan), (qnan, snan, other_qnan),
                 (qnan, other_qnan, digit(1)), (digit(1), other_qnan, digit(1))],
                [(1, digit(2), digit(1)), (0, 1 ^ neg_zero, digit(1)), (0, minimum_normal, half)],
            ],
        }[mnemonic]
        labels = ("lanes", "exception_union", "tie_or_underflow", "nan_priority", "denormals")
        for label, lanes in zip(labels, data, strict=True):
            yield label, 0, 0x2, lanes
        yield "default_nan", DN, 0x10, data[3]
        yield "flush", FZ, 0x2, data[4]
        for mode in range(1, 4):
            yield f"directed_{mode}", mode << 22, 0x1, data[2]
        return

    if mnemonic == "fneg":
        values = [neg_zero, digit(-3), snan, other_qnan, 1, minus_inf]
        for mode in (0, DN | FZ):
            yield "raw_sign", mode, 0x12, [(value,) for value in values]
        return
    if mnemonic == "fcvtns":
        data = [
            ("ties", 3 << 22, [digit(x) for x in (Fraction(5, 2), Fraction(-7, 2), Fraction(7, 2), Fraction(-5, 2))]),
            ("signed_limits", 0, [digit(1 << (width - 1)), digit(-(1 << (width - 1))), plus_inf, minus_inf]),
            ("exception_union", 0, [snan, digit(Fraction(5, 2)), qnan, digit(Fraction(-1, 4))]),
            ("flush", FZ, [1, 1 ^ neg_zero, neg_zero, digit(-2)]),
        ]
        for label, mode, values in data:
            yield label, mode, 0x2, [(value,) for value in values]
        return
    if mnemonic in {"fcvtn", "fcvtn2"}:
        narrowed_halfway = power_of_two(-LAYOUT[width][1] - 1)
        for mode in range(4):
            yield f"narrow_tie_{mode}", mode << 22, 0x2, [
                (digit(1 + narrowed_halfway),), (digit(-2 - 2 * narrowed_halfway),)
            ]
        for label, mode, lanes in (
            ("signed_zero", 0, [neg_zero, digit(5)]),
            ("exception_union", 0, [snan, largest]),
            ("nan_payload", 0, [qnan | (0x23 << (fraction_bits - LAYOUT[width][1])), minus_inf]),
            ("default_nan", DN, [other_qnan, snan]),
            ("subnormal", 0, [digit(power_of_two(-149)), digit(-power_of_two(-150))]),
            ("flush", FZ, [digit(power_of_two(-149)), digit(small / 2)]),
        ):
            yield label, mode, 0x2, [(value,) for value in lanes]
        return

    for label, mode, left, right in (
        ("numeric", 0, digit(2), digit(-3)),
        ("infinity", 0, minus_inf, plus_inf),
        ("zero_lr", 0, neg_zero, 0), ("zero_rl", 0, 0, neg_zero),
        ("nan_left", 0, qnan, digit(-3)), ("nan_right", 0, digit(2), other_qnan),
        ("nan_pair", 0, qnan, other_qnan),
        ("snan_left", 0, snan, digit(-3)), ("snan_right", 0, qnan, snan),
        ("default_nan", DN, other_qnan, digit(2)),
        ("subnormal", 0, 1, neg_zero), ("flush", FZ, 1, neg_zero),
    ):
        yield label, mode, 0x2, [(left, right)]
