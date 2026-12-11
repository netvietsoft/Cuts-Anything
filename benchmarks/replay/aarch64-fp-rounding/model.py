"""Bit-level expected results for scalar AArch64 rounding and conversions."""

from fractions import Fraction


LAYOUT = {16: (5, 10), 32: (8, 23), 64: (11, 52)}
ROUNDING = {
    "a": "nearest_away",
    "m": "negative_infinity",
    "n": "nearest_even",
    "p": "positive_infinity",
    "z": "toward_zero",
}
FPCR_ROUNDING = ("nearest_even", "positive_infinity", "negative_infinity", "toward_zero")
IOC, OFC, UFC, IXC, IDC = 0x01, 0x04, 0x08, 0x10, 0x80
FZ16, FZ, DN = 1 << 19, 1 << 24, 1 << 25


def power_of_two(exponent):
    return Fraction(2) ** exponent


def round_integer(value, mode):
    lower, remainder = divmod(value.numerator, value.denominator)
    if not remainder:
        return lower
    if mode == "positive_infinity":
        return lower + 1
    if mode == "negative_infinity":
        return lower
    if mode == "toward_zero":
        return lower + (value < 0)
    comparison = 2 * remainder - value.denominator
    if comparison:
        return lower + (comparison > 0)
    if mode == "nearest_away":
        return lower + (value >= 0)
    assert mode == "nearest_even", mode
    return lower + (lower & 1)


def infinity(width, negative=False):
    exp_bits, coefficient_bits = LAYOUT[width]
    return (int(negative) << (width - 1)) | (((1 << exp_bits) - 1) << coefficient_bits)


def encode_finite(value, width, mode="nearest_even", negative_zero=False, flush=False):
    exp_bits, coefficient_bits = LAYOUT[width]
    negative = value < 0 or (value == 0 and negative_zero)
    sign = int(negative) << (width - 1)
    if not value:
        return sign, 0

    bias = (1 << (exp_bits - 1)) - 1
    magnitude = abs(value)
    exponent = magnitude.numerator.bit_length() - magnitude.denominator.bit_length()
    if magnitude < power_of_two(exponent):
        exponent -= 1
    if exponent < 1 - bias and flush:
        return sign, UFC
    quantum = power_of_two(max(exponent, 1 - bias) - coefficient_bits)
    coefficient = abs(round_integer(value / quantum, mode))
    flags = IXC if magnitude != coefficient * quantum else 0
    exponent_field = max(0, exponent + bias)
    if exponent_field == 0 and coefficient >= 1 << coefficient_bits:
        exponent_field = 1
    elif exponent_field and coefficient == 2 << coefficient_bits:
        coefficient >>= 1
        exponent_field += 1
    if exponent_field >= (1 << exp_bits) - 1:
        to_infinity = (
            mode in {"nearest_even", "nearest_away"}
            or (mode == "positive_infinity" and not negative)
            or (mode == "negative_infinity" and negative)
        )
        overflow = infinity(width, negative)
        return (overflow if to_infinity else overflow - 1), OFC | IXC
    if exponent_field == 0 and flags:
        flags |= UFC
    fraction_field = coefficient & ((1 << coefficient_bits) - 1)
    return sign | (exponent_field << coefficient_bits) | fraction_field, flags


def decode_float(word, width, flush):
    exp_bits, coefficient_bits = LAYOUT[width]
    negative = bool(word >> (width - 1))
    exponent = (word >> coefficient_bits) & ((1 << exp_bits) - 1)
    coefficient = word & ((1 << coefficient_bits) - 1)
    if exponent == (1 << exp_bits) - 1:
        if not coefficient:
            return "infinity", negative, 0, 0
        quiet = coefficient & (1 << (coefficient_bits - 1))
        return "nan", negative, coefficient, 0 if quiet else IOC
    if not exponent and coefficient and flush:
        return "finite", negative, Fraction(0), IDC
    bias = (1 << (exp_bits - 1)) - 1
    if exponent:
        coefficient += 1 << coefficient_bits
    value = coefficient * power_of_two(max(1, exponent) - bias - coefficient_bits)
    return "finite", negative, -value if negative else value, 0


def expected(mnemonic, source_width, destination_width, word, fpcr, fractional_bits=0):
    rounding = FPCR_ROUNDING[(fpcr >> 22) & 3]
    if mnemonic in {"scvtf", "ucvtf"}:
        if mnemonic == "scvtf" and word >> (source_width - 1):
            word -= 1 << source_width
        flush = fpcr & (FZ16 if destination_width == 16 else FZ)
        return encode_finite(Fraction(word) / (1 << fractional_bits), destination_width, rounding, flush=bool(flush))

    kind, negative, value, flags = decode_float(word, source_width, fpcr & (FZ16 if source_width == 16 else FZ))
    if source_width == 16:
        flags &= ~IDC
    if mnemonic.startswith("frint") or mnemonic == "fcvt":
        if kind == "nan":
            source_coeff_bits = LAYOUT[source_width][1]
            dest_coeff_bits = LAYOUT[destination_width][1]
            quiet = 1 << (dest_coeff_bits - 1)
            if fpcr & DN:
                return infinity(destination_width) | quiet, flags
            padding = dest_coeff_bits - source_coeff_bits
            payload = value << padding if padding >= 0 else value >> -padding
            return infinity(destination_width, negative) | quiet | payload, flags
        if kind == "infinity":
            return infinity(destination_width, negative), flags
        if mnemonic.startswith("frint"):
            mode = ROUNDING.get(mnemonic[-1], rounding)
            integer = round_integer(value, mode)
            if mnemonic == "frintx" and integer != value:
                flags |= IXC
            value = Fraction(integer)
        result, output_flags = encode_finite(
            value, destination_width, rounding, negative_zero=negative,
            flush=bool(fpcr & (FZ16 if destination_width == 16 else FZ))
        )
        return result, flags | output_flags

    assert mnemonic.startswith("fcvt"), mnemonic
    unsigned = mnemonic.endswith("u")
    minimum = 0 if unsigned else -(1 << (destination_width - 1))
    maximum = (1 << (destination_width - int(not unsigned))) - 1
    if kind == "nan":
        return 0, IOC
    if kind == "infinity":
        integer, flags = (minimum if negative else maximum), IOC
    else:
        value *= 1 << fractional_bits
        integer = round_integer(value, ROUNDING[mnemonic[-2]])
        if not minimum <= integer <= maximum:
            integer = min(max(integer, minimum), maximum)
            flags |= IOC
        elif integer != value:
            flags |= IXC
    return integer & ((1 << destination_width) - 1), flags


def scenarios(mnemonic, source_width, destination_width, fractional_bits=0):
    """Use explicitly selected edge cases in each direction and register width."""
    if mnemonic in {"scvtf", "ucvtf"}:
        mask = (1 << source_width) - 1
        precision = LAYOUT[destination_width][1] + 1
        scenarios = [("zero", 0, 0), ("all_bits", mask, 0),
                     ("high_bit", 1 << (source_width - 1), 0)]
        if precision < source_width - 1:
            for mode in range(4):
                tie = (1 << precision) + 1
                scenarios.append((f"positive_tie_{mode}", tie, mode << 22))
                if mnemonic == "scvtf":
                    scenarios.append((f"negative_tie_{mode}", -tie & mask, mode << 22))
        return scenarios

    coefficient_bits = LAYOUT[source_width][1]
    plus_inf = infinity(source_width)
    negative_bit = 1 << (source_width - 1)
    digit = lambda value: encode_finite(Fraction(value), source_width)[0]
    cases = [
        ("negative_zero", negative_bit, 0),
        ("positive_half", digit(Fraction(5, 2)), 0),
        ("negative_half", digit(Fraction(-5, 2)), 0),
        ("negative_less_than_half", digit(Fraction(-1, 4)), 0),
        ("quiet_nan", negative_bit | plus_inf | (1 << (coefficient_bits - 1)) | 0x42, 0),
        ("signaling_nan", plus_inf | 0x42, 0),
        ("default_nan", negative_bit | plus_inf | 0x42, DN),
        ("positive_infinity", plus_inf, 0),
        ("negative_infinity", negative_bit | plus_inf, 0),
        ("negative_subnormal", negative_bit | 1, 0),
        ("negative_subnormal_flush", negative_bit | 1, FZ16 if source_width == 16 else FZ),
    ]
    if mnemonic in {"frinti", "frintx"}:
        for mode in range(1, 4):
            cases.append((f"fpcr_{mode}", digit(Fraction(-5, 2)), mode << 22))
    if mnemonic == "fcvt" and source_width == 64:
        for mode in range(4):
            cases.append((f"narrow_tie_{mode}", digit(1 + power_of_two(-24)), mode << 22))
        cases.extend([
            ("narrow_subnormal", digit(power_of_two(-149)), 0),
            ("narrow_subnormal_flush", digit(power_of_two(-149)), FZ),
            ("narrow_underflow", digit(power_of_two(-150)), 0),
            ("narrow_overflow", digit(power_of_two(128)), 0),
            ("narrow_overflow_to_zero", digit(-power_of_two(128)), 3 << 22),
        ])
    if mnemonic.startswith("fcvt") and mnemonic != "fcvt":
        bound = power_of_two(destination_width - int(mnemonic.endswith("s")) - fractional_bits)
        boundary = digit(bound)
        cases.extend([
            ("at_upper_bound", boundary, 0),
            ("just_below_upper_bound", boundary - 1, 0),
            ("negative_boundary_magnitude", negative_bit | boundary, 0),
            ("beyond_negative_boundary_magnitude", negative_bit | min(plus_inf, boundary + 1), 0),
            ("fpcr_does_not_override", digit(Fraction(5, 2)), 3 << 22),
        ])
    return cases
