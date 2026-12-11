"""Interpreter for the integer and packed operations exercised by verify.py."""


def mask(bits):
    return (1 << bits) - 1


def signed(value, bits):
    return (value ^ (1 << (bits - 1))) - (1 << (bits - 1))


BINARY = {
    "add": lambda a, b: a + b,
    "subtract": lambda a, b: a - b,
    "multiply": lambda a, b: a * b,
    "shift_left": lambda a, b: a << b,
    "shift_right": lambda a, b: a >> b,
    "xor": lambda a, b: a ^ b,
    "and": lambda a, b: a & b,
    "or": lambda a, b: a | b,
}


def evaluate(value, state):
    kind = value["kind"]
    if kind == "read":
        location = value["location"]
        if location["kind"] == "memory":
            return read_memory(location["address"], location["bits"], state)
        assert location["kind"] == "register", value
        return read_register(location["slice"], state)
    if kind == "multiply_high":
        bits = value.get("bits", 64)
        left, right = (evaluate(value[name], state) for name in ("left", "right"))
        if value["signed"]:
            left, right = signed(left, bits), signed(right, bits)
        return left * right >> bits & mask(bits)
    bits = value["bits"]
    if kind == "constant":
        return value["value"] & mask(bits)
    if kind == "binary":
        left, right = (evaluate(value[name], state) for name in ("left", "right"))
        if value["op"] == "shift_arithmetic_right":
            return signed(left, bits) >> right & mask(bits)
        return BINARY[value["op"]](left, right) & mask(bits)
    if kind == "select":
        assert value["condition"] == {"kind": "aarch64", "code": 2}, value
        return evaluate(value["when_true" if state["nzcv"] & 2 else "when_false"], state) & mask(bits)
    if kind == "extend":
        inner = value["value"]
        result = evaluate(inner, state)
        if value["signed"]:
            width = inner["location"]["slice"]["bits"] if inner["kind"] == "read" else inner["bits"]
            result = signed(result, width)
        return result & mask(bits)
    if kind == "count_leading_zeros":
        return bits - evaluate(value["value"], state).bit_length()
    if kind in ("repeat_lane", "packed_shift_left", "packed_binary"):
        lane_bits = value["lane_bits"]
        assert bits % lane_bits == 0 and lane_bits in (8, 16, 32, 64), value
        lane_mask = mask(lane_bits)
        if kind == "repeat_lane":
            lane = evaluate(value["value"], state) & lane_mask
            return sum(lane << offset for offset in range(0, bits, lane_bits))
        if kind == "packed_shift_left":
            source = evaluate(value["value"], state)
            return sum((((source >> offset & lane_mask) << value["amount"]) & lane_mask) << offset
                       for offset in range(0, bits, lane_bits))
        left, right = (evaluate(value[name], state) for name in ("left", "right"))
        op = BINARY[value["op"]]
        return sum((op(left >> offset & lane_mask, right >> offset & lane_mask) & lane_mask) << offset
                   for offset in range(0, bits, lane_bits))
    raise AssertionError(value)


def read_register(register, state):
    return state[register["root"]] >> register["low_bit"] & mask(register["bits"])


def effective_address(address, state):
    assert address["segment"] is None and address["absolute"] is None, address
    base = read_register(address["base"], state) if address["base"] else 0
    index = read_register(address["index"], state) if address["index"] else 0
    if address.get("index_signed", False):
        index = signed(index, address["index"]["bits"])
    assert address["address_bits"] == 64, address
    return (base + index * address["scale"] + address["displacement"]) & mask(64)


def read_memory(address, bits, state):
    start = effective_address(address, state) - state["memory_base"]
    data = state["memory"][start:start + bits // 8]
    assert start >= 0 and len(data) == bits // 8, (address, start, state)
    return int.from_bytes(data, "little")


def flags(effect, state):
    rule, bits = effect["rule"], effect["bits"]
    left, right = (evaluate(effect[name], state) for name in ("left", "right"))
    low = mask(bits)
    left, right = left & low, right & low
    subtract = rule in ("aarch64_subtract", "aarch64_subtract_carry")
    with_carry = rule in ("aarch64_add_carry", "aarch64_subtract_carry")
    carry = (state["nzcv"] >> 1) & 1 if with_carry else int(subtract)
    if subtract:
        right ^= low
    result = left + right + carry
    signed_result = signed(left, bits) + signed(right, bits) + carry
    overflow = not -(1 << (bits - 1)) <= signed_result < (1 << (bits - 1))
    return ((result >> (bits - 1) & 1) << 3
            | int(result & low == 0) << 2
            | (result >> bits) << 1
            | int(overflow))


def apply(instruction, state):
    updated = state.copy()
    for effect in instruction["effects"]:
        if effect["kind"] == "write":
            assert effect["destination"]["kind"] == "register", effect
            destination = effect["destination"]["slice"]
            root, width, offset = (destination[key] for key in ("root", "bits", "low_bit"))
            clear = mask(width) << offset
            preserve = 0 if effect["zero_extend_upper"] else state[root] & ~clear
            result = evaluate(effect["value"], state)
            updated[root] = preserve | (result & mask(width)) << offset
        elif effect["kind"] == "flags":
            updated["nzcv"] = flags(effect, state)
        elif effect["kind"] == "discard_load":
            read_memory(effect["address"], effect["bits"], state)
        elif effect["kind"] != "nop":
            raise AssertionError(effect)
    return updated


def reads(value):
    if not isinstance(value, dict):
        return set()
    if value.get("kind") == "read":
        location = value["location"]
        if location["kind"] == "memory":
            return memory_roots(location["address"])
        return {location["slice"]["root"]}
    result = {"nzcv"} if value.get("kind") == "select" else set()
    return result.union(*(reads(item) for item in value.values()))


def memory_roots(address):
    return {"memory"} | {register["root"] for name in ("base", "index") if (register := address[name])}


def effect_roots(effect):
    if effect["kind"] == "nop":
        return set(), set()
    if effect["kind"] == "flags":
        roots = reads(effect)
        if effect["rule"] in ("aarch64_add_carry", "aarch64_subtract_carry"):
            roots.add("nzcv")
        return roots, {"nzcv"}
    if effect["kind"] == "discard_load":
        return memory_roots(effect["address"]), set()
    assert effect["kind"] == "write", effect
    register = effect["destination"]["slice"]
    root = register["root"]
    roots = reads(effect["value"])
    if register["bits"] < (128 if root.startswith("v") else 64) and not effect["zero_extend_upper"]:
        roots.add(root)
    return roots, {root}
