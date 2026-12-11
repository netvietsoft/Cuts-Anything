"""Static oracles for the holdout clue-to-code tasks. Standard library only.

Every oracle authenticates the input digest, then derives each scored field
from the original bytes: container tables give the clue and the function
start, and operands are decoded from the instruction bytes at the located
sites. Where an oracle relies on a short run of instructions not changing a
register, that run is compared with pinned bytes or a pinned SHA-256 that was
reviewed once against an independent disassembly (see README.md). A different
file, or a file whose code moved, raises instead of producing an answer.
"""

from hashlib import sha256
from pathlib import Path
import struct
import sys

from binfmt import Elf64, MachO64, Pe64, cstring, find_all, one


def cite(address, data):
    return {"address": f"{address:#x}", "bytes": bytes(data).hex()}


def authenticate(path, digest):
    raw = Path(path).read_bytes()
    if sha256(raw).hexdigest() != digest:
        raise ValueError("input SHA-256 does not match the pinned holdout file")
    return raw


# --- Task 1: GNU tar ELF, import clue ---------------------------------------

TAR_SHA256 = "3ee2c3c0b4dd9aacebfd2f0fbae44bad36348203acff78a44888dd58c05f811c"
# mov rax, fs:[0x28]; mov [rbp-0x38], rax; xor eax, eax. None writes edi.
TAR_BETWEEN_LOAD_AND_CALL = bytes.fromhex("64488b042528000000488945c831c0")
# mov r14d, eax; test eax, eax; jns +0x11. The fall-through is the negative result.
TAR_AFTER_CALL = bytes.fromhex("4189c685c07911")


def tar_syscall(path):
    raw = authenticate(path, TAR_SHA256)
    elf = Elf64(raw)
    slots = elf.jump_slots()
    stub = elf.import_stub(one(slots["syscall"], "syscall jump slot"))
    errno_stub = elf.import_stub(one(slots["__errno_location"], "errno jump slot"))
    call = one(elf.direct_calls(stub), "direct call to the syscall import")
    start, end = elf.unwind_function(call)
    at = elf.offset(call, 5)
    load = at - len(TAR_BETWEEN_LOAD_AND_CALL) - 5
    if raw[load] != 0xBF or raw[load + 5:at] != TAR_BETWEEN_LOAD_AND_CALL:
        raise ValueError("first-argument load before the call changed")
    number, = struct.unpack_from("<I", raw, load + 1)
    after = at + 5
    if raw[after:after + 7] != TAR_AFTER_CALL or raw[after + 7] != 0xE8:
        raise ValueError("negative-result path after the call changed")
    rel, = struct.unpack_from("<i", raw, after + 8)
    compare_va = call + 5 + 7 + 5
    if compare_va + rel != errno_stub or raw[after + 12:after + 14] != b"\x83\x38":
        raise ValueError("negative-result path does not read errno")
    if not (start <= call - (at - load) and compare_va + 3 <= end):
        raise ValueError("cited instructions leave the unwind extent")
    return {
        "task": "tar-syscall", "input_sha256": TAR_SHA256,
        "clue": {"kind": "import", "name": "syscall", "stub": hex(stub),
                 "direct_call_patterns": 1},
        "function_extent": [hex(start), hex(end)],
        "hex_fields": ["function_address", "call_address"],
        "answer": {
            "function_address": hex(start),
            "call_address": hex(call),
            "syscall_number": number,
            "fallback_errno": raw[after + 14],
            "citations": {
                "number_load": cite(call - (at - load), raw[load:load + 5]),
                "import_call": cite(call, raw[at:at + 5]),
                "errno_compare": cite(compare_va, raw[after + 12:after + 15]),
            },
        },
    }


# --- Task 2: Windows notepad.exe PE, constant clue --------------------------

NOTEPAD_SHA256 = "468ffe129c395abf6b21a09efdf261910a95fb98aa982ead73caa7b2b684577e"


def notepad_bom(path):
    raw = authenticate(path, NOTEPAD_SHA256)
    pe = Pe64(raw)
    slots = pe.import_slots()

    def word_compare(constant, start, end):
        """The one `cmp eax, imm32; je rel8` for a constant: (address, taken target)."""
        needle = b"\x3d" + struct.pack("<I", constant)
        hits = [at for at in find_all(raw, needle, start, end) if raw[at + 5] == 0x74]
        at = one(hits, f"comparison with {constant:#x}")
        return at, at + 7 + struct.unpack_from("<b", raw, at + 6)[0]

    spans = list(pe.executable())
    clue_hits = [(offset, va, at) for offset, va, size in spans
                 for at in find_all(raw, b"\x3d\xff\xfe\x00\x00", offset, offset + size)]
    offset, section_va, clue_at = one(clue_hits, "cmp eax, 0xfeff in executable bytes")

    def va(at):
        return section_va + at - offset

    start, end = pe.runtime_function(va(clue_at))
    first, last = pe.offset(start - pe.base), pe.offset(end - pe.base - 1) + 1
    le_at, le_to = word_compare(0xFEFF, first, last)
    be_at, be_to = word_compare(0xFFFE, first, last)
    u8_at, u8_to = word_compare(0xBBEF, first, last)
    # The compared word is the first two bytes of a stack buffer.
    if raw[u8_at - 5:u8_at - 1] != b"\x0f\xb7\x44\x24" or u8_at + 7 != le_at or le_at + 7 != be_at:
        raise ValueError("first-word load or comparison chain changed")
    buffer_disp = raw[u8_at - 1]
    # Each UTF-16 arm: mov ebx, imm32; jmp rel8 to the shared exit.
    exits = set()
    results = {}
    for name, to in (("utf16le_result", le_to), ("utf16be_result", be_to)):
        if raw[to] != 0xBB or raw[to + 5] != 0xEB:
            raise ValueError(f"{name} arm changed")
        results[name], = struct.unpack_from("<I", raw, to + 1)
        exits.add(to + 7 + struct.unpack_from("<b", raw, to + 6)[0])
    # UTF-8 arm: cmp edi, 2; jbe exit; cmp byte [rsp+disp], imm8; mov eax, imm32;
    # cmove ebx, eax; falls into the shared exit.
    third = u8_to + 5
    if (raw[u8_to:u8_to + 4] != b"\x83\xff\x02\x76" or raw[third:third + 3] != b"\x80\x7c\x24"
            or raw[third + 3] != buffer_disp + 2 or raw[third + 5] != 0xB8
            or raw[third + 10:third + 13] != b"\x0f\x44\xd8"):
        raise ValueError("UTF-8 mark arm changed")
    exits.update({third + 13, u8_to + 5 + struct.unpack_from("<b", raw, u8_to + 4)[0]})
    leave = one(sorted(exits), "shared exit")
    # Shared exit: mov rcx, rsi; call [CloseHandle]; nop; mov eax, ebx.
    if (raw[leave:leave + 6] != b"\x48\x8b\xce\x48\xff\x15"
            or raw[leave + 10:leave + 17] != b"\x0f\x1f\x44\x00\x00\x8b\xc3"):
        raise ValueError("shared exit no longer returns ebx")
    closes = va(leave + 10) + struct.unpack_from("<i", raw, leave + 6)[0]
    if closes not in slots.get("CloseHandle", []):
        raise ValueError("shared exit does not call the CloseHandle import")
    # Read request: lea rdx, [rsp+disp]; mov r8d, imm32; mov rcx, rax; call [ReadFile].
    reads = []
    for at in find_all(raw, b"\x48\xff\x15", first, last):
        target = va(at + 7) + struct.unpack_from("<i", raw, at + 3)[0]
        if target in slots.get("ReadFile", []):
            reads.append(at)
    read_call = one(reads, "ReadFile call in the function")
    size_at = read_call - 9
    if (raw[size_at:size_at + 2] != b"\x41\xb8" or raw[size_at + 6:read_call] != b"\x48\x8b\xc8"
            or raw[size_at - 5:size_at] != b"\x48\x8d\x54\x24" + bytes([buffer_disp])
            or not read_call < u8_at):
        raise ValueError("read request before the comparisons changed")
    return {
        "task": "notepad-bom", "input_sha256": NOTEPAD_SHA256,
        "clue": {"kind": "constant", "value": "0xfeff",
                 "cmp_eax_patterns_in_executable_bytes": 1},
        "function_extent": [hex(start), hex(end)],
        "hex_fields": ["function_address"],
        "answer": {
            "function_address": hex(start),
            "read_request_bytes": struct.unpack_from("<I", raw, size_at + 2)[0],
            **results,
            "utf8_result": struct.unpack_from("<I", raw, third + 6)[0],
            "utf8_third_byte": raw[third + 4],
            "citations": {
                "read_size_load": cite(va(size_at), raw[size_at:size_at + 6]),
                "utf16le_compare": cite(va(le_at), raw[le_at:le_at + 5]),
                "utf16be_compare": cite(va(be_at), raw[be_at:be_at + 5]),
                "utf8_word_compare": cite(va(u8_at), raw[u8_at:u8_at + 5]),
                "utf8_third_byte_compare": cite(va(third), raw[third:third + 5]),
            },
        },
    }


# --- Task 3: arm64e Mach-O with statically linked ASN.1 printer, string clue --

MACHO_SHA256 = "df0ab0fad1c77f50a6f4ea431df7f384677498257340caece639e43216e46058"
MACHO_CLUE = b"Max depth exceeded\n"
# Entry through the instruction before the comparison; reviewed: no write to x4.
MACHO_PROLOGUE_SHA256 = "fb6668a44889c93cd1c44d6fd3e474ed5914888ec8b871a68af0b70181b9af2c"
# Shared exit up to `mov x0, x21`; reviewed: no write to x21 outside calls.
MACHO_EXIT_SHA256 = "d545867b82a9e21f98df7f4283c82a0f78354a0d02ef2417afc2d40b985a7370"


def macho_depth(path):
    raw = authenticate(path, MACHO_SHA256)
    image = MachO64(raw, 0x0100000C)
    if raw.count(MACHO_CLUE + b"\0") != 1:
        raise ValueError("expected one exact original-file clue")
    text_va, text_size, text_at = image.sections["__TEXT", "__text"]
    strings_va, strings_size, strings_at = image.sections["__TEXT", "__cstring"]
    clue_at = raw.index(MACHO_CLUE + b"\0")
    if not strings_at <= clue_at < strings_at + strings_size:
        raise ValueError("clue is outside __cstring")
    clue_va = strings_va + clue_at - strings_at
    if clue_at != strings_at and raw[clue_at - 1] != 0:
        raise ValueError("clue is the tail of a longer literal")
    words = struct.unpack_from(f"<{text_size // 4}I", raw, text_at)
    references = []
    for index in range(len(words) - 1):
        page, add = words[index], words[index + 1]
        if (page & 0x9F000000 == 0x90000000 and add & 0xFFC00000 == 0x91000000
                and add >> 5 & 31 == page & 31 == add & 31):
            delta = (page >> 5 & 0x7FFFF) << 2 | page >> 29 & 3
            delta -= (delta & 0x100000) << 1
            pc = text_va + 4 * index
            if (pc & ~0xFFF) + (delta << 12) + (add >> 10 & 0xFFF) == clue_va:
                references.append(index)
    ref = one(references, "ADRP+ADD reference to the clue")

    def va(index):
        return text_va + 4 * index

    def data(index, count=1):
        return raw[text_at + 4 * index:text_at + 4 * (index + count)]

    start = image.function_start(va(ref))
    first = (start - text_va) // 4
    compare, branch = words[ref - 2], words[ref - 1]
    if compare & 0xFFC0001F != 0x7100001F or branch & 0xFF00001F != 0x5400000D:
        raise ValueError("expected cmp wN, #imm then b.le before the message")
    register, limit = compare >> 5 & 31, compare >> 10 & 0xFFF
    accepted = va(ref - 1) + 4 * (branch >> 5 & 0x7FFFF)
    if branch >> 23 & 1 or accepted <= va(ref + 1):
        raise ValueError("accepted depths do not branch past the message")
    if sha256(data(first, ref - 2 - first)).hexdigest() != MACHO_PROLOGUE_SHA256:
        raise ValueError("instructions before the depth comparison changed")
    # mov x0, x21; bl print; movz wR, #imm; three more moves; b exit.
    zero, leave = words[ref + 4], words[ref + 8]
    if (words[ref + 3] & 0xFC000000 != 0x94000000 or zero & 0xFFE00000 != 0x52800000
            or leave & 0xFC000000 != 0x14000000 or leave & 0x02000000):
        raise ValueError("rejection path after the message changed")
    result = zero & 31
    if any(words[ref + offset] & 31 == result for offset in (5, 6, 7)):
        raise ValueError("rejection path rewrites the result register")
    exit_index = ref + 8 + (leave & 0x03FFFFFF)
    move = 0xAA0003E0 | result << 16
    returns = one([index for index in range(exit_index, exit_index + 32)
                   if words[index] == move], "move of the result register into x0")
    if sha256(data(exit_index, returns - exit_index)).hexdigest() != MACHO_EXIT_SHA256:
        raise ValueError("shared exit before the return move changed")
    return {
        "task": "macho-asn1-depth", "input_sha256": MACHO_SHA256,
        "clue": {"kind": "string", "text": MACHO_CLUE.decode("ascii"),
                 "file_offset": hex(clue_at), "unique_occurrences": 1,
                 "adrp_add_references": 1},
        "hex_fields": ["function_address", "message_address"],
        "answer": {
            "function_address": hex(start),
            "message_address": hex(clue_va),
            "max_accepted_depth": limit,
            "depth_argument_register": register,
            "rejected_return": zero >> 5 & 0xFFFF,
            "citations": {
                "depth_compare": cite(va(ref - 2), data(ref - 2)),
                "depth_branch": cite(va(ref - 1), data(ref - 1)),
                "message_page": cite(va(ref), data(ref)),
                "message_offset": cite(va(ref + 1), data(ref + 1)),
            },
        },
    }


def masked(raw, at, layout, what):
    """Bytes at `at` that match a layout of hex runs; None marks one operand byte."""
    fixed = b"".join(b"\0" if part is None else bytes.fromhex(part) for part in layout)
    mask = b"".join(b"\0" if part is None else b"\xff" * (len(part) // 2) for part in layout)
    code = raw[at:at + len(fixed)]
    if len(code) != len(fixed) or bytes(x & m for x, m in zip(code, mask)) != fixed:
        raise ValueError(f"{what} changed")
    return code


# --- Task 4: CPython 3.12 ELF, name reached only through a method table ------

PYTHON_SHA256 = "e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f"
PYTHON_CLUE = b"cpu_count"
# endbr64; push rbp; mov edi, imm32; mov rbp, rsp; call rel32; test eax, eax;
# jle +9; movsxd rdi, eax; pop rbp; jmp rel32; mov eax, imm32; pop rbp; ret.
# The whole function is this one run; the jle lands on the `mov eax, imm32`.
PYTHON_BODY = ("f30f1efa", "55", "bf", None, None, None, None, "4889e5", "e8", None, None,
               None, None, "85c0", "7e09", "4863f8", "5d", "e9", None, None, None, None,
               "b8", None, None, None, None, "5d", "c3")


def python_method_table(path):
    raw = authenticate(path, PYTHON_SHA256)
    elf = Elf64(raw)
    if struct.unpack_from("<H", raw, 16)[0] != 2:
        raise ValueError("expected a fixed-address ELF executable")
    clue_at = one(find_all(raw, b"\0" + PYTHON_CLUE + b"\0", 0, len(raw)), "exact name text") + 1
    clue_va = elf.address(clue_at)
    # Code: no absolute imm32 and no rip-relative disp32 at any byte offset of
    # the executable bytes forms the name's address.
    absolute = struct.pack("<I", clue_va)
    code_references = 0
    for offset, va, filesz in elf.loads(executable=True):
        code_references += len(find_all(raw, absolute, offset, offset + filesz))
        view = raw[offset:offset + filesz]
        # A disp32 at view index `at` reaches the name when it equals reach - at.
        reach = clue_va - va - 4
        for at in range(len(view) - 3):
            if view[at] == (reach - at) & 0xFF:
                if struct.unpack_from("<i", view, at)[0] == reach - at:
                    code_references += 1
    if code_references:
        raise ValueError("the name is referenced from code as well as from a table")
    # Data: exactly one aligned pointer-sized word in loaded, non-executable bytes.
    pointer = struct.pack("<Q", clue_va)
    records = []
    for offset, va, filesz in elf.loads(executable=False):
        records += [va + at - offset for at in find_all(raw, pointer, offset, offset + filesz)
                    if (va + at - offset) % 8 == 0]
    record = one(records, "pointer to the name in loaded data")
    at = elf.offset(record, 32)
    _, function, flags, padding, doc = struct.unpack_from("<QQiIQ", raw, at)
    if padding or not raw[elf.offset(doc)]:
        raise ValueError("record is not name, function, flags, documentation")
    # The neighbouring records have the same shape, so this is a table row.
    for row in (at - 32, at + 32):
        name, entry, _, _, _ = struct.unpack_from("<QQiIQ", raw, row)
        entry_at = elf.offset(entry, 4)
        if not raw[elf.offset(name)] or raw[entry_at:entry_at + 4] != b"\xf3\x0f\x1e\xfa":
            raise ValueError("neighbouring table record changed")
    start, end = elf.unwind_function(function)
    if start != function or end - start != sum(len(part or "00") // 2 for part in PYTHON_BODY):
        raise ValueError("unwind extent of the implementing function changed")
    code = masked(raw, elf.offset(function, end - start), PYTHON_BODY, "implementing function")
    load, call, fallback = 5, 13, 31
    target = function + call + 5 + struct.unpack_from("<i", code, call + 1)[0]
    if target != elf.import_stub(one(elf.jump_slots()["sysconf"], "sysconf jump slot")):
        raise ValueError("the function's one call does not reach the sysconf import")
    return {
        "task": "python-method-table", "input_sha256": PYTHON_SHA256,
        "clue": {"kind": "string reached through a table", "text": PYTHON_CLUE.decode("ascii"),
                 "address": hex(clue_va), "exact_occurrences": 1, "code_references": 0,
                 "aligned_data_pointers": 1, "import_called": "sysconf"},
        "function_extent": [hex(start), hex(end)],
        "hex_fields": ["method_record_address", "function_address", "fallback_object_address"],
        "answer": {
            "method_record_address": hex(record),
            "function_address": hex(function),
            "method_flags": flags,
            "library_call_argument": struct.unpack_from("<I", code, load + 1)[0],
            "fallback_object_address": hex(struct.unpack_from("<I", code, fallback + 1)[0]),
            "citations": {
                "argument_load": cite(function + load, code[load:load + 5]),
                "library_call": cite(function + call, code[call:call + 5]),
                "fallback_load": cite(function + fallback, code[fallback:fallback + 5]),
            },
        },
    }


# --- Task 5: Windows ntdll.dll PE, exported-name clue ------------------------

NTDLL_SHA256 = "651ac9041af8e6b5ebd331d53163244c0a27d36d1433f0f15cac1f28c5f2e82c"
NTDLL_CLUE = "RtlUniform"
# mov eax, [rcx]; mov r10, rcx; imul r9, rax, imm32; mov rax, imm64; add r9, imm32;
# mul r9; mov r8, r9; sub r8, rdx; shr r8, 1; add r8, rdx; shr r8, imm8;
# imul rcx, r8, imm32; sub r9, rcx; mov [r10], r9d; mov eax, r9d; ret.
# The function is this one run with no branch, and has no unwind record.
NTDLL_BODY = ("8b01", "4c8bd1", "4c69c8", None, None, None, None,
              "48b8", None, None, None, None, None, None, None, None,
              "4981c1", None, None, None, None, "49f7e1", "4d8bc1", "4c2bc2", "49d1e8",
              "4c03c2", "49c1e8", None, "4969c8", None, None, None, None,
              "4c2bc9", "45890a", "418bc1", "c3")


def ntdll_uniform(path):
    raw = authenticate(path, NTDLL_SHA256)
    pe = Pe64(raw)
    exports = pe.exports()
    function = exports[NTDLL_CLUE]
    if function is None:
        raise ValueError("the export is a forwarder")
    aliases = sorted(name for name, target in exports.items() if target == function)
    if not any(start <= function < start + size for _, start, size in pe.executable()):
        raise ValueError("export is outside executable bytes")
    at = pe.offset(function - pe.base, len(NTDLL_BODY))
    code = masked(raw, at, NTDLL_BODY, "exported function")
    if raw[at + len(code)] != 0xCC:
        raise ValueError("padding after the exported function changed")
    multiply, add, reduce, store = 5, 22, 48, 58
    multiplier, = struct.unpack_from("<i", code, multiply + 3)
    reciprocal, = struct.unpack_from("<Q", code, 14)
    increment, = struct.unpack_from("<i", code, add + 3)
    modulus, = struct.unpack_from("<i", code, reduce + 3)
    shift = code[47]
    if min(multiplier, increment, modulus) <= 0:
        raise ValueError("a sign-extended immediate is negative")
    # The reciprocal sequence must be an exact division by the modulus across
    # the values the multiply and add can produce from a 32-bit seed.
    top = 0xFFFFFFFF * multiplier + increment
    for value in (0, 1, modulus - 1, modulus, modulus + 1, 2 * modulus - 1, 2 * modulus,
                  top // 2, top - 1, top, *range(top % modulus, top, top // 4093)):
        high = value * reciprocal >> 64
        if (((value - high) >> 1) + high) >> shift != value // modulus:
            raise ValueError("reciprocal sequence is not a division by the modulus")
    return {
        "task": "ntdll-rtluniform", "input_sha256": NTDLL_SHA256,
        "clue": {"kind": "export", "name": NTDLL_CLUE, "names_at_the_address": aliases,
                 "forwarder": False},
        "function_extent": [hex(function), hex(function + len(code))],
        "hex_fields": ["function_address"],
        "answer": {
            "function_address": hex(function),
            "multiplier": multiplier,
            "increment": increment,
            "modulus": modulus,
            "citations": {
                "seed_multiply": cite(function + multiply, code[multiply:multiply + 7]),
                "increment_add": cite(function + add, code[add:add + 7]),
                "modulus_multiply": cite(function + reduce, code[reduce:reduce + 7]),
                "seed_store": cite(function + store, code[store:store + 3]),
            },
        },
    }


ORACLES = {"tar-syscall": tar_syscall, "notepad-bom": notepad_bom,
           "macho-asn1-depth": macho_depth,
           "python-method-table": python_method_table, "ntdll-rtluniform": ntdll_uniform}


if __name__ == "__main__":
    import json
    print(json.dumps(ORACLES[sys.argv[1]](sys.argv[2]), indent=2))
