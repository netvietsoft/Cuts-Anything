"""Holdout clue-to-code tasks as data: input, prompt, answer schema, oracle, stock routes.

Frozen 2026-12-02 before either tool was run on any of these questions. A
change to a prompt, a field, or an oracle makes a new task with a new name.
`python-method-table` and `ntdll-rtluniform` are a second batch, frozen the
same day after the first three had been run (see README.md).
"""

from oracles import (MACHO_SHA256, NOTEPAD_SHA256, NTDLL_SHA256, PYTHON_SHA256, TAR_SHA256,
                     ORACLES)

RULES = (
    " using only the configured subject MCP server. Begin with that file and a fresh "
    "analysis state. Do not use a shell, read the file directly, execute it, browse, or "
    "use another tool. "
)
CLOSE = (
    " Request original-byte evidence through the subject tools. Write cited bytes as hex "
    "in the order they are stored in the file. If unable to prove a field, use null "
    "rather than guessing."
)


def tar_prompt(path):
    return (
        f"Analyze the x86-64 Linux ELF executable at {path}" + RULES +
        "The program makes exactly one direct call to the imported C library function "
        "`syscall`, the raw system-call wrapper. Find that call. Report the entry address "
        "of the function that contains it, the address of the call instruction, the "
        "constant system-call number passed as the first argument, and the errno value the "
        "function compares against after a negative result to choose its fallback path. "
        "Give addresses as the file's own program headers state them, with no load bias. "
        "Cite the address and original instruction bytes for the instruction that loads "
        "the system-call number, the call instruction, and the errno comparison." + CLOSE
    )


def notepad_prompt(path):
    return (
        f"Analyze the x64 Windows executable at {path}" + RULES +
        "The program decides a text file's encoding from its leading bytes. One function "
        "reads the start of the file and compares the first two bytes, taken as a "
        "little-endian 16-bit value, with the constant 0xFEFF and with two other "
        "byte-order-mark constants. Functions that only load 0xFEFF to write a mark are "
        "not the answer. Report the preferred virtual address of the comparing function's "
        "entry, the largest byte count it requests from the file read, and, assuming the "
        "open and the read succeed and at least two bytes arrive, the value it "
        "returns when the first word is 0xFEFF, when it is 0xFFFE, and when the read "
        "returned more than two bytes whose first word is 0xBBEF and whose third byte "
        "matches the expected value; report that expected third byte too. Cite the "
        "preferred address and original instruction bytes for the instruction that loads "
        "the read size, each of the three word comparisons, and the third-byte comparison."
        + CLOSE
    )


def macho_prompt(path):
    return (
        f"Analyze the 64-bit arm64e Mach-O library at {path}" + RULES +
        "The library contains the exact original text `Max depth exceeded` followed by a "
        "line feed. Find the function that prints it. That function limits a nesting depth "
        "it receives as an argument. Report the function's entry address, the address of "
        "the text, the largest depth that is still accepted, the number of the "
        "general-purpose argument register that carries the depth on entry (0 for x0 "
        "through 7 for x7), and the function's return value when the depth is rejected. "
        "Give addresses as the file's own load commands state them. Cite the address and "
        "original instruction bytes for the depth comparison, the conditional branch taken "
        "for accepted depths, and the two instructions that form the address of the text."
        + CLOSE
    )


def python_prompt(path):
    return (
        f"Analyze the x86-64 Linux ELF executable at {path}" + RULES +
        "The program is a scripting-language interpreter. It offers scripts a built-in "
        "function under the exact name `cpu_count`. No instruction refers to that name. "
        "Its address is stored in a table of records of four 8-byte fields: a pointer to a "
        "name, a pointer to the native function that implements the name, a flags value, "
        "and a pointer to documentation text. Find the record whose name pointer is the "
        "address of the exact text `cpu_count`, not of a longer text that contains it, and "
        "the native function that record points to. Report the address of the record, the "
        "entry address of the native function, the record's flags value, the constant the "
        "function passes as the only argument of the one imported C library function it "
        "calls, and the address of the object the function returns when that call's result "
        "is not positive. Give addresses as the file's own program headers state them. "
        "Cite the address and original instruction bytes for the instruction that loads "
        "the library call's argument, the call instruction, and the instruction that loads "
        "the address of the object returned for a result that is not positive." + CLOSE
    )


def ntdll_prompt(path):
    return (
        f"Analyze the x64 Windows library at {path}" + RULES +
        "The library exports a function named `RtlUniform`. It is a pseudo-random number "
        "generator: it reads a 32-bit seed through its pointer argument, computes seed "
        "times a multiplier, plus an increment, modulo a modulus, stores the result back "
        "through the pointer and returns it. The function contains no division "
        "instruction; the modulus is the constant by which it multiplies the quotient "
        "before subtracting. Report the preferred virtual address of the function's entry "
        "and the multiplier, the increment and the modulus as integers. Cite the preferred "
        "address and original instruction bytes for the instruction that multiplies the "
        "seed by the multiplier, the instruction that adds the increment, the instruction "
        "that multiplies the quotient by the modulus, and the instruction that stores the "
        "new seed through the pointer." + CLOSE
    )


TASKS = {
    "python-method-table": {
        "fixture": "python3.12", "sha256": PYTHON_SHA256, "prompt": python_prompt,
        "clue_type": "string referenced only through a data table of function pointers",
        "required_tools": {"cuts": ["find_string", "xrefs", "instructions_at"],
                           "borer": ["load_binary", "strings", "xrefs", "read", "disassemble"]},
    },
    "ntdll-rtluniform": {
        "fixture": "ntdll.dll", "sha256": NTDLL_SHA256, "prompt": ntdll_prompt,
        "clue_type": "exported name of a leaf function with no unwind record",
        "required_tools": {"cuts": ["find_function", "instructions_at"],
                           "borer": ["load_binary", "symbols", "disassemble"]},
    },
    "tar-syscall": {
        "fixture": "tar", "sha256": TAR_SHA256, "prompt": tar_prompt,
        "clue_type": "import with a constant argument",
        "required_tools": {"cuts": ["find_function", "callers", "instructions_at"],
                           "borer": ["load_binary", "symbols", "xrefs", "disassemble"]},
    },
    "notepad-bom": {
        "fixture": "notepad.exe", "sha256": NOTEPAD_SHA256, "prompt": notepad_prompt,
        "clue_type": "constant",
        "required_tools": {"cuts": ["search_instructions", "function_at", "instructions_at"],
                           "borer": ["load_binary", "search", "function", "disassemble"]},
    },
    "macho-asn1-depth": {
        "fixture": "BootabilityBrain", "sha256": MACHO_SHA256, "prompt": macho_prompt,
        "clue_type": "string referenced directly by the implementing function",
        "required_tools": {"cuts": ["find_string", "instructions_at"],
                           "borer": ["load_binary", "find_function_by_string", "disassemble"]},
    },
}
for _name, _task in TASKS.items():
    _task["oracle"] = ORACLES[_name]


def strict(properties):
    return {"type": "object", "properties": properties,
            "required": list(properties), "additionalProperties": False}


def answer_schema(oracle):
    """Nullable strict schema with the oracle's own field names and kinds."""
    cite = strict({"address": {"type": ["string", "null"]}, "bytes": {"type": ["string", "null"]}})
    fields = {}
    for name, value in oracle["answer"].items():
        if name == "citations":
            fields[name] = strict({label: cite for label in value})
        elif name in oracle["hex_fields"]:
            fields[name] = {"type": ["string", "null"]}
        elif type(value) is int:
            fields[name] = {"type": ["integer", "null"]}
        else:
            raise ValueError(f"oracle field {name} has no schema kind")
    return strict(fields)
