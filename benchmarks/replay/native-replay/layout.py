"""Fixed addresses of the replay harness. They must match harness/zr_runtime.h."""

PAGE = 0x1000
MIN_MAP = 0x10000  # Linux vm.mmap_min_addr default: lower pages cannot be mapped

BUF_BASE = 0x3E00000000
BUF_COUNT = 4
BUF_SLOT = 0x10000
BUF_DATA = 0x1000
BUF_SIZE = 0x4000
BUF_ARG = 0x2000
STK_BASE = 0x3E10000000
STK_SIZE = 0x40000
STK_ENTRY = STK_BASE + 0x30000
TEB_BASE = 0x3E20000000
TLS_BASE = 0x3E30000000
FS_BASE = TLS_BASE + 0x10000
G_BASE = 0x3E40000000
TRAP_BASE = 0x3E60000000
DATA_IMPORT_BASE = TRAP_BASE + 0x100000
TRAP_LIMIT = 0x40000  # import trap slots
# The stack a C text runs on (fresh, so a local the text never sets reads as zero) and the
# arena of the harness's buffers: fixed, so no address a run can observe depends on where the
# host put the process.
HSTK_BASE = 0x3E70000000
HSTK_SIZE = 0x800000
ARENA_BASE = 0x3E80000000
ARENA_SIZE = 0x1000000000
# A trap no import uses: some input words point here, so a call through a
# pointer loaded from the inputs lands on a recorded "function".
INDIRECT_TARGET = TRAP_BASE + TRAP_LIMIT - 0x40

ABI_MS, ABI_SYSV, ABI_A64 = 1, 2, 3

# Harness executables are linked here, far from every image and fixed block.
HARNESS_IMAGE_BASE = 0x5000000000


def buffer_address(index, offset=BUF_ARG):
    return BUF_BASE + index * BUF_SLOT + BUF_DATA + offset


# Register files in the order of struct zr_regs.gpr.
X64_REGS = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
A64_REGS = [f"x{i}" for i in range(31)] + ["sp"]
ARGS = {
    ABI_MS: ["rcx", "rdx", "r8", "r9"],
    ABI_SYSV: ["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
    ABI_A64: [f"x{i}" for i in range(8)],
}
# Byte offset of the first stack-passed argument from the entry stack pointer.
STACK_ARG0 = {ABI_MS: 0x28, ABI_SYSV: 0x8, ABI_A64: 0x0}
