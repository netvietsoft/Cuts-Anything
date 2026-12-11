/* borer.h: Borer v0.3.0's decompiled text as compilable C, for the replay
 * harness. Borer prints C-like statements under a `// signature:` line with
 * types from its own analysis and the Windows SDK, registers it reads but
 * never declares, memory names `gN_<hex>`, and a few non-C forms the
 * translator rewrites (translate.py, borer_unit). This header gives the
 * names Borer leaves undeclared a meaning:
 *
 *  - the C99 fixed-width types and the Windows SDK types Borer prints;
 *  - entry-value variables for every register name (same rule as cuts's:
 *    an undeclared register is its value at entry);
 *  - published Windows SDK constants and macros (winerror.h, ntstatus.h)
 *    and the TEB layout (NtCurrentTeb, __readgsqword and friends);
 *  - vector types for Borer's SIMD spellings.
 * Constants are the documented SDK values, not Borer output. */
#ifndef BORER_H
#define BORER_H

typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef signed char int8_t;
typedef short int16_t;
typedef int int32_t;
typedef long long int64_t;
typedef unsigned __int128 uint128_t;
typedef __int128 int128_t;
typedef unsigned long long uintptr_t;
typedef long long intptr_t;
typedef unsigned long long size_t;
typedef long long ssize_t;
typedef unsigned short wchar_t;
typedef _Bool bool;
#define true 1
#define false 0
#define nullptr ((void *)0)
#define NULL ((void *)0)

typedef uint8_t u8x16 __attribute__((vector_size(16)));
typedef uint16_t u16x8 __attribute__((vector_size(16)));
typedef uint32_t u32x4 __attribute__((vector_size(16)));
typedef uint64_t u64x2 __attribute__((vector_size(16)));
typedef int8_t i8x16 __attribute__((vector_size(16)));
typedef int16_t i16x8 __attribute__((vector_size(16)));
typedef int32_t i32x4 __attribute__((vector_size(16)));
typedef int64_t i64x2 __attribute__((vector_size(16)));
typedef float f32x4 __attribute__((vector_size(16)));
typedef double f64x2 __attribute__((vector_size(16)));
typedef uint8_t u8x8 __attribute__((vector_size(8)));
typedef uint16_t u16x4 __attribute__((vector_size(8)));
typedef uint32_t u32x2 __attribute__((vector_size(8)));

/* Windows SDK scalar and pointer types. */
typedef uint8_t BYTE, BOOLEAN, UCHAR, CHAR8;
typedef char CHAR;
typedef uint16_t WORD, USHORT, WCHAR;
typedef int16_t SHORT;
typedef uint32_t DWORD, ULONG, UINT, ACCESS_MASK;
typedef int32_t LONG, INT, BOOL, HRESULT, NTSTATUS;
typedef uint64_t ULONG64, DWORD64, ULONGLONG, ULONG_PTR, SIZE_T, DWORD_PTR, UINT_PTR, WPARAM;
typedef int64_t LONG64, LONGLONG, LONG_PTR, INT_PTR, LPARAM, LRESULT;
typedef void *PVOID, *LPVOID, *HANDLE, *HMODULE, *HINSTANCE, *HWND, *HKEY, *HDC, *HMENU, *HICON, *HBITMAP,
    *HBRUSH, *HFONT, *HGLOBAL, *HLOCAL, *HRSRC, *PSID, *PCONTEXT, *PEXCEPTION_RECORD, *LPCVOID, *PCVOID;
typedef wchar_t *PWSTR, *LPWSTR, *PWCHAR;
typedef const wchar_t *PCWSTR, *LPCWSTR;
typedef char *PSTR, *LPSTR, *PCHAR;
typedef const char *PCSTR, *LPCSTR;
typedef uint8_t *PBYTE, *LPBYTE, *PUCHAR, *PBOOLEAN;
typedef uint16_t *PWORD, *PUSHORT;
typedef uint32_t *PDWORD, *LPDWORD, *PULONG;
typedef int32_t *PLONG, *PBOOL, *LPBOOL;
typedef uint64_t *PULONG64, *PULONG_PTR, *PSIZE_T, *PULONGLONG;
typedef int64_t *PLARGE_INTEGER;
typedef struct zb_unicode_string {
    uint16_t Length, MaximumLength;
    uint32_t pad;
    wchar_t *Buffer;
} UNICODE_STRING, *PUNICODE_STRING;
typedef const UNICODE_STRING *PCUNICODE_STRING;
typedef struct { uint32_t Data1; uint16_t Data2, Data3; uint8_t Data4[8]; } GUID, IID, CLSID;
typedef const GUID *REFGUID, *REFIID, *REFCLSID, *LPCGUID;
typedef GUID *LPGUID;

/* winerror.h and ntstatus.h values. */
#define S_OK 0
#define S_FALSE 1
#define E_NOTIMPL ((int32_t)0x80004001)
#define E_NOINTERFACE ((int32_t)0x80004002)
#define E_POINTER ((int32_t)0x80004003)
#define E_ABORT ((int32_t)0x80004004)
#define E_FAIL ((int32_t)0x80004005)
#define E_UNEXPECTED ((int32_t)0x8000FFFF)
#define E_ACCESSDENIED ((int32_t)0x80070005)
#define E_HANDLE ((int32_t)0x80070006)
#define E_OUTOFMEMORY ((int32_t)0x8007000E)
#define E_INVALIDARG ((int32_t)0x80070057)
#define E_BOUNDS ((int32_t)0x8000000B)
#define E_ILLEGAL_METHOD_CALL ((int32_t)0x8000000E)
#define E_NOT_SET ((int32_t)0x80070490)
#define E_NOT_SUFFICIENT_BUFFER ((int32_t)0x8007007A)
#define E_NOT_VALID_STATE ((int32_t)0x8007139F)
#define CLASS_E_NOAGGREGATION ((int32_t)0x80040110)
#define CLASS_E_CLASSNOTAVAILABLE ((int32_t)0x80040111)
#define REGDB_E_CLASSNOTREG ((int32_t)0x80040154)
#define ERROR_SUCCESS 0
#define NO_ERROR 0
#define ERROR_INVALID_FUNCTION 1
#define ERROR_FILE_NOT_FOUND 2
#define ERROR_PATH_NOT_FOUND 3
#define ERROR_ACCESS_DENIED 5
#define ERROR_INVALID_HANDLE 6
#define ERROR_NOT_ENOUGH_MEMORY 8
#define ERROR_INVALID_DATA 13
#define ERROR_OUTOFMEMORY 14
#define ERROR_NOT_SUPPORTED 50
#define ERROR_INVALID_PARAMETER 87
#define ERROR_INSUFFICIENT_BUFFER 122
#define ERROR_INVALID_NAME 123
#define ERROR_MOD_NOT_FOUND 126
#define ERROR_PROC_NOT_FOUND 127
#define ERROR_ALREADY_EXISTS 183
#define ERROR_MORE_DATA 234
#define ERROR_NO_MORE_ITEMS 259
#define ERROR_ARITHMETIC_OVERFLOW 534
#define ERROR_NOT_FOUND 1168
#define ERROR_CANCELLED 1223
#define ERROR_INVALID_STATE 5023
#define STATUS_SUCCESS 0
#define STATUS_BUFFER_OVERFLOW ((int32_t)0x80000005)
#define STATUS_NO_MORE_ENTRIES ((int32_t)0x8000001A)
#define STATUS_UNSUCCESSFUL ((int32_t)0xC0000001)
#define STATUS_NOT_IMPLEMENTED ((int32_t)0xC0000002)
#define STATUS_INVALID_INFO_CLASS ((int32_t)0xC0000003)
#define STATUS_INFO_LENGTH_MISMATCH ((int32_t)0xC0000004)
#define STATUS_ACCESS_VIOLATION ((int32_t)0xC0000005)
#define STATUS_INVALID_HANDLE ((int32_t)0xC0000008)
#define STATUS_INVALID_PARAMETER ((int32_t)0xC000000D)
#define STATUS_NO_MEMORY ((int32_t)0xC0000017)
#define STATUS_ACCESS_DENIED ((int32_t)0xC0000022)
#define STATUS_BUFFER_TOO_SMALL ((int32_t)0xC0000023)
#define STATUS_OBJECT_TYPE_MISMATCH ((int32_t)0xC0000024)
#define STATUS_OBJECT_NAME_INVALID ((int32_t)0xC0000033)
#define STATUS_OBJECT_NAME_NOT_FOUND ((int32_t)0xC0000034)
#define STATUS_OBJECT_NAME_COLLISION ((int32_t)0xC0000035)
#define STATUS_INTEGER_OVERFLOW ((int32_t)0xC0000095)
#define STATUS_INSUFFICIENT_RESOURCES ((int32_t)0xC000009A)
#define STATUS_NOT_SUPPORTED ((int32_t)0xC00000BB)
#define STATUS_INTERNAL_ERROR ((int32_t)0xC00000E5)
#define STATUS_INVALID_PARAMETER_1 ((int32_t)0xC00000EF)
#define STATUS_INVALID_PARAMETER_2 ((int32_t)0xC00000F0)
#define STATUS_INVALID_PARAMETER_3 ((int32_t)0xC00000F1)
#define STATUS_NOT_FOUND ((int32_t)0xC0000225)
#define STATUS_INVALID_DEVICE_STATE ((int32_t)0xC0000184)
#define STATUS_STACK_BUFFER_OVERRUN ((int32_t)0xC0000409)
#define STATUS_ASSERTION_FAILURE ((int32_t)0xC0000420)
#define INVALID_HANDLE_VALUE ((void *)-1)
#define FORMAT_MESSAGE_ALLOCATE_BUFFER 0x100
#define FORMAT_MESSAGE_IGNORE_INSERTS 0x200
#define FORMAT_MESSAGE_FROM_STRING 0x400
#define FORMAT_MESSAGE_FROM_HMODULE 0x800
#define FORMAT_MESSAGE_FROM_SYSTEM 0x1000
#define FORMAT_MESSAGE_ARGUMENT_ARRAY 0x2000
#define CLSCTX_INPROC_SERVER 0x1
#define CLSCTX_INPROC_HANDLER 0x2
#define CLSCTX_LOCAL_SERVER 0x4
#define CLSCTX_REMOTE_SERVER 0x10
#define CLSCTX_ALL 0x17
#define CLSCTX_SERVER 0x15
#define REG_NONE 0
#define REG_SZ 1
#define REG_EXPAND_SZ 2
#define REG_BINARY 3
#define REG_DWORD 4
#define REG_MULTI_SZ 7
#define REG_QWORD 11
#define HKEY_CLASSES_ROOT ((HKEY)(uintptr_t)(int32_t)0x80000000)
#define HKEY_CURRENT_USER ((HKEY)(uintptr_t)(int32_t)0x80000001)
#define HKEY_LOCAL_MACHINE ((HKEY)(uintptr_t)(int32_t)0x80000002)
#define HKEY_USERS ((HKEY)(uintptr_t)(int32_t)0x80000003)
#define KEY_QUERY_VALUE 0x1
#define KEY_SET_VALUE 0x2
#define KEY_READ 0x20019
#define KEY_WRITE 0x20006
#define KEY_WOW64_64KEY 0x100
#define GENERIC_READ 0x80000000u
#define GENERIC_WRITE 0x40000000u
#define GENERIC_EXECUTE 0x20000000u
#define GENERIC_ALL 0x10000000u
#define FILE_SHARE_READ 1
#define FILE_SHARE_WRITE 2
#define FILE_SHARE_DELETE 4
#define CREATE_NEW 1
#define CREATE_ALWAYS 2
#define OPEN_EXISTING 3
#define OPEN_ALWAYS 4
#define TRUNCATE_EXISTING 5
#define FILE_ATTRIBUTE_NORMAL 0x80
#define INFINITE 0xFFFFFFFFu
#define WAIT_OBJECT_0 0
#define WAIT_TIMEOUT 258
#define WAIT_FAILED 0xFFFFFFFFu
#define MEM_COMMIT 0x1000
#define MEM_RESERVE 0x2000
#define MEM_RELEASE 0x8000
#define PAGE_READWRITE 0x04
#define PAGE_EXECUTE_READWRITE 0x40
#define CP_ACP 0
#define CP_UTF8 65001
#define MB_OK 0
#define MB_OKCANCEL 0x1
#define MB_YESNOCANCEL 0x3
#define MB_YESNO 0x4
#define MB_ICONERROR 0x10
#define MB_ICONHAND 0x10
#define MB_ICONQUESTION 0x20
#define MB_ICONWARNING 0x30
#define MB_ICONEXCLAMATION 0x30
#define MB_ICONINFORMATION 0x40
#define MB_ICONASTERISK 0x40
#define IDOK 1
#define IDCANCEL 2
#define IDYES 6
#define IDNO 7
#define STATUS_GUARD_PAGE_VIOLATION ((int32_t)0x80000001)
#define STATUS_BREAKPOINT ((int32_t)0x80000003)
#define STATUS_PENDING 0x103
#define STATUS_TIMEOUT 0x102
#define REG_OPTION_NON_VOLATILE 0
#define REG_OPTION_VOLATILE 1
#define REG_CREATED_NEW_KEY 1
#define REG_OPENED_EXISTING_KEY 2
#define WM_DESTROY 0x2
#define WM_SETTEXT 0xC
#define WM_GETTEXT 0xD
#define WM_CLOSE 0x10
#define WM_COMMAND 0x111
#define WM_USER 0x400
#define SW_HIDE 0
#define SW_SHOW 5
#define HEAP_ZERO_MEMORY 0x8
#define LMEM_FIXED 0
#define LMEM_ZEROINIT 0x40
#define LPTR 0x40
#define GMEM_MOVEABLE 0x2
#define TRUE 1
#define FALSE 0

/* POSIX and C library values (Linux x86-64 and AArch64 share these). */
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#define EOF (-1)
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0100
#define O_EXCL 0200
#define O_NOCTTY 0400
#define O_TRUNC 01000
#define O_APPEND 02000
#define O_NONBLOCK 04000
#define O_DIRECTORY 0200000
#define O_NOFOLLOW 0400000
#define O_CLOEXEC 02000000
#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_REMOVEDIR 0x200
#define EPERM 1
#define ENOENT 2
#define EINTR 4
#define EIO 5
#define EBADF 9
#define EAGAIN 11
#define ENOMEM 12
#define EACCES 13
#define EEXIST 17
#define ENOTDIR 20
#define EISDIR 21
#define EINVAL 22
#define ENOSPC 28
#define ERANGE 34
#define ENOSYS 38
#define ENOTEMPTY 39
#define ELOOP 40
#define EOVERFLOW 75
#define S_IFMT 0170000
#define S_IFDIR 0040000
#define S_IFREG 0100000
#define S_IFLNK 0120000
#define S_IFCHR 0020000
#define S_IFBLK 0060000
#define S_IFIFO 0010000
#define S_IFSOCK 0140000
#define SIGINT 2
#define SIGKILL 9
#define SIGPIPE 13
#define SIGTERM 15
#define INT_MAX 2147483647
#define INT_MIN (-2147483647 - 1)
#define UINT_MAX 4294967295U
#define LONG_MAX 9223372036854775807LL
#define LONG_MIN (-9223372036854775807LL - 1)
#define ULONG_MAX 18446744073709551615ULL
#define SIZE_MAX 18446744073709551615ULL
#define INT64_MAX 9223372036854775807LL
#define INT64_MIN (-9223372036854775807LL - 1)
#define INT32_MAX 2147483647
#define INT32_MIN (-2147483647 - 1)
#define UINT32_MAX 4294967295U
#define UINT64_MAX 18446744073709551615ULL

/* Segment bases Borer reads as `fs` and `gs`. */
#define fs (zr_entry.fs_base)
#define gs (zr_entry.gs_base)
#define HRESULT_FROM_WIN32(x) ((int32_t)(x) <= 0 ? (int32_t)(x) : (int32_t)(((uint32_t)(x) & 0xFFFF) | 0x80070000))
#define HRESULT_FROM_NT(x) ((int32_t)((uint32_t)(x) | 0x10000000))
#define SUCCEEDED(x) ((int32_t)(x) >= 0)
#define FAILED(x) ((int32_t)(x) < 0)
#define NT_SUCCESS(x) ((int32_t)(x) >= 0)

/* ------------------------------------------------------- entry registers */
static uint64_t rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15, rip;
static uint64_t x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18,
    x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp, lr, fp;
static uint128_t xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7;
static uint64_t retaddr;

static void zr_shim_enter(void) {
    const zr_u64 *g = zr_entry.gpr;
#if defined(__x86_64__)
    rax = g[0], rcx = g[1], rdx = g[2], rbx = g[3], rsp = g[4], rbp = g[5], rsi = g[6], rdi = g[7];
    r8 = g[8], r9 = g[9], r10 = g[10], r11 = g[11], r12 = g[12], r13 = g[13], r14 = g[14], r15 = g[15];
    rip = zr_entry.pc;
    retaddr = *(uint64_t *)rsp;
#else
    uint64_t *x[31] = {&x0, &x1, &x2, &x3, &x4, &x5, &x6, &x7, &x8, &x9, &x10, &x11, &x12, &x13, &x14, &x15,
                       &x16, &x17, &x18, &x19, &x20, &x21, &x22, &x23, &x24, &x25, &x26, &x27, &x28, &x29, &x30};
    for (int i = 0; i < 31; i++) *x[i] = g[i];
    sp = g[31], lr = x30, fp = x29, retaddr = x30;
#endif
}

static int zb_same(const char *a, const char *b) {
    while (*a && *a == *b) a++, b++;
    return *a == *b;
}
/* The entry value of the register a declared-but-unset local is named after. */
static uint64_t zb_entry_reg(const char *name) {
    static const char *const x64[] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                      "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
#if defined(__x86_64__)
    for (int i = 0; i < 16; i++)
        if (zb_same(name, x64[i])) return zr_entry.gpr[i];
#else
    (void)x64;
    if (name[0] == 'x') {
        int v = 0;
        for (const char *c = name + 1; *c; c++) v = v * 10 + (*c - '0');
        if (v < 31) return zr_entry.gpr[v];
    }
    if (zb_same(name, "sp")) return zr_entry.gpr[31];
    if (zb_same(name, "lr")) return zr_entry.gpr[30];
    if (zb_same(name, "fp")) return zr_entry.gpr[29];
#endif
    return 0;
}

/* Borer's unknown value marker: reading it ends the run (cuts's unknowns
 * are treated the same way). */
#define zb_unknown(name) (zr_stop("unknown value " name), (uint64_t)0)
/* A function's value as data: `name` decays to its address. */
typedef zr_u64 zb_code(void);
typedef zr_u64 (*zb_fnptr)();
/* `f__rdx(args)`: what f leaves in rdx. A recorded callee leaves rdx as the
 * caller set it, which is an argument register in both conventions. */
static uint64_t zb_rdx_after(const zr_u64 *args, zr_u64 n) {
    zr_u64 index = zr_abi == ZR_ABI_MS ? 2 : 3;
    if (n < index) zr_stop("borer second result of a call without that argument");
    return args[index];
}
#define zb_second_result(...) zb_rdx_after((zr_u64[]){0, ##__VA_ARGS__}, ZR_NARGS(__VA_ARGS__))

/* --------------------------------------------------- thread environment */
typedef struct zb_nt_tib {
    void *ExceptionList;               /* 0x00 */
    void *StackBase;                   /* 0x08 */
    void *StackLimit;                  /* 0x10 */
    void *SubSystemTib;                /* 0x18 */
    void *FiberData;                   /* 0x20 */
    void *ArbitraryUserPointer;        /* 0x28 */
    struct zb_nt_tib *Self;            /* 0x30 */
} NT_TIB, *PNT_TIB;
typedef struct zb_teb {
    NT_TIB NtTib;                      /* 0x00 */
    void *EnvironmentPointer;          /* 0x38 */
    void *ClientId[2];                 /* 0x40 */
    void *ActiveRpcHandle;             /* 0x50 */
    void *ThreadLocalStoragePointer;   /* 0x58 */
    void *ProcessEnvironmentBlock;     /* 0x60 */
    uint32_t LastErrorValue;           /* 0x68 */
} TEB, *PTEB;
#define NtCurrentTeb() ((TEB *)(uintptr_t)zr_entry.gs_base)
#define NtCurrentPeb() ((void *)NtCurrentTeb()->ProcessEnvironmentBlock)
#define __readgsqword(o) (*(uint64_t *)(uintptr_t)(zr_entry.gs_base + (o)))
#define __readgsdword(o) (*(uint32_t *)(uintptr_t)(zr_entry.gs_base + (o)))
#define __readgsword(o) (*(uint16_t *)(uintptr_t)(zr_entry.gs_base + (o)))
#define __readgsbyte(o) (*(uint8_t *)(uintptr_t)(zr_entry.gs_base + (o)))
#define __writegsqword(o, v) (*(uint64_t *)(uintptr_t)(zr_entry.gs_base + (o)) = (v))
#define __writegsdword(o, v) (*(uint32_t *)(uintptr_t)(zr_entry.gs_base + (o)) = (v))
#define __readfsqword(o) (*(uint64_t *)(uintptr_t)(zr_entry.fs_base + (o)))
#define __readfsdword(o) (*(uint32_t *)(uintptr_t)(zr_entry.fs_base + (o)))
#define _byteswap_ushort(x) __builtin_bswap16(x)
#define _byteswap_ulong(x) __builtin_bswap32(x)
#define _byteswap_uint64(x) __builtin_bswap64(x)
#define _rotl(x, n) ((uint32_t)(((uint32_t)(x) << ((n) & 31)) | ((uint32_t)(x) >> ((32 - ((n) & 31)) & 31))))
#define _rotr(x, n) ((uint32_t)(((uint32_t)(x) >> ((n) & 31)) | ((uint32_t)(x) << ((32 - ((n) & 31)) & 31))))
#define _rotl64(x, n) ((uint64_t)(((uint64_t)(x) << ((n) & 63)) | ((uint64_t)(x) >> ((64 - ((n) & 63)) & 63))))
#define _rotr64(x, n) ((uint64_t)(((uint64_t)(x) >> ((n) & 63)) | ((uint64_t)(x) << ((64 - ((n) & 63)) & 63))))
#define __popcnt(x) __builtin_popcount(x)
#define __popcnt64(x) __builtin_popcountll(x)

/* Borer's spellings of locked and system instructions. The first operand
 * of the atomics is the memory operand as an lvalue. */
#define zb_atomic(op, lv, v) ((lv) op (v))
#define atomic_add32(lv, v) zb_atomic(+=, lv, v)
#define atomic_add64(lv, v) zb_atomic(+=, lv, v)
#define atomic_sub32(lv, v) zb_atomic(-=, lv, v)
#define atomic_sub64(lv, v) zb_atomic(-=, lv, v)
#define atomic_and32(lv, v) zb_atomic(&=, lv, v)
#define atomic_and64(lv, v) zb_atomic(&=, lv, v)
#define atomic_or32(lv, v) zb_atomic(|=, lv, v)
#define atomic_or64(lv, v) zb_atomic(|=, lv, v)
#define atomic_xor32(lv, v) zb_atomic(^=, lv, v)
#define atomic_xor64(lv, v) zb_atomic(^=, lv, v)
#define atomic_inc32(lv) zb_atomic(+=, lv, 1)
#define atomic_inc64(lv) zb_atomic(+=, lv, 1)
#define atomic_dec32(lv) zb_atomic(-=, lv, 1)
#define atomic_dec64(lv) zb_atomic(-=, lv, 1)
/* xadd: add, the old value is the result. */
#define xadd8(lv, v) ({ uint8_t zb_o = (lv); (lv) = (uint8_t)(zb_o + (v)); zb_o; })
#define xadd16(lv, v) ({ uint16_t zb_o = (lv); (lv) = (uint16_t)(zb_o + (v)); zb_o; })
#define xadd32(lv, v) ({ uint32_t zb_o = (lv); (lv) = (uint32_t)(zb_o + (v)); zb_o; })
#define xadd64(lv, v) ({ uint64_t zb_o = (lv); (lv) = (uint64_t)(zb_o + (v)); zb_o; })
#define xchg32(lv, v) ({ uint32_t zb_o = (lv); (lv) = (v); zb_o; })
#define xchg64(lv, v) ({ uint64_t zb_o = (lv); (lv) = (v); zb_o; })
/* cmpxchg: store new when the memory holds expected; the old value is the result. */
#define cmpxchg8(lv, expected, new) ({ uint8_t zb_o = (lv); if (zb_o == (uint8_t)(expected)) (lv) = (new); zb_o; })
#define cmpxchg16(lv, expected, new) ({ uint16_t zb_o = (lv); if (zb_o == (uint16_t)(expected)) (lv) = (new); zb_o; })
#define cmpxchg32(lv, expected, new) ({ uint32_t zb_o = (lv); if (zb_o == (uint32_t)(expected)) (lv) = (new); zb_o; })
#define cmpxchg64(lv, expected, new) ({ uint64_t zb_o = (lv); if (zb_o == (uint64_t)(expected)) (lv) = (new); zb_o; })
#if defined(__x86_64__)
static uint32_t zb_cpuid(uint32_t leaf, uint32_t sub, int reg) {
    uint32_t r[4];
    __asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(leaf), "c"(sub));
    return r[reg];
}
#define cpuid_eax(l, s) zb_cpuid((uint32_t)(l), (uint32_t)(s), 0)
#define cpuid_ebx(l, s) zb_cpuid((uint32_t)(l), (uint32_t)(s), 1)
#define cpuid_ecx(l, s) zb_cpuid((uint32_t)(l), (uint32_t)(s), 2)
#define cpuid_edx(l, s) zb_cpuid((uint32_t)(l), (uint32_t)(s), 3)
static uint64_t zb_xgetbv(uint32_t index) {
    uint32_t lo, hi;
    __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(index));
    return ((uint64_t)hi << 32) | lo;
}
#define xgetbv(i) zb_xgetbv((uint32_t)(i))
#define cpuid(l, s) zb_cpuid((uint32_t)(l), (uint32_t)(s), 0)
#endif
#define __interrupt(n) zr_stop("borer __interrupt")

/* Structured exception handling as Borer prints it: the guarded block runs;
 * a handler runs only for an exception, which no replayed input raises in
 * the text (a fault ends the run); a termination handler always runs. */
#define __try if (1)
#define __except(filter) else if (0)
#define __finally

/* More documented SDK and POSIX values Borer leaves undeclared. */
#define STATUS_CANCELLED ((int32_t)0xC0000120)
#define STATUS_ENTRYPOINT_NOT_FOUND ((int32_t)0xC0000139)
#define STATUS_NO_SUCH_FILE ((int32_t)0xC000000F)
#define STATUS_INVALID_ADDRESS ((int32_t)0xC0000141)
#define EXCEPTION_MSVC_CPLUSPLUS ((int32_t)0xE06D7363)
#define ProcessBreakOnTermination 29
#define PAGE_NOACCESS 0x01
#define PAGE_READONLY 0x02
#define PAGE_EXECUTE 0x10
#define PAGE_EXECUTE_READ 0x20
#define F_OK 0
#define X_OK 1
#define W_OK 2
#define R_OK 4
typedef void *HIMAGELIST;
typedef struct zb_runtime_function {
    uint32_t BeginAddress, EndAddress, UnwindData;
} RUNTIME_FUNCTION, *PRUNTIME_FUNCTION;

#endif
