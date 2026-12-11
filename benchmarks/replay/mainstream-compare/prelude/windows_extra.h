/* Windows SDK names that Ghidra's and angr's type libraries print and shims/borer.h does not
   define. Each is the SDK's own definition reduced to what replay needs: handle and pointer
   types are pointers, integer types keep their SDK width. Identical typedef redefinitions
   are valid C11, so overlaps with borer.h are harmless. */
#ifndef ZM_WINDOWS_EXTRA_H
#define ZM_WINDOWS_EXTRA_H
typedef __builtin_va_list va_list;
typedef int32_t *LPINT, *PINT;
typedef uint16_t *LPWORD, *PWORD;
typedef uint8_t BYTE, *LPBYTE, *PBYTE;
typedef uint64_t *PULONGLONG, *PDWORD64, *PSIZE_T;
typedef void *PTP_TIMER, *PTP_WORK, *PTP_WAIT, *PTP_POOL, *PTP_CALLBACK_INSTANCE, *FARPROC, *LPSECURITY_ATTRIBUTES,
    *PSECURITY_ATTRIBUTES, *PSRWLOCK, *PCRITICAL_SECTION, *LPCRITICAL_SECTION, *LPHANDLE, *PHANDLE, *LPSIZE, *PSIZE,
    *PFILETIME, *LPFILETIME, *LPPOINT, *PPOINT, *LPRECT, *PRECT, *LPMSG, *PMSG, *LPOVERLAPPED, *PSLIST_HEADER,
    *LPCVOID, *PCVOID, *HGLOBAL, *HLOCAL, *HRSRC, *HFONT, *HBRUSH, *HPEN, *HCURSOR, *HACCEL, *HRGN, *HGDIOBJ,
    *LPSTARTUPINFOW, *LPPROCESS_INFORMATION, *PVECTORED_EXCEPTION_HANDLER, *PEXCEPTION_POINTERS, *PCONTEXT;
/* glibc/POSIX typedef names Ghidra's and angr's type libraries print. */
typedef struct _IO_FILE FILE;
typedef int64_t __off_t, __off64_t, off_t, __ssize_t, ssize_t, __time_t, time_t, __blkcnt_t, __blksize_t;
typedef uint64_t __dev_t, __ino_t, __nlink_t, __ino64_t;
typedef uint32_t __uid_t, __gid_t, __mode_t, uid_t, gid_t, mode_t, __socklen_t, socklen_t, wint_t;
typedef int32_t __pid_t, pid_t, __clockid_t;
typedef void (*__sighandler_t)(int);
/* Implicit integer/pointer conversions are how these tools' texts use untyped values
   (GNU C semantics); clang 15+ makes them errors by default. */
#pragma clang diagnostic ignored "-Wint-conversion"
#pragma clang diagnostic ignored "-Wincompatible-pointer-types"
#endif
