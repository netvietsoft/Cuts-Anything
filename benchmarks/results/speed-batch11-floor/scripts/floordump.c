// LD_PRELOAD shim for the process floor: at exit, write to FLOORDUMP_OUT
//   == status   /proc/self/status
//   == mallinfo arena, in-use and free bytes of the main heap, bytes in mmapped chunks (mallinfo2)
//   == smaps    /proc/self/smaps
//   == pages    for every mapping backed by the executable: start, end, file offset, perms, and one character
//               per 4 KiB page ('1' resident, '0' not), read from /proc/self/pagemap
// File-backed pages are not reclaimed without memory pressure, so the pages resident at exit are the pages the
// run touched (plus what the kernel's fault-around mapped beside them).
// Build: gcc -O2 -fPIC -shared -o floordump.so floordump.c
#define _GNU_SOURCE
#include <fcntl.h>
#include <malloc.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void copyfile(FILE *out, const char *path) {
  FILE *f = fopen(path, "r"); if (!f) return;
  char buf[4096]; size_t n;
  while ((n = fread(buf, 1, sizeof buf, f)) > 0) fwrite(buf, 1, n, out);
  fclose(f);
}

__attribute__((destructor)) static void dump(void) {
  const char *path = getenv("FLOORDUMP_OUT");
  if (!path) return;
  FILE *out = fopen(path, "w"); if (!out) return;
  struct mallinfo2 mi = mallinfo2();
  fprintf(out, "== status\n"); copyfile(out, "/proc/self/status");
  fprintf(out, "== mallinfo\narena %zu\nin_use %zu\nfree %zu\nmmapped %zu\n", mi.arena, mi.uordblks, mi.fordblks, mi.hblkhd);
  fprintf(out, "== smaps\n"); copyfile(out, "/proc/self/smaps");
  fprintf(out, "== pages\n");
  char exe[4096]; ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
  if (n > 0) {
    exe[n] = 0;
    FILE *maps = fopen("/proc/self/maps", "r");
    int pm = open("/proc/self/pagemap", O_RDONLY);
    char line[8192];
    while (maps && pm >= 0 && fgets(line, sizeof line, maps)) {
      unsigned long a, b, off; char perms[8], dev[16], name[4096]; unsigned long ino; name[0] = 0;
      if (sscanf(line, "%lx-%lx %7s %lx %15s %lu %4095[^\n]", &a, &b, perms, &off, dev, &ino, name) < 6) continue;
      char *p = name; while (*p == ' ') p++;
      if (strcmp(p, exe) != 0) continue;
      fprintf(out, "%lx %lx %lx %s ", a, b, off, perms);
      for (unsigned long v = a; v < b; v += 4096) {
        uint64_t e = 0;
        if (pread(pm, &e, 8, (off_t)(v / 4096 * 8)) != 8) e = 0;
        fputc((e >> 63) & 1 ? '1' : '0', out);
      }
      fputc('\n', out);
    }
    if (maps) fclose(maps);
    if (pm >= 0) close(pm);
  }
  fclose(out);
}
