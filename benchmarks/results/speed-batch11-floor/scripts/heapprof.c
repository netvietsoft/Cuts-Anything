// LD_PRELOAD heap profiler for the unmodified release binary (glibc malloc underneath).
// Tracks exact live heap bytes (malloc_usable_size) and a byte-sampled attribution of the live bytes to
// allocation call stacks. Each time the live total reaches a new high (in steps of HEAPPROF_STEP bytes) it
// snapshots every site's live bytes. At exit it writes the snapshot of the highest point, with
// /proc/self/status and /proc/self/maps, to HEAPPROF_OUT.
// Build: gcc -O2 -fPIC -shared -o heapprof.so heapprof.c -ldl -lpthread
#define _GNU_SOURCE
#include <dlfcn.h>
#include <execinfo.h>
#include <malloc.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

#define MAXF 40
#define NSITES (1u << 18)
#define NPTRS (1u << 22)

static void *(*real_malloc)(size_t);
static void (*real_free)(void *);
static void *(*real_calloc)(size_t, size_t);
static void *(*real_realloc)(void *, size_t);
static int (*real_posix_memalign)(void **, size_t, size_t);
static void *(*real_aligned_alloc)(size_t, size_t);
static void *(*real_memalign)(size_t, size_t);

typedef struct { void *frames[MAXF]; int n; uint64_t hash; int64_t live; int64_t at_peak; int64_t total; } site_t;
typedef struct { uintptr_t ptr; uint32_t site; uint32_t pad; uint64_t weight; } slot_t;

static site_t *sites;
static slot_t *ptrs;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int64_t live_bytes, peak_bytes, snap_bytes;
static _Atomic uint64_t n_allocs, total_alloc;
static int64_t peak_rss_pages, peak_shared_pages, sampled_at_peak;
static uint64_t interval = 4096, step = 262144;
static int keyf = MAXF; static uint64_t site_overflow, sites_used;
static __thread int inside;
static __thread uint64_t counter;
static int ready;
static char boot[65536]; static size_t boot_used;

static void *mapmem(size_t n) {
  extern void *mmap(void *, size_t, int, int, int, long);
  void *p = mmap(0, n, 3, 0x22, -1, 0);
  return p;
}

static void init(void) {
  if (ready) return;
  inside++;
  real_malloc = dlsym(RTLD_NEXT, "malloc");
  real_free = dlsym(RTLD_NEXT, "free");
  real_calloc = dlsym(RTLD_NEXT, "calloc");
  real_realloc = dlsym(RTLD_NEXT, "realloc");
  real_posix_memalign = dlsym(RTLD_NEXT, "posix_memalign");
  real_aligned_alloc = dlsym(RTLD_NEXT, "aligned_alloc");
  real_memalign = dlsym(RTLD_NEXT, "memalign");
  sites = mapmem(sizeof(site_t) * NSITES);
  ptrs = mapmem(sizeof(slot_t) * NPTRS);
  const char *e = getenv("HEAPPROF_INTERVAL"); if (e) interval = strtoull(e, 0, 10);
  e = getenv("HEAPPROF_STEP"); if (e) step = strtoull(e, 0, 10);
  e = getenv("HEAPPROF_KEYF"); if (e) keyf = atoi(e);
  void *tmp[4]; backtrace(tmp, 4);
  ready = 1;
  inside--;
}

static void read_statm(int64_t *rss, int64_t *shared) {
  int fd = open("/proc/self/statm", O_RDONLY);
  char buf[128]; *rss = *shared = 0;
  if (fd < 0) return;
  int n = read(fd, buf, sizeof buf - 1); close(fd);
  if (n <= 0) return;
  buf[n] = 0; long a, b, c;
  if (sscanf(buf, "%ld %ld %ld", &a, &b, &c) == 3) { *rss = b; *shared = c; }
}

static uint32_t site_of(void **frames, int n) {
  uint64_t h = 1469598103934665603ull;
  int kn = n < keyf ? n : keyf;
  for (int i = 0; i < kn; i++) { h ^= (uintptr_t)frames[i]; h *= 1099511628211ull; }
  if (!h) h = 1;
  uint32_t i = (uint32_t)(h >> 20) & (NSITES - 1);
  for (unsigned probe = 0; probe < NSITES; probe++, i = (i + 1) & (NSITES - 1)) {
    if (sites[i].hash == h) return i;
    if (sites[i].hash == 0) {
      sites_used++; sites[i].hash = h; sites[i].n = n; memcpy(sites[i].frames, frames, n * sizeof(void *));
      return i;
    }
  }
  site_overflow++;
  return 0;
}

static inline uint32_t ph(uintptr_t p) { return (uint32_t)((p * 0x9E3779B97F4A7C15ull) >> 42) & (NPTRS - 1); }

static void ptr_insert(uintptr_t p, uint32_t site, uint64_t w) {
  uint32_t i = ph(p);
  while (ptrs[i].ptr) i = (i + 1) & (NPTRS - 1);
  ptrs[i].ptr = p; ptrs[i].site = site; ptrs[i].weight = w;
}

static int ptr_remove(uintptr_t p, uint32_t *site, uint64_t *w) {
  uint32_t i = ph(p);
  while (ptrs[i].ptr && ptrs[i].ptr != p) i = (i + 1) & (NPTRS - 1);
  if (!ptrs[i].ptr) return 0;
  *site = ptrs[i].site; *w = ptrs[i].weight;
  uint32_t j = i;
  for (;;) {
    j = (j + 1) & (NPTRS - 1);
    if (!ptrs[j].ptr) break;
    uint32_t k = ph(ptrs[j].ptr);
    if ((i <= j) ? (k <= i || k > j) : (k <= i && k > j)) { ptrs[i] = ptrs[j]; i = j; }
  }
  ptrs[i].ptr = 0;
  return 1;
}

static _Atomic uint64_t sampled_live;

static void on_alloc(void *p, size_t req) {
  if (!p || inside || !ready) return;
  size_t sz = malloc_usable_size(p);
  int64_t live = atomic_fetch_add(&live_bytes, (int64_t)sz) + (int64_t)sz;
  atomic_fetch_add(&n_allocs, 1); atomic_fetch_add(&total_alloc, sz);
  uint64_t w = 0;
  if (sz >= interval) w = sz;
  else { counter += sz; if (counter >= interval) { counter -= interval; w = interval; } }
  int snap = live > atomic_load(&snap_bytes) + (int64_t)step;
  if (!w && !snap) return;
  inside++;
  void *frames[MAXF + 2]; int n = 0;
  if (w) n = backtrace(frames, MAXF + 2);
  pthread_mutex_lock(&mu);
  if (w) {
    uint32_t s = site_of(frames + 2, n > 2 ? n - 2 : 0);
    sites[s].live += w; sites[s].total += w;
    ptr_insert((uintptr_t)p, s, w);
    atomic_fetch_add(&sampled_live, w);
  }
  if (live > atomic_load(&snap_bytes) + (int64_t)step) {
    atomic_store(&snap_bytes, live);
    for (unsigned i = 0; i < NSITES; i++) if (sites[i].hash) sites[i].at_peak = sites[i].live;
    sampled_at_peak = atomic_load(&sampled_live);
    read_statm(&peak_rss_pages, &peak_shared_pages);
  }
  pthread_mutex_unlock(&mu);
  inside--;
  int64_t pk = atomic_load(&peak_bytes);
  while (live > pk && !atomic_compare_exchange_weak(&peak_bytes, &pk, live)) {}
}

static void on_free(void *p) {
  if (!p || inside || !ready) return;
  size_t sz = malloc_usable_size(p);
  atomic_fetch_sub(&live_bytes, (int64_t)sz);
  inside++;
  pthread_mutex_lock(&mu);
  uint32_t s; uint64_t w;
  if (ptr_remove((uintptr_t)p, &s, &w)) { sites[s].live -= w; atomic_fetch_sub(&sampled_live, w); }
  pthread_mutex_unlock(&mu);
  inside--;
}

static int in_boot(void *p) { return (char *)p >= boot && (char *)p < boot + sizeof boot; }

void *malloc(size_t n) {
  if (!real_malloc) { if (inside) { size_t a = (boot_used + 15) & ~15ul; boot_used = a + n; return boot + a; } init(); }
  void *p = real_malloc(n); on_alloc(p, n); return p;
}
void *calloc(size_t a, size_t b) {
  if (!real_calloc) { if (inside) { size_t o = (boot_used + 15) & ~15ul; boot_used = o + a * b; return boot + o; } init(); }
  void *p = real_calloc(a, b); on_alloc(p, a * b); return p;
}
void free(void *p) {
  if (!p || in_boot(p)) return;
  if (!real_free) init();
  on_free(p); real_free(p);
}
void *realloc(void *p, size_t n) {
  if (!real_realloc) init();
  if (in_boot(p)) { void *q = real_malloc(n); if (q) memcpy(q, p, n); on_alloc(q, n); return q; }
  if (p) on_free(p);
  void *q = real_realloc(p, n);
  if (q) on_alloc(q, n);
  else if (p && n) { /* failed: old block stays */ inside++; inside--; }
  return q;
}
int posix_memalign(void **out, size_t al, size_t n) {
  if (!real_posix_memalign) init();
  int r = real_posix_memalign(out, al, n); if (!r) on_alloc(*out, n); return r;
}
void *aligned_alloc(size_t al, size_t n) {
  if (!real_aligned_alloc) init();
  void *p = real_aligned_alloc(al, n); on_alloc(p, n); return p;
}
void *memalign(size_t al, size_t n) {
  if (!real_memalign) init();
  void *p = real_memalign(al, n); on_alloc(p, n); return p;
}

static void copyfile(FILE *out, const char *path) {
  FILE *f = fopen(path, "r"); if (!f) return;
  char buf[4096]; size_t n;
  while ((n = fread(buf, 1, sizeof buf, f)) > 0) fwrite(buf, 1, n, out);
  fclose(f);
}

__attribute__((destructor)) static void dump(void) {
  const char *path = getenv("HEAPPROF_OUT");
  if (!path || !ready) return;
  inside++;
  FILE *out = fopen(path, "w");
  if (!out) return;
  fprintf(out, "peak_live_bytes %lld\nsnapshot_live_bytes %lld\nsnapshot_sampled_bytes %lld\nsnapshot_rss_kib %lld\nsnapshot_shared_kib %lld\nallocs %llu\ntotal_alloc_bytes %llu\ninterval %llu\n",
          (long long)atomic_load(&peak_bytes), (long long)atomic_load(&snap_bytes), (long long)sampled_at_peak,
          (long long)peak_rss_pages * 4, (long long)peak_shared_pages * 4,
          (unsigned long long)atomic_load(&n_allocs), (unsigned long long)atomic_load(&total_alloc), (unsigned long long)interval);
  fprintf(out, "sites_used %llu\nsite_overflow %llu\n", (unsigned long long)sites_used, (unsigned long long)site_overflow);
  fprintf(out, "== status\n"); copyfile(out, "/proc/self/status");
  fprintf(out, "== maps\n"); copyfile(out, "/proc/self/maps");
  fprintf(out, "== sites\n");
  for (unsigned i = 0; i < NSITES; i++) {
    if (!sites[i].hash || (sites[i].at_peak <= 0 && sites[i].total < (int64_t)(64 * interval))) continue;
    fprintf(out, "%lld %lld", (long long)sites[i].at_peak, (long long)sites[i].total);
    for (int k = 0; k < sites[i].n; k++) fprintf(out, " %p", sites[i].frames[k]);
    fprintf(out, "\n");
  }
  fclose(out);
}
