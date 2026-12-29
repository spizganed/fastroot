// sidepod patcher: an LD_PRELOAD shim. At load time it patches the path syscall sites of libc: each
// "svc #0" with a known path syscall number becomes "b stub". The stub calls pod_hook. Licence: Apache-2.0.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <sched.h>
#include <signal.h>
#include <ucontext.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "scan.h"

// aarch64 syscalls that take a path: pathnr.h. Add the calls that the translator handles.
#include "pathnr.h"
#define PATHNR POD_PATHNR
#define NPATH POD_NPATH
#define MAXSITES 16384 /* a big program (Bun) has many sites; sites above the limit stay unpatched with no message */
#define STUB_SIZE 32
#define RANGE (100u << 20) /* a "b" reaches 128 MiB; keep a margin */

extern char pod_stub_tmpl[], pod_stub_end[];
extern void pod_common(void);
extern unsigned long pod_pg; extern uint8_t pod_tab[512]; extern char pod_switch, pod_use_tpidr; /* translate.c */
static int patched, main_sites;
extern char pod_trace_file[300]; extern unsigned long pod_libc_lo; extern const char *(*pod_where)(unsigned long, char *, int); extern char pod_env_trace[320], pod_launch[300], pod_env_launch[320], pod_env_binds[8192], pod_bind_v[48][128], pod_bind_h[48][256]; extern int pod_nbind; extern long pod_uid;
extern char pod_errs, pod_errs_file[300], pod_env_errs[320]; void pod_errlog(long nr, long res, long a0, const char *path);
extern void pod_put_lib(char *d, size_t size, const char *list); /* translate.c */
extern char pod_trace, pod_exe[512], pod_root[256], pod_env_root[300], pod_env_shim[600], pod_env_lib[4200], pod_shim[600], pod_libpath[4096];
extern size_t pod_rootlen; void pod_exec_mark(void);

// A site is patched when its number is a path call, or unknown (a generic wrapper; pod_common checks x8).
static char want[512], want_unk;
static char *podenv(const char *name) { /* POD_<name>, else the old FR_<name> (env.h) */
  char b[32]; snprintf(b, sizeof b, "POD_%s", name); char *v = getenv(b);
  if (!v) { snprintf(b, sizeof b, "FR_%s", name); v = getenv(b); }
  return v;
}
static void want_init(void) {
  const char *ad = podenv("ADD"), *only = podenv("ONLY"), *m = ad ? strchr(ad, '-') : 0; /* debug: also hook the numbers a-b; only one number */
  const long a = ad ? atol(ad) : 1, b = m ? atol(m + 1) : ad ? a : 0;
  const int all = podenv("ALL") || podenv("ERRS"); /* debug: hook every site, POD_TRACE then shows the call before a crash */
  want_unk = !podenv("NOUNK");
  for (size_t i = 0; i < NPATH; i++) if (!only || atoi(only) == PATHNR[i]) want[PATHNR[i]] = 1;
  for (long nr = 0; nr < 512; nr++) if (all || (nr >= a && nr <= b)) want[nr] = 1;
  want[64] = 1; /* write: the stub passes it on until pod_tab[64] is set (a fake netlink socket exists) */
}
static int is_path(long nr) { return nr < 0 ? want_unk : nr < 512 && want[nr]; }

// A page range near lo..hi that the "b" of every site reaches.
// k = 0 first: the gap of page alignment next to the text. Without it: k = 1. Bun (a text of 112 MB, data above it) then got its
// stubs 1 MB below the text, more than 128 MB from its last sites, and the cut branch went into its data (SIGSEGV).
/* The free gap in /proc/self/maps closest to the text [lo, hi) that holds len bytes in branch range of all of the text. Without it: only the
   1 MB steps of alloc_near; in a busy Node process the gaps near an addon are smaller, so "no memory near libc", and rolldown
   (17 MB of text) stayed unpatched in about half of the runs (the Hermes web UI did not build). */
static long raw_sc(long n, long a, long b, long c, long d, long e, long f);
static uint8_t *alloc_gap(uintptr_t lo, uintptr_t hi, size_t len) {
  const uintptr_t reach = (120UL << 20) - len; /* under the 128 MB of a branch, with room for the stubs */
  if (hi - lo >= reach) return NULL;
  uintptr_t min = hi > reach ? hi - reach : 0x10000, max = lo + reach; /* the area starts in [min, max - len] */
  size_t cap = 1 << 20;
  char *b = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (b == MAP_FAILED) return NULL;
  long fd = raw_sc(56, -100, (long)"/proc/self/maps", 0, 0, 0, 0), n = 0, r;
  if (fd < 0) { munmap(b, cap); return NULL; }
  while (n < (long)cap - 1 && (r = raw_sc(63, fd, (long)(b + n), cap - 1 - n, 0, 0, 0)) > 0) n += r;
  raw_sc(57, fd, 0, 0, 0, 0, 0);
  b[n] = 0;
  uintptr_t best = 0, bestd = ~0UL, prev = 0x10000;
  for (char *l = b; *l;) {
    uintptr_t a = strtoul(l, &l, 16), e = strtoul(l + 1, &l, 16);
    /* the gap [prev, a): the end next to the text, inside [min, max] */
    uintptr_t g0 = prev > min ? prev : min, g1 = a < max ? a : max;
    if (g1 > g0 && g1 - g0 >= len) {
      uintptr_t c = g1 <= lo ? ((g1 - len) & ~(pod_pg - 1)) : ((g0 + pod_pg - 1) & ~(pod_pg - 1));
      uintptr_t d = c < lo ? lo - c : c - hi;
      if (c >= g0 && c + len <= g1 && d < bestd) { best = c; bestd = d; }
    }
    if (e > prev) prev = e;
    while (*l && *l != '\n') l++;
    if (*l) l++;
  }
  munmap(b, cap);
  if (!best) return NULL;
  void *p = mmap((void *)best, len, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (p == (void *)best) return p;
  if (p != MAP_FAILED) munmap(p, len);
  return NULL;
}
static uint8_t *alloc_near(uintptr_t lo, uintptr_t hi, size_t len) {
  for (int k = 0; k < 90; k++) {
    uintptr_t c[2] = {((lo - len) & ~(pod_pg - 1)) - ((uintptr_t)k << 20), ((hi + pod_pg - 1) & ~(pod_pg - 1)) + ((uintptr_t)k << 20)};
    for (int s = 0; s < 2; s++) {
      void *p = mmap((void *)c[s], len, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
      if (p == (void *)c[s]) return p;
      if (p != MAP_FAILED) munmap(p, len);
    }
  }
  return alloc_gap(lo, hi, len);
}

// mprotect with a raw svc: while the text of libc is not executable, the libc function cannot run.
static long raw_mprotect(void *a, size_t n, int prot) {
  register long x0 __asm__("x0") = (long)a, x1 __asm__("x1") = (long)n, x2 __asm__("x2") = prot, x8 __asm__("x8") = 226;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
  return x0;
}

static long raw_sc(long n, long a, long b, long c, long d, long e, long f) {
  register long x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f, x8 __asm__("x8") = n;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8) : "memory");
  return x0;
}

static void dbg(const char *m) { if (!podenv("DEBUG")) return; size_t n = 0; while (m[n]) n++; register long x0 __asm__("x0") = 2, x1 __asm__("x1") = (long)m, x2 __asm__("x2") = n, x8 __asm__("x8") = 64; __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory"); }

// The seccomp filter of an app kills a program that uses a call it does not allow (SIGSYS). proot answers ENOSYS for them. So does this.
extern void pod_tw(const char *m, size_t n);
extern void pod_tw(const char *m, size_t n);
static int sys_debug;
extern int pod_sys_chain(int sig, char *si, char *uc); /* translate.c: the SIGSYS of a filter of the program goes to its handler */
static void on_sigsys(int sig, siginfo_t *si, void *uc_) {
  ucontext_t *uc = uc_;
  if (pod_sys_chain(sig, (char *)si, (char *)uc_)) return;
  if (sys_debug) {
    char m[40] = "sidepod: ENOSYS for syscall "; size_t k = 28; int v = si->si_syscall; char d[12]; int dn = 0;
    do { d[dn++] = '0' + v % 10; v /= 10; } while (v);
    while (dn) m[k++] = d[--dn];
    m[k++] = '\n';
    pod_tw(m, k);
  }
  { void pod_log_sys(long nr, char *si); pod_log_sys(si->si_syscall, (char *)si); }
  pod_errlog(si->si_syscall, -38, uc->uc_mcontext.regs[0], 0);
  uc->uc_mcontext.regs[0] = -38; /* ENOSYS */
}

static void mcopy_str(char *m, size_t *k, const char *s) { while (*s) m[(*k)++] = *s++; }
// POD_TRACE: print where a process crashes (pc and lr as offsets in libc, and the fault address).
static void hex(char *m, size_t *k, unsigned long v) { for (int sh = 60; sh >= 0; sh -= 4) m[(*k)++] = "0123456789abcdef"[(v >> sh) & 15]; }
static void on_segv(int sig, siginfo_t *si, void *uc_) {
  ucontext_t *uc = uc_;
  char m[200] = "SEGV pc="; size_t k = 8;
  hex(m, &k, uc->uc_mcontext.pc); mcopy_str(m, &k, " pc-libc="); hex(m, &k, uc->uc_mcontext.pc - pod_libc_lo);
  mcopy_str(m, &k, " lr-libc="); hex(m, &k, uc->uc_mcontext.regs[30] - pod_libc_lo);
  mcopy_str(m, &k, " addr="); hex(m, &k, (unsigned long)si->si_addr); m[k++] = '\n';
  raw_sc(64, 2, (long)m, k, 0, 0, 0);
  raw_sc(94, 139, 0, 0, 0, 0, 0);
}

struct where { unsigned long a; char *buf; int n; int found; };
static int where_cb(struct dl_phdr_info *i, size_t sz, void *u) {
  struct where *w = u;
  for (int k = 0; k < i->dlpi_phnum; k++) {
    const Elf64_Phdr *ph = &i->dlpi_phdr[k];
    if (ph->p_type != PT_LOAD) continue;
    unsigned long lo = i->dlpi_addr + ph->p_vaddr;
    if (w->a >= lo && w->a < lo + ph->p_memsz) {
      const char *nm = i->dlpi_name; const char *sl = nm; for (const char *q = nm; *q; q++) if (*q == '/') sl = q + 1;
      if (!*sl) sl = "main";
      int n = 0; while (sl[n] && n < w->n - 12) { w->buf[n] = sl[n]; n++; }
      w->buf[n++] = '+'; unsigned long off = w->a - i->dlpi_addr;
      for (int sh = 28; sh >= 0; sh -= 4) w->buf[n++] = "0123456789abcdef"[(off >> sh) & 15];
      w->buf[n] = 0; w->found = 1; return 1;
    }
  }
  return 0;
}
static const char *where(unsigned long a, char *buf, int n) { struct where w = {a, buf, n, 0}; dl_iterate_phdr(where_cb, &w); return w.found ? buf : NULL; }

static uint32_t br(uint32_t op, const void *from, const void *to) {
  return op | ((uint32_t)(((intptr_t)to - (intptr_t)from) >> 2) & 0x3ffffff);
}

// ---- the cache of the sites of the main program ----
// One file for each program, in <root>/var/cache/sidepod. The key comes from the program itself, not from its path (the shim
// does not know the real file): the layout of the text, the build id and 64 words spread over the text. All calls are raw:
// the shim runs before libc is patched, and a call of libc here would go through its own hook.
#define CACHE_MAGIC 0x33435246u /* "FRC3": in the key too. Change it when scan.h finds other sites */
#define CACHE_DIR "/var/cache/sidepod"
static uint64_t fnv(uint64_t h, const void *p, size_t n) { const uint8_t *b = p; for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 0x100000001b3ULL; return h; }

static int cache_key(struct dl_phdr_info *info, char *path, size_t len) {
  if (podenv("ALL") || podenv("ERRS") || podenv("ONLY") || podenv("NOUNK") || podenv("NOCACHE")) return 0;
  uint64_t h = 0xcbf29ce484222325ULL;
  uint64_t table = NPATH + CACHE_MAGIC; for (size_t i = 0; i < NPATH; i++) table = table * 131 + (uint64_t)PATHNR[i];
  h = fnv(h, &table, sizeof table);
  size_t text = 0;
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const Elf64_Phdr *ph = &info->dlpi_phdr[i];
    if (ph->p_type == PT_LOAD) { uint64_t v[3] = {ph->p_vaddr, ph->p_filesz, ph->p_flags}; h = fnv(h, v, sizeof v); }
    if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X)) text += ph->p_filesz;
    if (ph->p_type == PT_NOTE) { /* the GNU build id, when the program has one */
      const uint8_t *n = (const uint8_t *)(info->dlpi_addr + ph->p_vaddr), *end = n + ph->p_filesz;
      while (n + 12 <= end) {
        uint32_t nsz = ((const uint32_t *)n)[0], dsz = ((const uint32_t *)n)[1], ty = ((const uint32_t *)n)[2];
        size_t step = 12 + ((nsz + 3) & ~3u) + ((dsz + 3) & ~3u);
        if (n + step > end) break;
        if (ty == 3 && nsz == 4) h = fnv(h, n + 12 + 4, dsz);
        n += step;
      }
    }
  }
  if (text < 1u << 20) return 0; /* a small text scans fast: no cache */
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const Elf64_Phdr *ph = &info->dlpi_phdr[i];
    if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X) || ph->p_filesz < 4) continue;
    const uint32_t *code = (const uint32_t *)(info->dlpi_addr + ph->p_vaddr);
    size_t words = ph->p_filesz / 4;
    for (int k = 0; k < 64; k++) h = fnv(h, &code[(words - 1) * (size_t)k / 63], 4);
  }
  const char *hx = "0123456789abcdef";
  extern char pod_cache[300]; const char *root = pod_cache[0] ? pod_cache : pod_root, *sub = pod_cache[0] ? "" : CACHE_DIR;
  size_t rl = strlen(root), cl = strlen(sub);
  if (rl + cl + 24 > len) return 0;
  memcpy(path, root, rl); memcpy(path + rl, sub, cl);
  size_t k = rl + cl; path[k++] = '/';
  for (int sh = 60; sh >= 0; sh -= 4) path[k++] = hx[(h >> sh) & 15];
  path[k] = 0;
  return 1;
}

static int cache_load(struct dl_phdr_info *info, uint32_t **sites, int *n, char *path, size_t len) {
  if (!cache_key(info, path, len)) { path[0] = 0; return 0; }
  long fd = raw_sc(56, -100, (long)path, 0 /* O_RDONLY */, 0, 0, 0);
  if (fd < 0) return 0;
  static uint32_t buf[2 + MAXSITES];
  long got = raw_sc(63, fd, (long)buf, sizeof buf, 0, 0, 0);
  raw_sc(57, fd, 0, 0, 0, 0, 0);
  if (got < 8 || buf[0] != CACHE_MAGIC || buf[1] > MAXSITES || got != (long)(8 + 4 * (size_t)buf[1])) return 0;
  // Each site must still be a "svc #0" inside the text: a cache of another program is dropped, and the scan runs.
  for (uint32_t i = 0; i < buf[1]; i++) {
    uintptr_t a = info->dlpi_addr + buf[2 + i];
    int ok = 0;
    for (int k = 0; k < info->dlpi_phnum && !ok; k++) {
      const Elf64_Phdr *ph = &info->dlpi_phdr[k];
      if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X)) { uintptr_t b = info->dlpi_addr + ph->p_vaddr; ok = a >= b && a + 4 <= b + ph->p_filesz && !(a & 3); }
    }
    if (!ok || *(uint32_t *)a != POD_SVC0) return 0;
    sites[i] = (uint32_t *)a;
  }
  *n = (int)buf[1];
  return 1;
}

static void cache_save(struct dl_phdr_info *info, uint32_t **sites, int n, const char *path) {
  static uint32_t buf[2 + MAXSITES];
  buf[0] = CACHE_MAGIC; buf[1] = (uint32_t)n;
  for (int i = 0; i < n; i++) {
    uintptr_t off = (uintptr_t)sites[i] - info->dlpi_addr;
    if (off > 0xffffffffUL) return;
    buf[2 + i] = (uint32_t)off;
  }
  extern char pod_cache[300]; char dir[400]; size_t dl = pod_rootlen + sizeof "/var/cache" - 1;
  memcpy(dir, pod_root, pod_rootlen); memcpy(dir + pod_rootlen, "/var/cache", sizeof "/var/cache");
  if (!pod_cache[0]) raw_sc(34, -100, (long)dir, 0755, 0, 0, 0);
  memcpy(dir + dl, "/sidepod", sizeof "/sidepod"); /* static.c deletes the old one (old_cache) */
  raw_sc(34, -100, (long)(pod_cache[0] ? pod_cache : dir), 0755, 0, 0, 0);
  char tmp[420]; size_t pl = strlen(path);
  /* The temp file has the pid in its name: two starts of one binary on a cold cache do not touch each other's file. Both write the same
     content, so the last renameat wins. */
  memcpy(tmp, path, pl); tmp[pl] = '.'; tmp[pl + 1] = 't'; tmp[pl + 2] = '.';
  { char dg[12]; int dn = 0; unsigned long pid = (unsigned long)raw_sc(172, 0, 0, 0, 0, 0, 0); /* getpid */
    do { dg[dn++] = (char)('0' + pid % 10); pid /= 10; } while (pid);
    size_t k = pl + 3; while (dn) tmp[k++] = dg[--dn];
    tmp[k] = 0; }
  long fd = raw_sc(56, -100, (long)tmp, 0101 | 01000 /* O_WRONLY|O_CREAT|O_TRUNC */, 0644, 0, 0);
  if (fd < 0) return;
  size_t total = 8 + 4 * (size_t)n;
  long w = raw_sc(64, fd, (long)buf, total, 0, 0, 0);
  raw_sc(57, fd, 0, 0, 0, 0, 0);
  if (w == (long)total) raw_sc(38, -100, (long)tmp, -100, (long)path, 0, 0); /* renameat: the file appears whole or not */
  else raw_sc(35, -100, (long)tmp, 0, 0, 0, 0); /* unlinkat */
}

#include <time.h>
static long now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000L + t.tv_nsec / 1000; }
static void patch_obj_(struct dl_phdr_info *info);
static void patch_obj(struct dl_phdr_info *info) { long t0 = now_us(); patch_obj_(info); if (podenv("TIME")) fprintf(stderr, "sidepod: %s: %ld us\n", info->dlpi_name[0] ? info->dlpi_name : "main", now_us() - t0); }
static void patch_obj_(struct dl_phdr_info *info) {
  int is_libc = strstr(info->dlpi_name, "libc.so") != NULL;
  static uint32_t *sites[MAXSITES];
  int n = 0;
  uintptr_t lo = ~0UL, hi = 0;
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const Elf64_Phdr *ph = &info->dlpi_phdr[i];
    if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
    uintptr_t c = info->dlpi_addr + ph->p_vaddr;
    if (c < lo) lo = c;
    if (c + ph->p_filesz > hi) hi = c + ph->p_filesz;
  }
  // The main program of a big text (Bun: 337 MB) costs about 160 ms to scan at each start. Its sites go into a cache file.
  char cache_path[400]; cache_path[0] = 0;
  int cached = 0;
  if (!info->dlpi_name[0]) cached = cache_load(info, sites, &n, cache_path, sizeof cache_path);
  if (!cached) {
    for (int i = 0; i < info->dlpi_phnum; i++) {
      const Elf64_Phdr *ph = &info->dlpi_phdr[i];
      if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
      uint32_t *code = (uint32_t *)(info->dlpi_addr + ph->p_vaddr);
      for (size_t j = 0; j < ph->p_filesz / 4 && n < MAXSITES; j++)
        if (code[j] == POD_SVC0) { long nr = pod_site_nr(code, j); if (is_path(nr) || pod_site_merged(code, ph->p_filesz / 4, j, nr)) sites[n++] = &code[j]; }
    }
    if (n >= MAXSITES) fprintf(stderr, "sidepod: %s: more than %d call sites, the rest is not patched\n", info->dlpi_name[0] ? info->dlpi_name : "main program", MAXSITES);
    if (cache_path[0] && n < MAXSITES) cache_save(info, sites, n, cache_path);
  }
  if (is_libc) pod_libc_lo = lo;
  if (!n) return;
  if (!info->dlpi_name[0]) { pod_switch = 1; main_sites = n; } /* a patched main program (Go, Bun) has small stacks: the hook gets a stack of its own */
  if (podenv("DEBUG")) fprintf(stderr, "sidepod: %s: %d sites, text %lx-%lx\n", info->dlpi_name, n, (unsigned long)lo, (unsigned long)hi);
  size_t len = (32 + (size_t)n * STUB_SIZE + pod_pg - 1) & ~(pod_pg - 1);
  uint8_t *area = alloc_near(lo, hi, len);
  if (!area) { fprintf(stderr, "sidepod: %s: no free memory in branch range, not patched\n", info->dlpi_name[0] ? info->dlpi_name : "main program"); return; }
  // The veneer: ldr x16, #8; br x16; the address of pod_common.
  if (podenv("DEBUG")) fprintf(stderr, "sidepod: stubs at %p\n", (void *)area);
  /* A branch reaches 128 MB. The sites that the first area does not reach get a second area near them (alloc_near of their range).
     agy has a text of 164 MB with 103 MB of data right above it: with one area, 90 sites kept native path calls. A site that no area
     reaches stays as it is (its call is not translated) and never gets a cut branch. */
  static uintptr_t so[MAXSITES]; /* the stub of each site, 0: none */
  uint8_t *ar[2] = {area, NULL}; size_t al[2] = {len, 0}; int used[2] = {0, 0}, far = 0;
  uintptr_t flo = ~0UL, fhi = 0;
  for (int i = 0; i < n; i++) {
    uintptr_t st = (uintptr_t)area + 32 + (size_t)used[0] * STUB_SIZE; intptr_t d = (intptr_t)st - (intptr_t)sites[i];
    if (d >= (1L << 27) - 64 || d <= -(1L << 27) + 64) { so[i] = 0; far++; if ((uintptr_t)sites[i] < flo) flo = (uintptr_t)sites[i]; if ((uintptr_t)sites[i] + 4 > fhi) fhi = (uintptr_t)sites[i] + 4; }
    else { so[i] = st; used[0]++; }
  }
  if (far) {
    al[1] = (32 + (size_t)far * STUB_SIZE + pod_pg - 1) & ~(pod_pg - 1);
    ar[1] = alloc_near(flo, fhi, al[1]);
    if (podenv("DEBUG")) fprintf(stderr, "sidepod: %d sites far, second area at %p\n", far, (void *)ar[1]);
    if (ar[1]) for (int i = 0; i < n; i++) {
      if (so[i]) continue;
      uintptr_t st = (uintptr_t)ar[1] + 32 + (size_t)used[1] * STUB_SIZE; intptr_t d = (intptr_t)st - (intptr_t)sites[i];
      if (d < (1L << 27) - 64 && d > -(1L << 27) + 64) { so[i] = st; used[1]++; far--; }
    }
    if (ar[1] && !used[1]) { munmap(ar[1], al[1]); ar[1] = NULL; }
  }
  if (far) fprintf(stderr, "sidepod: %s: %d sites out of branch range, not patched\n", info->dlpi_name[0] ? info->dlpi_name : "main program", far);
  for (int w = 0; w < 2; w++) {
    if (!ar[w]) continue;
    uint32_t *v = (uint32_t *)ar[w];
    v[0] = 0x58000051; v[1] = 0xd61f0220; /* ldr x17, #8; br x17 */
    *(uintptr_t *)(ar[w] + 8) = (uintptr_t)pod_common;
  }
  for (int i = 0; i < n; i++) {
    if (!so[i]) continue;
    uint32_t *st = (uint32_t *)so[i], *v = (uint32_t *)(ar[1] && so[i] >= (uintptr_t)ar[1] && so[i] < (uintptr_t)ar[1] + al[1] ? ar[1] : ar[0]);
    memcpy(st, pod_stub_tmpl, STUB_SIZE);
    st[2] = br(0x94000000, &st[2], v);
    st[5] = br(0x14000000, &st[5], sites[i] + 1);
    st[7] = br(0x14000000, &st[7], sites[i] + 1);
  }
  dbg("A stubs written\n");
  for (int w = 0; w < 2; w++) {
    if (!ar[w]) continue;
    { int rr = mprotect(ar[w], al[w], PROT_READ | PROT_EXEC); if (rr) dbg("area rx failed\n"); }
    __builtin___clear_cache((char *)ar[w], (char *)ar[w] + al[w]);
  }
  // SELinux of an app does not allow a modified page of a file mapping to become executable again. So the patch goes into an
  // anonymous copy of the text, and mremap puts the copy over the original. All raw svc: libc is not usable in between.
  // Only the pages that hold a site are copied: Bun (claude) has a text of 337 MB and a few thousand sites, so copying all of it cost
  // about 200 ms and 337 MB of memory for each start. Neighbour pages go into one run, and the copy of a run goes over the original.
  int done = 0;
  for (int i = 0; i < n;) {
    if (!so[i]) { i++; continue; }
    uintptr_t a = (uintptr_t)sites[i] & ~(pod_pg - 1), e = a + pod_pg;
    int j = i + 1;
    while (j < n && ((uintptr_t)sites[j] & ~(pod_pg - 1)) <= e) { if (so[j]) e = ((uintptr_t)sites[j] & ~(pod_pg - 1)) + pod_pg; j++; }
    size_t tl = e - a;
    long t = raw_sc(222, 0, tl, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (t < 0 && t > -4096) { dbg("no memory for the text copy\n"); return; }
    memcpy((void *)t, (void *)a, tl);
    for (int k = i; k < j; k++) if (so[k] && (uintptr_t)sites[k] < e) { *(uint32_t *)(t + ((uintptr_t)sites[k] - a)) = br(0x14000000, sites[k], (void *)so[k]); done++; }
    if (raw_mprotect((void *)t, tl, PROT_READ | PROT_EXEC)) { dbg("copy rx failed\n"); raw_sc(215, t, tl, 0, 0, 0, 0); return; }
    __builtin___clear_cache((char *)t, (char *)t + tl);
    if (raw_sc(216, t, tl, tl, 3 /* MAYMOVE|FIXED */, a, 0) != (long)a) { dbg("mremap failed\n"); raw_sc(215, t, tl, 0, 0, 0, 0); return; }
    i = j;
  }
  patched += done;
}

static int cb(struct dl_phdr_info *info, size_t size, void *u) {
  /* The main program too (name ""): Zig and Rust programs such as Bun make raw svc calls of their own. No site: nothing happens. */
  if (strstr(info->dlpi_name, "libc.so") || strstr(info->dlpi_name, "ld-linux") || !info->dlpi_name[0]) patch_obj(info);
  return 0;
}

/* A library that the program loads later (dlopen: a Node addon, a Python module) gets its own svc sites patched too. Without it: only the
   objects at start; rolldown (a Rust addon of Node, raw calls through rustix) saw the phone paths, and vite said "Cannot resolve
   entry module web/index.html" (Hermes web UI). [seen] holds the objects done; at start all of them count as done (cb). */
static uintptr_t seen[1024];
static int nseen;
static volatile int patch_lk; /* dlopen in two threads: the list of sites and [seen] are shared */
static int cb_new(struct dl_phdr_info *info, size_t size, void *later) {
  if (!info->dlpi_name[0] || strstr(info->dlpi_name, "libsidepod")) return 0;
  for (int i = 0; i < nseen; i++) if (seen[i] == info->dlpi_addr) return 0;
  if (nseen < (int)(sizeof seen / sizeof seen[0])) seen[nseen++] = info->dlpi_addr;
  if (later) patch_obj(info);
  return 0;
}
static void patch_lock(void) { while (__atomic_exchange_n(&patch_lk, 1, __ATOMIC_ACQUIRE)) sched_yield(); }
static void patch_unlock(void) { __atomic_store_n(&patch_lk, 0, __ATOMIC_RELEASE); }
__attribute__((visibility("default"))) void *dlopen(const char *file, int flags) {
  static void *(*real)(const char *, int);
  if (!real) real = (void *(*)(const char *, int))dlsym(RTLD_NEXT, "dlopen");
  void *h = real(file, flags);
  if (h && pod_rootlen) { patch_lock(); dl_iterate_phdr(cb_new, (void *)1); patch_unlock(); }
  return h;
}
/* A library that is unloaded and loaded again (at the same address, or another one there) is a new object with no patch. */
static int has_addr(struct dl_phdr_info *info, size_t size, void *u) { if (info->dlpi_addr == *(uintptr_t *)u) { *(uintptr_t *)u = 0; return 1; } return 0; }
__attribute__((visibility("default"))) int dlclose(void *handle) {
  static int (*real)(void *);
  if (!real) real = (int (*)(void *))dlsym(RTLD_NEXT, "dlclose");
  struct link_map *lm = 0;
  uintptr_t base = 0;
  if (pod_rootlen && dlinfo(handle, RTLD_DI_LINKMAP, &lm) == 0 && lm) base = lm->l_addr;
  int r = real(handle);
  if (base) {
    patch_lock();
    uintptr_t q = base;
    dl_iterate_phdr(has_addr, &q);
    if (q == base) /* gone from the list of objects: forget it */
      for (int i = 0; i < nseen; i++) if (seen[i] == base) { seen[i] = seen[--nseen]; break; }
    patch_unlock();
  }
  return r;
}

__attribute__((constructor)) static void pod_init(void) {
  const char *root = podenv("ROOT"), *shim = podenv("SHIM"), *lib = podenv("LIBPATH");
  if (!root || !shim || !lib) return; /* no root: the shim does nothing */
  want_init();
  pod_rootlen = strlen(root);
  while (pod_rootlen > 1 && root[pod_rootlen - 1] == '/') pod_rootlen--;
  if (pod_rootlen >= sizeof pod_root || strlen(shim) >= sizeof pod_shim) return;
  memcpy(pod_root, root, pod_rootlen);
  strcpy(pod_shim, shim); pod_put_lib(pod_libpath, sizeof pod_libpath, lib);
  pod_trace = podenv("TRACE") != NULL;
  if (pod_trace) { const char *tv = podenv("TRACE"); snprintf(pod_env_trace, sizeof pod_env_trace, "POD_TRACE=%s", tv); if (tv[0] == '/' && strlen(tv) < sizeof pod_trace_file) strcpy(pod_trace_file, tv); }
  sys_debug = podenv("DEBUG") != NULL;
  { void pod_log_init(const char *v); pod_log_init(podenv("LOG")); }
  { void pod_cache_init(const char *); pod_cache_init(podenv("CACHE")); }
  const char *ev = podenv("ERRS");
  if (ev) { pod_errs = 1; snprintf(pod_env_errs, sizeof pod_env_errs, "POD_ERRS=%s", ev); if (ev[0] == '/' && strlen(ev) < sizeof pod_errs_file) strcpy(pod_errs_file, ev); }
  struct sigaction sa; memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_sigsys; sa.sa_flags = SA_SIGINFO | SA_NODEFER; sigemptyset(&sa.sa_mask);
  sigaction(SIGSYS, &sa, NULL);
  if (podenv("TRACE")) { pod_where = where; struct sigaction sg; memset(&sg, 0, sizeof sg); sg.sa_sigaction = on_segv; sg.sa_flags = SA_SIGINFO | SA_NODEFER; sigaction(SIGSEGV, &sg, NULL); sigaction(SIGBUS, &sg, NULL); sigaction(SIGILL, &sg, NULL); }
  { /* LD_PRELOAD and LD_LIBRARY_PATH of the program came as POD_LD_* (execve of translate.c): the loader must not read them. Put them back
       in the array itself: a program that gets main(argc, argv, envp) reads that array, not a copy that setenv makes. "POD_" + name:
       the string behind the prefix is the variable. */
    extern char **environ;
    for (char **ep = environ; ep && *ep; ep++)
      if (!strncmp(*ep, "POD_LD_PRELOAD=", 15) || !strncmp(*ep, "POD_LD_LIBRARY_PATH=", 20)) *ep += 4;
  }
  { long ps = sysconf(_SC_PAGESIZE); if (ps >= 4096) pod_pg = (unsigned long)ps; }
  pod_uid = getuid();
  { extern void pod_ids_init(const char *); pod_ids_init(podenv("IDS")); }
  { extern void pod_guard_init(const char *, const char *); pod_guard_init(podenv("GUARD"), podenv("GUARD_ROOT")); }
  { extern char pod_dac; const char *dv = podenv("DAC"); pod_dac = dv && dv[0] == '1'; }
  const char *bi = podenv("BINDS");
  if (bi && strlen(bi) < 8000) snprintf(pod_env_binds, sizeof pod_env_binds, "POD_BINDS=%s", bi);
  while (bi && *bi && pod_nbind < 48) { /* "virt=host;virt=host" */
    const char *eq = strchr(bi, '='), *end = strchr(bi, ';');
    if (!end) end = bi + strlen(bi);
    if (eq && eq < end && (size_t)(eq - bi) < sizeof pod_bind_v[0] && (size_t)(end - eq - 1) < sizeof pod_bind_h[0]) {
      memcpy(pod_bind_v[pod_nbind], bi, eq - bi); memcpy(pod_bind_h[pod_nbind], eq + 1, end - eq - 1); pod_nbind++;
    }
    bi = *end ? end + 1 : end;
  }
  { extern char pod_kexec, pod_via[300], pod_env_via[320]; const char *kv = podenv("KEXEC"), *vi = podenv("VIA"); pod_kexec = !(kv && kv[0] == '0' && kv[1] != 'v'); /* 0v: POD_VIA (do_execve) */
    if (vi && strlen(vi) < sizeof pod_via) { strcpy(pod_via, vi); snprintf(pod_env_via, sizeof pod_env_via, "POD_VIA=%s", vi); } } /* do_execve: the kexec path */
  const char *la = podenv("LAUNCH");
  if (la && strlen(la) < sizeof pod_launch) { strcpy(pod_launch, la); snprintf(pod_env_launch, sizeof pod_env_launch, "POD_LAUNCH=%s", la); }
  const char *exe = podenv("EXE");
  if (exe && strlen(exe) < sizeof pod_exe) strcpy(pod_exe, exe);
  /* AT_EXECFN: the loader of glibc sets it to the program path it ran, a phone path. getauxval reads the auxv on the stack. */
  { extern char **environ; extern unsigned long *pod_auxv; char **e = environ; while (*e) e++; pod_auxv = (unsigned long *)(e + 1); /* /proc/self/auxv shows it */
    const char *fn = podenv("FN"); if (!fn) fn = pod_exe; /* the path of the execve (do_execve) */
    if (fn[0]) for (unsigned long *a = pod_auxv; a[0]; a += 2) if (a[0] == 31) a[1] = (unsigned long)fn; }
  snprintf(pod_env_root, sizeof pod_env_root, "POD_ROOT=%s", pod_root);
  snprintf(pod_env_shim, sizeof pod_env_shim, "POD_SHIM=%s", shim);
  snprintf(pod_env_lib, sizeof pod_env_lib, "POD_LIBPATH=%s", pod_libpath);
  for (size_t i = 0; i < NPATH; i++) pod_tab[PATHNR[i]] = 1;
  pod_tab[220] = pod_tab[435] = 2; /* clone, clone3 */
  if (!pod_trace && !pod_errs) pod_tab[174] = pod_tab[175] = pod_tab[176] = pod_tab[177] = 6; /* getuid..getegid inline */
  pod_tab[25] = 7; /* fcntl: only F_DUPFD */
  pod_switch = !pod_errs || podenv("SWITCH"); /* the hook on a stack of its own (translate.c); POD_SWITCH=1 keeps it with POD_ERRS */
  dl_iterate_phdr(cb, NULL);
  dl_iterate_phdr(cb_new, NULL); /* the objects of the start: done */
  if (!main_sites) pod_use_tpidr = 1; /* glibc dynamic binary with no raw svc in main: unique tpidr_el0 per thread */
  /* POD_ERRS: every call goes through the hook, which logs the errors. Not with pod_switch (Go, Bun): a signal handler that makes a
     call while the hook waits in a call would get the same stack of the thread. Not clone, clone3 and rt_sigreturn: they
     return on another stack. Not exit and exit_group: no return. */
  if (pod_errs && !pod_switch) {
    for (int i = 0; i < 512; i++) if (i != 220 && i != 435 && i != 139 && i != 93 && i != 94) pod_tab[i] = 1;
    pod_tab[220] = pod_tab[435] = 2;
  }
  if (podenv("DEBUG")) fprintf(stderr, "sidepod: %d sites patched\n", patched);
  /* POD_TRAP=1: the hook blocked SIGTRAP for the exec (do_execve). The SIGTRAP of the exec for a tracer (gdb) comes now: the loader
     mapped the program and its libraries, and pod_auxv holds the auxv of the program. */
  if (podenv("TRAP")) { sigset_t t; sigemptyset(&t); sigaddset(&t, SIGTRAP); sigprocmask(SIG_UNBLOCK, &t, NULL); }
  pod_exec_mark(); /* a tracer with PTRACE_O_TRACEEXEC gets the exec event here (translate.c trace_exec) */
}
