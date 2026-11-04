// fastroot patcher: an LD_PRELOAD shim. At load time it patches the path syscall sites of libc: each
// "svc #0" with a known path syscall number becomes "b stub". The stub calls fr_hook. Licence: AGPL-3.0-or-later.
#define _GNU_SOURCE
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "scan.h"

// aarch64 syscalls that take a path. Add the calls that the translator handles.
static const int PATHNR[] = {5, 8, 11, 14, 17, 27, 33, 34, 35, 36, 37, 38, 43, 45, 48, 49, 53, 54, 56, 78, 79, 88, 221, 276, 291, 437, 439};
#define NPATH (sizeof PATHNR / sizeof *PATHNR)
#define MAXSITES 4096
#define STUB_SIZE 24
#define RANGE (100u << 20) /* a "b" reaches 128 MiB; keep a margin */

extern char fr_stub_tmpl[], fr_stub_end[];
extern void fr_common(void);
__attribute__((visibility("hidden"))) uint64_t fr_mask[8]; /* bit nr: the syscall takes a path */
static int patched;
extern char fr_proot[600], fr_env_proot[700], fr_trace, fr_exe[512], fr_root[256], fr_env_root[300], fr_env_shim[600], fr_env_lib[1200], fr_shim[600], fr_libpath[1200];
extern size_t fr_rootlen;

// A site is patched when its number is a path call, or unknown (a generic wrapper; fr_common checks x8).
static int is_path(long nr) {
  if (nr < 0) return !getenv("FR_NOUNK");
  const char *only = getenv("FR_ONLY");
  if (only && atoi(only) != nr) return 0;
  for (size_t i = 0; i < NPATH; i++) if (PATHNR[i] == nr) return 1;
  return 0;
}

// A page range near lo..hi that the "b" of every site reaches.
static uint8_t *alloc_near(uintptr_t lo, uintptr_t hi, size_t len) {
  for (int k = 1; k < 90; k++) {
    uintptr_t c[2] = {((lo - len) & ~0xfffUL) - ((uintptr_t)k << 20), ((hi + 0xfff) & ~0xfffUL) + ((uintptr_t)k << 20)};
    for (int s = 0; s < 2; s++) {
      void *p = mmap((void *)c[s], len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
      if (p == (void *)c[s]) return p;
      if (p != MAP_FAILED) munmap(p, len);
    }
  }
  return NULL;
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

static void dbg(const char *m) { if (!getenv("FR_DEBUG")) return; size_t n = 0; while (m[n]) n++; register long x0 __asm__("x0") = 2, x1 __asm__("x1") = (long)m, x2 __asm__("x2") = n, x8 __asm__("x8") = 64; __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory"); }

static uint32_t br(uint32_t op, const void *from, const void *to) {
  return op | ((uint32_t)(((intptr_t)to - (intptr_t)from) >> 2) & 0x3ffffff);
}

static void patch_obj(struct dl_phdr_info *info) {
  static uint32_t *sites[MAXSITES];
  int n = 0;
  uintptr_t lo = ~0UL, hi = 0;
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const Elf64_Phdr *ph = &info->dlpi_phdr[i];
    if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
    uint32_t *code = (uint32_t *)(info->dlpi_addr + ph->p_vaddr);
    if ((uintptr_t)code < lo) lo = (uintptr_t)code;
    if ((uintptr_t)code + ph->p_filesz > hi) hi = (uintptr_t)code + ph->p_filesz;
    for (size_t j = 0; j < ph->p_filesz / 4 && n < MAXSITES; j++)
      if (code[j] == FR_SVC0 && is_path(fr_site_nr(code, j))) sites[n++] = &code[j];
  }
  if (!n) return;
  if (getenv("FR_DEBUG")) fprintf(stderr, "fastroot: %s: %d sites, text %lx-%lx\n", info->dlpi_name, n, (unsigned long)lo, (unsigned long)hi);
  size_t len = (32 + (size_t)n * STUB_SIZE + 0xfff) & ~0xfffUL;
  uint8_t *area = alloc_near(lo, hi, len);
  if (!area) { fprintf(stderr, "fastroot: no memory near libc\n"); return; }
  // The veneer: ldr x16, #8; br x16; the address of fr_common.
  if (getenv("FR_DEBUG")) fprintf(stderr, "fastroot: stubs at %p\n", (void *)area);
  uint32_t *v = (uint32_t *)area;
  v[0] = 0x58000050; v[1] = 0xd61f0200;
  *(uintptr_t *)(area + 8) = (uintptr_t)fr_common;
  for (int i = 0; i < n; i++) {
    uint32_t *st = (uint32_t *)(area + 32 + (size_t)i * STUB_SIZE);
    memcpy(st, fr_stub_tmpl, STUB_SIZE);
    st[2] = br(0x94000000, &st[2], v);
    st[5] = br(0x14000000, &st[5], sites[i] + 1);
  }
  dbg("A stubs written\n");
  { int rr = mprotect(area, len, PROT_READ | PROT_EXEC); if (rr) dbg("area rx failed\n"); }
  __builtin___clear_cache((char *)area, (char *)area + len);
  // SELinux of an app does not allow a modified page of a file mapping to become executable again. So the patch goes into an
  // anonymous copy of the text, and mremap puts the copy over the original. All raw svc: libc is not usable in between.
  uintptr_t p0 = lo & ~0xfffUL, p1 = (hi + 0xfff) & ~0xfffUL;
  size_t tl = p1 - p0;
  long t = raw_sc(222, 0, tl, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (t < 0 && t > -4096) { dbg("no memory for the text copy\n"); return; }
  memcpy((void *)t, (void *)p0, tl);
  for (int i = 0; i < n; i++) *(uint32_t *)(t + ((uintptr_t)sites[i] - p0)) = br(0x14000000, sites[i], area + 32 + (size_t)i * STUB_SIZE);
  if (raw_mprotect((void *)t, tl, PROT_READ | PROT_EXEC)) { dbg("copy rx failed\n"); return; }
  __builtin___clear_cache((char *)t, (char *)t + tl);
  if (raw_sc(216, t, tl, tl, 3 /* MAYMOVE|FIXED */, p0, 0) != (long)p0) { dbg("mremap failed\n"); return; }
  patched += n;
}

static int cb(struct dl_phdr_info *info, size_t size, void *u) {
  if (strstr(info->dlpi_name, "libc.so") || strstr(info->dlpi_name, "ld-linux")) patch_obj(info);
  return 0;
}

__attribute__((constructor)) static void fr_init(void) {
  const char *root = getenv("FR_ROOT"), *shim = getenv("FR_SHIM"), *lib = getenv("FR_LIBPATH");
  if (!root || !shim || !lib) return; /* no root: the shim does nothing */
  fr_rootlen = strlen(root);
  while (fr_rootlen > 1 && root[fr_rootlen - 1] == '/') fr_rootlen--;
  if (fr_rootlen >= sizeof fr_root || strlen(shim) >= sizeof fr_shim || strlen(lib) >= sizeof fr_libpath) return;
  memcpy(fr_root, root, fr_rootlen);
  strcpy(fr_shim, shim); strcpy(fr_libpath, lib);
  fr_trace = getenv("FR_TRACE") != NULL;
  const char *pr = getenv("FR_PROOT");
  if (pr && strlen(pr) < sizeof fr_proot) { strcpy(fr_proot, pr); snprintf(fr_env_proot, sizeof fr_env_proot, "FR_PROOT=%s", pr); }
  const char *exe = getenv("FR_EXE");
  if (exe && strlen(exe) < sizeof fr_exe) strcpy(fr_exe, exe);
  snprintf(fr_env_root, sizeof fr_env_root, "FR_ROOT=%s", fr_root);
  snprintf(fr_env_shim, sizeof fr_env_shim, "FR_SHIM=%s", shim);
  snprintf(fr_env_lib, sizeof fr_env_lib, "FR_LIBPATH=%s", lib);
  for (size_t i = 0; i < NPATH; i++) fr_mask[PATHNR[i] >> 6] |= 1UL << (PATHNR[i] & 63);
  dl_iterate_phdr(cb, NULL);
  if (getenv("FR_DEBUG")) fprintf(stderr, "fastroot: %d sites patched\n", patched);
}
