// fastroot patcher: an LD_PRELOAD shim. At load time it patches the path syscall sites of libc: each
// "svc #0" with a known path syscall number becomes "b stub". The stub calls fr_hook. Licence: Apache-2.0.
#define _GNU_SOURCE
#include <link.h>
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
#define PATHNR FR_PATHNR
#define NPATH FR_NPATH
#define MAXSITES 4096
#define STUB_SIZE 16
#define RANGE (100u << 20) /* a "b" reaches 128 MiB; keep a margin */

extern char fr_stub_tmpl[], fr_stub_end[];
extern void fr_common(void);
extern uint8_t fr_tab[512]; extern char fr_switch; /* translate.c */
static int patched;
extern char fr_trace_file[300]; extern unsigned long fr_libc_lo; extern const char *(*fr_where)(unsigned long, char *, int); extern char fr_env_trace[320], fr_launch[300], fr_env_launch[320], fr_env_binds[8192], fr_bind_v[48][128], fr_bind_h[48][256]; extern int fr_nbind; extern long fr_uid;
extern char fr_errs, fr_errs_file[300], fr_env_errs[320]; void fr_errlog(long nr, long res, long a0, const char *path);
extern char fr_trace, fr_exe[512], fr_root[256], fr_env_root[300], fr_env_shim[600], fr_env_lib[4200], fr_shim[600], fr_libpath[4096];
extern size_t fr_rootlen;

// A site is patched when its number is a path call, or unknown (a generic wrapper; fr_common checks x8).
static int is_path(long nr) {
  if (nr < 0) return !getenv("FR_NOUNK");
  if (nr == 64) return 1; /* write: the stub passes it on until fr_tab[64] is set (a fake netlink socket exists) */
  if (getenv("FR_ALL") || getenv("FR_ERRS")) return 1; /* debug: hook every site, FR_TRACE then shows the call before a crash */
  const char *only = getenv("FR_ONLY");
  if (only && atoi(only) != nr) return 0;
  for (size_t i = 0; i < NPATH; i++) if (PATHNR[i] == nr) return 1;
  return 0;
}

// A page range near lo..hi that the "b" of every site reaches.
// k = 0 first: the gap of page alignment next to the text. Was: k = 1. Bun (a text of 112 MB, data above it) then got its
// stubs 1 MB below the text, more than 128 MB from its last sites, and the cut branch went into its data (SIGSEGV).
static uint8_t *alloc_near(uintptr_t lo, uintptr_t hi, size_t len) {
  for (int k = 0; k < 90; k++) {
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

// The seccomp filter of an app kills a program that uses a call it does not allow (SIGSYS). proot answers ENOSYS for them. So does this.
extern void fr_tw(const char *m, size_t n);
extern void fr_tw(const char *m, size_t n);
static int sys_debug;
static void on_sigsys(int sig, siginfo_t *si, void *uc_) {
  ucontext_t *uc = uc_;
  if (sys_debug) {
    char m[40] = "fastroot: ENOSYS for syscall "; size_t k = 29; int v = si->si_syscall; char d[12]; int dn = 0;
    do { d[dn++] = '0' + v % 10; v /= 10; } while (v);
    while (dn) m[k++] = d[--dn];
    m[k++] = '\n';
    fr_tw(m, k);
  }
  fr_errlog(si->si_syscall, -38, uc->uc_mcontext.regs[0], 0);
  uc->uc_mcontext.regs[0] = -38; /* ENOSYS */
}

static void mcopy_str(char *m, size_t *k, const char *s) { while (*s) m[(*k)++] = *s++; }
// FR_TRACE: print where a process crashes (pc and lr as offsets in libc, and the fault address).
static void hex(char *m, size_t *k, unsigned long v) { for (int sh = 60; sh >= 0; sh -= 4) m[(*k)++] = "0123456789abcdef"[(v >> sh) & 15]; }
static void on_segv(int sig, siginfo_t *si, void *uc_) {
  ucontext_t *uc = uc_;
  char m[200] = "SEGV pc="; size_t k = 8;
  hex(m, &k, uc->uc_mcontext.pc); mcopy_str(m, &k, " pc-libc="); hex(m, &k, uc->uc_mcontext.pc - fr_libc_lo);
  mcopy_str(m, &k, " lr-libc="); hex(m, &k, uc->uc_mcontext.regs[30] - fr_libc_lo);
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

static void patch_obj(struct dl_phdr_info *info) {
  int is_libc = strstr(info->dlpi_name, "libc.so") != NULL;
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
  if (is_libc) fr_libc_lo = lo;
  if (!n) return;
  if (!info->dlpi_name[0]) fr_switch = 1; /* a patched main program (Go, Bun) has small stacks: the hook gets a stack of its own */
  if (getenv("FR_DEBUG")) fprintf(stderr, "fastroot: %s: %d sites, text %lx-%lx\n", info->dlpi_name, n, (unsigned long)lo, (unsigned long)hi);
  size_t len = (32 + (size_t)n * STUB_SIZE + 0xfff) & ~0xfffUL;
  uint8_t *area = alloc_near(lo, hi, len);
  if (!area) { fprintf(stderr, "fastroot: no memory near libc\n"); return; }
  // The veneer: ldr x16, #8; br x16; the address of fr_common.
  if (getenv("FR_DEBUG")) fprintf(stderr, "fastroot: stubs at %p\n", (void *)area);
  // A branch reaches 128 MB. A site out of range stays as it is (its call is not translated) and never gets a cut branch.
  int m = 0, far = 0;
  for (int i = 0; i < n; i++) {
    intptr_t d = (intptr_t)(area + 32 + (size_t)m * STUB_SIZE) - (intptr_t)sites[i];
    if (d >= (1L << 27) - 64 || d <= -(1L << 27) + 64) far++; else sites[m++] = sites[i];
  }
  if (far) fprintf(stderr, "fastroot: %s: %d sites out of branch range, not patched\n", info->dlpi_name[0] ? info->dlpi_name : "main program", far);
  n = m;
  uint32_t *v = (uint32_t *)area;
  v[0] = 0x58000051; v[1] = 0xd61f0220; /* ldr x17, #8; br x17 */
  *(uintptr_t *)(area + 8) = (uintptr_t)fr_common;
  for (int i = 0; i < n; i++) {
    uint32_t *st = (uint32_t *)(area + 32 + (size_t)i * STUB_SIZE);
    memcpy(st, fr_stub_tmpl, STUB_SIZE);
    st[1] = br(0x94000000, &st[1], v);
    st[3] = br(0x14000000, &st[3], sites[i] + 1);
  }
  dbg("A stubs written\n");
  { int rr = mprotect(area, len, PROT_READ | PROT_EXEC); if (rr) dbg("area rx failed\n"); }
  __builtin___clear_cache((char *)area, (char *)area + len);
  // SELinux of an app does not allow a modified page of a file mapping to become executable again. So the patch goes into an
  // anonymous copy of the text, and mremap puts the copy over the original. All raw svc: libc is not usable in between.
  // Only the pages that hold a site are copied: Bun (claude) has a text of 337 MB and a few thousand sites, so copying all of it cost
  // about 200 ms and 337 MB of memory for each start. Neighbour pages go into one run, and the copy of a run goes over the original.
  for (int i = 0; i < n;) {
    uintptr_t a = (uintptr_t)sites[i] & ~0xfffUL, e = a + 0x1000;
    int j = i + 1;
    while (j < n && ((uintptr_t)sites[j] & ~0xfffUL) <= e) { e = ((uintptr_t)sites[j] & ~0xfffUL) + 0x1000; j++; }
    size_t tl = e - a;
    long t = raw_sc(222, 0, tl, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (t < 0 && t > -4096) { dbg("no memory for the text copy\n"); return; }
    memcpy((void *)t, (void *)a, tl);
    for (int k = i; k < j; k++) *(uint32_t *)(t + ((uintptr_t)sites[k] - a)) = br(0x14000000, sites[k], area + 32 + (size_t)k * STUB_SIZE);
    if (raw_mprotect((void *)t, tl, PROT_READ | PROT_EXEC)) { dbg("copy rx failed\n"); return; }
    __builtin___clear_cache((char *)t, (char *)t + tl);
    if (raw_sc(216, t, tl, tl, 3 /* MAYMOVE|FIXED */, a, 0) != (long)a) { dbg("mremap failed\n"); return; }
    i = j;
  }
  patched += n;
}

static int cb(struct dl_phdr_info *info, size_t size, void *u) {
  /* The main program too (name ""): Zig and Rust programs such as Bun make raw svc calls of their own. No site: nothing happens. */
  if (strstr(info->dlpi_name, "libc.so") || strstr(info->dlpi_name, "ld-linux") || !info->dlpi_name[0]) patch_obj(info);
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
  if (getenv("FR_SWITCH")) fr_switch = 1; /* debug: the hook always runs on its own stack */
  fr_trace = getenv("FR_TRACE") != NULL;
  if (fr_trace) { const char *tv = getenv("FR_TRACE"); snprintf(fr_env_trace, sizeof fr_env_trace, "FR_TRACE=%s", tv); if (tv[0] == '/' && strlen(tv) < sizeof fr_trace_file) strcpy(fr_trace_file, tv); }
  sys_debug = getenv("FR_DEBUG") != NULL;
  const char *ev = getenv("FR_ERRS");
  if (ev) { fr_errs = 1; snprintf(fr_env_errs, sizeof fr_env_errs, "FR_ERRS=%s", ev); if (ev[0] == '/' && strlen(ev) < sizeof fr_errs_file) strcpy(fr_errs_file, ev); }
  struct sigaction sa; memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_sigsys; sa.sa_flags = SA_SIGINFO | SA_NODEFER; sigemptyset(&sa.sa_mask);
  sigaction(SIGSYS, &sa, NULL);
  if (getenv("FR_TRACE")) { fr_where = where; struct sigaction sg; memset(&sg, 0, sizeof sg); sg.sa_sigaction = on_segv; sg.sa_flags = SA_SIGINFO | SA_NODEFER; sigaction(SIGSEGV, &sg, NULL); sigaction(SIGBUS, &sg, NULL); sigaction(SIGILL, &sg, NULL); }
  fr_uid = getuid();
  { extern void fr_ids_init(const char *); fr_ids_init(getenv("FR_IDS")); }
  { extern char fr_dac; const char *dv = getenv("FR_DAC"); fr_dac = dv && dv[0] == '1'; }
  const char *bi = getenv("FR_BINDS");
  if (bi && strlen(bi) < 8000) snprintf(fr_env_binds, sizeof fr_env_binds, "FR_BINDS=%s", bi);
  while (bi && *bi && fr_nbind < 48) { /* "virt=host;virt=host" */
    const char *eq = strchr(bi, '='), *end = strchr(bi, ';');
    if (!end) end = bi + strlen(bi);
    if (eq && eq < end && (size_t)(eq - bi) < sizeof fr_bind_v[0] && (size_t)(end - eq - 1) < sizeof fr_bind_h[0]) {
      memcpy(fr_bind_v[fr_nbind], bi, eq - bi); memcpy(fr_bind_h[fr_nbind], eq + 1, end - eq - 1); fr_nbind++;
    }
    bi = *end ? end + 1 : end;
  }
  const char *la = getenv("FR_LAUNCH");
  if (la && strlen(la) < sizeof fr_launch) { strcpy(fr_launch, la); snprintf(fr_env_launch, sizeof fr_env_launch, "FR_LAUNCH=%s", la); }
  const char *exe = getenv("FR_EXE");
  if (exe && strlen(exe) < sizeof fr_exe) strcpy(fr_exe, exe);
  /* AT_EXECFN: the loader of glibc sets it to the program path it ran, a phone path. getauxval reads the auxv on the stack. */
  if (fr_exe[0]) { extern char **environ; char **e = environ; while (*e) e++; for (unsigned long *a = (unsigned long *)(e + 1); a[0]; a += 2) if (a[0] == 31) a[1] = (unsigned long)fr_exe; }
  snprintf(fr_env_root, sizeof fr_env_root, "FR_ROOT=%s", fr_root);
  snprintf(fr_env_shim, sizeof fr_env_shim, "FR_SHIM=%s", shim);
  snprintf(fr_env_lib, sizeof fr_env_lib, "FR_LIBPATH=%s", lib);
  for (size_t i = 0; i < NPATH; i++) fr_tab[PATHNR[i]] = 1;
  dl_iterate_phdr(cb, NULL);
  /* FR_ERRS: every call goes through the hook, which logs the errors. Not with fr_switch (Go, Bun): a signal handler that makes a
     call while the hook waits in a call would get the same stack of the thread. Not clone, clone3 and rt_sigreturn: they
     return on another stack. Not exit and exit_group: no return. */
  if (fr_errs && !fr_switch) for (int i = 0; i < 512; i++) if (i != 220 && i != 435 && i != 139 && i != 93 && i != 94) fr_tab[i] = 1;
  if (getenv("FR_DEBUG")) fprintf(stderr, "fastroot: %d sites patched\n", patched);
}
