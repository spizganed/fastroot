// fastroot: what the launcher needs to run a static program (Go, busybox). No libc. Licence: Apache-2.0.
// A static program has no loader and no LD_PRELOAD shim. So the launcher maps it, patches its "svc #0" sites in memory
// (as patch.c does for libc) and runs it. fr_static_setup reads the environment like the shim does; fr_patch_text patches.
#include <stddef.h>
#include <stdint.h>
#include "sys.h"
#include "scan.h"
#include "pathnr.h"

typedef unsigned long u64;
typedef uint32_t u32;

extern char fr_root[256], fr_env_root[300], fr_env_shim[600], fr_env_lib[4200], fr_shim[600], fr_libpath[4096], fr_env_trace[320], fr_errs, fr_errs_file[300], fr_env_errs[320];
extern char fr_launch[300], fr_env_launch[320], fr_env_binds[8192], fr_bind_v[48][128], fr_bind_h[48][256], fr_exe[512], fr_trace_file[300];
extern char fr_trace, fr_switch;
extern size_t fr_rootlen;
extern int fr_nbind;
extern long fr_uid;
extern unsigned long fr_pg; extern uint8_t fr_tab[512];
extern char fr_stub_tmpl[], fr_stub_end[];
extern void fr_common(void);

static size_t sl(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static int has(const char *s, const char *p) { while (*p) if (*s++ != *p++) return 0; return 1; }
static const char *genv(char **envp, const char *name) {
  size_t n = sl(name);
  for (; *envp; envp++) if (has(*envp, name) && (*envp)[n] == '=') return *envp + n + 1;
  return 0;
}
// dst = a + b (when it fits)
static void cat(char *dst, size_t size, const char *a, const char *b) {
  size_t i = 0, j = 0;
  while (a[i] && i + 1 < size) { dst[i] = a[i]; i++; }
  while (b[j] && i + 1 < size) dst[i++] = b[j++];
  dst[i] = 0;
}
static void put(char *dst, size_t size, const char *v) { size_t i = 0; while (v[i] && i + 1 < size) { dst[i] = v[i]; i++; } dst[i] = 0; }

int dbg; /* FR_DEBUG */
void fr_static_setup(char **envp) {
  if (genv(envp, "FR_DEBUG")) dbg = 1;
  const char *root = genv(envp, "FR_ROOT"), *shim = genv(envp, "FR_SHIM"), *lib = genv(envp, "FR_LIBPATH");
  if (!root || !shim || !lib) return;
  fr_rootlen = sl(root);
  while (fr_rootlen > 1 && root[fr_rootlen - 1] == '/') fr_rootlen--;
  if (fr_rootlen >= sizeof fr_root || sl(shim) >= sizeof fr_shim || sl(lib) >= sizeof fr_libpath) return;
  for (size_t i = 0; i < fr_rootlen; i++) fr_root[i] = root[i];
  put(fr_shim, sizeof fr_shim, shim); put(fr_libpath, sizeof fr_libpath, lib);
  cat(fr_env_root, sizeof fr_env_root, "FR_ROOT=", fr_root);
  cat(fr_env_shim, sizeof fr_env_shim, "FR_SHIM=", shim);
  cat(fr_env_lib, sizeof fr_env_lib, "FR_LIBPATH=", lib);
  const char *tv = genv(envp, "FR_TRACE");
  if (tv) { fr_trace = 1; cat(fr_env_trace, sizeof fr_env_trace, "FR_TRACE=", tv); if (tv[0] == '/' && sl(tv) < sizeof fr_trace_file) put(fr_trace_file, sizeof fr_trace_file, tv); }
  const char *ev = genv(envp, "FR_ERRS");
  if (ev) { fr_errs = 1; cat(fr_env_errs, sizeof fr_env_errs, "FR_ERRS=", ev); if (ev[0] == '/' && sl(ev) < sizeof fr_errs_file) put(fr_errs_file, sizeof fr_errs_file, ev); }
  const char *bi = genv(envp, "FR_BINDS");
  if (bi && sl(bi) < 8000) cat(fr_env_binds, sizeof fr_env_binds, "FR_BINDS=", bi);
  while (bi && *bi && fr_nbind < 48) { /* "virt=host;virt=host" */
    const char *eq = bi, *end = bi;
    while (*eq && *eq != '=' && *eq != ';') eq++;
    while (*end && *end != ';') end++;
    if (*eq == '=' && eq < end && (size_t)(eq - bi) < sizeof fr_bind_v[0] && (size_t)(end - eq - 1) < sizeof fr_bind_h[0]) {
      for (const char *q = bi; q < eq; q++) fr_bind_v[fr_nbind][q - bi] = *q;
      fr_bind_v[fr_nbind][eq - bi] = 0;
      for (const char *q = eq + 1; q < end; q++) fr_bind_h[fr_nbind][q - eq - 1] = *q;
      fr_bind_h[fr_nbind][end - eq - 1] = 0;
      fr_nbind++;
    }
    bi = *end ? end + 1 : end;
  }
  const char *la = genv(envp, "FR_LAUNCH");
  if (la && sl(la) < sizeof fr_launch) { put(fr_launch, sizeof fr_launch, la); cat(fr_env_launch, sizeof fr_env_launch, "FR_LAUNCH=", la); }
  const char *exe = genv(envp, "FR_EXE");
  if (exe && sl(exe) < sizeof fr_exe) put(fr_exe, sizeof fr_exe, exe);
  fr_uid = sc(174, 0, 0, 0, 0, 0, 0);
  { extern void fr_ids_init(const char *); fr_ids_init(genv(envp, "FR_IDS")); }
  { extern char fr_dac; const char *dv = genv(envp, "FR_DAC"); fr_dac = dv && dv[0] == '1'; }
  for (size_t i = 0; i < FR_NPATH; i++) fr_tab[FR_PATHNR[i]] = 1;
  fr_switch = genv(envp, "FR_NOSWITCH") ? 0 : 1; /* Go has stacks of 2 KiB to 16 KiB: the hook needs a stack of its own */
}

static void flush(u64 a, u64 n) { /* the instruction cache sees what the program wrote */
  u64 ctr, p;
  __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
  u64 dc = 4UL << ((ctr >> 16) & 15), ic = 4UL << (ctr & 15);
  for (p = a & ~(dc - 1); p < a + n; p += dc) __asm__ volatile("dc cvau, %0" : : "r"(p) : "memory");
  __asm__ volatile("dsb ish" : : : "memory");
  for (p = a & ~(ic - 1); p < a + n; p += ic) __asm__ volatile("ic ivau, %0" : : "r"(p) : "memory");
  __asm__ volatile("dsb ish\n\tisb" : : : "memory");
}

static u32 br(u32 op, const void *from, const void *to) { return op | ((u32)(((long)to - (long)from) >> 2) & 0x3ffffff); }

// A stub area above hi or below lo. A "b" reaches 128 MiB: a text of 260 MiB (Codex) needs an area on each side.
#define REACH (120UL << 20)
static u64 map_area(u64 at, u64 len) {
  long p = sc(222, at, len, 3, 0x22 | 0x100000 /* PRIVATE|ANON|FIXED_NOREPLACE */, -1, 0);
  if (p == (long)at) return at;
  if (p > 0) sc(215, p, len, 0, 0, 0, 0);
  return 0;
}
static u64 area_above(u64 hi, u64 len) {
  for (int k = 1; k < 90; k++) { u64 a = map_area(((hi + fr_pg - 1) & ~(fr_pg - 1)) + ((u64)k << 20), len); if (a) return a; }
  return 0;
}
static u64 area_below(u64 lo, u64 len) {
  for (int k = 1; k < 90; k++) {
    u64 d = len + ((u64)k << 20);
    if (lo < d + 0x20000) break;
    u64 a = map_area((lo - d) & ~(fr_pg - 1), len);
    if (a) return a;
  }
  return 0;
}

#define MAXSITES 16384
static u32 *sites[MAXSITES];
static u64 stub_of[MAXSITES];

// The text [lo, hi) is mapped read-only and executable. Each path call (or a call with an unknown number) becomes "b stub". Returns the number of
// sites patched. A site that no stub area reaches stays as it is (FR_DEBUG tells how many).
int fr_patch_text(u64 lo, u64 hi) {
  u32 *code = (u32 *)lo;
  int n = 0;
  for (u64 j = 0; j < (hi - lo) / 4 && n < MAXSITES; j++) {
    if (code[j] != FR_SVC0) continue;
    long nr = fr_site_nr(code, j);
    if (nr < 0 || (nr < 512 && fr_tab[nr])) sites[n++] = &code[j];
  }
  if (n >= MAXSITES && dbg) { static const char m[] = "launch: more call sites than MAXSITES, the rest is not patched\n"; sc(64, 2, (long)m, sizeof m - 1, 0, 0, 0); }
  if (!n) return 0;
  u64 stub = (u64)(fr_stub_end - fr_stub_tmpl), len = (32 + (u64)n * stub + fr_pg - 1) & ~(fr_pg - 1);
  u64 ar[2] = {area_above(hi, len), area_below(lo, len)}; /* [0]: above the text, [1]: below it */
  int used[2] = {0, 0}, far = 0;
  for (int i = 0; i < n; i++) {
    int w = -1;
    u64 p = (u64)sites[i];
    if (ar[0] && ar[0] - p < REACH) w = 0;
    else if (ar[1] && p - (ar[1] + len) < REACH) w = 1;
    if (w < 0) { stub_of[i] = 0; far++; continue; }
    stub_of[i] = ar[w] + 32 + (u64)used[w]++ * stub;
  }
  for (int w = 0; w < 2; w++) {
    if (!ar[w]) continue;
    if (!used[w]) { sc(215, ar[w], len, 0, 0, 0, 0); ar[w] = 0; continue; }
    u32 *v = (u32 *)ar[w];
    v[0] = 0x58000051; v[1] = 0xd61f0220; /* ldr x17, #8; br x17 */
    *(u64 *)(ar[w] + 8) = (u64)fr_common;
  }
  for (int i = 0; i < n; i++) {
    if (!stub_of[i]) continue;
    int w = stub_of[i] >= ar[0] && ar[0] ? 0 : 1;
    u32 *st = (u32 *)stub_of[i];
    for (u64 k = 0; k < stub / 4; k++) st[k] = ((u32 *)fr_stub_tmpl)[k];
    st[2] = br(0x94000000, &st[2], (u32 *)ar[w]);
    st[5] = br(0x14000000, &st[5], sites[i] + 1);
    st[7] = br(0x14000000, &st[7], sites[i] + 1);
  }
  for (int w = 0; w < 2; w++) {
    if (!ar[w]) continue;
    if (sc(226, ar[w], len, 5 /* R|X */, 0, 0, 0)) return -1;
    flush(ar[w], len);
  }
  // The text is mapped from the file (read-only). A page that holds a patched site is copied into anonymous memory, patched there,
  // and mapped over the file page: SELinux of an app does not let a file page that was written become executable. Only these pages
  // are copied: Codex has a text of 260 MB and a few thousand sites. Neighbour pages go into one run.
  int done = 0;
  for (int i = 0; i < n;) {
    if (!stub_of[i]) { i++; continue; }
    u64 a = (u64)sites[i] & ~(fr_pg - 1), e = a + fr_pg;
    int j = i + 1;
    while (j < n && ((u64)sites[j] & ~(fr_pg - 1)) <= e) { if (stub_of[j]) e = ((u64)sites[j] & ~(fr_pg - 1)) + fr_pg; j++; }
    u64 tl = e - a;
    long t = sc(222, 0, tl, 3 /* R|W */, 0x22 /* PRIVATE|ANON */, -1, 0);
    if (t < 0 && t > -4096) return -1;
    for (u64 k = 0; k < tl / 8; k++) ((u64 *)t)[k] = ((u64 *)a)[k];
    for (int k = i; k < j; k++) if (stub_of[k] && (u64)sites[k] < e) { *(u32 *)(t + ((u64)sites[k] - a)) = br(0x14000000, sites[k], (u32 *)stub_of[k]); done++; }
    if (sc(226, t, tl, 5 /* R|X */, 0, 0, 0)) return -1;
    flush(t, tl);
    if (sc(216, t, tl, tl, 3 /* MAYMOVE|FIXED */, a, 0) != (long)a) return -1;
    i = j;
  }
  if (far && dbg) { char m[64] = "launch: sites out of reach: "; u64 k = 28; int v = far; char d[12]; int dn = 0; do { d[dn++] = '0' + v % 10; v /= 10; } while (v); while (dn) m[k++] = d[--dn]; m[k++] = '\n'; sc(64, 2, (long)m, k, 0, 0, 0); }
  return done;
}

// The compiler can call these for a copy or a clear of a larger object. The launcher has no libc.
void *memset(void *d, int c, size_t n) { volatile unsigned char *p = d; while (n--) *p++ = (unsigned char)c; return d; }
void *memcpy(void *d, const void *s, size_t n) { volatile unsigned char *a = d; const unsigned char *b = s; while (n--) *a++ = *b++; return d; }
void *memmove(void *d, const void *s, size_t n) {
  volatile unsigned char *a = d; const unsigned char *b = s;
  if (a <= b) while (n--) *a++ = *b++; else { a += n; b += n; while (n--) *--a = *--b; }
  return d;
}
