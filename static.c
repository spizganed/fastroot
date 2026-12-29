// sidepod: what the launcher needs to run a static program (Go, busybox). No libc. Licence: Apache-2.0.
// A static program has no loader and no LD_PRELOAD shim. So the launcher maps it, patches its "svc #0" sites in memory
// (as patch.c does for libc) and runs it. pod_static_setup reads the environment like the shim does; pod_patch_text patches.
#include <stddef.h>
#include <stdint.h>
#include "sys.h"
#include "env.h"
#include "scan.h"
#include "pathnr.h"

typedef unsigned long u64;
typedef uint32_t u32;

extern char pod_root[256], pod_env_root[300], pod_env_shim[600], pod_env_lib[4200], pod_shim[600], pod_libpath[4096], pod_env_trace[320], pod_errs, pod_errs_file[300], pod_env_errs[320];
extern char pod_launch[300], pod_env_launch[320], pod_env_binds[8192], pod_bind_v[48][128], pod_bind_h[48][256], pod_exe[512], pod_trace_file[300];
extern char pod_trace, pod_switch, pod_cache[300]; void pod_cache_init(const char *);
extern size_t pod_rootlen;
extern int pod_nbind;
extern long pod_uid;
extern unsigned long pod_pg; extern uint8_t pod_tab[512];
extern char pod_stub_tmpl[], pod_stub_end[];
extern void pod_common(void);

static size_t sl(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static int has(const char *s, const char *p) { while (*p) if (*s++ != *p++) return 0; return 1; }
// dst = a + b (when it fits)
static void cat(char *dst, size_t size, const char *a, const char *b) {
  size_t i = 0, j = 0;
  while (a[i] && i + 1 < size) { dst[i] = a[i]; i++; }
  while (b[j] && i + 1 < size) dst[i++] = b[j++];
  dst[i] = 0;
}
static void put(char *dst, size_t size, const char *v) { size_t i = 0; while (v[i] && i + 1 < size) { dst[i] = v[i]; i++; } dst[i] = 0; }

void pod_put_lib(char *d, size_t size, const char *list); /* translate.c */

int dbg; /* POD_DEBUG */
static uint8_t want[512];
static char want_all;
static u64 fnv_want, fnv_img; /* precomputed FNV bases of want[] and want[]+pod_stub_tmpl */
extern char pod_kexec, pod_via[300], pod_env_via[320];
extern int (*pod_exec_map)(u64, u64, long, u64), (*pod_exec_same)(u64, u64, long, u64);
int pod_patch_map(u64 addr, u64 len, long fd, u64 off); int pod_patched(u64 addr, u64 len, long fd, u64 off);
static u64 fnv(u64 h, const void *p, u64 n);
/* kexec: the launcher maps the program and its loader (--exec), and the hook patches each new text (POD_KEXEC). */
void pod_static_setup(char **envp, int kexec) {
  const char *root = 0, *shim = 0, *lib = 0, *tv = 0, *ev = 0, *bi = 0, *ca = 0, *la = 0, *exe = 0;
  const char *ids = 0, *grd = 0, *grdr = 0, *dv = 0, *kv = 0, *vi = 0, *sw = 0, *nosw = 0;
  for (int old = 1; old >= 0; old--) for (char **ep = envp; *ep; ep++) { /* the old names first: a new one wins (env.h) */
    const char *q = pod_var(*ep, old);
    if (!q) continue;
    if (has(q, "ROOT=")) root = q + 5;
    else if (has(q, "SHIM=")) shim = q + 5;
    else if (has(q, "LIBPATH=")) lib = q + 8;
    else if (has(q, "DEBUG=")) dbg = 1;
    else if (has(q, "TRACE=")) tv = q + 6;
    else if (has(q, "ERRS=")) ev = q + 5;
    else if (has(q, "BINDS=")) bi = q + 6;
    else if (has(q, "CACHE=")) ca = q + 6;
    else if (has(q, "LAUNCH=")) la = q + 7;
    else if (has(q, "EXE=")) exe = q + 4;
    else if (has(q, "IDS=")) ids = q + 4;
    else if (has(q, "GUARD=")) grd = q + 6;
    else if (has(q, "GUARD_ROOT=")) grdr = q + 11;
    else if (has(q, "DAC=")) dv = q + 4;
    else if (has(q, "KEXEC=")) kv = q + 6;
    else if (has(q, "VIA=")) vi = q + 4;
    else if (has(q, "SWITCH=")) sw = q + 7;
    else if (has(q, "NOSWITCH=")) nosw = q + 9;
  }
  if (!root || !shim || !lib) return;
  pod_rootlen = sl(root);
  while (pod_rootlen > 1 && root[pod_rootlen - 1] == '/') pod_rootlen--;
  if (pod_rootlen >= sizeof pod_root || sl(shim) >= sizeof pod_shim) return;
  for (size_t i = 0; i < pod_rootlen; i++) pod_root[i] = root[i];
  put(pod_shim, sizeof pod_shim, shim); pod_put_lib(pod_libpath, sizeof pod_libpath, lib);
  cat(pod_env_root, sizeof pod_env_root, "POD_ROOT=", pod_root);
  cat(pod_env_shim, sizeof pod_env_shim, "POD_SHIM=", shim);
  cat(pod_env_lib, sizeof pod_env_lib, "POD_LIBPATH=", pod_libpath);
  if (tv) { pod_trace = 1; cat(pod_env_trace, sizeof pod_env_trace, "POD_TRACE=", tv); if (tv[0] == '/' && sl(tv) < sizeof pod_trace_file) put(pod_trace_file, sizeof pod_trace_file, tv); }
  if (ev) { pod_errs = 1; cat(pod_env_errs, sizeof pod_env_errs, "POD_ERRS=", ev); if (ev[0] == '/' && sl(ev) < sizeof pod_errs_file) put(pod_errs_file, sizeof pod_errs_file, ev); }
  if (bi && sl(bi) < 8000) cat(pod_env_binds, sizeof pod_env_binds, "POD_BINDS=", bi);
  while (bi && *bi && pod_nbind < 48) { /* "virt=host;virt=host" */
    const char *eq = bi, *end = bi;
    while (*eq && *eq != '=' && *eq != ';') eq++;
    while (*end && *end != ';') end++;
    if (*eq == '=' && eq < end && (size_t)(eq - bi) < sizeof pod_bind_v[0] && (size_t)(end - eq - 1) < sizeof pod_bind_h[0]) {
      for (const char *q = bi; q < eq; q++) pod_bind_v[pod_nbind][q - bi] = *q;
      pod_bind_v[pod_nbind][eq - bi] = 0;
      for (const char *q = eq + 1; q < end; q++) pod_bind_h[pod_nbind][q - eq - 1] = *q;
      pod_bind_h[pod_nbind][end - eq - 1] = 0;
      pod_nbind++;
    }
    bi = *end ? end + 1 : end;
  }
  pod_cache_init(ca);
  if (la && sl(la) < sizeof pod_launch) { put(pod_launch, sizeof pod_launch, la); cat(pod_env_launch, sizeof pod_env_launch, "POD_LAUNCH=", la); }
  if (exe && sl(exe) < sizeof pod_exe) put(pod_exe, sizeof pod_exe, exe);
  pod_uid = sc(174, 0, 0, 0, 0, 0, 0);
  { extern void pod_ids_init(const char *); pod_ids_init(ids); }
  { void pod_guard_init(const char *, const char *); pod_guard_init(grd, grdr); }
  { extern char pod_dac; pod_dac = dv && dv[0] == '1'; }
  for (size_t i = 0; i < POD_NPATH; i++) pod_tab[POD_PATHNR[i]] = want[POD_PATHNR[i]] = 1;
  pod_tab[220] = pod_tab[435] = 2; /* clone, clone3 */
  if (!pod_trace && !pod_errs) pod_tab[174] = pod_tab[175] = pod_tab[176] = pod_tab[177] = 6; /* getuid..getegid inline */
  pod_tab[25] = 7; /* fcntl: only F_DUPFD */
  pod_kexec = !(kv && kv[0] == '0' && kv[1] != 'v'); /* 0v: POD_VIA (do_execve) */
  if (vi && sl(vi) < sizeof pod_via) { put(pod_via, sizeof pod_via, vi); cat(pod_env_via, sizeof pod_env_via, "POD_VIA=", vi); }
  if (kexec) { /* the hook patches each text that a mmap or mprotect makes executable; write for the fake netlink socket, as the shim */
    want[64] = want[222] = want[226] = 1;
    pod_tab[222] = 3; pod_tab[226] = 4;
    want_all = pod_errs;
    pod_exec_map = pod_patch_map; pod_exec_same = pod_patched;
    pod_switch = sw ? 1 : 0; /* the launcher sets it when the main program has sites (Go with cgo, Bun) */
  } else
  pod_switch = nosw ? 0 : 1; /* Go has stacks of 2 KiB to 16 KiB: the hook needs a stack of its own */
  fnv_want = fnv(0xcbf29ce484222325ULL, want, sizeof want);
  fnv_img = fnv(fnv_want, pod_stub_tmpl, (u64)(pod_stub_end - pod_stub_tmpl));
}

static void flush(u64 a, u64 n) { /* the instruction cache sees what the program wrote */
  static u64 ctr;
  if (!ctr) __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
  if (!(ctr & (1UL << 28))) { /* IDC == 0: clean D-cache to PoU */
    u64 dc = 4UL << ((ctr >> 16) & 15);
    for (u64 p = a & ~(dc - 1); p < a + n; p += dc) __asm__ volatile("dc cvau, %0" : : "r"(p) : "memory");
    __asm__ volatile("dsb ish" : : : "memory");
  }
  if (!(ctr & (1UL << 29))) { /* DIC == 0: invalidate I-cache to PoU */
    u64 ic = 4UL << (ctr & 15);
    for (u64 p = a & ~(ic - 1); p < a + n; p += ic) __asm__ volatile("ic ivau, %0" : : "r"(p) : "memory");
    __asm__ volatile("dsb ish" : : : "memory");
  }
  __asm__ volatile("isb" : : : "memory");
}

static u32 br(u32 op, const void *from, const void *to) { return op | ((u32)(((long)to - (long)from) >> 2) & 0x3ffffff); }

// A stub area above hi or below lo. A "b" reaches 128 MiB: a text of 260 MiB (Codex) needs an area on each side.
#define REACH (120UL << 20)
// A stub area and a text copy are mapped R|W|X and then made R|X. Without it: R|W, then mprotect to R|X. A new anonymous mapping can merge with
// the stack mapping of the thread (a hook stack, a pthread stack): SELinux then checks execstack for that mprotect and refuses it (EACCES),
// and the text stayed unpatched (gh died 2 times in 15 with POD_KEXEC). The removal of W adds no exec right, so SELinux checks nothing.
#define PROT_RWX 7
static u64 map_area(u64 at, u64 len) {
  long p = sc(222, at, len, PROT_RWX, 0x22 | 0x100000 /* PRIVATE|ANON|FIXED_NOREPLACE */, -1, 0);
  if (p == (long)at) return at;
  if (p > 0) sc(215, p, len, 0, 0, 0, 0);
  return 0;
}
static u64 area_above(u64 hi, u64 len) {
  for (int k = 1; k < 90; k++) { u64 a = map_area(((hi + pod_pg - 1) & ~(pod_pg - 1)) + ((u64)k << 20), len); if (a) return a; }
  return 0;
}
static u64 area_below(u64 lo, u64 len) {
  for (int k = 1; k < 90; k++) {
    u64 d = len + ((u64)k << 20);
    if (lo < d + 0x20000) break;
    u64 a = map_area((lo - d) & ~(pod_pg - 1), len);
    if (a) return a;
  }
  return 0;
}
static u64 hexnum(const char **s) { u64 v = 0; for (;; (*s)++) { char c = **s; if (c >= '0' && c <= '9') v = v * 16 + (u64)(c - '0'); else if (c >= 'a' && c <= 'f') v = v * 16 + (u64)(c - 'a' + 10); else return v; } }
/* The free gap of /proc/self/maps closest to the text [lo, hi) that holds len bytes in branch range of all of the text. A busy process
   (Node with many addons) has no free 1 MB step near a new library. */
static u64 __attribute__((cold, noinline)) area_gap(u64 lo, u64 hi, u64 len) {
  if (hi - lo + len >= REACH) return 0;
  u64 reach = REACH - len, min = hi > reach ? hi - reach : 0x10000, max = lo + reach, cap = 1UL << 20;
  long b = sc(222, 0, cap, 3, 0x22, -1, 0);
  if (b < 0 && b > -4096) return 0;
  long fd = sc(56, -100, (long)"/proc/self/maps", 0x80000, 0, 0, 0), n = 0, r;
  if (fd < 0) { sc(215, b, cap, 0, 0, 0, 0); return 0; }
  while (n < (long)cap - 1 && (r = sc(63, fd, b + n, cap - 1 - n, 0, 0, 0)) > 0) n += r;
  sc(57, fd, 0, 0, 0, 0, 0);
  ((char *)b)[n] = 0;
  u64 best = 0, bestd = ~0UL, prev = 0x10000;
  for (const char *l = (const char *)b; *l;) {
    u64 a = hexnum(&l); if (*l == '-') l++;
    u64 e = hexnum(&l);
    u64 g0 = prev > min ? prev : min, g1 = a < max ? a : max; /* the gap [prev, a), inside [min, max] */
    if (g1 > g0 && g1 - g0 >= len) {
      u64 c = g1 <= lo ? ((g1 - len) & ~(pod_pg - 1)) : ((g0 + pod_pg - 1) & ~(pod_pg - 1));
      u64 d = c < lo ? lo - c : c - hi;
      if (c >= g0 && c + len <= g1 && d < bestd) { best = c; bestd = d; }
    }
    if (e > prev) prev = e;
    while (*l && *l != '\n') l++;
    if (*l) l++;
  }
  sc(215, b, cap, 0, 0, 0, 0);
  return best ? map_area(best, len) : 0;
}

#define MAXSITES 16384
static u32 *sites[MAXSITES];
static u64 stub_of[MAXSITES];
/* want[nr]: the call numbers whose sites get a stub. The path calls; with POD_KEXEC also write (64: pod_tab[64] turns on with a fake netlink
   socket), mmap and mprotect (222, 226: a new text gets patched). A number that the scan cannot know (a generic wrapper) gets one too.
   want_all: POD_ERRS with POD_KEXEC, every site (the hook logs the errors). */
static int want_nr(long nr) { return nr < 0 || (nr < 512 && (want_all || want[nr])); }

/* The run of neighbour pages with sites that starts at site i: its address, its length, and the first site after it (next). */
static u64 run_of(u32 **S, u64 *SO, int i, int n, int *next, u64 *len) {
  u64 a = (u64)S[i] & ~(pod_pg - 1), e = a + pod_pg;
  int j = i + 1;
  while (j < n && ((u64)S[j] & ~(pod_pg - 1)) <= e) { if (SO[j]) e = ((u64)S[j] & ~(pod_pg - 1)) + pod_pg; j++; }
  *next = j; *len = e - a;
  return a;
}
/* Writes "b TO[i]" at each word W[i] with a target (address order). The text is mapped from the file (read-only). A page that holds such a
   word is copied into anonymous memory, patched there, and mapped over the file page: SELinux of an app does not let a file page that was
   written become executable. Only these pages are copied: Codex has a text of 290 MB and a few thousand sites. Neighbour pages go into one
   run. All runs come out of one mapping (one mmap and one mprotect): with a mapping for each run, they were a fifth of the start of a small
   program. Returns the number of words, -1 when a call fails. */
static int patch_words(u32 **W, u64 *TO, int n) {
  int done = 0;
  u64 pages = 0, last = ~0UL, t = 0;
  for (int i = 0; i < n; i++) if (TO[i] && ((u64)W[i] & ~(pod_pg - 1)) != last) { last = (u64)W[i] & ~(pod_pg - 1); pages++; }
  if (!pages) return 0;
  long m = sc(222, 0, pages * pod_pg, PROT_RWX, 0x22 | 0x8000 /* PRIVATE|ANON|POPULATE */, -1, 0);
  if (m < 0 && m > -4096) return -1;
  t = (u64)m;
  for (int i = 0; i < n;) {
    if (!TO[i]) { i++; continue; }
    int j;
    u64 tl, a = run_of(W, TO, i, n, &j, &tl), e = a + tl;
    for (u64 k = 0; k < tl / 8; k++) ((u64 *)t)[k] = ((u64 *)a)[k];
    for (int k = i; k < j; k++) if (TO[k] && (u64)W[k] < e) { *(u32 *)(t + ((u64)W[k] - a)) = br(0x14000000, W[k], (u32 *)TO[k]); done++; }
    t += tl; i = j;
  }
  t = (u64)m;
  if (sc(226, t, pages * pod_pg, 5 /* R|X */, 0, 0, 0)) return -1;
  flush(t, pages * pod_pg);
  for (int i = 0; i < n;) {
    if (!TO[i]) { i++; continue; }
    u64 tl, a = run_of(W, TO, i, n, &i, &tl);
    if (sc(216, t, tl, tl, 3 /* MAYMOVE|FIXED */, a, 0) != (long)a) return -1;
    t += tl;
  }
  return done;
}
/* A text of more than 256 MB has a middle that no area outside it reaches (Codex 0.180: 64 sites, statfs with a guest path went to the phone:
   "failed to open state DB"). Such a site goes in two hops: "b hop", and at the hop "b stub"; the way back goes over a second hop. A hop is a word
   of the padding between functions: a nop behind another nop, in a run that comes after a b, br or ret. Nothing runs into it, a function or a
   loop starts after the run, and a nop is never data. (Zero words are not used: a table of constants in the text can start with them.) */
#define MAXHOP 512 /* sites */
#define NOP 0xd503201fu
static u32 *hop_at[2 * MAXHOP]; static u64 hop_to[2 * MAXHOP]; static int hop_of[MAXHOP]; /* 2k: to the stub of site hop_of[k]; 2k + 1: back */
static const u32 *next_hop(const u32 *c, const u32 *lo, const u32 *end) {
  for (; c < end; c++) {
    if (*c != NOP || c < lo + 2 || c[-1] != NOP) continue;
    const u32 *f = c - 1; while (f > lo && *f == NOP) f--;
    if (pod_dead_after(*f)) return c;
  }
  return 0;
}
/* Gives the sites that have no stub yet one in the area [ar, ar + len) with hops in between. used: its stubs so far. Returns how many got one. */
static int __attribute__((cold, noinline)) hop_sites(u32 **S, u64 *SO, int n, u64 lo, u64 hi, u64 ar, u64 len, int *used, u64 stub) {
  u64 a = ar + len > REACH && ar + len - REACH > lo ? ar + len - REACH : lo, b = ar + REACH < hi ? ar + REACH : hi; /* the words in reach of the area */
  int k = 0;
  for (int i = 0; i < n && k < MAXHOP; i++) {
    if (SO[i]) continue;
    u64 p = (u64)S[i];
    if (p > REACH && a < p - REACH) a = p - REACH;
    const u32 *end = (const u32 *)(b < p + REACH ? b : p + REACH), *h = next_hop((const u32 *)a, (const u32 *)lo, end), *g = h ? next_hop(h + 1, (const u32 *)lo, end) : 0;
    if (!g) continue;
    a = (u64)(g + 1);
    SO[i] = ar + 32 + (u64)(*used)++ * stub;
    hop_at[2 * k] = (u32 *)h; hop_to[2 * k] = SO[i]; hop_at[2 * k + 1] = (u32 *)g; hop_to[2 * k + 1] = p + 4; hop_of[k++] = i;
  }
  return k;
}
// The sites [first, first + n) of the text [lo, hi) become "b stub". Returns the number of sites patched, -1 when a call fails. A site that no
// stub area reaches stays as it is (POD_DEBUG tells how many).
static u64 img_len, img_at; /* patch_sites puts the stubs here when it can (the image of map_patch); 0 after it when it could not */
static int patch_sites(int first, int n, u64 lo, u64 hi) {
  u32 **S = sites + first; u64 *SO = stub_of + first;
  u64 stub = (u64)(pod_stub_end - pod_stub_tmpl), len = (32 + (u64)n * stub + pod_pg - 1) & ~(pod_pg - 1);
  u64 at = img_at ? map_area(img_at - len, len) : 0; if (!at) img_at = 0; else img_len = len;
  u64 ar[3] = {at ? 0 : area_above(hi, len), at, 0}, al[3] = {len, len, 0}; /* [0]: above the text, [1]: below it, [2]: see below */
  if (!at && (!ar[0] || ar[0] - (u64)S[0] >= REACH)) ar[1] = area_below(lo, len); /* the sites are in address order: S[0] is the farthest one */
  if (!ar[0] && !ar[1]) { u64 g = area_gap(lo, hi, len); if (g >= hi) ar[0] = g; else ar[1] = g; }
  int used[3] = {0, 0, 0}, far = 0;
  u64 flo = ~0UL, fhi = 0;
  for (int i = 0; i < n; i++) {
    int w = -1;
    u64 p = (u64)S[i];
    if (ar[0] && ar[0] - p < REACH) w = 0;
    else if (ar[1] && p - (ar[1] + len) < REACH) w = 1;
    if (w < 0) { SO[i] = 0; far++; if (p < flo) flo = p; if (p + 4 > fhi) fhi = p + 4; continue; }
    SO[i] = ar[w] + 32 + (u64)used[w]++ * stub;
  }
  /* The sites that neither area reaches get a small area in a free gap in range of all of them. agy has a text of 164 MB and 103 MB of
     data right above it: the area above went past the data, out of reach (90 sites unpatched; they made native path calls). */
  if (far) {
    al[2] = (32 + (u64)far * stub + pod_pg - 1) & ~(pod_pg - 1);
    ar[2] = area_gap(flo, fhi, al[2]);
    if (ar[2]) for (int i = 0; i < n; i++) if (!SO[i]) { SO[i] = ar[2] + 32 + (u64)used[2]++ * stub; far--; }
  }
  int hops = 0; /* all of them over one area: hop_at is in address order then */
  for (int w = 0; w < 2 && far && !hops; w++) if (ar[w]) hops = hop_sites(S, SO, n, lo, hi, ar[w], al[w], &used[w], stub);
  if (hops) { far -= hops; img_at = 0; }
  for (int w = 0; w < 3; w++) {
    if (!ar[w]) continue;
    if (!used[w]) { sc(215, ar[w], al[w], 0, 0, 0, 0); ar[w] = 0; continue; }
    u32 *v = (u32 *)ar[w];
    v[0] = 0x58000051; v[1] = 0xd61f0220; /* ldr x17, #8; br x17 */
    *(u64 *)(ar[w] + 8) = (u64)pod_common;
  }
  for (int i = 0; i < n; i++) {
    if (!SO[i]) continue;
    int w = 0; while (w < 2 && !(ar[w] && SO[i] >= ar[w] && SO[i] < ar[w] + al[w])) w++;
    u32 *st = (u32 *)SO[i];
    for (u64 k = 0; k < stub / 4; k++) st[k] = ((u32 *)pod_stub_tmpl)[k];
    st[2] = br(0x94000000, &st[2], (u32 *)ar[w]);
    st[5] = br(0x14000000, &st[5], S[i] + 1);
    st[7] = br(0x14000000, &st[7], S[i] + 1);
  }
  for (int k = 0; k < hops; k++) { /* the site goes to its hop, and its stub goes back over the other one */
    u32 *st = (u32 *)SO[hop_of[k]];
    st[5] = br(0x14000000, &st[5], hop_at[2 * k + 1]);
    st[7] = br(0x14000000, &st[7], hop_at[2 * k + 1]);
  }
  for (int w = 0; w < 3; w++) {
    if (!ar[w]) continue;
    if (sc(226, ar[w], al[w], 5 /* R|X */, 0, 0, 0)) return -1;
    flush(ar[w], al[w]);
  }
  if (hops && patch_words(hop_at, hop_to, 2 * hops) < 0) return -1; /* first: a patched site must find its hop */
  for (int k = 0; k < hops; k++) SO[hop_of[k]] = (u64)hop_at[2 * k];
  int done = patch_words(S, SO, n);
  if (done < 0) return -1;
  if (far && dbg) { char m[64] = "launch: sites out of reach: "; u64 k = 28; int v = far; char d[12]; int dn = 0; do { d[dn++] = '0' + v % 10; v /= 10; } while (v); while (dn) m[k++] = d[--dn]; m[k++] = '\n'; sc(64, 2, (long)m, k, 0, 0, 0); }
  return done;
}

// The text [lo, hi) is mapped read-only and executable: scan it and patch. Returns the number of sites patched.
static int scan(u64 lo, u64 hi, int n) {
  u32 *code = (u32 *)lo;
  for (u64 j = 0; j < (hi - lo) / 4 && n < MAXSITES; j++)
    if (code[j] == POD_SVC0) { long nr = pod_site_nr(code, j); if (want_nr(nr) || pod_site_merged(code, (hi - lo) / 4, j, nr)) sites[n++] = &code[j]; }
  if (n >= MAXSITES && dbg) { static const char m[] = "launch: more call sites than MAXSITES, the rest is not patched\n"; sc(64, 2, (long)m, sizeof m - 1, 0, 0, 0); }
  return n;
}
int pod_patch_text(u64 lo, u64 hi) { int n = scan(lo, hi, 0); return n ? patch_sites(0, n, lo, hi) : 0; }

// ---- the patch of a file mapping: the launcher (program and loader) and, with POD_KEXEC, each mmap with PROT_EXEC (translate.c) ----
// The site cache: one file for each mapping of a text that is 128 KB or more (with 1 MB, curl starts 2 ms slower), in <root>/var/cache/sidepod/m<key>. The key is the file
// (device, inode, size, mtime), the mapped range and the table of call numbers: a 100 MB library costs one open and one read, not a scan.
// A site that is no longer a "svc #0" drops the cache, and the scan runs.
#define CACHE_MAGIC 0x34435246u /* "FRC4": in the keys too. Change it when scan.h finds other sites */
static u64 fnv(u64 h, const void *p, u64 n) { const unsigned char *b = p; for (u64 i = 0; i < n; i++) h = (h ^ b[i]) * 0x100000001b3ULL; return h; }
static u32 cbuf[2 + MAXSITES];
static int cache_name(char *path, char kind, u64 key) {
  if (pod_cache[0]) cat(path, 380, pod_cache, "/"); else cat(path, 380, pod_root, "/var/cache/sidepod/");
  u64 k = sl(path);
  if (k >= 379) return 0;
  path[k++] = kind;
  for (int sh = 60; sh >= 0; sh -= 4) path[k++] = "0123456789abcdef"[(key >> sh) & 15];
  path[k] = 0;
  return 1;
}
/* The key holds the inode and the time of a file, so each update and each build of a program leaves its old cache file. Once a day a start that
   makes a new one deletes the files that nobody used for 7 days. A use of a file older than 2 days renews its time (cache_used). */
#define DAY 86400L
typedef struct { u64 dev, ino; u32 mode, nlink, uid, gid; u64 rdev, pad; long size; int blksize, pad2; long blocks, at, atn, mt, mtn, ct, ctn; u32 unused[2]; } fst;
static long now(void) { long ts[2] = {0, 0}; sc(113, 0, (long)ts, 0, 0, 0, 0); return ts[0]; } /* clock_gettime(CLOCK_REALTIME) */
static void cache_used(long fd) {
  u64 cnt; __asm__ volatile("mrs %0, cntvct_el0" : "=r"(cnt));
  if (cnt & 63) return; /* renew on ~1/64 of hits: avoids fstat + clock_gettime on every .so load */
  fst st; if (!sc(80, fd, (long)&st, 0, 0, 0, 0) && now() - st.mt > 2 * DAY) sc(88, fd, 0, 0, 0, 0, 0);
}
static void __attribute__((cold, noinline)) cache_sweep(const char *dir) {
  static u64 ents[1024]; fst st; long t = now(), n;
  long d = sc(56, -100, (long)dir, 040000 | 0x80000 /* O_DIRECTORY|O_CLOEXEC */, 0, 0, 0);
  if (d < 0) return;
  if (sc(79, d, (long)".swept", (long)&st, 0x100, 0, 0) || t - st.mt > DAY || st.mt > t + DAY) {
    long f = sc(56, d, (long)".swept", 01 | 0100 | 0100000 | 0x80000 /* O_WRONLY|O_CREAT|O_NOFOLLOW|O_CLOEXEC */, 0644, 0, 0);
    if (f >= 0) { sc(88, f, 0, 0, 0, 0, 0); sc(57, f, 0, 0, 0, 0, 0); } /* first: another start does not sweep too */
    while (f >= 0 && (n = sc(61, d, (long)ents, sizeof ents, 0, 0, 0)) > 0)
      for (long o = 0; o < n;) {
        char *e = (char *)ents + o; o += *(uint16_t *)(e + 16);
        if (e[19] != '.' && !sc(79, d, (long)(e + 19), (long)&st, 0x100, 0, 0) && (st.mode & 0170000) == 0100000 && t - st.mt > 7 * DAY) sc(35, d, (long)(e + 19), 0, 0, 0, 0);
      }
  }
  sc(57, d, 0, 0, 0, 0, 0);
}
static int cache_load(const char *path, u64 base, const u64 *rlo, const u64 *rhi, int nr) {
  long fd = sc(56, -100, (long)path, 0x80000, 0, 0, 0);
  if (fd < 0) return -1;
  long got = sc(63, fd, (long)cbuf, sizeof cbuf, 0, 0, 0);
  cache_used(fd);
  sc(57, fd, 0, 0, 0, 0, 0);
  if (got < 8 || cbuf[0] != CACHE_MAGIC || cbuf[1] > MAXSITES || got != (long)(8 + 4 * (u64)cbuf[1])) return -1;
  for (u32 i = 0; i < cbuf[1]; i++) {
    u64 a = base + cbuf[2 + i]; int ok = 0;
    for (int k = 0; k < nr && !ok; k++) ok = a >= rlo[k] && a + 4 <= rhi[k] && !(a & 3);
    if (!ok || *(u32 *)a != POD_SVC0) return -1;
    sites[i] = (u32 *)a;
  }
  return (int)cbuf[1];
}
/* The cache of the versions before 0.3 (fastroot): nothing reads it any more, so its files go. A process that has one mapped keeps it.
   Not under a test launcher (POD_VIA): the system can still run on the old engine. */
static void __attribute__((cold, noinline)) old_cache(void) {
  static u64 ents[1024]; char dir[420]; long n;
  if (pod_via[0]) return;
  cat(dir, sizeof dir, pod_root, "/var/cache/fastroot");
  long d = sc(56, -100, (long)dir, 040000 | 0100000 | 0x80000 /* O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC */, 0, 0, 0);
  if (d < 0) return;
  while ((n = sc(61, d, (long)ents, sizeof ents, 0, 0, 0)) > 0)
    for (long o = 0; o < n; o += *(uint16_t *)((char *)ents + o + 16)) sc(35, d, (long)((char *)ents + o + 19), 0, 0, 0, 0); /* . and .. stay: EISDIR */
  sc(57, d, 0, 0, 0, 0, 0);
  sc(35, -100, (long)dir, 0x200 /* AT_REMOVEDIR */, 0, 0, 0);
}
static void cache_dir(void) {
  char dir[420];
  if (pod_cache[0]) put(dir, sizeof dir, pod_cache);
  else { cat(dir, sizeof dir, pod_root, "/var/cache"); sc(34, -100, (long)dir, 0755, 0, 0, 0); old_cache(); cat(dir, sizeof dir, pod_root, "/var/cache/sidepod"); }
  sc(34, -100, (long)dir, 0755, 0, 0, 0);
  cache_sweep(dir);
}
/* A new cache file: tmp gets its name. cache_done gives it the real name: the file appears whole or not. */
static long cache_new(const char *path, char *tmp) {
  cache_dir();
  u64 pl = sl(path);
  for (u64 i = 0; i < pl; i++) tmp[i] = path[i];
  long tid = sc(178, 0, 0, 0, 0, 0, 0); tmp[pl++] = '.';
  do { tmp[pl++] = '0' + tid % 10; tid /= 10; } while (tid);
  tmp[pl] = 0;
  long fd = sc(56, -100, (long)tmp, 0101 | 0200 | 01000 | 0x80000 /* O_WRONLY|O_CREAT|O_EXCL|O_TRUNC|O_CLOEXEC */, 0644, 0, 0);
  return fd;
}
static void cache_done(long fd, const char *tmp, const char *path, int ok) {
  sc(57, fd, 0, 0, 0, 0, 0);
  if (ok) sc(38, -100, (long)tmp, -100, (long)path, 0, 0); /* renameat */
  else sc(35, -100, (long)tmp, 0, 0, 0, 0);
}
static void __attribute__((cold, noinline)) cache_save(const char *path, u64 base, int n) {
  cbuf[0] = CACHE_MAGIC; cbuf[1] = (u32)n;
  for (int i = 0; i < n; i++) { u64 o = (u64)sites[i] - base; if (o > 0xffffffffUL) return; cbuf[2 + i] = (u32)o; }
  char tmp[440];
  long fd = cache_new(path, tmp), total = 8 + 4 * (long)n;
  if (fd >= 0) cache_done(fd, tmp, path, sc(64, fd, (long)cbuf, total, 0, 0, 0) == total);
}
// The image: a copy of a small text with many patched pages (libc, ld.so, bash), patched, with its stubs, in <root>/var/cache/sidepod/t<key>.
// A start maps it over the text: two mmaps, and all processes share the pages. Without it: 40 private pages and 18 mremap calls for libc in
// each process, 0.4 ms. The text has the file offset of the original; the stubs follow it in the file and lie IMG_GAP below the text in
// memory, so each branch fits at any address. The launcher has a fixed address, so the pointer to pod_common is right too (it is in the key).
// After the stubs come 256 bytes: the offset of the stubs, then the path of the original in the root for /proc/<pid>/maps (translate.c).
#define IMG_MAGIC 0x31495246u /* "FRI1" */
#define IMG_GAP (1UL << 20)
#define IMG_MAX (8UL << 20)
#define IMG_PAGES 6 /* fewer patched pages cost less than an image */
typedef struct { u32 insn[2]; u64 common; u32 magic, len, sites, pad; } imghead; /* the first 32 bytes of the stub area */
static int img_load(const char *path, u64 tlo, u64 tlen, u64 off) {
  long fd = sc(56, -100, (long)path, 0x80000, 0, 0, 0);
  if (fd < 0) return -1;
  imghead h; int n = -1;
  if (sc(67, fd, (long)&h, sizeof h, (long)(off + tlen), 0, 0) == sizeof h && h.magic == IMG_MAGIC && h.common == (u64)pod_common && tlo > h.len + IMG_GAP + 0x20000) {
    u64 at = tlo - IMG_GAP - h.len;
    long p = sc(222, (long)at, h.len, 5, 2 | 0x100000 /* PRIVATE|FIXED_NOREPLACE */, fd, (long)(off + tlen));
    if (p == (long)at) {
      if (sc(222, (long)tlo, tlen, 5, 0x12 /* PRIVATE|FIXED */, fd, (long)off) == (long)tlo) n = (int)h.sites;
      else sc(215, p, h.len, 0, 0, 0, 0);
    } else if (p > 0) sc(215, p, h.len, 0, 0, 0, 0);
  }
  if (n >= 0) cache_used(fd);
  sc(57, fd, 0, 0, 0, 0, 0);
  return n;
}
static int put_at(long fd, u64 p, u64 len, u64 off) {
  while (len) { long w = sc(68, fd, (long)p, (long)len, (long)off, 0, 0); if (w <= 0) return 0; p += w; off += w; len -= w; }
  return 1;
}
/* src: the fd of the original. The fsync comes before the rename: a phone that dies must not leave a libc full of zeros. */
static void __attribute__((cold, noinline)) img_save(const char *path, long src, u64 tlo, u64 tlen, u64 off, int n) {
  struct { u64 stubs; char path[248]; } t = {off + tlen, {0}};
  char ln[40] = "/proc/self/fd/"; u64 k = 14; char d[24]; int dn = 0;
  do { d[dn++] = '0' + src % 10; src /= 10; } while (src);
  while (dn) ln[k++] = d[--dn];
  long l = sc(78, -100, (long)ln, (long)t.path, sizeof t.path - 1, 0, 0);
  if (l <= (long)pod_rootlen || l >= (long)sizeof t.path - 1 || l - (long)pod_rootlen > (long)sl(path) || !has(t.path, pod_root) || t.path[pod_rootlen] != '/') return;
  for (long i = pod_rootlen; i < l; i++) t.path[i - pod_rootlen] = t.path[i];
  for (long i = l - pod_rootlen; i < l; i++) t.path[i] = 0;
  u64 at = tlo - IMG_GAP - img_len;
  imghead h = *(imghead *)at; h.magic = IMG_MAGIC; h.len = (u32)img_len; h.sites = (u32)n;
  char tmp[440];
  long fd = cache_new(path, tmp);
  if (fd < 0) return;
  cache_done(fd, tmp, path, put_at(fd, tlo, tlen, off) && put_at(fd, at, img_len, off + tlen) && put_at(fd, (u64)&h, sizeof h, off + tlen)
    && put_at(fd, (u64)&t, sizeof t, off + tlen + img_len) && !sc(82, fd, 0, 0, 0, 0, 0));
}
/* The test build has a random address: no image, unless the address is fixed (setarch -R). */
static int img_ok(void) {
#ifdef POD_PIE
  return sc(92, 0xffffffff, 0, 0, 0, 0, 0) & 0x0040000; /* personality: ADDR_NO_RANDOMIZE */
#else
  return 1;
#endif
}
/* One patch at a time (dlopen in two threads), with the signals blocked. The lock holds the thread id: a fork child of a process where another
   thread held it takes it over. [z == me]: a dead thread had this id. Without the block: a handler that mapped a text used the same tables, and unlocked. */
static volatile long map_lk;
static int task_alive(long tid) {
  char p[40] = "/proc/self/task/"; u64 k = 16; char d[24]; int dn = 0;
  do { d[dn++] = '0' + tid % 10; tid /= 10; } while (tid);
  while (dn) p[k++] = d[--dn];
  p[k] = 0;
  return sc(48, -100, (long)p, 0, 0, 0, 0) == 0;
}
static uint64_t map_lock(void) {
  uint64_t m = block();
  long me = sc(178, 0, 0, 0, 0, 0, 0);
  for (int n = 1;; n++) {
    long z = 0;
    if (__atomic_compare_exchange_n(&map_lk, &z, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return m;
    if (z == me || (n % 256 == 0 && !task_alive(z) && __atomic_compare_exchange_n(&map_lk, &z, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))) return m;
    sc(124, 0, 0, 0, 0, 0, 0); /* sched_yield */
  }
}
static void map_unlock(uint64_t m) { __atomic_store_n(&map_lk, 0, __ATOMIC_RELEASE); restore(m); }

/* The keys of the texts under 128 KB with no syscall site: one small read for each process, and no scan of small .so files. A new key goes into
   its place in the file with one write of 8 bytes, so the file is good at any moment. Two starts can take the same place: the key that is lost
   comes again with the next start. A key with no free place takes the place of another one: the keys of files that are gone leave only this way.
   Without it: the file was emptied, and a start at the same time wrote its key behind a hole, where no lookup finds it. */
#define Z0_CAP 4096
#define Z0_RUN 16
static u64 z0_tab[Z0_CAP];
static int z0_loaded;
static int z0_path(char *p) {
  if (pod_cache[0]) cat(p, 380, pod_cache, "/z1"); else cat(p, 380, pod_root, "/var/cache/sidepod/z1");
  return p[0] != 0;
}
static int z0_has(u64 key) {
  if (!key) return 0;
  if (!z0_loaded) {
    z0_loaded = 1;
    char p[400];
    if (z0_path(p)) {
      long fd = sc(56, -100, (long)p, 0x80000, 0, 0, 0);
      if (fd >= 0) {
        long got = sc(63, fd, (long)z0_tab, sizeof z0_tab, 0, 0, 0);
        cache_used(fd);
        sc(57, fd, 0, 0, 0, 0, 0);
        if (got < 0 || got % 8) for (int i = 0; i < Z0_CAP; i++) z0_tab[i] = 0;
      }
    }
  }
  u64 idx = key & (Z0_CAP - 1);
  for (int i = 0; i < Z0_RUN; i++) {
    u64 v = z0_tab[(idx + i) & (Z0_CAP - 1)];
    if (v == key) return 1;
    if (!v) return 0;
  }
  return 0;
}
static void __attribute__((cold, noinline)) z0_add(u64 key) {
  if (!key) return;
  char p[400];
  if (!z0_path(p)) return;
  long fd = sc(56, -100, (long)p, 02 | 0100 | 0x80000 /* O_RDWR|O_CREAT|O_CLOEXEC */, 0644, 0, 0);
  if (fd == -2) { cache_dir(); fd = sc(56, -100, (long)p, 02 | 0100 | 0x80000, 0644, 0, 0); }
  if (fd < 0) return;
  u64 run[Z0_RUN], idx = key & (Z0_CAP - 1), slot = Z0_CAP;
  for (int i = 0; i < Z0_RUN; i++) run[i] = 0;
  /* The file as it is now: another start can have added keys. The part of the run after the end of the table is at its start. */
  u64 n1 = Z0_CAP - idx < Z0_RUN ? Z0_CAP - idx : Z0_RUN;
  if (sc(67, fd, (long)run, (long)(n1 * 8), (long)(idx * 8), 0, 0) >= 0 && (n1 == Z0_RUN || sc(67, fd, (long)(run + n1), (long)((Z0_RUN - n1) * 8), 0, 0, 0) >= 0)) {
    for (int i = 0; i < Z0_RUN && slot == Z0_CAP; i++) if (!run[i] || run[i] == key) slot = (idx + (u64)i) & (Z0_CAP - 1);
    if (slot == Z0_CAP) { u64 any; __asm__ volatile("mrs %0, cntvct_el0" : "=r"(any)); slot = (idx + (any ^ any >> 7) % Z0_RUN) & (Z0_CAP - 1); }
    z0_tab[slot] = key;
    sc(68, fd, (long)&key, 8, (long)(slot * 8), 0, 0); /* pwrite64 */
  }
  sc(57, fd, 0, 0, 0, 0, 0);
}

static unsigned char hb[64 + 64 * 56];
static struct { u64 lo, hi, base, dev, ino; } lastp; /* the last file mapping that map_patch patched; base = addr - off */
static int map_sites(u64 addr, u64 len, long fd, u64 off);
static int map_patch(u64 addr, u64 len, long fd, u64 off) {
  lastp.hi = 0; lastp.ino = 0;
  int n = map_sites(addr, len, fd, off);
  if (n >= 0 && lastp.ino) { lastp.lo = addr; lastp.hi = addr + len; lastp.base = addr - off; }
  return n;
}
static int map_sites(u64 addr, u64 len, long fd, u64 off) {
  fst st;
  if (sc(80, fd, (long)&st, 0, 0, 0, 0) || (st.mode & 0170000) != 0100000) return 0;
  long got = sc(67, fd, (long)hb, 2048, 0, 0, 0); /* ELF header + program headers in one read */
  if (got < 64 || hb[0] != 0x7f || hb[1] != 'E' || hb[2] != 'L' || hb[3] != 'F' || hb[4] != 2) return 0;
  u64 phoff = *(u64 *)(hb + 32); u32 phes = *(uint16_t *)(hb + 54), phn = *(uint16_t *)(hb + 56);
  if (*(uint16_t *)(hb + 18) != 183 || phes != 56 || !phn || phn > 64) return 0;
  long tl = (long)(phn * 56);
  if ((phoff != 64 || 64 + tl > got) && sc(67, fd, (long)(hb + 64), tl, (long)phoff, 0, 0) != tl) return 0;
  u64 rlo[8], rhi[8], total = 0; int nr = 0;
  for (u32 i = 0; i < phn && nr < 8; i++) {
    const unsigned char *ph = hb + 64 + i * 56;
    if (*(u32 *)ph != 1 || !(*(u32 *)(ph + 4) & 1)) continue; /* PT_LOAD with PF_X */
    u64 fo = *(u64 *)(ph + 8), fe = fo + *(u64 *)(ph + 32), lo = fo > off ? fo : off, hi = fe < off + len ? fe : off + len;
    if (lo >= hi) continue;
    rlo[nr] = (addr + lo - off + 3) & ~3UL; rhi[nr] = (addr + hi - off) & ~3UL;
    if (rlo[nr] < rhi[nr]) { total += rhi[nr] - rlo[nr]; nr++; }
  }
  if (!nr) return 0;
  lastp.dev = st.dev; lastp.ino = st.ino;
  char path[400], ip[400]; int use = 0, n = -1;
  u64 tlo = rlo[0] & ~(pod_pg - 1), tlen = ((rhi[0] + pod_pg - 1) & ~(pod_pg - 1)) - tlo;
  u64 zkey = 0;
  if (!want_all && total < (128UL << 10)) {
    u64 v[] = {CACHE_MAGIC, st.dev, st.ino, (u64)st.size, (u64)st.mt, (u64)st.mtn, off, len};
    zkey = fnv(fnv_want, v, sizeof v);
    if (z0_has(zkey)) return 0;
  }
  ip[0] = 0; img_at = 0;
  if (nr == 1 && total >= (64UL << 10) && total <= IMG_MAX && !want_all && tlo > 2 * IMG_GAP && img_ok()) {
    u64 v[] = {CACHE_MAGIC, st.dev, st.ino, (u64)st.size, (u64)st.mt, (u64)st.mtn, (u64)st.ct, (u64)st.ctn, off, len, (u64)pod_common};
    u64 key = fnv(fnv_img, v, sizeof v);
    if (cache_name(ip, 't', key)) {
      if ((n = img_load(ip, tlo, tlen, off + (tlo - addr))) >= 0) return n;
      img_at = tlo - IMG_GAP; /* patch_sites puts the stubs where the image has them */
    }
  }
  if (!want_all && total >= (128UL << 10)) {
    u64 v[] = {CACHE_MAGIC, st.dev, st.ino, (u64)st.size, (u64)st.mt, (u64)st.mtn, off, len};
    u64 key = fnv(fnv_want, v, sizeof v);
    use = cache_name(path, 'm', key);
    if (use) n = cache_load(path, addr, rlo, rhi, nr);
  }
  if (n < 0) {
    n = 0;
    for (int k = 0; k < nr; k++) n = scan(rlo[k], rhi[k], n);
    if (use && n < MAXSITES) cache_save(path, addr, n);
    else if (zkey && n == 0) z0_add(zkey);
  }
  int done = 0;
  for (int k = 0, i = 0; k < nr; k++) { /* the sites are in address order, and so are the ranges */
    int j = i; while (j < n && (u64)sites[j] < rhi[k]) j++;
    if (j > i) { int d = patch_sites(i, j - i, rlo[k], rhi[k]); if (d < 0) return -1; done += d; }
    i = j;
  }
  if (ip[0] && img_at) {
    u64 pages = 0, last = 0;
    for (int i = 0; i < n; i++) if (((u64)sites[i] & ~(pod_pg - 1)) != last) { last = (u64)sites[i] & ~(pod_pg - 1); pages++; }
    if (pages >= IMG_PAGES) img_save(ip, fd, tlo, tlen, off + (tlo - addr), done);
  }
  return done;
}
/* glibc maps the text of a library with BTI a second time, over the first mapping, with PROT_BTI. True when [addr, addr + len) is the text
   that the last call patched: an mprotect then does the same. Without it: libc is patched twice in each process. */
int pod_patched(u64 addr, u64 len, long fd, u64 off) {
  fst st;
  uint64_t m = map_lock();
  int y = lastp.hi && addr >= lastp.lo && addr + len <= lastp.hi && addr - off == lastp.base && !sc(80, fd, (long)&st, 0, 0, 0, 0)
    && st.dev == lastp.dev && st.ino == lastp.ino;
  map_unlock(m);
  return y;
}
/* Patch the text that the file mapping [addr, addr + len) at file offset off holds. Returns the number of sites patched, -1 for an error. */
int pod_patch_map(u64 addr, u64 len, long fd, u64 off) {
  uint64_t m = map_lock();
  int d = map_patch(addr, len, fd, off);
  map_unlock(m);
  return d;
}
