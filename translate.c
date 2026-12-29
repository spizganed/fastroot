// sidepod translator: pod_hook rewrites the path arguments of the syscalls so that the program sees POD_ROOT as "/".
// The hook resolves symbolic links itself (an absolute link must stay inside the root). Licence: Apache-2.0.
// Built with -fno-builtin: no libc call in this file (see sys.h).
#include <stddef.h>
#include <stdint.h>
#include "sys.h"
#include "env.h"

#define AT_FDCWD (-100)
#define PATHMAX 4096
#define E2BIG_ 7
#define ENAMETOOLONG_ 36
#define ELOOP_ 40
#define ENOMEM_ 12
#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define COLD __attribute__((cold, noinline))

char pod_root[256];
size_t pod_rootlen;
char pod_env_root[300], pod_env_shim[600], pod_env_lib[4200]; /* "NAME=value", added to the env of every exec */
char pod_shim[600], pod_libpath[4096];
const char *(*pod_where)(unsigned long, char *, int); /* trace only: the module and offset of an address (patch.c) */
unsigned long pod_libc_lo; /* trace only: the start of the text of libc */
char pod_env_trace[320];
char pod_errs, pod_errs_file[300], pod_env_errs[320];
char pod_log_file[300], pod_env_log[320]; /* POD_LOG=<file>: see pod_log */
char pod_cache[300], pod_env_cache[320]; /* POD_CACHE=<phone path>: tests only. The folder of the patch cache; else <root>/var/cache/sidepod */
char pod_dac; /* POD_DAC=1: the rights of fake users are checked (the system keeps the modes of its files; dac) */ /* POD_ERRS=<file>: log each call that gets ENOSYS, EPERM or EACCES */
char pod_env_guard[2100], pod_env_guard_root[320]; /* POD_GUARD=<guest folders, ':' separated>: the only folders of the user that this program may change (guard) */
char pod_launch[300], pod_env_launch[320]; /* POD_LAUNCH: the launcher (launch.c); an app cannot execve the loader file */
char pod_kexec; /* on unless POD_KEXEC=0: execve runs "launch --exec <ld.so> <program>": the launcher maps both, and the hook patches each new text */
char pod_via[300], pod_env_via[320]; /* POD_VIA: tests only. A launcher built as static-PIE that POD_LAUNCH maps (a new launcher with no APK) */
int (*pod_exec_map)(unsigned long addr, unsigned long len, long fd, unsigned long off); /* static.c (the launcher with POD_KEXEC); 0 in the shim */
int (*pod_exec_same)(unsigned long addr, unsigned long len, long fd, unsigned long off); /* static.c pod_patched */
char pod_env_binds[8192];
#define MAXBIND 48 /* proot-distro passes about 30 binds (Termux); 16 is too few */
char pod_bind_v[MAXBIND][128], pod_bind_h[MAXBIND][256]; /* POD_BINDS="/sdcard=/storage/emulated/0;..." : a path of the root that is a path of the phone */
int pod_nbind;
long pod_uid; /* the real uid of the app: the root sees it as 0 */

static void mcopy(char *d, const char *s, size_t n); static size_t slen(const char *s);
/* The state of a process (ids, root) is in globals, and a vfork child shares them with its parent. pod_owner is the process that the globals
   belong to. shares: does the process [pid] use this memory? It writes a value and reads it back through the other process. An error that
   does not say "no such memory" (ESRCH, EFAULT) counts as yes. */
static long pod_owner, pod_probe;
static int shares(long pid) {
  if (pid <= 1) return 0;
  long me = sc(178, 0, 0, 0, 0, 0, 0); /* gettid: no other live thread writes it */
  for (int n = 0; n < 100; n++) {
    long v = 0; unsigned long l[2] = {(unsigned long)&v, 8}, rm[2] = {(unsigned long)&pod_probe, 8};
    __atomic_store_n(&pod_probe, me, __ATOMIC_SEQ_CST);
    long e = sc(270, pid, (long)l, 1, (long)rm, 1, 0); /* process_vm_readv */
    if (e != 8) return e != -3 && e != -14;
    if (v == me) return 1;
    if (__atomic_load_n(&pod_probe, __ATOMIC_SEQ_CST) == me) return 0; /* else another process of this memory wrote its value: again */
  }
  return 1;
}
/* The root of a vfork child that called chroot. Its parent and the other threads of the parent keep the globals. Without it: the parent had the
   new root too (Go SysProcAttr.Chroot). The entry goes when the child runs another program or ends (roots_sweep). */
typedef struct { long pid; size_t len; char root[sizeof pod_root], env[sizeof pod_env_root], lib[sizeof pod_libpath], envlib[sizeof pod_env_lib]; } rootrec;
#define NROOT 4
static rootrec pod_roots[NROOT]; static int pod_nroot;
static rootrec *root_of(long pid) { for (int i = 0; i < NROOT; i++) if (pod_roots[i].pid == pid) return &pod_roots[i]; return 0; }
static rootrec *root_rec(void) {
  if (likely(!__atomic_load_n(&pod_nroot, __ATOMIC_ACQUIRE))) return 0;
  long me = sc(172, 0, 0, 0, 0, 0, 0);
  if (me == pod_owner) return 0;
  rootrec *q = root_of(me);
  return q ? q : root_of(sc(173, 0, 0, 0, 0, 0, 0)); /* a child of that child */
}
static void root_free(rootrec *q, long pid) { if (__atomic_compare_exchange_n(&q->pid, &pid, 0, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) __atomic_fetch_sub(&pod_nroot, 1, __ATOMIC_ACQ_REL); }
static void root_copy(rootrec *q, int back) {
  if (back) { mcopy(pod_root, q->root, sizeof pod_root); mcopy(pod_env_root, q->env, sizeof pod_env_root); mcopy(pod_libpath, q->lib, sizeof pod_libpath); mcopy(pod_env_lib, q->envlib, sizeof pod_env_lib); pod_rootlen = q->len; }
  else { mcopy(q->root, pod_root, sizeof pod_root); mcopy(q->env, pod_env_root, sizeof pod_env_root); mcopy(q->lib, pod_libpath, sizeof pod_libpath); mcopy(q->envlib, pod_env_lib, sizeof pod_env_lib); q->len = pod_rootlen; }
}
static char (*root_p(void))[sizeof pod_root] { rootrec *q = root_rec(); return q ? &q->root : &pod_root; }
static size_t *rootlen_p(void) { rootrec *q = root_rec(); return q ? &q->len : &pod_rootlen; }
static char (*env_root_p(void))[sizeof pod_env_root] { rootrec *q = root_rec(); return q ? &q->env : &pod_env_root; }
static char (*libpath_p(void))[sizeof pod_libpath] { rootrec *q = root_rec(); return q ? &q->lib : &pod_libpath; }
static char (*env_lib_p(void))[sizeof pod_env_lib] { rootrec *q = root_rec(); return q ? &q->envlib : &pod_env_lib; }
#define pod_root (*root_p()) /* from here on: the root of this process */
#define pod_rootlen (*rootlen_p())
#define pod_env_root (*env_root_p())
#define pod_libpath (*libpath_p())
#define pod_env_lib (*env_lib_p())

unsigned long pod_pg = 4096; /* the page size: read from the kernel at start (16 KB on some phones) */
uint8_t pod_tab[512] __attribute__((used)); /* pod_tab[nr]: dispatch class (stub.S) */
/* 1: pod_hook runs on a stack of its own for each thread. On by default: the hook needs about 17 KB, and a signal handler on a
   sigaltstack of 16 KB, a Go or Bun thread and other small stacks overflowed (SIGSEGV). Off with POD_ERRS (the hook then runs every call,
   also the calls that wait), except for Go and Bun. */
char pod_switch __attribute__((used));
char pod_use_tpidr; /* 1 for glibc dynamic binaries with no raw svc in main: tpidr_el0 is unique per thread (skips gettid) */
// The key is tpidr_el0 | 1 (when pod_use_tpidr && tpidr_el0 != 0), else gettid() + 1. Go on arm64 gives a new thread no thread pointer of its own.
// A vfork child has an id of its own too; its entry stays until the table is full, then the entries of threads that are gone are reused.
// A signal handler can run a hooked call while the thread is inside the hook (Go preempts with a signal; its handler runs on another stack).
// Both must not use the same stack: each entry has NLVL stacks, and [depth] says how many are in use. The stub gives [depth] back
// when the call is done (stub.S). Without it: one stack for each thread; a nested call overwrote the frames of the call it had interrupted.
#define NSTK 2048
#define NLVL 8 /* stub.S has it too (POD_NLVL). Half of them can be dead (drop_dead); the others are for nested signal handlers */
#define STKSZ (64UL << 10)
#define STKGUARD (16UL << 10) /* one page at any page size */
/* xtid: the vfork child that is in execve on the last level. After the exec nobody gives that level back, so the next call of another thread id (the
   parent) does. The child does not do it before the execve: a signal handler in between would get the level that do_execve still runs on. */
static struct { unsigned long key, tid, top[NLVL], sp[NLVL]; int depth, xtid; } pod_stk[NSTK]; /* sp[NLVL] MUST stay immediately before depth (stub.S) */
typedef struct { unsigned long sp; int *depth; } stkres;
static int tid_alive(unsigned long tid);
/* The top 16 bits of the key of an entry hold the low bits of the tid of its thread (KEY_OF); a user address has 48 bits. IS_KEY leaves them out. */
#define KEY_TP(tp) (((tp) | 1UL) & 0xffffffffffffUL)
#define KEY_OF(k, i) (is_tp ? (k) | pod_stk[i].tid << 48 : (k))
#define IS_KEY(cur, k) (!(((cur) ^ (k)) << 16))
static inline unsigned long stk_key(int *is_tp) {
  if (likely(pod_use_tpidr)) {
    unsigned long tp;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    if (likely(tp)) { *is_tp = 1; return KEY_TP(tp); }
  }
  *is_tp = 0;
  return (unsigned long)sc(178, 0, 0, 0, 0, 0, 0) + 1;
}
/* The entries that own stacks. A new thread that finds no stack in its own entry takes the stacks of an entry whose thread is gone (a
   finished spawn) instead of mapping new ones: 64 KB of address space for each spawn stayed in the parent until the table was full
   (Bun and Go spawn with a vfork child that has an id of its own). A thread is gone when tkill does not find it. */
#define RESERVED (~0UL)
/* Take the entry [i] of a thread that is gone: its key becomes RESERVED. Between the test of the tid and the exchange a new thread with the same
   tpidr_el0 can claim the entry. Its key has another tid in the top bits, so the exchange fails. */
static int take_dead(int i) {
  unsigned long old = __atomic_load_n(&pod_stk[i].key, __ATOMIC_ACQUIRE);
  if (!old || old == RESERVED || (pod_use_tpidr && __atomic_load_n(&pod_stk[i].depth, __ATOMIC_ACQUIRE) != 0) || tid_alive(pod_stk[i].tid)) return 0;
  return __atomic_compare_exchange_n(&pod_stk[i].key, &old, RESERVED, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}
static int pod_alloc[NSTK]; static int pod_nalloc;
static void COLD stacks_from_dead(int dst) {
  int n = __atomic_load_n(&pod_nalloc, __ATOMIC_ACQUIRE);
  for (int a = 0; a < n && a < NSTK; a++) {
    int src = pod_alloc[a];
    if (src == dst) continue;
    if (!pod_stk[src].top[0] || !take_dead(src)) continue;
    for (int l = 0; l < NLVL; l++) { pod_stk[dst].top[l] = pod_stk[src].top[l]; pod_stk[src].top[l] = pod_stk[src].sp[l] = 0; }
    pod_alloc[a] = dst;                      /* the entry list follows the stacks */
    /* The dead thread can have left inside the hook (the execve of a vfork child). Without it: the next owner of the entry started at that
       depth, and after some thousand spawns a call and the signal handler that interrupted it shared the last stack. */
    __atomic_store_n(&pod_stk[src].depth, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&pod_stk[src].key, 0, __ATOMIC_RELEASE);
    return;
  }
}
/* A siglongjmp out of a hooked call never comes back to the stub, so its level stays taken. drop_dead gives the dead levels back, from the top
   down to the first live one (a live call can sit over a dead one). [sp]: the stack of the caller now. The caller of a level ran on the stack of the
   thread, on its sigaltstack, or on a hook stack (a handler with no SA_ONSTACK that interrupted the hook). A level is dead when the thread now runs
   above that caller on the same stack, or when the thread is back on its own stack and that caller was on another one. A level with no sp is
   live: a signal came before its call could write it. */
static int stack_kind(int slot, unsigned long a, unsigned long alt, unsigned long altsz) {
  for (int l = 0; l < NLVL; l++) if (pod_stk[slot].top[l] - a < STKSZ) return l;
  return a - alt < altsz ? -1 : -2; /* -2: the stack of the thread */
}
static void COLD drop_dead(int slot, unsigned long sp) {
  struct { unsigned long lo; int flags; unsigned long size; } ss = {0, 0, 0};
  if (sc(132, 0, (long)&ss, 0, 0, 0, 0)) return; /* sigaltstack */
  int d = __atomic_load_n(&pod_stk[slot].depth, __ATOMIC_ACQUIRE), now = stack_kind(slot, sp, ss.lo, ss.size);
  for (; d > 0; d--) {
    unsigned long o = pod_stk[slot].sp[d - 1];
    int k = stack_kind(slot, o, ss.lo, ss.size);
    if (!o || (k == now ? sp < o : now != -2)) break;
    pod_stk[slot].sp[d - 1] = 0;
  }
  __atomic_store_n(&pod_stk[slot].depth, d, __ATOMIC_RELEASE);
}
/* The tid of an entry must be the tid of its thread, else take_dead gives the stacks of a live thread away (SIGSEGV or SIGBUS when 8 threads
   spawn). But a new thread can get the TLS block of a dead one, so its key and its entry, and a fork child has the entry of its parent. glibc
   calls set_robust_list first in both: there the thread puts its tid in. When a thief was faster, the thread takes another entry. */
static void COLD stk_adopt(unsigned long k, unsigned long h) {
  const int is_tp = 1;
  unsigned long me = (unsigned long)sc(178, 0, 0, 0, 0, 0, 0);
  for (int n = 0; n < 64; n++) {
    unsigned long i = (h + n) % NSTK, old = __atomic_load_n(&pod_stk[i].key, __ATOMIC_ACQUIRE);
    if (!IS_KEY(old, k) || pod_stk[i].tid == me || !__atomic_compare_exchange_n(&pod_stk[i].key, &old, RESERVED, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) continue;
    pod_stk[i].tid = me;
    __atomic_store_n(&pod_stk[i].key, KEY_OF(k, i), __ATOMIC_RELEASE);
  }
}
stkres __attribute__((used)) pod_stack_for(unsigned long sp) {
  int is_tp = 0;
  unsigned long k = stk_key(&is_tp), h = k * 2654435761UL;
  int slot = -1, fresh = 0;
  if (unlikely(*(long *)(sp + 80) == 99) && is_tp) stk_adopt(k, h); /* the x8 of the frame of the stub */
  for (int pass = 0; pass < 2 && slot < 0; pass++) {
    /* The own key first, in the whole run, then a free entry. Without it: an entry before the own one became free, a vfork child took it with its
       own tid, and its parent used it after the child was gone: take_dead reset the depth inside a call of the parent (SIGSEGV in the stub). */
    for (int n = 0; n < 64; n++) {
      unsigned long i = (h + n) % NSTK;
      if (likely(IS_KEY(__atomic_load_n(&pod_stk[i].key, __ATOMIC_ACQUIRE), k))) { slot = (int)i; break; }
    }
    for (int n = 0; n < 64 && slot < 0; n++) {
      unsigned long i = (h + n) % NSTK, *kp = &pod_stk[i].key, cur = 0;
      if (__atomic_load_n(kp, __ATOMIC_ACQUIRE) || !__atomic_compare_exchange_n(kp, &cur, RESERVED, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) continue;
      pod_stk[i].tid = is_tp ? (unsigned long)sc(178, 0, 0, 0, 0, 0, 0) : (k - 1);
      __atomic_store_n(&pod_stk[i].depth, 0, __ATOMIC_RELEASE);
      __atomic_store_n(kp, KEY_OF(k, i), __ATOMIC_RELEASE);
      slot = (int)i; fresh = 1; break;
    }
    if (likely(slot >= 0) || pass) break;
    /* no free entry in the probe run: reuse one whose thread is gone */
    for (int n = 0; n < 64; n++) {
      unsigned long i = (h + n) % NSTK;
      if (take_dead((int)i)) {
        pod_stk[i].tid = is_tp ? (unsigned long)sc(178, 0, 0, 0, 0, 0, 0) : (k - 1);
        __atomic_store_n(&pod_stk[i].depth, 0, __ATOMIC_RELEASE); /* the stacks stay: their owner is gone */
        __atomic_store_n(&pod_stk[i].key, KEY_OF(k, i), __ATOMIC_RELEASE);
        slot = (int)i; break;
      }
    }
  }
  /* No entry (more than NSTK threads) or no memory: the call runs on the stack of the caller (depth 0: the stub gives nothing back).
     Without it: exit_group(127). */
  stkres own = {(unsigned long)__builtin_frame_address(0) & ~15UL, 0};
  if (unlikely(slot < 0)) return own;
  if (unlikely(fresh && !pod_stk[slot].top[0])) stacks_from_dead(slot);
  int xt = __atomic_load_n(&pod_stk[slot].xtid, __ATOMIC_ACQUIRE);
  if (unlikely(xt) && xt != (int)sc(178, 0, 0, 0, 0, 0, 0) && __atomic_compare_exchange_n(&pod_stk[slot].xtid, &xt, 0, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)
      && __atomic_load_n(&pod_stk[slot].depth, __ATOMIC_ACQUIRE) > 0)
    __atomic_fetch_sub(&pod_stk[slot].depth, 1, __ATOMIC_ACQ_REL);
  /* Only when half of the levels are taken: a call with no nesting pays nothing, and the handlers that interrupt this call still find levels. */
  if (unlikely(__atomic_load_n(&pod_stk[slot].depth, __ATOMIC_ACQUIRE) >= NLVL / 2)) drop_dead(slot, sp);
  /* The depth first, then the stack: a signal that comes while the stack is made takes the next level. The sp before the depth and after it: a
     handler that jumps away between the two leaves a level that drop_dead can judge; one that returns has cleared the sp. */
  int d = __atomic_load_n(&pod_stk[slot].depth, __ATOMIC_ACQUIRE);
  if (likely(d < NLVL)) __atomic_store_n(&pod_stk[slot].sp[d], sp, __ATOMIC_RELEASE);
  d = __atomic_fetch_add(&pod_stk[slot].depth, 1, __ATOMIC_ACQ_REL);
  if (unlikely(d >= NLVL)) { __atomic_fetch_sub(&pod_stk[slot].depth, 1, __ATOMIC_ACQ_REL); return own; } /* too deep: never share a stack that is in use */
  __atomic_store_n(&pod_stk[slot].sp[d], sp, __ATOMIC_RELEASE);
  if (unlikely(!pod_stk[slot].top[d])) {
    /* No access on both sides: without it the stack merges with the next R|W map of the program, and mprotect(PROT_EXEC) on that map fails
       (SELinux execstack: the sp is inside it). Java did not start 2 times in 40. An overflow stops here too. */
    long m = sc(222, 0, STKSZ + 2 * STKGUARD, 0, 0x22, -1, 0);
    if (m < 0 && m > -4096) { __atomic_fetch_sub(&pod_stk[slot].depth, 1, __ATOMIC_ACQ_REL); return own; }
    if (sc(226, m + STKGUARD, STKSZ, 3, 0, 0, 0)) { sc(215, m, STKSZ + 2 * STKGUARD, 0, 0, 0, 0); __atomic_fetch_sub(&pod_stk[slot].depth, 1, __ATOMIC_ACQ_REL); return own; }
    pod_stk[slot].top[d] = (unsigned long)m + STKGUARD + STKSZ - 16;
    if (d == 0) { int a = __atomic_fetch_add(&pod_nalloc, 1, __ATOMIC_ACQ_REL); if (a < NSTK) pod_alloc[a] = slot; }
  }
  stkres res = {pod_stk[slot].top[d], &pod_stk[slot].depth};
  return res;
}
/* A thread that ends inside the hook (exit, exit_group) never gives its depth back: do it here. */
static void stack_reset(int is_exit) {
  int is_tp = 0;
  unsigned long k = stk_key(&is_tp), h = k * 2654435761UL;
  for (int n = 0; n < 64; n++) {
    unsigned long i = (h + n) % NSTK;
    if (IS_KEY(pod_stk[i].key, k)) {
      if (is_tp) {
        unsigned long me = (unsigned long)sc(178, 0, 0, 0, 0, 0, 0);
        if (me != pod_stk[i].tid) { int d = __atomic_load_n(&pod_stk[i].depth, __ATOMIC_ACQUIRE); if (d > 0) __atomic_fetch_sub(&pod_stk[i].depth, 1, __ATOMIC_ACQ_REL); return; }
        __atomic_store_n(&pod_stk[i].depth, 0, __ATOMIC_RELEASE);
        if (is_exit) __atomic_store_n(&pod_stk[i].key, 0, __ATOMIC_RELEASE); /* free TLS key for reuse by a new thread */
        return;
      }
      __atomic_store_n(&pod_stk[i].depth, 0, __ATOMIC_RELEASE);
      return;
    }
  }
}
uint32_t pod_gfid[2][3] __attribute__((used)); /* the fake ids of the process that owns this memory: [uid, gid][real, effective, saved] */
#define gfid pod_gfid
/* POD_IDS=ruid,euid,suid,rgid,egid,sgid: the fake ids go through execve, as on Linux. Without it: a new program was root again
   (pg_createcluster sets the uid of postgres, then initdb said "cannot be run as root"). */
#define NGRP 64
static uint32_t gfgrp[NGRP]; static int gnfgrp; /* the supplementary groups that setgroups set (initgroups, su, runuser) */
static uint32_t gfcap[4]; /* the fake capabilities: effective words 0 and 1, then permitted words 0 and 1 */
static char fkeepcaps; /* PR_SET_KEEPCAPS */
/* The ids belong to a process, not to a memory. A vfork child shares the memory of its parent: glibc posix_spawn (resetids) and Go
   (SysProcAttr.Credential) set ids in that child, and the parent got them. The globals above are the ids of pod_owner. A write by a process that
   shares its memory goes to a record of its own, found by its pid. A read looks there only once such a record exists (pod_ids_multi), so a
   process with no vfork child pays nothing. A record of a pid that is gone is reused. A fork child has a memory of its own: it takes the globals
   (owns). Without it: it had a record too, and its own fork child found none: root again after setresuid. */
typedef struct { long pid; uint32_t id[2][3]; uint32_t g[NGRP]; int ng; uint32_t cap[4]; } idrec;
#define NIDREC 32
static idrec pod_idtab[NIDREC];
char pod_ids_multi __attribute__((used));
static int tid_alive(unsigned long tid);
static idrec *ids_of(long pid) { for (int i = 0; i < NIDREC; i++) if (pod_idtab[i].pid == pid) return &pod_idtab[i]; return 0; }
/* The globals belong to the process [me]. A fork child takes them, with the ids and the root of its parent (the parent can be a vfork child). */
static int owns(long me) {
  if (me == pod_owner) return 1;
  long pp = sc(173, 0, 0, 0, 0, 0, 0); /* getppid */
  if (shares(pod_owner) || (pp != pod_owner && shares(pp))) return 0;
  idrec *r = ids_of(pp); rootrec *q = pod_nroot ? root_of(pp) : 0;
  if (r) {
    for (int i = 0; i < 6; i++) gfid[i / 3][i % 3] = r->id[i / 3][i % 3];
    for (int i = 0; i < 4; i++) gfcap[i] = r->cap[i];
    for (int i = 0; i < r->ng; i++) gfgrp[i] = r->g[i];
    gnfgrp = r->ng;
  }
  if (q) root_copy(q, 1);
  char multi = 0; /* the records of the old memory go; one of a vfork child of this process stays */
  for (int i = 0; i < NIDREC; i++) if (pod_idtab[i].pid) { if (shares(pod_idtab[i].pid)) multi = 1; else pod_idtab[i].pid = 0; }
  for (int i = 0; pod_nroot && i < NROOT; i++) if (pod_roots[i].pid && !shares(pod_roots[i].pid)) root_free(&pod_roots[i], pod_roots[i].pid);
  pod_ids_multi = multi;
  __atomic_store_n(&pod_owner, me, __ATOMIC_RELEASE);
  return 1;
}
static idrec *id_record(void) {
  long me = sc(172, 0, 0, 0, 0, 0, 0); /* getpid */
  if (me == pod_owner) return 0;
  idrec *n = ids_of(me);
  if (n || owns(me)) return n;
  for (int i = 0; i < NIDREC && !n; i++) {
    long old = __atomic_load_n(&pod_idtab[i].pid, __ATOMIC_ACQUIRE);
    if ((!old || !tid_alive((unsigned long)old)) && __atomic_compare_exchange_n(&pod_idtab[i].pid, &old, me, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) n = &pod_idtab[i];
  }
  if (!n) return 0; /* the table is full of live processes: the shared ids */
  idrec *p = ids_of(sc(173, 0, 0, 0, 0, 0, 0));
  n->ng = p ? p->ng : gnfgrp;
  for (int i = 0; i < 4; i++) n->cap[i] = p ? p->cap[i] : gfcap[i];
  for (int i = 0; i < 6; i++) n->id[i / 3][i % 3] = p ? p->id[i / 3][i % 3] : gfid[i / 3][i % 3];
  for (int i = 0; i < n->ng; i++) n->g[i] = p ? p->g[i] : gfgrp[i];
  return n;
}
static uint32_t (*idp(void))[3] { idrec *r; return pod_ids_multi && (r = id_record()) ? r->id : gfid; }
static uint32_t *grpp(void) { idrec *r; return pod_ids_multi && (r = id_record()) ? r->g : gfgrp; }
static int *ngp(void) { idrec *r; return pod_ids_multi && (r = id_record()) ? &r->ng : &gnfgrp; }
static uint32_t *capp(void) { idrec *r; return pod_ids_multi && (r = id_record()) ? r->cap : gfcap; }
/* Before a write of the ids: a process that shares the memory of the owner gets its own record. */
static void walk_forget(void);
static void ids_prepare(void) { walk_forget(); if (!owns(sc(172, 0, 0, 0, 0, 0, 0))) { pod_ids_multi = 1; id_record(); } }
/* Before chroot writes the root: the same. 0: no room. */
static int root_prepare(void) {
  long me = sc(172, 0, 0, 0, 0, 0, 0);
  if (owns(me) || root_of(me)) return 1;
  rootrec *p = root_rec();
  for (int i = 0; i < NROOT; i++) {
    long z = 0; rootrec *q = &pod_roots[i];
    if (!__atomic_compare_exchange_n(&q->pid, &z, me, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) continue;
    if (p) { mcopy((char *)q + sizeof q->pid, (char *)p + sizeof p->pid, sizeof *q - sizeof q->pid); } else root_copy(q, 0);
    __atomic_fetch_add(&pod_nroot, 1, __ATOMIC_ACQ_REL);
    return 1;
  }
  return 0;
}
/* Is [fd] the folder [sub] ("" or "/dev") of the root? The ids are kept for the process that owns the globals; chroot empties them (root_ids). */
static struct { uint64_t dev, ino; } root_ids[2]; static int root_known[2]; /* 0: not asked, -1: no such folder */
static int is_root_dir(long fd, const char *sub, int k, char *b) {
  uint64_t st[16], dev = root_ids[k].dev, ino = root_ids[k].ino; int own = !__atomic_load_n(&pod_nroot, __ATOMIC_ACQUIRE), kn = own ? root_known[k] : 0;
  if (!kn) {
    size_t n = pod_rootlen, sl = slen(sub); mcopy(b, pod_root, n); mcopy(b + n, sub, sl + 1);
    kn = sc(79, AT_FDCWD, (long)b, (long)st, 0, 0, 0) == 0 ? 1 : -1; dev = st[0]; ino = st[1];
    if (own) { root_ids[k].dev = dev; root_ids[k].ino = ino; root_known[k] = kn; }
  }
  return kn == 1 && sc(80, fd, (long)st, 0, 0, 0, 0) == 0 && st[0] == dev && st[1] == ino;
}
static void roots_sweep(void) { /* at the start of a call, while an entry exists */
  long me = sc(172, 0, 0, 0, 0, 0, 0);
  if (!root_of(me) && !owns(me)) return;
  for (int i = 0; i < NROOT; i++) { long p = pod_roots[i].pid; if (p && p != me && !shares(p)) root_free(&pod_roots[i], p); }
}
#define fid idp()
#define fgrp grpp()
#define nfgrp (*ngp())
#define fcap capp()
/* The fake capabilities follow the kernel rules for the ids (capabilities(7)): a program that starts with the effective uid 0 has
   all of them, any other starts with none, and the setuid family and capset change them. The effective set decides CAP_SETUID and
   CAP_SETGID. Without it: the effective uid 0 meant both, so setpriv --reuid U --regid G (it drops the uid first with KEEPCAPS, then puts
   the capabilities back with capset) got EPERM from setresgid. */
#define CAP_SETGID 6
#define CAP_SETUID 7
static void cap_full(uint32_t *c) { c[0] = c[2] = 0xffffffff; c[1] = c[3] = 0x1ff; }
static int capok(int bit) { return (fcap[0] >> bit) & 1; }
/* After a change of the uid: the rules of cap_emulate_setxuid in the kernel. */
static void cap_setxuid(const uint32_t o[3]) {
  uint32_t *c = fcap, (*n)[3] = fid;
  int had = !o[0] || !o[1] || !o[2], has = !n[0][0] || !n[0][1] || !n[0][2];
  if (had && !has && !fkeepcaps) c[0] = c[1] = c[2] = c[3] = 0;
  if (!o[1] && n[0][1]) c[0] = c[1] = 0;
  if (o[1] && !n[0][1]) { c[0] = c[2]; c[1] = c[3]; }
}
void pod_ids_init(const char *v) { /* after the 6 ids: the groups */
  /* No POD_IDS: root with the supplementary group 0, as initgroups gives a root login on Linux. Without it: no group, so setgid dropped
     group 0 from "id -G" (coreutils chroot-credentials). */
  pod_owner = sc(172, 0, 0, 0, 0, 0, 0);
  if (!v) { fgrp[0] = 0; nfgrp = 1; }
  for (int i = 0; i < 6 + NGRP && v && *v; i++) {
    uint32_t x = 0; while (*v >= '0' && *v <= '9') x = x * 10 + (*v++ - '0');
    if (i < 6) fid[i / 3][i % 3] = x; else fgrp[nfgrp++] = x;
    if (*v == ',') v++;
  }
  if (!fid[0][1]) cap_full(fcap);
}
char pod_trace;
char pod_trace_file[300]; /* POD_TRACE=<file>: the trace goes to this file (a daemon has no stderr) */
void pod_tw(const char *m, size_t n);
static void tw(const char *m, size_t n) { pod_tw(m, n); }
void pod_tw(const char *m, size_t n) {
  long fd = 2;
  if (pod_trace_file[0]) fd = sc(56, -100, (long)pod_trace_file, 0x441 /* WRONLY|CREAT|APPEND */, 0666, 0, 0);
  if (fd < 0) return;
  sc(64, fd, (long)m, n, 0, 0, 0);
  if (pod_trace_file[0]) sc(57, fd, 0, 0, 0, 0, 0);
} /* POD_TRACE=1: print the path calls to stderr */
char pod_exe[512]; /* the virtual path of the running program: /proc/self/exe shows the loader otherwise */
unsigned long *pod_auxv; /* the auxv on the stack of this program (patch.c): AT_EXECFN is the path of the execve there (POD_FN) */

static size_t slen(const char *s) {
  const char *p = s;
  while ((uintptr_t)p & 7) { if (!*p) return (size_t)(p - s); p++; }
  for (;; p += 8) {
    uint64_t w = *(const uint64_t *)p;
    if ((w - 0x0101010101010101ULL) & ~w & 0x8080808080808080ULL) {
      for (int i = 0; i < 8; i++) if (!p[i]) return (size_t)(p - s + i);
    }
  }
}
static void mcopy(char *d, const char *s, size_t n) {
  while (n >= 8) { *(uint64_t *)d = *(const uint64_t *)s; d += 8; s += 8; n -= 8; }
  while (n--) *d++ = *s++;
}
static int pre(const char *s, const char *p) { while (*p) if (*s++ != *p++) return 0; return 1; }
/* The folders of the ':' list that fit. The main ones come first. Without it: a list of 4096 bytes (about 47 folders in /usr/lib) turned the
   hook off, and no program started any more. */
void pod_put_lib(char *d, size_t size, const char *list) {
  size_t n = slen(list);
  if (n >= size) { n = size - 1; while (n && list[n] != ':') n--; while (n && list[n - 1] == ':') n--; /* an empty folder is the working folder */ }
  mcopy(d, list, n); d[n] = 0;
}

static int passthru(const char *p) {
  static const char *const l[] = {"/proc", "/dev", "/sys", 0};
  for (int i = 0; l[i]; i++) if (pre(p, l[i])) { size_t n = slen(l[i]); if (!p[n] || p[n] == '/') return 1; }
  return 0;
}
/* The exe link of this process: /proc/self/exe, /proc/thread-self/exe, /proc/<pid>/exe, /proc/<pid>/task/<tid>/exe.
   realpath() reads /proc/self first and then /proc/<pid>/exe. Without it: only /proc/self/exe; .NET got the launcher path and stopped
   ("Failed to resolve full path of the current executable"). */
static const char *self_link(const char *p) { /* the text after the folder of this process or one of its threads, or 0 */
  if (!pre(p, "/proc/")) return 0;
  p += 6;
  if (pre(p, "self/")) p += 5;
  else if (pre(p, "thread-self/")) p += 12;
  else {
    long v = 0; const char *q = p;
    while (*q >= '0' && *q <= '9') v = v * 10 + (*q++ - '0');
    if (q == p || *q != '/' || v != sc(172, 0, 0, 0, 0, 0, 0)) return 0; /* getpid */
    p = q + 1;
    if (pre(p, "task/")) { p += 5; while (*p >= '0' && *p <= '9') p++; if (*p++ != '/') return 0; }
  }
  return p;
}
static int self_exe(const char *p) { p = self_link(p); return p && pre(p, "exe") && !p[3]; }
static int underroot(const char *p) { return pre(p, pod_root) && (!p[pod_rootlen] || p[pod_rootlen] == '/'); }

static size_t vcwd(const char *r, char *dst);
/* The way back of a path that the kernel returns: the root goes, and a folder of a bind becomes its virtual name. A path that is none of
   them stays. The bind result is used only when it is not longer than the text (the buffer of the caller has no more room). */
static void strip_root(char *b, long *n) { /* b holds *n bytes, not always with a NUL */
  if ((size_t)*n >= pod_rootlen && pre(b, pod_root) && ((size_t)*n == pod_rootlen || b[pod_rootlen] == '/')) {
    long rest = *n - pod_rootlen;
    if (!rest) { b[0] = '/'; *n = 1; return; }
    for (long i = 0; i < rest; i++) b[i] = b[pod_rootlen + i];
    *n = rest;
    return;
  }
  if (pod_nbind && *n > 0 && *n < 480 && b[0] == '/') {
    char t[480], v[480]; mcopy(t, b, (size_t)*n); t[*n] = 0;
    size_t k = vcwd(t, v);
    if (k && (long)k <= *n) { mcopy(b, v, k); *n = (long)k; }
  }
}

static void tnum(const char *tag, long v) { /* POD_TRACE: print a tag and a number */
  if (!pod_trace) return;
  char m[64]; size_t k = 0; while (tag[k]) { m[k] = tag[k]; k++; }
  m[k++] = ' '; if (v < 0) { m[k++] = '-'; v = -v; }
  char d[24]; int dn = 0; do { d[dn++] = '0' + v % 10; v /= 10; } while (v);
  while (dn) m[k++] = d[--dn];
  m[k++] = '\n'; tw(m, k);
}
/* Flags of resolve, added to its "follow" argument. They are values of one call, never globals: a program with threads
   (npm: 4 libuv threads) translates paths at the same time. Without it: two globals. The unlink of one thread set keep_l2s, and the
   chmod of another thread did not follow its link: ENOENT, and npm lost a file of its cache. */
#define FORCE_ABS 2 /* set by link: no "leave it as it is" for a relative path */
#define KEEP_SLASH 8 /* set by the calls that make, remove or rename a name: "link/" is the link, and the kernel answers for the slash */
#define KEEP_L2S 4  /* set by execve, unlink, rename, link: stop at a --link2symlink link (the name, not the file it stands for) */
#define NO_LAST_LNK 16 /* skip readlinkat on the last component (stat/statx AT_SYMLINK_NOFOLLOW-first fast path) */

/* "/proc/self/fd/N" for a directory fd, "/proc/self/cwd" for AT_FDCWD: where the kernel says that directory is. */
static void fdlink(char *b, long dfd) {
  if (dfd == AT_FDCWD) { mcopy(b, "/proc/self/cwd", 15); return; }
  mcopy(b, "/proc/self/fd/", 14);
  size_t k = 14; char d[12]; int dn = 0; long v = dfd;
  do { d[dn++] = '0' + v % 10; v /= 10; } while (v);
  while (dn) b[k++] = d[--dn];
  b[k] = 0;
}
/* The bind that a plain relative name (no slash before the end of its first part) names, when dfd is the folder that holds
   the bind: find, ls -l and rm look names up with fstatat(dirfd, "name"), not with the whole path. -1: none. */
static int bind_by_name(long dfd, const char *p, char *rest, char *lnk) {
  const char *q = p; while (*q && *q != '/') q++;
  size_t cl = q - p;
  for (int i = 0; i < pod_nbind; i++) {
    const char *v = pod_bind_v[i]; size_t vl = slen(v);
    while (vl > 1 && v[vl - 1] == '/') vl--;
    size_t base = vl; while (base > 0 && v[base - 1] != '/') base--;
    if (vl - base != cl || cl == 0) continue;
    size_t j = 0; while (j < cl && v[base + j] == p[j]) j++;
    if (j != cl) continue;
    size_t pl = base > 1 ? base - 1 : 0;                               /* the parent of the bind in the root */
    fdlink(rest, dfd);
    long n = sc(78, AT_FDCWD, (long)rest, (long)lnk, PATHMAX - 1, 0, 0);
    /* The folder is in the root, or it is one of the phone (/dev, /proc). Without it: "cd /dev; ls shm" found nothing, and mkdir -p of GNU,
       which goes down one folder at a time, got EACCES for /dev/shm. */
    const size_t rl = passthru(v) ? 0 : pod_rootlen;
    if (n < 0 || (size_t)n != rl + pl || (rl && !pre(lnk, pod_root))) continue;
    size_t k = 0; while (k < pl && lnk[rl + k] == v[k]) k++;
    if (k == pl) return i;
  }
  return -1;
}

/* Fold "." and ".." out of the absolute path [q], in place: its new length. */
static size_t fold(char *q) {
  size_t n = slen(q), w = 0;
  for (size_t i = 0; i < n;) {
    while (i < n && q[i] == '/') i++;
    size_t s = i; while (i < n && q[i] != '/') i++;
    size_t l = i - s;
    if (!l || (l == 1 && q[s] == '.')) continue;
    if (l == 2 && q[s] == '.' && q[s + 1] == '.') { if (w) w--; while (w && q[w - 1] != '/') w--; if (w) w--; continue; }
    q[w++] = '/'; for (size_t x = 0; x < l; x++) q[w++] = q[s + x];
  }
  q[w] = 0;
  return w;
}
/* A relative text that ends in ".l2s/.l2s.i<inode>" names a file of the store /.l2s: one place, at any depth of the name. [lnk] (n bytes)
   gets the real path of that file: the new length, else n. Without it: the text only; a move of a folder to another depth (mv .git sub/)
   cut each hard link in it from its file (git t2050). The text stays relative, so a move of the whole root keeps it right. */
static long l2s_store(char *lnk, long n) {
  if (n <= 0 || lnk[0] == '/') return n;
  long b = n; while (b && lnk[b - 1] != '/') b--;
  if (b < 5 || n - b < 7 || n - b > 64 || !pre(lnk + b, ".l2s.i") || !pre(lnk + b - 5, ".l2s/") || (b > 5 && lnk[b - 6] != '/')) return n;
  if (pod_rootlen + 6 + (size_t)(n - b) >= PATHMAX) return n;
  char t[72]; mcopy(t, lnk + b, (size_t)(n - b));
  mcopy(lnk, pod_root, pod_rootlen); mcopy(lnk + pod_rootlen, "/.l2s/", 6); mcopy(lnk + pod_rootlen + 6, t, (size_t)(n - b));
  n = (long)pod_rootlen + 6 + (n - b); lnk[n] = 0;
  return n;
}
/* The path has a ".." part. */
static int has_dotdot(const char *p) {
  while (*p) {
    while (*p == '/') p++;
    const char *c = p; while (*p && *p != '/') p++;
    if (p - c == 2 && c[0] == '.' && c[1] == '.') return 1;
  }
  return 0;
}
static int eqs(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static const char *const passroots[] = {"/proc", "/dev", "/sys", 0};
/* The virtual path [v] (a resolved prefix, no "..") is exactly a pass-through folder or a bind: the real files are outside the root. */
static int special_at(const char *v) {
  for (int i = 0; passroots[i]; i++) if (eqs(v, passroots[i])) return 1;
  for (int i = 0; i < pod_nbind; i++) if (eqs(v, pod_bind_v[i])) return 1;
  return 0;
}
/* True if [v] (length vl) is a directory prefix of any bind target (so missing dir in rootfs might still lead to a bind). */
static int is_bind_prefix(const char *v, size_t vl) {
  for (int i = 0; i < pod_nbind; i++) {
    const char *b = pod_bind_v[i];
    if (pre(b, v) && (b[vl] == '/' || !b[vl])) return 1;
  }
  return 0;
}
/* Single-pass scan of p: returns length, sets *has_dd if any ".." component exists, *has_spec if "//" or "/." exists. */
static size_t scan_path(const char *p, int *has_dd, int *has_spec) {
  int dd = 0, sp = 0;
  const char *s = p;
  while (*s) {
    if (*s == '/') {
      if (s[1] == '/') sp = 1;
      while (*s == '/') s++;
    }
    const char *c = s;
    while (*s && *s != '/') s++;
    if (s - c == 2 && c[0] == '.' && c[1] == '.') dd = 1;
    else if (s - c == 1 && c[0] == '.') sp = 1;
  }
  *has_dd = dd;
  if (has_spec) *has_spec = sp;
  return (size_t)(s - p);
}
/* 0: [p] (absolute, virtual, no "..") is inside a bind: out holds the host path. 1: no bind. < 0: -errno. */
static long bind_map(const char *p, char *out, char *lnk, int keep_l2s) {
  for (int i = 0; i < pod_nbind; i++) {
    if (!pre(p, pod_bind_v[i])) continue;
    size_t vl = slen(pod_bind_v[i]);
    if (!p[vl] || p[vl] == '/') {
      size_t hl = slen(pod_bind_h[i]), tl = slen(p + vl);
      if (hl + tl >= PATHMAX) return -ENAMETOOLONG_;
      mcopy(out, pod_bind_h[i], hl); mcopy(out + hl, p + vl, tl + 1);
      if (!keep_l2s) { /* a link of --link2symlink as the last name (sem_open links in /dev/shm and opens with O_NOFOLLOW): the file it stands for */
        long n2 = sc(78, AT_FDCWD, (long)out, (long)lnk, PATHMAX - 1, 0, 0), b2 = n2;
        while (b2 > 0 && lnk[b2 - 1] != '/') b2--;
        if (n2 > 0 && n2 - b2 > 5 && pre(lnk + b2, ".l2s.")) {
          lnk[n2] = 0;
          if (lnk[0] == '/') mcopy(out, lnk, n2 + 1);
          else { size_t d = slen(out); while (d && out[d - 1] != '/') d--; if (d + (size_t)n2 + 1 < PATHMAX) mcopy(out + d, lnk, n2 + 1); } /* a relative path: from the folder of the name */
        }
      }
      return 0;
    }
  }
  return 1;
}
/* The virtual path of the real folder [r] when it is a pass-through folder or inside a bind, in [dst]: its length, or 0. */
static size_t vcwd(const char *r, char *dst) {
  for (int i = 0; i < pod_nbind; i++) {
    const char *h = pod_bind_h[i], *v = pod_bind_v[i];
    size_t hl = slen(h), vl = slen(v);
    while (hl > 1 && h[hl - 1] == '/') hl--;
    while (vl > 1 && v[vl - 1] == '/') vl--;
    size_t j = 0; while (j < hl && r[j] == h[j]) j++;
    if (j != hl || (r[hl] && r[hl] != '/')) continue;
    size_t tl = slen(r + hl); if (vl == 1) vl = 0;
    if (vl + tl >= PATHMAX) return 0;
    mcopy(dst, v, vl); mcopy(dst + vl, r + hl, tl + 1);
    if (!dst[0]) { dst[0] = '/'; dst[1] = 0; }
    return slen(dst);
  }
  if (passthru(r)) { size_t n = slen(r); mcopy(dst, r, n + 1); return n; }
  return 0;
}

// 0: out holds the real path. 1: leave the path as it is. < 0: -errno.
static long resolve(long dfd, const char *p, int follow, char *out, char *rest, char *lnk) {
  const int force_abs = follow & FORCE_ABS, keep_l2s = follow & KEEP_L2S, keep_slash = follow & KEEP_SLASH, no_last_lnk = follow & NO_LAST_LNK;
  follow &= 1;
  size_t len;
  dfd = (int)dfd; /* a 32-bit value in a register can be zero-extended */
  if (!*p) return 1;
  const char *rt = pod_root;
  const size_t rtl = pod_rootlen;
  /* /proc/self/root is the root of this process: the kernel link leads to the root of the phone. Not the link itself (lstat, readlink). */
  if (unlikely(p[0] == '/' && p[1] == 'p')) {
    const char *q = self_link(p); if (q && pre(q, "root") && (q[4] == '/' || (!q[4] && follow))) p = q[4] ? q + 4 : "/";
  }
  int dd = 0;
  size_t pl0 = scan_path(p, &dd, 0);
  const int tslash = pl0 > 1 && p[pl0 - 1] == '/'; /* p can be in [rest]: read it now */
  if (pod_nbind && p[0] != '/' && p[0] != '.') {
    int bi = bind_by_name(dfd, p, rest, lnk);
    if (bi >= 0) {
      const char *q = p; while (*q && *q != '/') q++;
      size_t hl = slen(pod_bind_h[bi]), tl = slen(q);
      if (hl + tl >= PATHMAX) return -ENAMETOOLONG_;
      mcopy(out, pod_bind_h[bi], hl); mcopy(out + hl, q, tl + 1);
      return 0;
    }
  }
  if (!force_abs && p[0] != '/' && p[0] != '.') { /* fast path: one plain name. If it is no link, the kernel can resolve it as it is. */
    const char *q = p; while (*q && *q != '/') q++;
    if (!*q) {
      if (no_last_lnk) return 1;
      long n = sc(78, dfd, (long)p, (long)lnk, PATHMAX - 1, 0, 0);
      if (n < 0) return 1;
      if (!follow) {
        long b = n; while (b > 0 && lnk[b - 1] != '/') b--;
        if (!(n - b > 5 && pre(lnk + b, ".l2s."))) return 1;
      }
    }
  }
  int inrest = 0; /* the path to walk is already in [rest] */
  if (p[0] == '/') {
    /* A path with ".." is not judged by its prefix ("/proc/../etc" is in the root): the walk below finds the pass-through and bind names. */
    int ur = pre(p, rt) && (!p[rtl] || p[rtl] == '/');
    if (!dd) {
      long b = bind_map(p, out, lnk, keep_l2s);
      if (b <= 0) return b;
      if (passthru(p) || ur) return 1;
    } else if (ur) return 1;
    mcopy(out, rt, rtl); len = rtl;
  } else {
    long n;
    if (dfd == AT_FDCWD) n = sc(17, (long)out, PATHMAX, 0, 0, 0, 0) - 1; /* getcwd returns the size with the NUL */
    else {
      char fdp[32] = "/proc/self/fd/"; size_t k = 14; char d[12]; int dn = 0;
      long v = dfd; if (v < 0) return 1;
      do { d[dn++] = '0' + v % 10; v /= 10; } while (v);
      while (dn) fdp[k++] = d[--dn];
      fdp[k] = 0;
      n = sc(78, AT_FDCWD, (long)fdp, (long)out, PATHMAX - 1, 0, 0);
      /* A dfd that is no folder gives ENOTDIR before the walk, as the kernel. Without it: the walk joined the path of the file, and a folder
         above it with no x gave EACCES (LTP faccessat202). */
      uint32_t ds[32]; if (n >= 0 && sc(80, dfd, (long)ds, 0, 0, 0, 0) == 0 && (ds[4] & 0170000) != 0040000) return -20; /* st_mode */
    }
    if (n < 0) return 1;
    out[n] = 0;
    if (!(pre(out, rt) && (!out[rtl] || out[rtl] == '/'))) {
      /* The folder is a pass-through folder or a bind: its ".." must lead to the virtual parent, not to the phone folder. A path with no ".." stays as it is. */
      if (!dd) return 1;
      size_t vl = vcwd(out, rest);
      if (!vl) return 1;
      if (vl + 1 + pl0 >= PATHMAX) return -ENAMETOOLONG_;
      rest[vl] = '/'; mcopy(rest + vl + 1, p, pl0 + 1);
      fold(rest); if (!rest[0]) { rest[0] = '/'; rest[1] = 0; }
      long b = bind_map(rest, out, lnk, keep_l2s);
      if (b <= 0) return b;
      if (passthru(rest)) { mcopy(out, rest, slen(rest) + 1); return 0; }
      inrest = 1; mcopy(out, rt, rtl); len = rtl;
    } else len = n;
  }
  if (!inrest) { if (pl0 >= PATHMAX) return -ENAMETOOLONG_; mcopy(rest, p, pl0 + 1); }
  char *rp = rest;
  int links = 0;
  for (;;) {
    while (*rp == '/') rp++;
    if (!*rp) break;
    char *c = rp; while (*rp && *rp != '/') rp++;
    size_t cl = rp - c;
    if (cl == 1 && c[0] == '.') continue;
    if (cl == 2 && c[0] == '.' && c[1] == '.') {
      /* The kernel leaves a folder only when it exists and is one: "missing/../x" is ENOENT and "file/../file" is ENOTDIR. The walk
         works on text, so it asks. Without it: both worked. (A ".." costs one stat.) */
      if (len > rtl) {
        out[len] = 0; uint64_t sb[16]; long sr = sc(79, AT_FDCWD, (long)out, (long)sb, 0, 0, 0);
        if (sr < 0) return sr;
        if ((((uint32_t *)sb)[4] & 0170000) != 0040000) return -20; /* ENOTDIR */
      }
      size_t i = len;
      while (i > rtl && out[i - 1] != '/') i--;
      if (i > rtl) i--;
      len = i; continue;
    }
    const char *after = rp; while (*after == '/') after++;
    int last = !*after, slash = last && *rp == '/' && !keep_slash;
    size_t prev = len;
    if (len + 1 + cl >= PATHMAX) return -ENAMETOOLONG_;
    out[len++] = '/'; mcopy(out + len, c, cl); len += cl; out[len] = 0;
    if (unlikely(special_at(out + rtl))) { /* the walk reached /proc, /dev, /sys or a bind (also by a link or "..") */
      size_t vl = len - rtl, rl2 = slen(rp);
      if (vl + rl2 >= PATHMAX) return -ENAMETOOLONG_;
      mcopy(lnk, out + rtl, vl); mcopy(lnk + vl, rp, rl2 + 1);
      if (has_dotdot(rp)) { fold(lnk); if (!lnk[0]) { lnk[0] = '/'; lnk[1] = 0; } }
      long b = bind_map(lnk, out, lnk, keep_l2s);
      if (b <= 0) return b;
      if (passthru(lnk)) { mcopy(out, lnk, slen(lnk) + 1); return 0; }
      if (++links > 40) return -ELOOP_; /* the "..": the path left that folder */
      mcopy(rest, lnk, slen(lnk) + 1); rp = rest; len = rtl; out[len] = 0;
      continue;
    }
    if (last && no_last_lnk) break;
    {
      /* A link of --link2symlink stands for a hard link: it looks like a file (no readlink, lstat follows it). */
      long n = sc(78, AT_FDCWD, (long)out, (long)lnk, PATHMAX - 1, 0, 0);
      if (unlikely(!last && (n == -2 || n == -20) && !has_dotdot(rp) && !is_bind_prefix(out + rtl, len - rtl))) {
        /* Intermediate component missing or not a directory: append rest without further readlinkats (preserves DAC/run_root/errors). */
        size_t rl2 = slen(rp);
        if (len + rl2 >= PATHMAX) return -ENAMETOOLONG_;
        mcopy(out + len, rp, rl2 + 1);
        len += rl2;
        break;
      }
      int l2s = 0;
      if (n > 0) {
        long b = n; while (b > 0 && lnk[b - 1] != '/') b--;
        l2s = n - b > 5 && pre(lnk + b, ".l2s.");
        if (l2s) n = l2s_store(lnk, n);
      }
      if (l2s && (!last || follow || slash) && prev + (size_t)n + 64 < PATHMAX) {
        /* The hard link of a symbolic link: the hidden file is a symbolic link. A walk through the name follows its text from the folder
           of the name, as Linux does (not from the store). lstat and readlink of the name stop at the hidden link. A hidden link whose
           text is a hidden name again is the chain of proot (".l2s.X0001" to ".l2s.X0001.0116"): no hard link of a symbolic link. */
        lnk[n] = 0;
        char *hp = out + prev + 1, *tb = out + prev + n + 2; /* the hidden path, then its text */
        long cap = PATHMAX - (long)(prev + n + 3);
        mcopy(hp, lnk, (size_t)n + 1);
        if (lnk[0] != '/') { out[prev] = '/'; hp = out; } /* the folder of the name, then the text */
        long t = sc(78, AT_FDCWD, (long)hp, (long)tb, cap, 0, 0);
        if (t > 0 && t < cap) {
          tb[t] = 0; long b = t; while (b > 0 && tb[b - 1] != '/') b--;
          if (!(t - b > 5 && pre(tb + b, ".l2s."))) { mcopy(lnk, tb, (size_t)t + 1); n = t; l2s = 0; }
        }
        out[prev] = '/'; mcopy(out + prev + 1, c, cl); out[len] = 0; /* the name again: the code below can keep it (KEEP_L2S) */
      }
      if (n > 0 && (!last || follow || slash || l2s) && !(keep_l2s && last && l2s)) {
        if (++links > 40) return -ELOOP_;
        lnk[n] = 0;
        long nn = n; /* a link of --link2symlink holds the real path: make it virtual */
        strip_root(lnk, &nn);
        if (nn != n) { lnk[nn] = 0; n = nn; }
        size_t rl = slen(rp);
        if ((size_t)n + 1 + rl >= PATHMAX) return -ENAMETOOLONG_;
        if (rl) { lnk[n] = '/'; mcopy(lnk + n + 1, rp, rl + 1); n += 1 + rl; } /* no slash of its own: it would make a file a folder */
        mcopy(rest, lnk, n + 1); rp = rest;
        len = lnk[0] == '/' ? rtl : prev;
        out[len] = 0;
      }
    }
  }
  /* The last slash stays: the kernel then gives ENOTDIR for a file. Without it: the walk followed "link/" to the file and dropped the slash,
     so stat of a link to a file with a slash worked (coreutils stat-slash). */
  if (tslash && len > 0 && len + 1 < PATHMAX && out[len - 1] != '/') out[len++] = '/';
  out[len] = 0;
  return 0;
}

// ---- execve: a program in the root runs through its own loader, because the kernel would look for the loader outside the root.
#define O_RDONLY_CLOEXEC 0x80000
static char *put(char **pool, char *end, const char *s, size_t n) {
  if (*pool + n + 1 > end) return 0;
  char *r = *pool; mcopy(r, s, n); r[n] = 0; *pool += n + 1; return r;
}

/* The path of an fd as the program sees it (without the root) in b (PATHMAX bytes). Returns its length, or 0 when the fd has
   no path in the root (a memfd, a deleted file, a pipe). */
static long fd_vpath(long fd, char *b) {
  char ln[32]; fdlink(ln, fd);
  long n = sc(78, AT_FDCWD, (long)ln, (long)b, PATHMAX - 1, 0, 0);
  if (n <= 0 || b[0] != '/') return 0;
  b[n] = 0;
  if (n > 10 && pre(b + n - 10, " (deleted)")) return 0;
  if (underroot(b)) strip_root(b, &n);
  else if (!passthru(b)) return 0; /* a bind or a phone path: the program cannot name it */
  b[n] = 0; return n;
}
typedef struct { uint64_t dev, ino; uint32_t mode, nlink, uid, gid; char rest[96]; } kst;
static long owner_get(long dfd, const char *p, int follow, uint32_t *u, uint32_t *g, char *buf);
/* POD_IDS=... for the ids [id] and the groups: 0 when all ids are 0 and the groups are [0] (the start of root), or no room. An empty
   group list gives the 6 ids only. */
static char *ids_env(char **pool, char *end, uint32_t id[2][3]) {
  if (!(id[0][0] | id[0][1] | id[0][2] | id[1][0] | id[1][1] | id[1][2]) && nfgrp == 1 && fgrp[0] == 0) return 0;
  int all = 6 + nfgrp;
  if (end - *pool < 8 + all * 11) return 0;
  char *ev = *pool; mcopy(ev, "POD_IDS=", 8); size_t k = 8;
  for (int i = 0; i < all; i++) { uint32_t x = i < 6 ? id[i / 3][i % 3] : fgrp[i - 6]; char d[12]; int dn = 0; do { d[dn++] = '0' + x % 10; x /= 10; } while (x); while (dn) ev[k++] = d[--dn]; ev[k++] = i < all - 1 ? ',' : 0; }
  *pool += k; return ev;
}
/* The RUNPATH (or RPATH) folders of an ELF, inside the root and ':'-separated, in [o] (cap bytes); returns the length. The loader runs
   before the shim, so it sees only real paths: a program with its own library folder (sudo: /usr/libexec/sudo) found none of them.
   [head]: the first [n] bytes of the file. [vprog]: the program path as the program sees it ($ORIGIN). [work]: 2560 bytes, not on
   the stack: the hook runs on the stack of the caller, and the child of posix_spawn has about 36 KiB (Without it: cc1 of gcc crashed). */
static size_t runpath_dirs(long fd, const char *head, long n, const char *vprog, char *o, size_t cap, char *work) {
  uint64_t phoff = *(uint64_t *)(head + 32); uint16_t phes = *(uint16_t *)(head + 54), phn = *(uint16_t *)(head + 56);
  uint64_t doff = 0, dsz = 0, lv[8], lo[8], lf[8]; int nl = 0;
  for (unsigned i = 0; i < phn && phoff + (uint64_t)(i + 1) * phes <= (uint64_t)n; i++) {
    const char *ph = head + phoff + (uint64_t)i * phes; uint32_t t = *(uint32_t *)ph;
    if (t == 2) { doff = *(uint64_t *)(ph + 8); dsz = *(uint64_t *)(ph + 32); }
    if (t == 1 && nl < 8) { lo[nl] = *(uint64_t *)(ph + 8); lv[nl] = *(uint64_t *)(ph + 16); lf[nl] = *(uint64_t *)(ph + 32); nl++; }
  }
  if (!dsz) return 0;
  uint64_t *dyn = (uint64_t *)work; if (dsz > 2048) dsz = 2048;
  if (sc(67, fd, (long)dyn, (long)dsz, (long)doff, 0, 0) != (long)dsz) return 0;
  uint64_t strtab = 0, rp = (uint64_t)-1;
  for (uint64_t i = 0; i + 1 < dsz / 8 && dyn[i]; i += 2) { if (dyn[i] == 5) strtab = dyn[i + 1]; if (dyn[i] == 29 || (dyn[i] == 15 && rp == (uint64_t)-1)) rp = dyn[i + 1]; }
  if (!strtab || rp == (uint64_t)-1) return 0;
  long off = -1; for (int i = 0; i < nl; i++) if (strtab >= lv[i] && strtab < lv[i] + lf[i]) off = (long)(strtab - lv[i] + lo[i]);
  if (off < 0) return 0;
  char *v = work + 2048; long got = sc(67, fd, (long)v, 511, off + (long)rp, 0, 0);
  if (got <= 0) return 0;
  v[got] = 0;
  size_t k = 0, ol = slen(vprog); while (ol && vprog[ol - 1] != '/') ol--; if (ol > 1) ol--; /* the folder of the program */
  for (char *p = v; *p;) {
    char *q = p; while (*q && *q != ':') q++;
    char c = *q; *q = 0;
    const char *add = p; size_t al = q - p, pl = 0; const char *pre_ = 0;
    if (pre(p, "$ORIGIN")) { pre_ = vprog; pl = ol; add = p + 7; al -= 7; }
    else if (pre(p, "${ORIGIN}")) { pre_ = vprog; pl = ol; add = p + 9; al -= 9; }
    if ((pre_ || p[0] == '/') && k + pod_rootlen + pl + al + 2 < cap) {
      if (k) o[k++] = ':';
      mcopy(o + k, pod_root, pod_rootlen); k += pod_rootlen;
      if (pre_) { mcopy(o + k, pre_, pl); k += pl; }
      mcopy(o + k, add, al); k += al;
    }
    if (!c) break;
    p = q + 1;
  }
  o[k] = 0; return k;
}
/* The work area of execve. A vfork child shares the memory of its parent: an mmap that only a failed exec frees stayed in the parent for each
   spawn (36 kB of address space and 19 kB of RSS; Python subprocess, make, Go, Java and Bun spawn this way). A table of areas, each owned by
   the tid that took it, gives the area back when the exec fails or the owner is gone, and then reuses it. The table lives in the shared memory,
   so a parent sees the claims of its vfork children. A tid is alive when tkill finds it. No free entry: a plain mmap, as before. */
#define NEA 256
static struct { unsigned long tid; char *area; unsigned long len; } pod_ea[NEA];
/* tkill, not a look at /proc/<tid>: pod_stack_for asks on the stack of the caller, which can be the end of a goroutine stack. Without it: the
   text of the path went over the end of that stack, into the first frame of the goroutine below it (Go: "unexpected return pc"). */
static int tid_alive(unsigned long tid) { return sc(130, (long)tid, 0, 0, 0, 0, 0) != -3; /* ESRCH */ }
static long exec_area_get(unsigned long len, int *slot) {
  unsigned long me = (unsigned long)sc(178, 0, 0, 0, 0, 0, 0);
  *slot = -1;
  /* In order: a free entry that has an area, an entry whose owner is gone, an entry with no area yet. */
  for (int pass = 0; pass < 3 && *slot < 0; pass++) {
    for (int i = 0; i < NEA; i++) {
      unsigned long cur = __atomic_load_n(&pod_ea[i].tid, __ATOMIC_ACQUIRE);
      if (pass == 0 ? (cur != 0 || !pod_ea[i].area) : pass == 1 ? (cur == 0 || (cur != me && tid_alive(cur))) : (cur != 0 || pod_ea[i].area)) continue;
      if (__atomic_compare_exchange_n(&pod_ea[i].tid, &cur, me, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { *slot = i; break; }
    }
  }
  if (*slot >= 0) {
    char *a = pod_ea[*slot].area; unsigned long have = pod_ea[*slot].len;
    if (a && have < len) { sc(215, (long)a, have, 0, 0, 0, 0); a = 0; }
    if (!a) {
      long m = sc(222, 0, len, 3, 0x22, -1, 0);
      if (m < 0 && m > -4096) { pod_ea[*slot].area = 0; pod_ea[*slot].len = 0; __atomic_store_n(&pod_ea[*slot].tid, 0, __ATOMIC_RELEASE); *slot = -1; return m; }
      a = (char *)m; have = len;
    }
    pod_ea[*slot].area = a; pod_ea[*slot].len = have;
    return (long)a;
  }
  return sc(222, 0, len, 3, 0x22, -1, 0); /* mmap: PROT_READ|WRITE, MAP_PRIVATE|MAP_ANONYMOUS */
}
static void exec_area_put(int slot, char *area, unsigned long len) {
  if (slot < 0) { sc(215, (long)area, len, 0, 0, 0, 0); return; } /* munmap */
  __atomic_store_n(&pod_ea[slot].tid, 0, __ATOMIC_RELEASE);
}
/* LD_LIBRARY_PATH and LD_PRELOAD of a program that runs through the loader of the Linux system. Their paths are virtual (/usr/lib/x), but
   the loader opens the paths of the phone. So the lists are translated and handed to the loader as options (--library-path and --preload
   replace the variables there). The program itself keeps the variables (the shim puts them back, see POD_LD_*): its children inherit them.
   Without it: no effect for LD_LIBRARY_PATH (autotools and cargo test runs failed), and LD_PRELOAD=/usr/lib/.../x.so said "cannot be preloaded". */
static const char *env_val(char **envp, size_t envc, const char *name) {
  size_t nl = slen(name);
  for (size_t i = 0; i < envc; i++) if (pre(envp[i], name) && envp[i][nl] == '=') return envp[i] + nl + 1;
  return 0;
}
/* [list] to a colon list of phone paths in the pool. [spaces]: a space also separates (LD_PRELOAD). Returns the list, 0 for no room or no entry. */
static char *ld_list(const char *list, int spaces, char **pool, char *end, char *o1, char *o2, char *o3, char *o4) {
  char *res = *pool; size_t w = 0; int any = 0;
  for (const char *q = list; *q;) {
    while (*q == ':' || (spaces && *q == ' ')) q++;
    const char *b = q; while (*q && *q != ':' && !(spaces && *q == ' ')) q++;
    size_t l = (size_t)(q - b);
    if (!l || l >= PATHMAX) continue;
    mcopy(o1, b, l); o1[l] = 0;
    const char *use = o1;
    if (o1[0] == '/') { long rc = resolve(AT_FDCWD, o1, 1, o2, o3, o4); if (rc < 0) continue; if (rc == 0) use = o2; }
    size_t ul = slen(use);
    if (res + w + ul + 2 > end) return 0;
    if (any) res[w++] = ':';
    mcopy(res + w, use, ul); w += ul; any = 1;
  }
  if (!any) return 0;
  res[w] = 0; *pool = res + w + 1;
  return res;
}
static void put_dec(char *m, long *k, uint32_t v);
static int is_l2s(const char *p);
/* Cache of last resolved PT_INTERP: (pod_root, interp) -> resolved loader path. */
static volatile int interp_lk;
static struct { char root[256], interp[256], loader[512]; } interp_cache;
/* [fn], [dfd]: the path of the call for AT_EXECFN. dfd >= 0 (execveat): "/dev/fd/<dfd>/<fn>", or "/dev/fd/<dfd>" with an empty path, as the kernel. */
static int l2s_back(const char *hid);
static long do_execve(long *r, long dfd, const char *fn, char *out, char *out2, char *rest, char *lnk) {
  const char *cur = (const char *)r[0];
  if (!cur) return -14; /* EFAULT */
  char **argv = (char **)r[1], **envp = (char **)r[2];
  size_t argc = 0, envc = 0;
  while (argv && argv[argc]) argc++;
  while (envp && envp[envc]) envc++;
  size_t fnl = slen(fn), len = ((argc + envc + 80) * 8 + 24576 + fnl + 4095) & ~4095UL, wlen = 8192; /* wlen: buffers that would not fit on the stack */
  len += wlen;
  int ea = -1;
  long m = exec_area_get(len, &ea);
  if (m < 0 && m > -4096) return m;
  char *area = (char *)m, *end = area + len - wlen, *work = end; /* work: PATHMAX + 1024 + 2560 bytes */
  char **a = (char **)area;               /* the new argv is the window a[s .. s+na): room in front for 40 words */
  char **e = a + argc + 48;               /* the new env */
  char *pool = (char *)(e + envc + 24);
  size_t s = 40, na = argc;
  a[s] = 0;
  for (size_t i = 0; i < argc; i++) a[s + i] = argv[i];
  size_t ne = 0;
  /* POD_VIA (tests only) under a launcher of the app that has kexec: that launcher reads "<via> --exec ..." as the loader form. With
     POD_KEXEC=0v it maps the via launcher as a plain program; the new hook (static.c, patch.c) reads 0v as kexec on. */
  int via0v = pod_kexec && pod_via[0];
  for (size_t i = 0; i < envc; i++) { /* ours, also with the old name (env.h): an FR_IDS or FR_TRAP that stays would count for the new program */
    const char *v = pod_var(envp[i], 0); if (!v) v = pod_var(envp[i], 1);
    if (!v || !(pre(v, "EXE=") || pre(v, "FN=") || pre(v, "COMM=") || pre(v, "IDS=") || pre(v, "ROOT=") || pre(v, "LIBPATH=") || pre(v, "TRAP=") || (via0v && pre(v, "KEXEC=")) || (pod_env_guard[0] && pre(v, "GUARD")))) e[ne++] = envp[i];
  }
  if (via0v) { e[ne++] = (char *)"POD_KEXEC=0v"; e[ne++] = (char *)"FR_KEXEC=0v"; } /* the old name: the launcher of the app can be a fastroot */
  /* The ids of the new program. A set-user-ID or set-group-ID file gives its owner as the effective and saved id, as the kernel
     does (sudo, su, passwd): the owner from the xattr, else root. Without it: no setuid exec, so sudo said "must be owned by uid 0". */
  uint32_t nid[2][3]; for (int i = 0; i < 6; i++) nid[i / 3][i % 3] = fid[i / 3][i % 3];
  long ids_at = ne;
  { char *ev = ids_env(&pool, end, nid); if (ev) e[ne++] = ev; else ids_at = -1; }
  { /* POD_COMM: the kernel names a process after the file of execve (ps, pgrep, tmux). The launcher sets that name (PR_SET_NAME);
       the kernel would show "libsidepod-laun". 15 bytes, like the kernel. */
    const char *b = cur; for (const char *q = cur; *q; q++) if (*q == '/' && q[1]) b = q + 1;
    char *ev = pool; mcopy(ev, "POD_COMM=", 9); size_t k = 9; while (b[k - 9] && b[k - 9] != '/' && k < 9 + 15) { ev[k] = b[k - 9]; k++; }
    ev[k] = 0; pool += k + 1; e[ne++] = ev;
  }
  { /* POD_FN: AT_EXECFN is the path of the call (also for a script), POD_EXE the file after its links. Without it: a program with many names (coreutils)
       that takes its name from AT_EXECFN saw the file, not the link ("coreutils: missing argument"). */
    char *ev = pool; mcopy(ev, "POD_FN=", 7); long k = 7;
    if (dfd >= 0) { mcopy(ev + k, "/dev/fd/", 8); k += 8; put_dec(ev, &k, (uint32_t)dfd); if (fnl) ev[k++] = '/'; }
    mcopy(ev + k, fn, fnl + 1); pool += k + fnl + 1; e[ne++] = ev;
  }
  const char *want[14] = {pod_env_root, pod_env_shim, pod_env_lib, pod_env_binds, pod_env_launch, pod_env_trace, pod_env_errs, pod_dac ? "POD_DAC=1" : "", pod_kexec ? "" : "POD_KEXEC=0", pod_env_via, pod_env_log, pod_env_cache,
                          pod_env_guard, pod_env_guard_root}; /* always ours too: a program cannot take the guard away from its children */
  for (int k = 0; k < 14; k++) {
    if (!want[k][0]) continue; /* the env of the child keeps the variables of the engine */
    size_t nl = 0; while (want[k][nl] != '=') nl++;
    int have = 0;
    if (k != 0 && k != 2 && k < 12) /* POD_ROOT and POD_LIBPATH: always ours (chroot changes them) */
    for (size_t i = 0; i < envc; i++) { size_t j = 0; while (j <= nl && envp[i][j] == want[k][j]) j++; if (j > nl) have = 1; }
    if (!have) e[ne++] = (char *)want[k];
  }
  e[ne] = 0;
  const char *path = 0;
  long ret = -ELOOP_;
  char hid[sizeof pod_root + 80]; /* the store path of a hard link */
  /* An fd as the program (fexecve): the fd has O_CLOEXEC most times, and the launcher and the loader open the file after the
     exec. The path of the fd is used instead. A memfd has no path: its exec fails (Android does not let the loader open it again). */
  char fdp[PATHMAX];
  { const char *q = pre(cur, "/proc/self/fd/") ? cur + 14 : pre(cur, "/dev/fd/") ? cur + 8 : 0; long v = 0;
    if (q && *q) { while (*q >= '0' && *q <= '9') v = v * 10 + (*q++ - '0'); if (!*q && fd_vpath(v, fdp) > 0) cur = fdp; } }
  /* The own exe link as the program (Chromium starts its zygote and helpers with /proc/self/exe): the kernel link shows the
     launcher, so the exec ran the launcher with no program and the child did nothing. Without it: Chromium hung. With it: the program runs again. */
  if (pod_exe[0] && self_exe(cur)) cur = pod_exe;
  for (int it = 0; it < 6 && !path; it++) {
    long rc = resolve(AT_FDCWD, cur, 1 | KEEP_L2S, out, rest, lnk);
    if (rc < 0) { ret = rc; break; }
    const char *real = rc == 1 ? cur : out, *name = real; /* name: for POD_EXE and $ORIGIN */
    long fd = sc(56, AT_FDCWD, (long)real, O_RDONLY_CLOEXEC, 0, 0, 0);
    if (fd == -2) { /* a hard link in a folder that moved to another depth: only l2s_store finds its file, so the launcher gets the path of the file.
                       Without it: "required file not found". */
      long n = sc(78, AT_FDCWD, (long)real, (long)lnk, PATHMAX - 1, 0, 0), m = n;
      if (n > 0) { lnk[n] = 0; m = l2s_store(lnk, n); }
      if (n > 0 && lnk[0] == '/' && is_l2s(lnk) && m < (long)sizeof hid) { mcopy(hid, lnk, (size_t)m + 1); real = hid; l2s_back(hid); fd = sc(56, AT_FDCWD, (long)real, O_RDONLY_CLOEXEC, 0, 0, 0); }
    }
    if (fd < 0) { ret = fd; break; }
    { kst st; uint32_t ou = 0, og = 0;
      /* The kernel (may_open, bprm_execve): no regular file, or no x bit at all, gives EACCES, also to root. Without it: the launcher ran a
         file of mode 0644 (git t0061 "run_command reports EACCES"). */
      long sr = sc(80, fd, (long)&st, 0, 0, 0, 0);
      if (sr == 0 && ((st.mode & 0170000) != 0100000 || !(st.mode & 0111))) { sc(57, fd, 0, 0, 0, 0, 0); ret = -13; break; }
      if (sr == 0 && (st.mode & 06000)) {
        if (owner_get(fd, 0, 1, &ou, &og, out2) < 0) ou = og = 0;
        if (st.mode & 04000) nid[0][1] = nid[0][2] = ou;
        if (st.mode & 02000) nid[1][1] = nid[1][2] = og;
        char *ev = ids_env(&pool, end, nid);
        if (ev) { if (ids_at >= 0) e[ids_at] = ev; else { ids_at = ne; e[ne++] = ev; e[ne] = 0; } }
        else if (ids_at >= 0) { for (long j = ids_at; j < (long)ne; j++) e[j] = e[j + 1]; ne--; ids_at = -1; } /* all root now */
      }
    }
    long n = sc(63, fd, (long)lnk, PATHMAX, 0, 0, 0);
    /* The tests of the kernel before the point of no return (fs/exec.c): a file that is no script and no ELF of this machine gives ENOEXEC,
       and the caller (execvp, a shell, xargs, find -exec) runs it with /bin/sh. Without it: the exec went on, the SELinux of Android refused the
       file (EACCES), or the launcher printed "not an aarch64 ELF" after the old program was gone. */
    if (n >= 0) {
      int script = n >= 2 && lnk[0] == '#' && lnk[1] == '!';
      int elf = n >= 4 && lnk[0] == 0x7f && lnk[1] == 'E' && lnk[2] == 'L' && lnk[3] == 'F';
      if (!script && (!elf || (n >= 20 && (lnk[4] != 2 || *(uint16_t *)(lnk + 18) != 183 /* EM_AARCH64 */)))) { sc(57, fd, 0, 0, 0, 0, 0); ret = -8; break; } /* ENOEXEC */
    }
    if (n >= 2 && lnk[0] == '#' && lnk[1] == '!') { /* a script: argv = interpreter, [its argument], script, argv[1..] */
      sc(57, fd, 0, 0, 0, 0, 0);
      char *p = lnk + 2, *q = lnk + n;
      while (p < q && (*p == ' ' || *p == '\t')) p++;
      char *ib = p; while (p < q && *p != ' ' && *p != '\t' && *p != '\n') p++;
      char *ie = p;
      while (p < q && (*p == ' ' || *p == '\t')) p++;
      char *ab = p; while (p < q && *p != '\n') p++;
      char *ae = p; while (ae > ab && (ae[-1] == ' ' || ae[-1] == '\t' || ae[-1] == '\r')) ae--;
      char *iv = put(&pool, end, ib, ie - ib);
      char *av = ae > ab ? put(&pool, end, ab, ae - ab) : 0;
      if (!iv || s < 3) { ret = -E2BIG_; break; }
      a[s] = (char *)cur;
      if (av) { a[--s] = av; na++; }
      a[--s] = iv; na++;
      cur = iv;
      continue;
    }
    if (n >= 64 && lnk[0] == 0x7f && lnk[1] == 'E') { /* ELF with PT_INTERP: run its loader with the program as an argument */
      uint64_t phoff = *(uint64_t *)(lnk + 32);
      uint16_t phes = *(uint16_t *)(lnk + 54), phn = *(uint16_t *)(lnk + 56);
      const char *interp = 0;
      char ibuf[256]; int far = 0;
      if (phoff + (uint64_t)phn * phes > (uint64_t)n && phn && (size_t)phn * phes <= PATHMAX - 64) { /* the table lies past the first block: it goes after the header in lnk */
        long tl = (long)phn * phes;
        if (sc(67, fd, (long)(lnk + 64), tl, (long)phoff, 0, 0) == tl) { far = 1; phoff = 64; *(uint64_t *)(lnk + 32) = 64; n = 64 + tl; }
      }
      for (unsigned i = 0; i < phn && phoff + (uint64_t)(i + 1) * phes <= (uint64_t)n; i++) {
        char *ph = lnk + phoff + (uint64_t)i * phes;
        if (*(uint32_t *)ph == 3) {
          uint64_t off = *(uint64_t *)(ph + 8), fs = *(uint64_t *)(ph + 32);
          if (!far && off + fs <= (uint64_t)n) interp = lnk + off;
          else if (fs > 1 && fs < sizeof ibuf) { /* the path is past the first block (agy has it at the end of 235 MB): read it from the file */
            long got = sc(67, fd, (long)ibuf, (long)fs, (long)off, 0, 0);
            if (got == (long)fs) { ibuf[fs] = 0; interp = ibuf; }
          }
        }
      }
      if (interp) {
        int is_kexec = pod_kexec && pod_launch[0];
        char *libs = pod_libpath;
        if (!is_kexec) { /* the RUNPATH folders of the program come first (old shim path only; kexec lets ld.so handle RUNPATH) */
          char *vp = work; long vl = slen(name); if (vl < PATHMAX) { mcopy(vp, name, vl + 1); if (underroot(vp)) strip_root(vp, &vl); vp[vl] = 0; } else vp[0] = 0;
          char *rpd = work + PATHMAX; size_t rl = runpath_dirs(fd, lnk, n, vp, rpd, 1024, work + PATHMAX + 1024);
          size_t fl = slen(pod_libpath);
          if (rl && end - pool > (long)(rl + fl + 2)) { libs = pool; mcopy(pool, rpd, rl); pool[rl] = ':'; mcopy(pool + rl + 1, pod_libpath, fl + 1); pool += rl + fl + 2; }
        }
        sc(57, fd, 0, 0, 0, 0, 0);
        /* A bare name ("prog" in the working folder: execve takes it as a relative path) gets "./": the loader would search a name with
           no slash as a library. Without it: "cannot open shared object file" on the old path (LTP creat07, a copy of its child in the cwd). */
        int bare = 1; for (const char *q = real; *q; q++) if (*q == '/') bare = 0;
        char *prog = bare ? put(&pool, end, "./", 2) : put(&pool, end, real, slen(real));
        if (bare && prog) { pool--; if (!put(&pool, end, real, slen(real))) prog = 0; }
        char *iv = put(&pool, end, interp, slen(interp));
        if (!prog || !iv || s < 8) { ret = -E2BIG_; break; }
        char *loader = 0;
        { /* Cached PT_INTERP resolution: avoids re-walking /lib/ld-linux-aarch64.so.1 on every spawn. */
          const char *rt = pod_root;
          int hit = 0;
          if (!__atomic_exchange_n(&interp_lk, 1, __ATOMIC_ACQUIRE)) {
            if (interp_cache.loader[0] && eqs(interp_cache.root, rt) && eqs(interp_cache.interp, iv)) {
              loader = put(&pool, end, interp_cache.loader, slen(interp_cache.loader));
              hit = 1;
            }
            __atomic_store_n(&interp_lk, 0, __ATOMIC_RELEASE);
          }
          if (!hit) {
            long r2 = resolve(AT_FDCWD, iv, 1, out2, rest, lnk);
            if (r2 < 0) { ret = r2; break; }
            const char *lv = r2 == 1 ? iv : out2;
            size_t lvl = slen(lv), ivl = slen(iv), rtl = slen(rt);
            loader = put(&pool, end, lv, lvl);
            if (loader && rtl < sizeof interp_cache.root && ivl < sizeof interp_cache.interp && lvl < sizeof interp_cache.loader) {
              if (!__atomic_exchange_n(&interp_lk, 1, __ATOMIC_ACQUIRE)) {
                mcopy(interp_cache.root, rt, rtl + 1);
                mcopy(interp_cache.interp, iv, ivl + 1);
                mcopy(interp_cache.loader, lv, lvl + 1);
                __atomic_store_n(&interp_lk, 0, __ATOMIC_RELEASE);
              }
            }
          }
        }
        if (!loader) { ret = -E2BIG_; break; }
        { /* /proc/self/exe shows the file after its symbolic links (Firefox finds its folder with it); a hard link of --link2symlink keeps its name */
          const char *vp = name;
          size_t pl = slen(vp);
          if (vp[0] == '/' && pl < PATHMAX && end - pool > (long)pl + 16) {
            char *ev = pool; mcopy(ev, "POD_EXE=", 8); mcopy(ev + 8, vp, pl + 1);
            long vl = pl; strip_root(ev + 8, &vl); ev[8 + vl] = 0;
            pool += 8 + vl + 1;
            e[ne++] = ev; e[ne] = 0;
          }
        }
        if (is_kexec) { /* kexec: the launcher maps the program and its loader as the kernel would; no options, no shim */
          if (!na) { a[s] = (char *)""; na = 1; } /* argv0 stays in a[s] */
          char *t[5] = {pod_launch, pod_via, (char *)"--exec", loader, prog};
          int via = pod_via[0] ? 1 : 0;
          s -= 4 + via; na += 4 + via;
          for (int k = 0, j = 0; k < 5; k++) if (k != 1 || via) a[s + j++] = t[k];
          path = pod_launch;
          break;
        }
        char *argv0 = a[s] ? a[s] : (char *)"";
        a[s] = prog;
        const char *preload = pod_shim;
        { /* LD_LIBRARY_PATH and LD_PRELOAD: see ld_list. The loader must not see the variables (it would open the virtual paths). */
          const char *llp = env_val(envp, envc, "LD_LIBRARY_PATH"), *lpr = env_val(envp, envc, "LD_PRELOAD");
          char *pl = (llp && *llp) ? ld_list(llp, 0, &pool, end, out, out2, rest, lnk) : 0;
          char *pr = (lpr && *lpr) ? ld_list(lpr, 1, &pool, end, out, out2, rest, lnk) : 0;
          if (pl) { size_t a1 = slen(pl), a2 = slen(libs); if (pool + a1 + a2 + 2 <= end) { char *nl = pool; mcopy(nl, pl, a1); nl[a1] = ':'; mcopy(nl + a1 + 1, libs, a2 + 1); pool += a1 + a2 + 2; libs = nl; } }
          if (pr) { size_t a1 = slen(pod_shim), a2 = slen(pr); if (pool + a1 + a2 + 2 <= end) { char *np = pool; mcopy(np, pod_shim, a1); np[a1] = ':'; mcopy(np + a1 + 1, pr, a2 + 1); pool += a1 + a2 + 2; preload = np; } }
          for (size_t i = 0; i < ne; i++) { /* the program's own copy of the variables: POD_LD_*, the shim restores them */
            if (pre(e[i], "LD_PRELOAD=") || pre(e[i], "LD_LIBRARY_PATH=")) {
              size_t l = slen(e[i]);
              if (pool + l + 5 <= end) { mcopy(pool, "POD_", 4); mcopy(pool + 4, e[i], l + 1); e[i] = pool; pool += l + 5; }
            }
          }
        }
        char *t[8] = {pod_launch, loader, (char *)"--library-path", libs, (char *)"--preload", (char *)preload, (char *)"--argv0", argv0};
        int first = pod_launch[0] ? 0 : 1; /* without a launcher the kernel runs the loader */
        s -= 8 - first; na += 8 - first;
        for (int k = first; k < 8; k++) a[s + k - first] = t[k];
        path = first ? loader : pod_launch;
        break;
      }
    }
    sc(57, fd, 0, 0, 0, 0, 0);
    if (pod_launch[0] && n >= 64 && lnk[0] == 0x7f && lnk[1] == 'E' && s >= 3) { /* a static ELF (Go, busybox): the launcher maps it and patches its syscalls */
      char *prog = put(&pool, end, real, slen(real));
      if (!prog) { ret = -E2BIG_; break; }
      { /* /proc/self/exe: the file after its symbolic links (Go finds its GOROOT with it) */
        size_t pl = slen(name);
        if (end - pool > (long)pl + 16) {
          char *ev = pool; mcopy(ev, "POD_EXE=", 8); mcopy(ev + 8, name, pl + 1);
          long vl = pl; strip_root(ev + 8, &vl); ev[8 + vl] = 0;
          pool += 8 + vl + 1;
          e[ne++] = ev; e[ne] = 0;
        }
      }
      char *t[4] = {pod_launch, pod_via, (char *)"--static", prog};
      int via = pod_via[0] ? 1 : 0;
      if (s < 4) { ret = -E2BIG_; break; }
      s -= 3 + via; na += 3 + via;
      for (int k = 0, j = 0; k < 4; k++) if (k != 1 || via) a[s + j++] = t[k];
      path = pod_launch;
      break;
    }
    path = real; /* unknown: the kernel runs it */
  }
  if (path) {
    a[s + na] = 0;
    /* gdb starts a program with PTRACE_TRACEME: the kernel sends a SIGTRAP after the exec, and gdb reads the auxv and sets its
       breakpoints at that stop. Then only the launcher is mapped. With SIGTRAP blocked, the signal waits until the launcher (or the
       shim on the old path) unblocks it, after the program is mapped (POD_TRAP=1). The mask goes through the exec, as on Linux. */
    unsigned long tset = 1UL << 4, told = 0; int trap = 0; /* SIGTRAP is 5 */
    if (path == pod_launch && sc(135, 0 /* SIG_BLOCK */, (long)&tset, (long)&told, 8, 0, 0) == 0 && !(told & tset)) { trap = 1; e[ne++] = (char *)"POD_TRAP=1"; e[ne] = 0; }
    int *xt = 0;
    if (pod_switch && pod_use_tpidr) { /* a vfork or posix_spawn child has the tpidr_el0 of its parent: the parent gives this level back (pod_stk.xtid) */
      int is_tp = 0;
      unsigned long k = stk_key(&is_tp), h = k * 2654435761UL;
      if (is_tp) {
        unsigned long me = (unsigned long)sc(178, 0, 0, 0, 0, 0, 0);
        for (int i = 0; i < 64; i++) {
          unsigned long idx = (h + i) % NSTK;
          if (IS_KEY(pod_stk[idx].key, k)) {
            if (me != pod_stk[idx].tid) { xt = &pod_stk[idx].xtid; __atomic_store_n(xt, (int)me, __ATOMIC_RELEASE); }
            break;
          }
        }
      }
    }
    ret = sc(221, (long)path, (long)(a + s), (long)e, 0, 0, 0);
    if (xt) __atomic_store_n(xt, 0, __ATOMIC_RELEASE);
    if (trap) sc(135, 1 /* SIG_UNBLOCK */, (long)&tset, 0, 8, 0, 0);
  }
  exec_area_put(ea, area, len); /* only reached when the exec failed */
  return ret;
}

// Android does not allow link(). Like proot --link2symlink: the file moves to ".l2s.NAME.dddd" and both names become symlinks to it.
/* The link count of a hidden file of --link2symlink. sidepod keeps it in the xattr user.fr.nlink (the name of 0.1 and 0.2, see OWNX); proot keeps it in the name
   (".l2s.NAME0001.0116": 116 names). -1: no count known. Without it: st_nlink 1 always; shadow-utils checks for 2 after its lock link
   ("lock file already used"), so groupadd and useradd failed and dpkg could not configure packages that add a group. */
static int is_l2s(const char *p) { size_t n = slen(p), b = n; while (b && p[b - 1] != '/') b--; return n - b > 5 && pre(p + b, ".l2s."); }
/* A hidden symbolic link (the hard link of a symbolic link) can hold no user xattr: its count is in the file "<p>.n" next to it. */
static int l2s_cpath(const char *p, char *cb, size_t cap) { size_t l = slen(p); if (l + 3 > cap) return 0; mcopy(cb, p, l); mcopy(cb + l, ".n", 3); return 1; }
static long l2s_parse(const char *v, long n) { long c = 0; for (long i = 0; i < n && v[i] >= '0' && v[i] <= '9'; i++) c = c * 10 + v[i] - '0'; return c; }
static long l2s_get(const char *p) {
  char v[16]; long n = sc(9, (long)p, (long)"user.fr.nlink", (long)v, sizeof v - 1, 0, 0); /* lgetxattr: a hidden symbolic link is not followed */
  if (n <= 0) { char cb[512]; if (l2s_cpath(p, cb, sizeof cb)) n = sc(8, (long)cb, (long)"user.fr.nlink", (long)v, sizeof v - 1, 0, 0); }
  long c = 0;
  if (n > 0) return l2s_parse(v, n);
  size_t l = slen(p), d = l; while (d && p[d - 1] >= '0' && p[d - 1] <= '9') d--;
  if (l - d < 4 || !d || p[d - 1] != '.') return -1;
  for (size_t i = d; i < l; i++) c = c * 10 + p[i] - '0';
  return c;
}
static int lend(long dfd, const char *p, int follow, uint32_t bits, uint32_t *old);
static long l2s_set(const char *p, long c) {
  char v[16]; int k = 0; char d[12]; int dn = 0; do { d[dn++] = '0' + c % 10; c /= 10; } while (c); while (dn) v[k++] = d[--dn];
  long e = sc(6, (long)p, (long)"user.fr.nlink", (long)v, k, 0, 0); /* lsetxattr; EPERM: a symbolic link */
  if (e == -13) { /* EACCES: a user xattr needs w on the file. Without it: no count on a file of mode 0444 (git objects), so st_nlink 1 */
    uint32_t md; if (lend(AT_FDCWD, p, 0, 0200, &md)) { e = sc(6, (long)p, (long)"user.fr.nlink", (long)v, k, 0, 0); sc(53, AT_FDCWD, (long)p, md, 0, 0, 0); }
    return e;
  }
  if (e != -1) return e;
  char t, cb[512];
  if (sc(78, AT_FDCWD, (long)p, (long)&t, 1, 0, 0) <= 0 || !l2s_cpath(p, cb, sizeof cb)) return e;
  long fd = sc(56, AT_FDCWD, (long)cb, 0x80000 | 0100 | 1 /* O_CLOEXEC|O_CREAT|O_WRONLY */, 0600, 0, 0);
  if (fd < 0) return fd;
  sc(57, fd, 0, 0, 0, 0, 0);
  return sc(5, (long)cb, (long)"user.fr.nlink", (long)v, k, 0, 0); /* setxattr */
}
/* A signal ends the wait with EINTR: wait again. Without it: the count was read and written with no lock, a count that was too low deleted the
   hidden file while names were left, and the data was gone. */
static int lock_ex(long fd) { long e; do e = sc(32, fd, 2 /* LOCK_EX */, 0, 0, 0, 0); while (e == -4); return e == 0; }
static void l2s_nlink(const char *p, uint32_t *nl);
/* fstat of an open file has no name: ask the file itself. Only a regular file or a symbolic link (an O_PATH fd) with one link can be a
   hidden file of --link2symlink. A symbolic link holds no xattr: its real path (/proc/self/fd/N) names the hidden file and its count. */
static void l2s_nlink_fd(long fd, uint32_t mode, uint32_t *nl) {
  if (*nl != 1 || fd < 0) return;
  uint32_t ft = mode & 0170000;
  if (ft == 0100000) {
    char v2[16];
    long n = sc(10, fd, (long)"user.fr.nlink", (long)v2, sizeof v2 - 1, 0, 0); /* fgetxattr: avoids /proc/self/fd lookup */
    if (n == -9) { /* EBADF: O_PATH fd */
      char p[32]; fdlink(p, fd);
      n = sc(8, (long)p, (long)"user.fr.nlink", (long)v2, sizeof v2 - 1, 0, 0);
    }
    long c = n > 0 ? l2s_parse(v2, n) : 0;
    if (c > 1) { /* cp -a and tar --xattrs copy the count to a file with one name: only a hidden file has a count */
      char p[32], rp[512]; fdlink(p, fd);
      n = sc(78, AT_FDCWD, (long)p, (long)rp, sizeof rp - 1, 0, 0);
      if (n > 0) { rp[n] = 0; if (!is_l2s(rp)) return; }
      *nl = (uint32_t)c;
    }
    return;
  }
  if (ft == 0120000) {
    char p[32], rp[512]; fdlink(p, fd);
    long n = sc(78, AT_FDCWD, (long)p, (long)rp, sizeof rp - 1, 0, 0); /* readlinkat */
    if (n > 0) { rp[n] = 0; l2s_nlink(rp, nl); }
  }
}
static void l2s_nlink(const char *p, uint32_t *nl) { if (p && *nl == 1 && is_l2s(p)) { long c = l2s_get(p); if (c > 1) *nl = (uint32_t)c; } }
/* The path that a symbolic link at [linkp] needs to reach [target] (both absolute): "../x/.l2s.f.0001". A link of --link2symlink with a
   relative path survives the rename of a folder above both names (uv unpacks a wheel in a temp folder and renames it; with an
   absolute path every hard link made before the rename pointed into the old folder: "unable to read METADATA"). */
static void relpath(const char *linkp, const char *target, char *out) {
  size_t dl = slen(linkp); while (dl && linkp[dl - 1] != '/') dl--;          /* the folder of the link, with its last slash */
  size_t c = 0, i = 0;                                                       /* c: the end of the common folders */
  while (i < dl && target[i] == linkp[i]) { if (linkp[i] == '/') c = i + 1; i++; }
  size_t k = 0;
  for (size_t j = c; j < dl; j++) if (linkp[j] == '/') { out[k++] = '.'; out[k++] = '.'; out[k++] = '/'; }
  size_t tl = slen(target + c);
  mcopy(out + k, target + c, tl + 1);
}
/* The store lock: flock of the folder /.l2s. Each change of a hard link runs under it: the move of a file to the store, and each count. The
   signals wait until it is free: a handler that calls link or unlink while its thread holds the lock would wait for itself. LOCK_UN: a fork child
   of another thread can hold a copy of the fd. fd -1: no lock. */
typedef struct { long fd, op; uint64_t mask; } l2slk; /* op: the note (l2s_note) */
static size_t absdir(long dfd, const char *p, char *b);
static size_t l2s_in(char *b, const char *name) { /* "<root>/.l2s/<name>" in b */
  size_t n = pod_rootlen, k = slen(name); mcopy(b, pod_root, n); mcopy(b + n, "/.l2s/", 6); mcopy(b + n + 6, name, k + 1); return n + 6 + k;
}
/* The note: a change of a name and of its count are two steps, and a kill can come between them. So the file /.l2s/op gets the plan before the
   first step, and a NUL as its first byte after the last one: "<count while the name is there> <time in ns> <device and inode of the folder of
   the name> <length of the hidden name> <hidden name><path of the name>", numbers in hex. The next one that takes the lock finds the plan of a
   killed process and puts the count right (l2s_settle). Without it: the kill left a count that was too high, and the file stayed in the store
   for ever. A file, not an xattr of the store: a write of that xattr took 25 us, half as long as the unlink. */
static void put_hex(char *b, size_t *k, uint64_t v) { char d[20]; int dn = 0; do { d[dn++] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v); while (dn) b[(*k)++] = d[--dn]; b[(*k)++] = ' '; }
static uint64_t get_hex(const char **p) { uint64_t v = 0; for (;; (*p)++) { char c = **p; if (c >= '0' && c <= '9') v = v * 16 + (uint64_t)(c - '0'); else if (c >= 'a' && c <= 'f') v = v * 16 + (uint64_t)(c - 'a' + 10); else break; } if (**p == ' ') (*p)++; return v; }
/* Before a step on the name (dfd, p) of the hidden file [hid]: [hi] is its count while the name is there, one less without it. Only for a file of
   the store. t, d: PATHMAX bytes each. With no room for the note the change goes on without one. */
static void l2s_note(l2slk k, const char *hid, long hi, long dfd, const char *p, char *t, char *d) {
  if (k.fd < 0 || k.op < 0 || hi < 1 || !underroot(hid) || !pre(hid + pod_rootlen, "/.l2s/.l2s.i")) return;
  size_t dl = absdir(dfd, p, d), b = slen(p), n = 0, hl = slen(hid + pod_rootlen + 6), tl;
  while (b && p[b - 1] != '/') b--;
  tl = slen(p + b);
  uint64_t st[16]; long ts[2] = {0, 0};
  if (!dl || dl + tl + hl + 100 >= PATHMAX || sc(79, AT_FDCWD, (long)d, (long)st, 0, 0, 0)) return;
  sc(113, 5 /* CLOCK_REALTIME_COARSE: the clock of the file times */, (long)ts, 0, 0, 0, 0);
  put_hex(t, &n, (uint64_t)hi); put_hex(t, &n, (uint64_t)(ts[0] * 1000000000L + ts[1])); put_hex(t, &n, st[0]); put_hex(t, &n, st[1]); put_hex(t, &n, hl);
  mcopy(t + n, hid + pod_rootlen + 6, hl); n += hl;
  mcopy(t + n, d, dl); n += dl; mcopy(t + n, p + b, tl + 1); n += tl + 1;
  sc(68, k.op, (long)t, (long)n, 0, 0, 0); /* pwrite64 */
}
static void l2s_noted(l2slk k) { if (k.op >= 0) sc(68, k.op, (long)"", 1, 0, 0, 0); }
/* A hidden name that is a symbolic link to itself: a kill came before the file took its place (l2s_swap). */
static int l2s_empty(const char *hid) {
  char t[512]; long n = sc(78, AT_FDCWD, (long)hid, (long)t, sizeof t - 1, 0, 0);
  if (n <= 0) return 0;
  t[n] = 0; size_t h = slen(hid), b = (size_t)n; while (h && hid[h - 1] != '/') h--; while (b && t[b - 1] != '/') b--;
  return eqs(hid + h, t + b);
}
/* The sweep (sweep.c) ran beside programs, saw no name of the hidden file [hid] and moved it to /.l2s/old: a name leads to it, so it comes back.
   1: it is there again. Without it: ENOENT for a file with a name until the next sweep. */
static int COLD l2s_back(const char *hid) {
  char o[512], c[512]; size_t n = l2s_in(o, "old/");
  if (!underroot(hid) || !pre(hid + pod_rootlen, "/.l2s/.l2s.i") || slen(hid + pod_rootlen + 6) > 100) return 0;
  mcopy(o + n, hid + pod_rootlen + 6, slen(hid + pod_rootlen + 6) + 1);
  if (sc(276, AT_FDCWD, (long)o, AT_FDCWD, (long)hid, 1 /* RENAME_NOREPLACE */, 0)) return 0;
  mcopy(o + slen(o), ".n", 3); if (l2s_cpath(hid, c, sizeof c)) sc(276, AT_FDCWD, (long)o, AT_FDCWD, (long)c, 1, 0);
  return 1;
}
static void l2s_drop(const char *hid) { char cb[512]; sc(35, AT_FDCWD, (long)hid, 0, 0, 0, 0); if (l2s_cpath(hid, cb, sizeof cb)) sc(35, AT_FDCWD, (long)cb, 0, 0, 0, 0); }
/* Under the lock, with a note of a killed process. The count goes down only when the name is gone for sure: its folder is still the same one, and
   it did not change later than a moment after the note (else a program can have moved the name away). In doubt the higher count stays: that only
   leaves a file. */
static void COLD l2s_settle(l2slk k) {
  char t[PATHMAX], hid[512], ln[PATHMAX]; const char *p = t;
  long n = sc(67, k.op, (long)t, PATHMAX - 1, 0, 0, 0);
  if (n > 0) {
    t[n] = 0;
    long hi = (long)get_hex(&p), at = (long)get_hex(&p); uint64_t dev = get_hex(&p), ino = get_hex(&p); size_t hl = get_hex(&p);
    if (hi >= 1 && hl >= 7 && hl < 64 && pre(p, ".l2s.i") && slen(p) > hl && p[hl] == '/') {
      const char *name = p + hl; char st[128]; int there = 1;
      size_t rl = l2s_in(hid, ""); mcopy(hid + rl, p, hl); hid[rl + hl] = 0;
      if (l2s_empty(hid) || sc(79, AT_FDCWD, (long)hid, (long)st, 0x100, 0, 0) == -2) l2s_drop(hid);
      else {
        long m = sc(78, AT_FDCWD, (long)name, (long)ln, PATHMAX - 1, 0, 0), c = l2s_get(hid);
        if (m > 0) { ln[m] = 0; l2s_store(ln, m); }
        if (m == -2 || m == -22 || (m > 0 && !eqs(ln, hid))) { /* no name, a file, or another link */
          size_t b = slen(name); while (b > 1 && name[b - 1] != '/') b--;
          mcopy(ln, name, b); ln[b] = 0;
          there = !(sc(79, AT_FDCWD, (long)ln, (long)st, 0, 0, 0) == 0 && ((uint64_t *)st)[0] == dev && ((uint64_t *)st)[1] == ino && ((long *)st)[13] * 1000000000L + ((long *)st)[14] /* st_ctime */ <= at + 50000000L);
        }
        if (c == hi || (c >= 1 && c == hi - 1)) { long w = there ? hi : hi - 1; if (!w) l2s_drop(hid); else if (w != c) l2s_set(hid, w); }
      }
    }
  }
  l2s_noted(k);
}
static l2slk l2s_lock(void) {
  l2slk k = {-1, -1, block()};
  char p[sizeof pod_root + 8]; mcopy(p, pod_root, pod_rootlen); mcopy(p + pod_rootlen, "/.l2s", 6);
  if (!pod_rootlen) return k;
  k.fd = sc(56, AT_FDCWD, (long)p, 040000 | 0x80000 /* O_DIRECTORY|O_CLOEXEC */, 0, 0, 0);
  if (k.fd == -2) { sc(34, AT_FDCWD, (long)p, 0700, 0, 0, 0); k.fd = sc(56, AT_FDCWD, (long)p, 040000 | 0x80000, 0, 0, 0); }
  if (k.fd >= 0 && !lock_ex(k.fd)) { sc(57, k.fd, 0, 0, 0, 0, 0); k.fd = -1; }
  if (k.fd >= 0) {
    char c = 0; k.op = sc(56, k.fd, (long)"op", 02 | 0100 | 0100000 | 0x80000 /* O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC */, 0600, 0, 0);
    if (k.op >= 0 && sc(67, k.op, (long)&c, 1, 0, 0, 0) == 1 && unlikely(c)) l2s_settle(k);
  }
  return k;
}
static void l2s_unlock(l2slk k) {
  if (k.op >= 0) sc(57, k.op, 0, 0, 0, 0, 0);
  if (k.fd >= 0) { sc(32, k.fd, 8 /* LOCK_UN */, 0, 0, 0, 0); sc(57, k.fd, 0, 0, 0, 0, 0); }
  restore(k.mask);
}
/* Change the link count of the hidden file [p] by [d] under the store lock [k]: parallel ln and rm (npm, uv, dpkg) lose no update. d > 0: add, only
   when a count is kept. d < 0: subtract; the last name removes the file. Without it: flock of the hidden file itself; it is the file of the program,
   so rm of a name waited for ever when the program held its own flock. Returns 0 or the error of the write. */
static long l2s_count(l2slk k, const char *p, long d) {
  if (k.fd < 0 && d < 0) return 0; /* no lock: never delete. A count that is too high only leaves a file in the store */
  char t, v[2], cb[512]; const char *cp = p; /* a hidden symbolic link: the file "<p>.n" holds the count */
  if (sc(78, AT_FDCWD, (long)p, (long)&t, 1, 0, 0) > 0 && l2s_cpath(p, cb, sizeof cb)) cp = cb;
  long c = l2s_get(p);
  if (c < 1 || sc(8, (long)cp, (long)"user.fr.nlink", (long)v, 0, 0, 0) <= 0) return 0; /* only a count that sidepod keeps (the xattr) */
  if (d > 0) return l2s_set(p, c + d); /* also from 1: ln a b; rm b; ln a c. Without it: the count stayed 1, and rm c deleted the file (LTP linkat01) */
  if (c > 1) return l2s_set(p, c - 1);
  sc(35, AT_FDCWD, (long)p, 0, 0, 0, 0); if (cp != p) sc(35, AT_FDCWD, (long)cp, 0, 0, 0, 0);
  return 0;
}
/* The text of the name (dfd, p) in [lnk], when it is a link of --link2symlink: 1, and [lnk] is the path of its hidden file. 0: another file.
   b1, b2: PATHMAX bytes each. The root override reads a name in a folder with no x. Without it: such a name went away and the count stayed. */
static long run_root(long nr, long *r, char *b1, char *b2);
static int l2s_target(long dfd, const char *p, char *lnk, char *b1, char *b2) {
  long a[6] = {dfd, (long)p, (long)lnk, PATHMAX - 1, 0, 0}, m = run_root(78, a, b1, b2);
  if (m <= 0) return 0;
  lnk[m] = 0;
  if (!is_l2s(lnk)) return 0;
  m = l2s_store(lnk, m);
  if (lnk[0] != '/') { /* a relative path (see relpath): from the folder of the name */
    size_t d = absdir(dfd, p, b1), t = (size_t)m;
    if (d && d + t + 1 < PATHMAX) { mcopy(b1 + d, lnk, t + 1); mcopy(lnk, b1, d + t + 1); fold(lnk); }
  }
  return 1;
}
/* The file [oldp] goes to [hid], and its name becomes the link to it, in one step: the link is made at [hid], then the two change places. Without
   it: a rename and then a symlink; an open between the two got ENOENT, and a kill left the file with no name. The count 2 is there before the
   file is. Without it: a kill left a file with no count in the store, which no unlink deletes. sym: [oldp] is a symbolic link. */
static long l2s_swap(const char *oldp, const char *hid, char *lnk, int sym) {
  relpath(oldp, hid, lnk);
  long r = sc(36, (long)lnk, AT_FDCWD, (long)hid, 0, 0, 0);
  if (r) return r;
  if (sym && ((r = l2s_set(hid, 2)) == -95 || r == -13)) r = 0; /* hid is a link now too: the count goes to "<hid>.n". No xattrs here: no count, as for a file */
  if (r == 0) r = sc(276, AT_FDCWD, (long)oldp, AT_FDCWD, (long)hid, 2 /* RENAME_EXCHANGE */, 0);
  if (r < 0) l2s_drop(hid);
  return r;
}
static long emulate_link(l2slk lk, const char *oldp, const char *newp, char *rest, char *lnk, char *t) {
  char d1[PATHMAX];
  long n = sc(78, AT_FDCWD, (long)oldp, (long)lnk, PATHMAX - 1, 0, 0);
  if (n > 0) { /* old is a symlink */
    lnk[n] = 0;
    if (is_l2s(lnk)) { /* a link of --link2symlink: the new name links to the same hidden file, with a relative path */
      n = l2s_store(lnk, n);
      size_t ol = slen(oldp), d = ol; while (d && oldp[d - 1] != '/') d--;
      if (lnk[0] == '/') mcopy(rest, lnk, (size_t)n + 1);
      else { if (d + (size_t)n + 1 >= PATHMAX) return -ENAMETOOLONG_; mcopy(rest, oldp, d); mcopy(rest + d, lnk, (size_t)n + 1); }
      fold(rest); /* one plain path. Without it: "q/../../.l2s/x" kept the folder of the old name in the new text, and rmdir of that folder
                     cut the new name from its file (git receive-pack: the move of the objects from the quarantine folder). */
      relpath(newp, rest, lnk);
      /* The count goes up first: a kill before the new name leaves it too high, never too low. */
      long c = l2s_get(rest);
      if (c < 0 && l2s_back(rest)) c = l2s_get(rest); /* else the new name has no part in the count, and the rm of one deletes the data of both */
      l2s_note(lk, rest, c < 1 ? 0 : c + 1, AT_FDCWD, newp, t, d1);
      long r = l2s_count(lk, rest, 1);
      if (r == 0 && (r = sc(36, (long)lnk, AT_FDCWD, (long)newp, 0, 0, 0)) < 0) l2s_count(lk, rest, -1);
      l2s_noted(lk);
      return r;
    }
    /* An ordinary symbolic link (link and linkat with no AT_SYMLINK_FOLLOW): as on Linux, a second name of the same inode. The link
       itself moves to the store like a file. Without it: the new name got a symbolic link of its own with the same text (Python test_os
       test_link_follow_symlinks). */
  }
  size_t ol = slen(oldp), b = ol;
  while (b > 0 && oldp[b - 1] != '/') b--;
  if (ol + 16 >= PATHMAX) return -ENAMETOOLONG_;
  uint64_t st[16]; long r = sc(79, AT_FDCWD, (long)oldp, (long)st, 0x100, 0, 0);
  if (r < 0) return r;
  const uint32_t ty = ((uint32_t *)st)[4] & 0170000; const int sym = ty == 0120000;
  if (ty == 0040000) return -1; /* link of a folder: EPERM, as Linux */
  if (ty == 0100000 && (r = l2s_set(oldp, 2)) < 0 && r != -95 && r != -13) return r; /* the count, see l2s_swap. A full disk: no link */
  r = -18;
  /* The hidden file goes to the store /.l2s of the Linux system, named by its inode. Without it: next to the old name; an rm -rf of
     that folder deleted the hidden file, and every other name pointed nowhere (Hermes prunes its uv cache: the venv lost its
     METADATA files). A file on another file system (a bind) keeps the old place: a rename cannot cross to the store. */
  if (underroot(oldp) && pod_rootlen + 32 < PATHMAX) {
    mcopy(rest, pod_root, pod_rootlen); mcopy(rest + pod_rootlen, "/.l2s", 6);
    sc(34, AT_FDCWD, (long)rest, 0700, 0, 0, 0); /* mkdirat: EEXIST after the first link */
    size_t k = pod_rootlen + 5; mcopy(rest + k, "/.l2s.i", 7); k += 7;
    uint64_t v = st[1]; char d[20]; int dn = 0; do { d[dn++] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v);
    while (dn) rest[k++] = d[--dn];
    rest[k] = 0;
    for (int c = 0; c < 100; c++) { /* a name that is taken (a restore keeps the names, and the inodes are new): the next one */
      if (c) { rest[k] = '_'; rest[k + 1] = '0' + c / 10; rest[k + 2] = '0' + c % 10; rest[k + 3] = 0; }
      if (l2s_empty(rest)) l2s_drop(rest);
      char x[128]; if (sc(79, AT_FDCWD, (long)rest, (long)x, 0x100, 0, 0) == 0) continue;
      l2s_note(lk, rest, 2, AT_FDCWD, newp, t, d1);
      if ((r = l2s_swap(oldp, rest, lnk, sym)) != -17) break;
    }
  }
  if (r < 0) { /* EXDEV, or no store: next to the old name, as proot does */
    mcopy(rest, oldp, b); mcopy(rest + b, ".l2s.", 5); mcopy(rest + b + 5, oldp + b, ol - b);
    size_t k = b + 5 + (ol - b);
    rest[k] = '.';
    for (int c = 1; c < 10000; c++) {
      rest[k + 1] = '0' + c / 1000; rest[k + 2] = '0' + c / 100 % 10; rest[k + 3] = '0' + c / 10 % 10; rest[k + 4] = '0' + c % 10; rest[k + 5] = 0;
      r = l2s_swap(oldp, rest, lnk, sym);
      if (r != -17) break; /* EEXIST: try the next number */
    }
  }
  if (r < 0) { l2s_noted(lk); return r; }
  tnum("swap", r);
  relpath(newp, rest, lnk);
  r = sc(36, (long)lnk, AT_FDCWD, (long)newp, 0, 0, 0);
  tnum("symlink new", r);
  if (r < 0 && sc(276, AT_FDCWD, (long)rest, AT_FDCWD, (long)oldp, 2, 0) == 0) l2s_drop(rest); /* the file back to its name */
  l2s_noted(lk);
  return r;
}
/* The folder of [p] (from [dfd]), absolute and with its last slash, in [b]: its length, or 0. "." and ".." go away. */
static size_t absdir(long dfd, const char *p, char *b) {
  size_t n = 0;
  if (p[0] != '/') {
    long m;
    dfd = (int)dfd;
    if (dfd == AT_FDCWD) m = sc(17, (long)b, PATHMAX, 0, 0, 0, 0) - 1; /* getcwd returns the size with the NUL */
    else {
      char fdp[32] = "/proc/self/fd/"; size_t k = 14; char d[12]; int dn = 0; long v = dfd;
      if (v < 0) return 0;
      do { d[dn++] = '0' + v % 10; v /= 10; } while (v);
      while (dn) fdp[k++] = d[--dn];
      fdp[k] = 0;
      m = sc(78, AT_FDCWD, (long)fdp, (long)b, PATHMAX - 1, 0, 0);
    }
    if (m <= 0) return 0;
    n = (size_t)m; b[n++] = '/';
  }
  size_t d = slen(p); while (d && p[d - 1] != '/') d--;
  if (n + d + 1 >= PATHMAX) return 0;
  mcopy(b + n, p, d); n += d; b[n] = 0;
  size_t w = fold(b);
  b[w++] = '/'; b[w] = 0;
  return w;
}
/* [p] from [dfd] as a full path: [p] itself, or in [b]. */
static const char *abspath(long dfd, const char *p, char *b) {
  if (!p || !p[0] || p[0] == '/') return p;
  size_t d = absdir(dfd, p, b), n = slen(p), k = n; while (k && p[k - 1] != '/') k--;
  if (!d || d + n - k >= PATHMAX) return p;
  mcopy(b + d, p + k, n - k + 1); return b;
}
/* A rename moves a link of --link2symlink with a relative path (see relpath) into another folder: give it the new path to the
   hidden file. Without it: the text stayed and the link pointed nowhere (esbuild links its binary to bin-esbuild and renames that to
   bin/esbuild: "spawnSync bin/esbuild ENOENT", so the Hermes install failed). [op] is not read after [out] is written. */
static void l2s_moved(long od, const char *op, long nd, const char *np, char *out, char *rest, char *lnk) {
  long m = sc(78, nd, (long)np, (long)lnk, PATHMAX - 1, 0, 0);
  if (m <= 0) return;
  lnk[m] = 0;
  if (lnk[0] == '/' || !is_l2s(lnk)) return;
  size_t k = absdir(od, op, rest);
  if (!k || k + (size_t)m + 1 >= PATHMAX) return;
  size_t j = absdir(nd, np, out), b = slen(np); while (b && np[b - 1] != '/') b--;
  if (k == j) { size_t i = 0; while (i < k && out[i] == rest[i]) i++; if (i == k) return; } /* the same folder: the text stays right */
  long ms = l2s_store(lnk, m);
  if (lnk[0] == '/') mcopy(rest, lnk, (size_t)ms + 1); /* a file of the store */
  else mcopy(rest + k, lnk, (size_t)m + 1);  /* the hidden file: the old folder, then the link text */
  size_t tl = slen(np + b);
  if (!j || j + tl + 1 >= PATHMAX) return;
  mcopy(out + j, np + b, tl + 1);            /* the new name, absolute */
  fold(rest); /* the ".." of the link text: relpath needs one plain path */
  relpath(out, rest, lnk);
  /* The new link is made in the store and moves over the name, so the name always exists. Without it: unlink, then symlink: another process
     got ENOENT between the two, and a full disk or a kill left no name. The store is on another file system for a bind: then as before. */
  if (pod_rootlen) {
    mcopy(rest, pod_root, pod_rootlen); mcopy(rest + pod_rootlen, "/.l2s/tmp.", 10); long k2 = (long)pod_rootlen + 10;
    put_dec(rest, &k2, (uint32_t)sc(178, 0, 0, 0, 0, 0, 0)); rest[k2] = 0; /* gettid */
    uint64_t sm = block(); /* a handler that renames a link uses the same tmp.<tid> */
    sc(35, AT_FDCWD, (long)rest, 0, 0, 0, 0); /* left by a kill */
    long e = sc(36, (long)lnk, AT_FDCWD, (long)rest, 0, 0, 0);
    if (e == 0 && (e = sc(276, AT_FDCWD, (long)rest, nd, (long)np, 0, 0)) < 0) sc(35, AT_FDCWD, (long)rest, 0, 0, 0, 0);
    restore(sm);
    if (e != -18 && e != -2) return; /* on an error the old text stays: it still names the file of the store */
  }
  if (sc(35, nd, (long)np, 0, 0, 0, 0) == 0) sc(36, (long)lnk, nd, (long)np, 0, 0, 0);
}

// st_uid and st_gid (two words in a row): the files of the app belong to root.
/* A file of the app shows the effective fake ids as its owner, as with proot -0 (it takes the saved ids). Without it: always 0; PostgreSQL
   under the uid of postgres said "data directory has wrong ownership". */
static void fake_owner(uint32_t *ug) { if (ug[0] == (uint32_t)pod_uid) ug[0] = fid[0][1]; if (ug[1] == (uint32_t)pod_uid || ug[1] == (uint32_t)(pod_uid & 0xffff) ) ug[1] = fid[1][1]; }

/* Stored owners. chown keeps the owner in the xattr user.fr.owner ("uid:gid"); a file that a fake user other than root
   makes gets one too, as on Linux. stat shows it; a file of the app with no xattr belongs to root. A symbolic link can have no
   user xattr: its owner goes to a file of the store (sym_set). Without it: no store; stat showed the effective fake ids for each file, and programs that check
   owners as root failed (pg_ctlcluster: "must not be owned by root"; the SSL key of PostgreSQL). */
#define OWNX "user.fr.owner" /* the name of 0.1 and 0.2, as user.fr.nlink and /.l2s: it is on hundreds of thousands of files of a system, and in backups. Never rename it */
/* The mark: a file with a stored owner gets the shared group of the app (all_aNNN, 50000 + the app id) as its real group, so a
   stat reads the xattr only for these files. Measured on 75 000 files: du 1.08 s with no store, 1.58 s with a getxattr for each
   stat. -1: the process is not in that group; then each stat reads the xattr. */
static long mark_gid = -2, real_gid;
static long mark(void) {
  if (mark_gid != -2) return mark_gid;
  real_gid = sc(176, 0, 0, 0, 0, 0, 0);
  long want = 50000 + (pod_uid % 100000) - 10000, m = -1; uint32_t g[64];
  long n = sc(158, 64, (long)g, 0, 0, 0, 0);
  for (long i = 0; i < n; i++) if (g[i] == (uint32_t)want) m = want;
  mark_gid = m; return m;
}
/* where: fd >= 0 with p = 0 (an fd), else dfd and p. follow: 0 for the link itself. Returns 0 and the ids, or < 0. */
static long owner_get(long dfd, const char *p, int follow, uint32_t *u, uint32_t *g, char *buf) {
  char v[32]; long n;
  if (!p) n = sc(10, dfd, (long)OWNX, (long)v, sizeof v - 1, 0, 0);
  else {
    const char *q = p;
    if (p[0] != '/' && dfd != AT_FDCWD) { fdlink(buf, dfd); size_t k = slen(buf), pl = slen(p); if (k + pl + 2 > PATHMAX) return -36; buf[k++] = '/'; mcopy(buf + k, p, pl + 1); q = buf; }
    n = sc(follow ? 8 : 9, (long)q, (long)OWNX, (long)v, sizeof v - 1, 0, 0);
  }
  if (n <= 0) return n ? n : -61;
  v[n] = 0; uint32_t a = 0, b = 0; int i = 0;
  while (v[i] >= '0' && v[i] <= '9') a = a * 10 + (v[i++] - '0');
  if (v[i++] != ':') return -61;
  while (v[i] >= '0' && v[i] <= '9') b = b * 10 + (v[i++] - '0');
  *u = a; *g = b; return 0;
}
static long owner_set(long dfd, const char *p, int follow, uint32_t u, uint32_t g, char *buf) {
  const char *q = p;
  if (p && p[0] != '/' && dfd != AT_FDCWD) { fdlink(buf, dfd); size_t k = slen(buf), pl = slen(p); if (k + pl + 2 > PATHMAX) return -36; buf[k++] = '/'; mcopy(buf + k, p, pl + 1); q = buf; }
  long m = mark();
  if (!u && !g) { /* root: no xattr, and the group of the app again */
    long n = !p ? sc(16, dfd, (long)OWNX, 0, 0, 0, 0) : sc(follow ? 14 : 15, (long)q, (long)OWNX, 0, 0, 0, 0);
    if (n == 0 && m >= 0) { if (!p) sc(55, dfd, -1, real_gid, 0, 0, 0); else sc(54, AT_FDCWD, (long)q, -1, real_gid, follow ? 0 : 0x100, 0); }
    return n == -61 ? 0 : n;
  }
  char v[32]; size_t k = 0; uint32_t x[2] = {u, g};
  for (int j = 0; j < 2; j++) { char d[12]; int dn = 0; uint32_t t = x[j]; do { d[dn++] = '0' + t % 10; t /= 10; } while (t); while (dn) v[k++] = d[--dn]; if (!j) v[k++] = ':'; }
  long n = !p ? sc(7, dfd, (long)OWNX, (long)v, k, 0, 0) : sc(follow ? 5 : 6, (long)q, (long)OWNX, (long)v, k, 0, 0);
  if (n == 0 && m >= 0) { if (!p) sc(55, dfd, -1, m, 0, 0, 0); else sc(54, AT_FDCWD, (long)q, -1, m, follow ? 0 : 0x100, 0); }
  return n;
}
/* The owner of a symbolic link, a FIFO or a socket. These can have no user xattr, but the app can change their group: one with a
   stored owner gets the mark as its group, and the owner goes to the file /.l2s/own.<inode> ("uid:gid"). A stat reads the file only
   for a marked one. A new one has the group of the app (or the mark in a setgid folder: new_owner writes the file again), so a file of
   an old inode is never read. Not a device: the app cannot change the group of a device of the phone. Without it: each one belonged to root
   (lchown did nothing; Python test_pathlib test_owner_no_follow_symlinks, LTP mknod03, tar and cp -a of the files of a user). */
static int no_xattr(uint32_t mode) { uint32_t t = mode & 0170000; return t == 0120000 || t == 0010000 || t == 0140000; }
static int sym_path(char *b, uint64_t ino) {
  if (!pod_rootlen) return 0;
  mcopy(b, pod_root, pod_rootlen); mcopy(b + pod_rootlen, "/.l2s/own.", 10); size_t k = pod_rootlen + 10;
  char d[20]; int dn = 0; do { d[dn++] = "0123456789abcdef"[ino & 15]; ino >>= 4; } while (ino);
  while (dn) b[k++] = d[--dn];
  b[k] = 0; return 1;
}
/* The inode: dfd and p, or the fd (an O_PATH fd) with p = 0. */
static uint64_t sym_ino(long dfd, const char *p, int follow) {
  kst st; long n = p ? sc(79, dfd, (long)p, (long)&st, follow ? 0 : 0x100, 0, 0) : sc(79, dfd, (long)"", (long)&st, 0x1000, 0, 0);
  return n == 0 && no_xattr(st.mode) ? st.ino : 0;
}
static long sym_get(uint64_t ino, uint32_t *u, uint32_t *g, char *buf) {
  if (!ino || !sym_path(buf, ino)) return -61;
  long fd = sc(56, AT_FDCWD, (long)buf, 0x80000 /* O_RDONLY|O_CLOEXEC */, 0, 0, 0);
  if (fd < 0) return fd;
  char v[32]; long n = sc(63, fd, (long)v, sizeof v - 1, 0, 0, 0); sc(57, fd, 0, 0, 0, 0, 0);
  if (n <= 0) return -61;
  v[n] = 0; uint32_t a = 0, b = 0; int i = 0;
  while (v[i] >= '0' && v[i] <= '9') a = a * 10 + (v[i++] - '0');
  if (v[i++] != ':') return -61;
  while (v[i] >= '0' && v[i] <= '9') b = b * 10 + (v[i++] - '0');
  *u = a; *g = b; return 0;
}
/* Root (0:0) deletes the file and gives the link the group of the app again. */
static long sym_set(long dfd, const char *p, int follow, uint64_t ino, uint32_t u, uint32_t g, char *buf) {
  long m = mark();
  if (m < 0 || !ino || !sym_path(buf, ino)) return 0; /* no mark: the link stays root, as before */
  long gid = (!u && !g) ? real_gid : m;
  if (!u && !g) sc(35, AT_FDCWD, (long)buf, 0, 0, 0, 0);
  else {
    size_t k = pod_rootlen + 5; buf[k] = 0; sc(34, AT_FDCWD, (long)buf, 0700, 0, 0, 0); buf[k] = '/'; /* mkdir /.l2s: EEXIST after the first */
    long fd = sc(56, AT_FDCWD, (long)buf, 01 | 0100 | 01000 | 0x80000 /* O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC */, 0600, 0, 0);
    if (fd < 0) return fd;
    char v[32]; size_t n = 0; uint32_t x[2] = {u, g};
    for (int j = 0; j < 2; j++) { char d[12]; int dn = 0; uint32_t t = x[j]; do { d[dn++] = '0' + t % 10; t /= 10; } while (t); while (dn) v[n++] = d[--dn]; if (!j) v[n++] = ':'; }
    long w = sc(64, fd, (long)v, n, 0, 0, 0); sc(57, fd, 0, 0, 0, 0, 0);
    if (w != (long)n) return w < 0 ? w : -5;
  }
  return p ? sc(54, dfd, (long)p, -1, gid, follow ? 0 : 0x100, 0) : sc(54, dfd, (long)"", -1, gid, 0x1000, 0);
}
/* The owner that stat shows. ug: uid and gid in the stat buffer; mode: its file type. */
static void stat_owner(long dfd, const char *p, int follow, uint32_t mode, uint32_t *ug, char *buf) {
  long m = mark();
  int marked = m >= 0 && ug[1] == (uint32_t)m;
  int app_u = ug[0] == (uint32_t)pod_uid, app_g = marked || ug[1] == (uint32_t)pod_uid || ug[1] == (uint32_t)(pod_uid & 0xffff) || ug[1] == (uint32_t)(pod_uid + 10000);
  if (!app_u && !app_g) return;
  if (app_u) ug[0] = 0;
  if (app_g) ug[1] = 0;
  if (m >= 0 && !marked) return;
  uint32_t u, g;
  if (no_xattr(mode)) { /* a link, FIFO or socket: only a marked one has a stored owner (sym_set) */
    if (marked && sym_get(sym_ino(dfd, p, follow), &u, &g, buf) == 0) { if (app_u) ug[0] = u; if (app_g) ug[1] = g; }
    return;
  }
  long e = owner_get(dfd, p, follow, &u, &g, buf);
  if (e == -13 && !(mode & 0400) && p) { /* a user xattr needs read: lend it. Without it: a file with mode 0222 showed root (LTP stat01) */
    uint32_t old; if (lend(dfd, p, follow, 0400, &old)) { e = owner_get(dfd, p, follow, &u, &g, buf); sc(53, dfd, (long)p, old, 0, 0, 0); }
  }
  if (e == 0) { if (app_u) ug[0] = u; if (app_g) ug[1] = g; }
}
static long do_chown(long dfd, const char *p, int follow, uint32_t u, uint32_t g, char *buf, int kill);
/* A new file of a fake user other than root: the owner is that user. A mode with no read or write for the owner gets them for a moment
   (do_chown). Without it: mkdir 0400 by nobody kept root as owner, and nobody could not open the folder (LTP fchdir03). */
/* A new name in a setgid folder gets the group of the folder (Linux). The kernel gives it the real group of the folder: the mark when
   the folder has a stored owner. Then the new name gets the stored group of the folder. Without it: root, or the group of the fake user
   (LTP open10, creat08, mkdir02, mknod03 to mknod05, mknod08). The new name: dfd and p (not followed), or fd >= 0 (an open with
   O_CREAT). old: the open can have found a file that was there (an open of root): a marked file with a stored owner stays. */
static void new_owner(long dfd, const char *p, long fd, int old, char *b1, char *b2) {
  uint32_t g = fid[1][1]; int inh = 0; long m = mark();
  if (m >= 0) {
    kst st; long n = fd >= 0 ? sc(80, fd, (long)&st, 0, 0, 0, 0) : sc(79, dfd, (long)p, (long)&st, 0x100, 0, 0);
    if (n == 0 && st.gid == (uint32_t)m) {
      uint32_t u0, g0;
      if (old && owner_get(fd, 0, 1, &u0, &g0, b2) == 0) return;
      size_t k = slen(p); while (k > 1 && p[k - 1] == '/') k--; while (k && p[k - 1] != '/') k--;
      long pd = dfd;
      if (!k) { pd = AT_FDCWD; if (dfd == AT_FDCWD) mcopy(b1, "/proc/self/cwd", 15); else fdlink(b1, dfd); }
      else { if (k >= PATHMAX) return; mcopy(b1, p, k); b1[k] = 0; }
      uint32_t pu = 0, pg = 0; owner_get(pd, b1, 1, &pu, &pg, b2);
      g = pg; inh = 1;
    }
  }
  if (!inh && !fid[0][1] && !fid[1][1]) return;
  if (fd >= 0) do_chown(fd, 0, 1, fid[0][1], g, b2, 0); else do_chown(dfd, p, 0, fid[0][1], g, b2, 0);
}
/* chown: -1 keeps the old id. kill: a chown of a file that is no folder clears S_ISUID, and S_ISGID when the group has x, also for root
   (the kernel does this in chown_common). Without it: the bits stayed (LTP chown02, fchown02). */
static long do_chown(long dfd, const char *p, int follow, uint32_t u, uint32_t g, char *buf, int kill) {
  struct { uint64_t dev, ino; uint32_t mode, nlink, uid, gid; char rest[96]; } st;
  long n = !p ? sc(80, dfd, (long)&st, 0, 0, 0, 0) : sc(79, dfd, (long)p, (long)&st, follow ? 0 : 0x100, 0, 0);
  if (n < 0) return n;
  if (no_xattr(st.mode)) { /* a symbolic link, FIFO or socket: no xattr; the store of sym_set */
    uint32_t ou = 0, og = 0;
    long m = mark();
    if ((u == 0xffffffff || g == 0xffffffff) && m >= 0 && st.gid == (uint32_t)m) sym_get(st.ino, &ou, &og, buf);
    long e = sym_set(dfd, p, follow, st.ino, u == 0xffffffff ? ou : u, g == 0xffffffff ? og : g, buf);
    return (st.mode & 0170000) == 0120000 ? e : 0; /* a FIFO or socket: no error, as before the store */
  }
  /* A user xattr needs read and write rights, also for the owner: dpkg makes a folder with mode 0, then chowns it. */
  int lend = (st.mode & 0600) != 0600;
  if (lend) { if (!p) sc(52, dfd, (st.mode & 07777) | 0600, 0, 0, 0, 0); else sc(53, dfd, (long)p, (st.mode & 07777) | 0600, 0, 0, 0); }
  uint32_t ou = 0, og = 0;
  if (u == 0xffffffff || g == 0xffffffff) owner_get(dfd, p, follow, &ou, &og, buf);
  n = owner_set(dfd, p, follow, u == 0xffffffff ? ou : u, g == 0xffffffff ? og : g, buf);
  /* A device, a FIFO or a socket can have no user xattr (the kernel gives EPERM): no store, as with -95. Without it: EPERM; sudo with use_pty
     said "unable to allocate pty" (it chowns the new pty to root:tty), tar could not chown a FIFO. */
  uint32_t ty = st.mode & 0170000;
  if (n == -1 && ty != 0100000 && ty != 0040000) n = -95;
  uint32_t md = st.mode & 07777;
  if (kill && (n == 0 || n == -95) && (st.mode & 0170000) != 0040000) { if (md & 04000) md &= ~04000u; if ((md & 02000) && (md & 010)) md &= ~02000u; }
  /* A chmod to the same mode too: Linux changes st_ctime at each chown, also with the same ids. Without it: no change (the configure of
     gnulib found CHOWN_CHANGE_TIME_BUG, and its lchown then called lchmod: cp -p of a symbolic link failed with EOPNOTSUPP). */
  if (lend || md != (st.mode & 07777) || n == 0 || n == -95) { if (!p) sc(52, dfd, md, 0, 0, 0, 0); else sc(53, dfd, (long)p, md, 0, 0, 0); }
  return n == -95 ? 0 : n; /* no xattrs in this file system: as before, no change */
}


// ---- Fake netlink (NETLINK_ROUTE). Android blocks it for apps, so getifaddrs fails. A socketpair stands in: a request sent on the
// fake socket gets its answer written into the other end. Only the dumps of links and addresses are answered: lo and one interface.
#define MAXFAKE 32
typedef struct { int fd, peer; unsigned long ino, pino; } fakent;
static fakent fake[MAXFAKE];
static int nfake;
uint64_t pod_fake_fdmask __attribute__((used)); /* bit i (0..62) = fake fd i; bit 63 = any fake fd >= 63 (read by stub.S) */
static void fake_mask_sync(void) {
  uint64_t m = 0;
  for (int i = 0; i < nfake && i < MAXFAKE; i++) {
    int f = fake[i].fd;
    m |= (f >= 0 && f < 63) ? (1ULL << f) : (1ULL << 63);
  }
  __atomic_store_n(&pod_fake_fdmask, m, __ATOMIC_RELEASE);
}
static inline int maybe_fake(long fd) {
  uint64_t m = __atomic_load_n(&pod_fake_fdmask, __ATOMIC_ACQUIRE);
  if (!m) return 0;
  unsigned long f = (unsigned long)(fd & 0xffffffff);
  return (m & (f < 63 ? (1ULL << f) : (1ULL << 63))) != 0;
}

static unsigned long ino_of(int fd) { /* st_ino of an fd, 0 when closed */
  unsigned long st[24]; /* struct stat is 128 bytes on aarch64; st_ino is the second field */
  if (sc(80, fd, (long)st, 0, 0, 0, 0) < 0) return 0;
  return st[1];
}
/* The table is shared by all threads (Go: many). Without a lock: two threads dropped the same entry, nfake went to -1, and the next
   fake[nfake] write landed on pod_rootlen (syncthing 2.1.7, Go 1.27: SIGSEGV in the first path call). A lock keeps nfake from going to -1: nfake never
   goes below 0 or above MAXFAKE. The signals are blocked while a thread holds it: a handler that makes such a call would spin, then use the
   half-written table and unlock it. The lock spins a short time only; then the table is read without it (the clamps keep it inside the array). */
static volatile int fake_lk;
static int fake_lock(uint64_t *m) {
  *m = block();
  int me = (int)sc(178, 0, 0, 0, 0, 0, 0);
  if (!me) me = 1;
  for (int n = 0; n < 20000; n++) {
    int zero = 0;
    if (__atomic_compare_exchange_n(&fake_lk, &zero, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 1;
    if (n > 100) sc(124, 0, 0, 0, 0, 0, 0);
  }
  int holder = __atomic_load_n(&fake_lk, __ATOMIC_ACQUIRE);
  if (holder == me) return 1; /* a dead thread had this id */
  if (holder > 0 && sc(131, sc(172, 0, 0, 0, 0, 0, 0), holder, 0, 0, 0, 0) == -3 /* ESRCH: dead or parent thread after fork */
      && __atomic_compare_exchange_n(&fake_lk, &holder, me, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
    return 1;
  return 0;
}
static void fake_unlock(int held, uint64_t m) { if (held) __atomic_store_n(&fake_lk, 0, __ATOMIC_RELEASE); restore(m); }
static void drop_fake(int i) {
  int n = nfake;
  if (n <= 0 || n > MAXFAKE || i < 0 || i >= n) return;
  if (ino_of(fake[i].peer) == fake[i].pino) sc(57, fake[i].peer, 0, 0, 0, 0, 0); /* not an fd that took the number later */
  fake[i] = fake[n - 1]; nfake = n - 1;
  fake_mask_sync();
  if (n == 1 && !pod_errs) pod_tab[64] = 0; /* the last one: write needs no hook again */
}
static void purge_fake(void) { /* entries whose fd was closed (or reused by another file) go, with their peer fd */
  uint64_t m; int held = fake_lock(&m);
  for (int i = 0; held && i < nfake && i < MAXFAKE;) { if (ino_of(fake[i].fd) == fake[i].ino) i++; else drop_fake(i); }
  fake_unlock(held, m);
}
/* e: a copy of the entry. Another thread can close a fake socket at any time, so an index is good only under the lock. */
static int is_fake(long fd, fakent *e) { /* a closed fd that was reused is dropped from the table; the entry of the new socket can follow it */
  uint64_t m; int found = 0, held = fake_lock(&m);
  for (int i = 0; i < nfake && i < MAXFAKE;) {
    if (fake[i].fd != (int)fd) { i++; continue; }
    if (ino_of(fake[i].fd) == fake[i].ino) { found = 1; *e = fake[i]; break; }
    if (held) drop_fake(i); else i++; /* the entry that took its place is checked next */
  }
  fake_unlock(held, m);
  return found;
}
static void put32(unsigned char *p, unsigned v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
static void put16(unsigned char *p, unsigned v) { p[0] = v; p[1] = v >> 8; }

static unsigned char *nlmsg(unsigned char *w, unsigned type, unsigned flags, unsigned seq, unsigned pid, unsigned len) {
  put32(w, len); put16(w + 4, type); put16(w + 6, flags); put32(w + 8, seq); put32(w + 12, pid); return w + 16;
}
static unsigned char *nlattr(unsigned char *w, unsigned type, const void *d, unsigned n) {
  put16(w, 4 + n); put16(w + 2, type);
  for (unsigned i = 0; i < n; i++) w[4 + i] = ((const unsigned char *)d)[i];
  for (unsigned i = n; i % 4; i++) w[4 + i] = 0;
  return w + 4 + ((n + 3) & ~3u);
}
static unsigned char *add_link(unsigned char *w, unsigned seq, unsigned pid, int idx, const char *name, unsigned flags, unsigned mtu, const unsigned char *mac) {
  unsigned char *st = w; unsigned char *p = nlmsg(w, 16, 2, seq, pid, 0);
  put16(p, 0); put16(p + 2, idx == 1 ? 772 : 1); put32(p + 4, idx); put32(p + 8, flags); put32(p + 12, 0); p += 16;
  p = nlattr(p, 3, name, slen(name) + 1);
  p = nlattr(p, 1, mac, 6);
  p = nlattr(p, 2, "\xff\xff\xff\xff\xff\xff", 6);
  unsigned m[1] = {mtu}; unsigned char mb[4]; put32(mb, m[0]); p = nlattr(p, 4, mb, 4);
  put32(st, p - st); return p;
}
static unsigned char *add_addr(unsigned char *w, unsigned seq, unsigned pid, int fam, int plen, int scope, int idx, const char *label, const unsigned char *a, int alen) {
  unsigned char *st = w; unsigned char *p = nlmsg(w, 20, 2, seq, pid, 0);
  p[0] = fam; p[1] = plen; p[2] = 0; p[3] = scope; put32(p + 4, idx); p += 8;
  p = nlattr(p, 1, a, alen); p = nlattr(p, 2, a, alen); p = nlattr(p, 3, label, slen(label) + 1);
  put32(st, p - st); return p;
}

/* The peer end of a fake netlink socket sits in the fd table of the program. A program that closed it, and opened a file that got the same number,
   would get the next answer in that file. The inode of the peer is checked before each write. */
static long peer_write(const fakent *i, const void *p, long n) { return ino_of(i->peer) == i->pino ? sc(64, i->peer, (long)p, n, 0, 0, 0) : -9; }
static long fake_request(const fakent *i, const unsigned char *req, long n, unsigned char *out) { /* out: 2048 bytes of the scratch of the call (threads must not share it) */
  if (n < 16) return -22;
  unsigned type = req[4] | req[5] << 8, seq = req[8] | req[9] << 8 | req[10] << 16 | (unsigned)req[11] << 24;
  unsigned pid = (unsigned)sc(172, 0, 0, 0, 0, 0, 0);
  unsigned char *w = out;
  static const unsigned char zero[6] = {0}, wmac[6] = {2, 0, 0, 0, 0, 1};
  /* The address that a UDP socket to 8.8.8.8 would use; 0: offline. Asked for each request (no packet goes out). Without it: once for each
     process, so a program kept the address of the first Wi-Fi, or none when it started offline (Node os.networkInterfaces, Go, tailscaled). */
  unsigned wl_ip = 0; long u = type == 18 || type == 22 || type == 26 ? sc(198, 2, 2 | 0x80000, 0, 0, 0, 0) : -1;
  if (u >= 0) {
    unsigned char sa[16] = {2, 0, 0, 53, 8, 8, 8, 8, 0}; unsigned char me[16] = {0}; int ml = 16;
    if (sc(203, u, (long)sa, 16, 0, 0, 0) == 0 && sc(204, u, (long)me, (long)&ml, 0, 0, 0) == 0) wl_ip = *(unsigned *)(me + 4);
    sc(57, u, 0, 0, 0, 0, 0);
  }
  int has_if = wl_ip != 0;
  if (type == 18) { /* RTM_GETLINK */
    w = add_link(w, seq, pid, 1, "lo", 0x10049, 65536, zero);
    if (has_if) w = add_link(w, seq, pid, 2, "wlan0", 0x11043, 1500, wmac);
  } else if (type == 22) { /* RTM_GETADDR */
    unsigned char lo4[4] = {127, 0, 0, 1}, lo6[16] = {0}; lo6[15] = 1;
    w = add_addr(w, seq, pid, 2, 8, 254, 1, "lo", lo4, 4);
    if (has_if) { unsigned char a[4]; *(unsigned *)a = wl_ip; w = add_addr(w, seq, pid, 2, 24, 0, 2, "wlan0", a, 4); }
    w = add_addr(w, seq, pid, 10, 128, 254, 1, "lo", lo6, 16);
  }
  if (type == 26 && (((req[6] | req[7] << 8) & 0x300) != 0x300)) { /* RTM_GETROUTE for one destination (a dump gets the empty table: NLMSG_DONE below): one RTM_NEWROUTE, then the ack when asked (Firefox waits for it) */
    unsigned flags = req[6] | req[7] << 8; int fam = n >= 17 ? req[16] : 0, dl = 0; const unsigned char *dst = 0;
    for (long o = 28; o + 4 <= n;) { /* the attributes follow the 12 bytes of rtmsg */
      unsigned al = req[o] | req[o + 1] << 8, at = req[o + 2] | req[o + 3] << 8;
      if (al < 4 || o + al > n) break;
      if ((at & 0x3fff) == 1) { dst = req + o + 4; dl = al - 4; }
      o += (al + 3) & ~3L;
    }
    int lo = dst && dl == 4 && dst[0] == 127;
    if (fam == 2 && dl == 4 && (has_if || lo)) {
      unsigned char *st = w, *p = nlmsg(w, 24, 0, seq, pid, 0), src[4] = {127, 0, 0, 1};
      if (!lo) *(unsigned *)src = wl_ip;
      p[0] = 2; p[1] = 32; p[2] = 0; p[3] = 0; p[4] = lo ? 255 : 254; p[5] = 0; p[6] = 0; p[7] = lo ? 2 : 1; put32(p + 8, 0x200); p += 12;
      p = nlattr(p, 1, dst, 4);
      p = nlattr(p, 7, src, 4);
      unsigned char oif[4]; put32(oif, lo ? 1 : 2); p = nlattr(p, 4, oif, 4);
      put32(st, p - st); w = p;
    } else { /* no such route (IPv6: the phone has no address here): the kernel answers ENETUNREACH */
      unsigned char *p = nlmsg(w, 2, 0, seq, pid, 36); put32(p, (unsigned)-101);
      for (int k = 0; k < 16; k++) p[4 + k] = req[k];
      peer_write(i, out, 36);
      return n;
    }
    peer_write(i, out, w - out); /* one datagram for each message, like the kernel */
    if (flags & 4) { unsigned char *p = nlmsg(out, 2, 0, seq, pid, 36); put32(p, 0); for (int k = 0; k < 16; k++) p[4 + k] = req[k]; peer_write(i, out, 36); }
    return n;
  }
  if (w != out) peer_write(i, out, w - out); /* the data: one datagram, like the kernel */
  unsigned char *d = nlmsg(out, 3, 2, seq, pid, 20); put32(d, 0);    /* NLMSG_DONE: the next datagram */
  peer_write(i, out, 20);
  return n;
}

// Called with x0..x15 of the site in r and 16 KiB of scratch. Returns 1 when the call is done (the result is in r[0]), 0 to run the svc.
/* /proc/<pid>/cmdline of a process that sidepod started shows "launch ld.so --library-path ... --preload ... --argv0 A prog args"
   or "launch --static prog A args". ps, pgrep -f and pkill -f must see "A args", as the kernel shows them without sidepod.
   The open gets a memfd with that text. Returns the fd, or NOFAKE when the file is not such a cmdline. */
static int streq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static void put_dec(char *m, long *k, uint32_t v) { char d[12]; int n = 0; do { d[n++] = '0' + v % 10; v /= 10; } while (v); while (n) m[(*k)++] = d[--n]; }
/* The /proc files that show sidepod: cmdline (the launcher and the loader), maps (the root prefix), environ (the variables of the engine),
   status of this process (the real ids), auxv of this process (the kernel shows the auxv of the launcher: AT_EXECFN is the
   launcher path, and uutils coreutils 0.7 takes its tool name from it: "unknown program 'libsidepod-launch'"). An open of one
   gets a memfd with what Linux would show. Returns the fd, or NOFAKE when the file is none of them (the open runs as it is).
   The memfd can be fd 0 (a closed stdin). Without it: 0 meant "none": the memfd stayed open on fd 0 and the open ran again. */
/* /proc/<pid>/auxv of another process. The kernel shows the auxv of the launcher, and gdb then takes the launcher as the program
   (a breakpoint in the program never hits). A process of sidepod keeps the auxv of its program in pod_auxv. The hook of this
   process is the same file, so pod_auxv of the other process is at the same distance from the mapping of that file at the same
   offset. /proc/<pid>/mem reads it (the tracer may). Returns the bytes in out, 0 when the other process has no such auxv. */
typedef struct { unsigned long lo, off, ino; char dev[16]; } mapent;
static const char *hexn(const char *p, unsigned long *v) {
  *v = 0;
  for (;; p++) { int d = *p >= '0' && *p <= '9' ? *p - '0' : *p >= 'a' && *p <= 'f' ? *p - 'a' + 10 : -1; if (d < 0) return p; *v = *v * 16 + d; }
}
/* The line of /proc/<pid>/maps (pid 0: this process) that holds addr, or (addr 0) the line of the file m->dev, m->ino at m->off. */
static int maps_find(long pid, unsigned long addr, mapent *m, char *buf, long bl) {
  char pth[40]; long k = 6; mcopy(pth, "/proc/", 6);
  if (pid) put_dec(pth, &k, (uint32_t)pid); else { mcopy(pth + k, "self", 4); k += 4; }
  mcopy(pth + k, "/maps", 6);
  long fd = sc(56, AT_FDCWD, (long)pth, O_RDONLY_CLOEXEC, 0, 0, 0);
  if (fd < 0) return 0;
  long have = 0; int found = 0;
  while (!found) {
    long r = sc(63, fd, (long)buf + have, bl - 1 - have, 0, 0, 0);
    if (r <= 0) break;
    have += r;
    long ls = 0;
    for (long i = 0; i < have && !found; i++) {
      if (buf[i] != '\n') continue;
      buf[i] = 0;
      unsigned long lo, hi, off, ino = 0; char dev[16]; int dl = 0;
      const char *q = hexn(buf + ls, &lo); ls = i + 1;
      if (*q != '-') continue;
      q = hexn(q + 1, &hi);
      while (*q == ' ') q++;
      while (*q && *q != ' ') q++;
      while (*q == ' ') q++;
      q = hexn(q, &off);
      while (*q == ' ') q++;
      while (*q && *q != ' ' && dl < 15) dev[dl++] = *q++;
      dev[dl] = 0;
      while (*q == ' ') q++;
      while (*q >= '0' && *q <= '9') ino = ino * 10 + (*q++ - '0');
      if (addr ? (addr >= lo && addr < hi) : (ino == m->ino && off == m->off && streq(dev, m->dev))) {
        if (addr) { m->off = off; m->ino = ino; mcopy(m->dev, dev, dl + 1); }
        m->lo = lo; found = 1;
      }
    }
    if (ls < have) for (long j = ls; j < have; j++) buf[j - ls] = buf[j];
    have -= ls;
    if (have >= bl - 1) have = 0; /* a line longer than the buffer: not one of ours */
  }
  sc(57, fd, 0, 0, 0, 0, 0);
  return found;
}
static long peer_auxv(long pid, char *out, char *buf, long bl) {
  mapent me, it;
  if (!maps_find(0, (unsigned long)&peer_auxv, &me, buf, bl) || !me.ino) return 0;
  it = me;
  if (!maps_find(pid, 0, &it, buf, bl)) return 0;
  char pth[40]; long k = 6; mcopy(pth, "/proc/", 6); put_dec(pth, &k, (uint32_t)pid); mcopy(pth + k, "/mem", 5);
  long fd = sc(56, AT_FDCWD, (long)pth, O_RDONLY_CLOEXEC, 0, 0, 0);
  if (fd < 0) return 0;
  unsigned long at = (unsigned long)&pod_auxv - me.lo + it.lo, p = 0, w = 0;
  if (sc(67, fd, (long)&p, 8, (long)at, 0, 0) == 8 && p)
    for (int i = 0; i < 64; i++) { /* AT_NULL ends it */
      if (sc(67, fd, (long)out + w, 16, (long)(p + w), 0, 0) != 16) { w = 0; break; }
      w += 16;
      if (!*(unsigned long *)(out + w - 16)) break;
      if (i == 63) w = 0;
    }
  sc(57, fd, 0, 0, 0, 0, 0);
  return (long)w;
}
/* gdb has no unwind data for the code of sidepod (stub.S, the hook): a thread that waits in a system call showed a broken backtrace.
   gdb looks for an auto-load script of each object in /usr/share/gdb/auto-load/<path of the object>-gdb.py. When the system has no
   such file, the open of one for reading gets a memfd with the unwinder of sidepod (gdb/sidepod-gdb.py; it registers once).
   Returns the fd, or err when the path is no such script. */
extern const char pod_gdbpy[]; /* gdbpy.S */
static long gdb_script(const char *p, long flags, long err) {
  size_t n = slen(p);
  if (!pre(p, "/usr/share/gdb/auto-load/") || n < 32 || !streq(p + n - 7, "-gdb.py") || (flags & 3)) return err;
  long mf = sc(279, (long)"sidepod-gdb.py", (flags & 0x80000) ? 1 : 0, 0, 0, 0, 0);
  if (mf < 0) return err;
  sc(64, mf, (long)pod_gdbpy, slen(pod_gdbpy), 0, 0, 0); sc(62, mf, 0, 0, 0, 0, 0);
  return mf;
}
#define NOFAKE (1L << 40)
/* A variable of the engine. POD_ alone is not enough: programs have variables like POD_NAME and POD_IP (Kubernetes). */
static int own_var(const char *s) {
  static const char *const own[] = {"ROOT=", "SHIM=", "LIBPATH=", "BINDS=", "LAUNCH=", "EXE=", "FN=", "COMM=", "IDS=", "TRAP=", "GUARD=", "GUARD_ROOT=", "DAC=", "LOG=", "CACHE=", "KEXEC=", "VIA=", "TRACE=", "ERRS=", "DEBUG=", "SWITCH=", "LD_"};
  const char *v = pod_var(s, 0);
  for (size_t i = 0; v && i < sizeof own / sizeof *own; i++) if (pre(v, own[i])) return 1;
  return pod_var(s, 1) != 0;
}
/* The uname files of /proc/sys/kernel: SELinux refuses them to an app (EACCES); Linux lets each user read them (Node test-fs-read-file-
   sync-hostname). An open for reading gets a memfd with the field of uname and a new line, as the kernel gives it. NOFAKE: no such file. */
static long sys_uname(const char *p, long flags, char *lnk) {
  static const char *const un[] = {"ostype", "hostname", "osrelease", "version", "", "domainname"}; /* the order of struct utsname */
  if (!pre(p, "/proc/sys/kernel/")) return NOFAKE;
  const char *q = p + 17; int f = -1;
  for (int i = 0; i < 6; i++) if (un[i][0] && streq(q, un[i])) f = i;
  if (f < 0 || sc(160, (long)lnk, 0, 0, 0, 0, 0) < 0) return NOFAKE;
  char *v = lnk + f * 65; size_t vl = 0; while (vl < 64 && v[vl]) vl++;
  v[vl++] = '\n';
  long mf = sc(279, (long)un[f], (flags & 0x80000) ? 1 : 0, 0, 0, 0, 0); /* p can be in lnk */
  if (mf < 0) return NOFAKE;
  sc(64, mf, (long)v, vl, 0, 0, 0); sc(62, mf, 0, 0, 0, 0, 0);
  return mf;
}
/* A line of maps with an image of static.c (<root>/var/cache/sidepod/t<key>) at b[p]: the path of the original goes there, at the end of the
   field, and the bytes to skip come back. The mapping of the stubs gets no path. line: the start of the line. */
static long maps_img(char *b, long p, long n, const char *line) {
  const char *c0 = pod_cache[0] ? pod_cache : pod_root, *c1 = pod_cache[0] ? "/t" : "/var/cache/sidepod/t";
  long l = slen(c0) + slen(c1), e = p;
  while (e < n && b[e] != '\n') e++;
  if (e - p != l + 16 || !pre(b + p, c0) || !pre(b + p + slen(c0), c1)) return 0;
  if (e == n) return 0;
  struct { unsigned long stubs; char path[248]; } t;
  b[e] = 0; long fd = sc(56, AT_FDCWD, (long)b + p, O_RDONLY_CLOEXEC, 0, 0, 0); b[e] = '\n';
  if (fd < 0) return 0;
  int ok = sc(62, fd, -(long)sizeof t, 2 /* SEEK_END */, 0, 0, 0) > 0 && sc(63, fd, (long)&t, sizeof t, 0, 0, 0) == sizeof t;
  sc(57, fd, 0, 0, 0, 0, 0);
  if (!ok) return 0;
  t.path[247] = 0;
  unsigned long off; const char *q = line; while (*q != ' ') q++; q++; while (*q != ' ') q++; hexn(q + 1, &off);
  long tl = off >= t.stubs ? 0 : (long)slen(t.path);
  if (tl > e - p) return 0;
  if (!tl) return e - (p - 1); /* also the space */
  mcopy(b + e - tl, t.path, tl); b[e - tl - 1] = ' ';
  return e - tl - p;
}
static long fd_path(long fd, char *b);
/* A relative path from the folder of dfd as an absolute one in [lnk], when that lies in /proc and the last name is one of the files that
   sidepod makes ("cd /proc; cat self/status"). Else 0. */
static const char *proc_abs(long dfd, const char *p, char *lnk) {
  size_t n = 0, b = 0;
  for (const char *s = p; *s; s++, n++) if (*s == '/') b = n + 1;
  const char *nm = p + b;
  int ok = 0;
  switch (nm[0]) {
  case 'a': ok = streq(nm, "auxv"); break;
  case 'c': ok = streq(nm, "cmdline"); break;
  case 'd': ok = streq(nm, "domainname"); break;
  case 'e': ok = streq(nm, "environ"); break;
  case 'h': ok = streq(nm, "hostname"); break;
  case 'm': ok = streq(nm, "maps") || streq(nm, "mounts") || streq(nm, "mountinfo"); break;
  case 'o': ok = streq(nm, "ostype") || streq(nm, "osrelease"); break;
  case 's': ok = streq(nm, "status"); break;
  case 'v': ok = streq(nm, "version"); break;
  }
  if (likely(!ok)) return 0;
  long m = fd_path(dfd, lnk);
  if (m < 5 || !pre(lnk, "/proc") || (lnk[5] && lnk[5] != '/') || (size_t)m + n + 2 > PATHMAX) return 0;
  lnk[m] = '/'; mcopy(lnk + m + 1, p, n + 1); fold(lnk);
  return lnk;
}
static long fake_cmdline(long dfd, const char *p, long flags, char *lnk) {
  if (p[0] != '/') { p = proc_abs(dfd, p, lnk); if (!p) return NOFAKE; dfd = AT_FDCWD; }
  int kind = 0, self = 0; /* 1 cmdline, 2 maps, 3 environ, 4 status, 5 auxv */
  long pid = 0;
  const char *q;
  if (pre(p, "/proc/sys/kernel/") && !(flags & 3)) return sys_uname(p, flags, lnk);
  if (pre(p, "/proc/")) {
    q = p + 6;
    if (streq(q, "mounts") || streq(q, "mountinfo")) self = 1;
    else if (pre(q, "self/")) { q += 5; self = 1; } else if (pre(q, "thread-self/")) { q += 12; self = 1; }
    else { const char *d = q; long v = 0; while (*q >= '0' && *q <= '9') v = v * 10 + (*q++ - '0'); if (q == d || *q++ != '/') return NOFAKE;
           self = v == sc(172, 0, 0, 0, 0, 0, 0); pid = v;
           if (pre(q, "task/")) { q += 5; d = q; while (*q >= '0' && *q <= '9') q++; if (q == d || *q++ != '/') return NOFAKE; } }
  } else return NOFAKE;
  if (streq(q, "cmdline")) kind = 1; else if (streq(q, "maps")) kind = 2; else if (streq(q, "environ")) kind = 3; else if (streq(q, "status") && self) kind = 4;
  else if (streq(q, "auxv") && (self ? pod_auxv || pod_exe[0] : pid > 0)) kind = 5;
  else if (streq(q, "mounts")) kind = 6; else if (streq(q, "mountinfo")) kind = 7;
  if (!kind) return NOFAKE;
  if (kind >= 6) { /* the mount table of the phone (177 lines) means nothing here: the Linux system has its own small one */
    static const char *const mt[] = {"/dev/root / # rw 0 0", "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0", "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0",
      "tmpfs /dev tmpfs rw,nosuid,relatime,mode=755 0 0", "devpts /dev/pts devpts rw,nosuid,noexec,relatime,mode=620,ptmxmode=000 0 0", "tmpfs /dev/shm tmpfs rw,nosuid,nodev,relatime 0 0", 0};
    /* mountinfo: the root line has the real mount id and device of the root (statx), and lines 2 to 4 have it as parent. A tool that
       finds the mount of a file by its device (findmnt -T, LTP statx01) finds the root. Without it: id 1 and 0:1, which no file has. */
    static const char *const mi[] = {" / / rw - # /dev/root rw", "2 * 0:2 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw", "3 * 0:3 / /sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw",
      "4 * 0:4 / /dev rw,nosuid,relatime - tmpfs tmpfs rw,mode=755", "5 4 0:5 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,mode=620,ptmxmode=000", "6 4 0:6 / /dev/shm rw,nosuid,nodev,relatime - tmpfs tmpfs rw", 0};
    const char *const *L = kind == 7 ? mi : mt; long t = 0;
    /* "#": the type of the file system of the root, as Linux shows it. Without it: "rootfs", the type of the first initramfs, which df leaves
       out when no other line has "/" (coreutils df/skip-rootfs). */
    const char *fst = "rootfs"; { uint64_t sf[15];
      if (pod_rootlen && sc(43, (long)pod_root, (long)sf, 0, 0, 0, 0) == 0) { uint64_t ty = sf[0];
        fst = ty == 0xF2F52010 ? "f2fs" : ty == 0xEF53 ? "ext4" : ty == 0x9123683E ? "btrfs" : ty == 0x58465342 ? "xfs" : ty == 0x01021994 ? "tmpfs" : ty == 0x65735546 ? "fuse" : "rootfs"; } }
    uint32_t rid = 1, rmj = 0, rmn = 1; unsigned char sx[256];
    if (kind == 7 && pod_rootlen && sc(291, AT_FDCWD, (long)pod_root, 0, 0x1000 /* STATX_MNT_ID */, (long)sx, 0) == 0 && (*(uint32_t *)sx & 0x1000)) {
      rid = (uint32_t)*(uint64_t *)(sx + 144); rmj = *(uint32_t *)(sx + 136); rmn = *(uint32_t *)(sx + 140); /* stx_mnt_id, stx_dev_major, stx_dev_minor */
    }
    if (kind == 7) { put_dec(lnk, &t, rid); mcopy(lnk + t, " 0 ", 3); t += 3; put_dec(lnk, &t, rmj); lnk[t++] = ':'; put_dec(lnk, &t, rmn); }
    for (int i = 0; L[i]; i++) for (const char *c = L[i]; ; c++) {
      if (!*c) { lnk[t++] = '\n'; break; }
      if (*c == '*' && kind == 7) put_dec(lnk, &t, rid); else if (*c == '#') { for (const char *f = fst; *f; f++) lnk[t++] = *f; } else lnk[t++] = *c;
    }
    long mf2 = sc(279, (long)"mounts", (flags & 0x80000) ? 1 : 0, 0, 0, 0, 0);
    if (mf2 < 0) return NOFAKE;
    sc(64, mf2, (long)lnk, t, 0, 0, 0); sc(62, mf2, 0, 0, 0, 0, 0);
    return mf2;
  }
  long fd = sc(56, dfd, (long)p, 0x80000, 0, 0, 0);
  if (fd < 0) return fd;
  unsigned long cap = 256 << 10;
  long m = sc(222, 0, cap, 3, 0x22, -1, 0);
  if (m < 0 && m > -4096) { sc(57, fd, 0, 0, 0, 0, 0); return NOFAKE; }
  long n = 0, k;
  for (;;) {                                                       /* the whole file; a big maps grows the buffer */
    if ((unsigned long)n == cap) { if (cap >= (16UL << 20)) break; long m2 = sc(216, m, cap, cap * 2, 1 /* MREMAP_MAYMOVE */, 0, 0); if (m2 < 0 && m2 > -4096) break; m = m2; cap *= 2; }
    k = sc(63, fd, m + n, cap - n, 0, 0, 0); if (k <= 0) break; n += k;
  }
  sc(57, fd, 0, 0, 0, 0, 0);
  char *b = (char *)m;
  long mf = -1;
  if (kind == 1) {
    long i = 0, out = -1; const char *argv0 = 0;
#define NEXT() do { while (i < n && b[i]) i++; i++; } while (0)
    if (pod_launch[0] && i < n && streq(b, pod_launch)) NEXT();
    if (pod_via[0] && i < n && streq(b + i, pod_via)) NEXT();
    if (i < n && streq(b + i, "--static")) {
      NEXT(); NEXT(); out = i;
    }
    else if (i < n && streq(b + i, "--exec")) { /* --exec <ld.so> <program> <argv0> <args> */
      NEXT(); NEXT(); NEXT(); out = i;
    }
    else if (i < n) {
      const char *a = b + i; size_t al = slen(a);
      if (al >= 21 && streq(a + al - 21, "ld-linux-aarch64.so.1")) {
        NEXT();
        while (i < n && b[i] == '-' && b[i + 1] == '-') {
          int arg = streq(b + i, "--library-path") || streq(b + i, "--preload") || streq(b + i, "--argv0") || streq(b + i, "--audit");
          int is_a0 = streq(b + i, "--argv0");
          NEXT(); if (arg) { if (is_a0) argv0 = b + i; NEXT(); }
        }
        if (i < n) { long prog = i; NEXT(); out = i; if (!argv0) argv0 = b + prog; }
      }
    }
#undef NEXT
    if (out >= 0 && out <= n) {
      mf = sc(279, (long)"cmdline", (flags & 0x80000) ? 1 : 0, 0, 0, 0, 0);
      if (mf >= 0) {
        if (argv0) { long l = slen(argv0) + 1; if (l <= PATHMAX) { mcopy(lnk, argv0, l); long tl = l - 1; strip_root(lnk, &tl); lnk[tl] = 0; sc(64, mf, (long)lnk, tl + 1, 0, 0, 0); } }
        if (n > out) sc(64, mf, (long)b + out, n - out, 0, 0, 0);
      }
    }
  } else {
    /* the other kinds change in place: they only get shorter, except status (rewritten by line) */
    long w = 0;
    if (kind == 5) {                                               /* auxv: the one on the stack, else the kernel one with AT_EXECFN */
      unsigned long *a = (unsigned long *)b;
      if (!self) { w = n > 2048 ? 0 : peer_auxv(pid, b + 2048, b + 4096, (long)cap - 4096); if (w) mcopy(b, b + 2048, w); else w = n; } /* else the kernel one */
      else if (pod_auxv) { long na = 0; while (pod_auxv[2 * na] && (na + 1) * 16 < (long)cap) na++; mcopy(b, (const char *)pod_auxv, (na + 1) * 16); w = (na + 1) * 16; }
      else { w = n & ~15L; for (long i = 0; i + 1 < w / 8; i += 2) if (a[i] == 31) a[i + 1] = (unsigned long)pod_exe; }
    } else if (kind == 2) {                                        /* maps: " <root>/" becomes " /" */
      long ls = 0;                                                 /* the start of the line in the new text */
      for (long i = 0; i < n;) {
        if (b[i] == ' ' && i + 2 < n && b[i + 1] == '/') i += maps_img(b, i + 1, n, b + ls);
        if (b[i] == '\n') ls = w + 1;
        if (b[i] == ' ' && i + 1 + (long)pod_rootlen <= n && pod_rootlen > 1 && pre(b + i + 1, pod_root) && (i + 1 + (long)pod_rootlen == n || b[i + 1 + pod_rootlen] == '/' || b[i + 1 + pod_rootlen] == '\n'))
          { b[w++] = ' '; i += 1 + pod_rootlen; if (i >= n || b[i] != '/') b[w++] = '/'; continue; }
        b[w++] = b[i++];
      }
    } else if (kind == 3) {                                        /* environ: no variables of the engine */
      for (long i = 0; i < n;) { long e = i; while (e < n && b[e]) e++; if (!own_var(b + i)) { for (long t = i; t <= e && t < n; t++) b[w++] = b[t]; } i = e + 1; }
    } else {                                                       /* status: Uid, Gid and Groups of the fake ids */
      char *o = lnk; long ow = 0;                                  /* the 3 lines go into lnk first */
      for (long i = 0; i < n;) {
        long e = i; while (e < n && b[e] != '\n') e++;
        if (pre(b + i, "Uid:\t") || pre(b + i, "Gid:\t")) {
          int g = b[i] == 'G'; long t = 0; mcopy(o, b + i, 5); t = 5;
          put_dec(o, &t, fid[g][0]); o[t++] = '\t'; put_dec(o, &t, fid[g][1]); o[t++] = '\t'; put_dec(o, &t, fid[g][2]); o[t++] = '\t'; put_dec(o, &t, fid[g][1]); o[t++] = '\n';
          if (w + t <= e + 1) { mcopy(b + w, o, t); w += t; ow += t; } else { for (long x = i; x <= e && x < n; x++) b[w++] = b[x]; }
        } else if (pre(b + i, "Groups:")) {
          long t = 0; mcopy(o, "Groups:\t", 8); t = 8; for (int x = 0; x < nfgrp && t < 3000; x++) { put_dec(o, &t, fgrp[x]); o[t++] = ' '; } o[t++] = '\n';
          if (w + t <= e + 1) { mcopy(b + w, o, t); w += t; } else { for (long x = i; x <= e && x < n; x++) b[w++] = b[x]; }
        } else { for (long t = i; t <= e && t < n; t++) b[w++] = b[t]; }
        i = e + 1;
      }
      (void)ow;
    }
    mf = sc(279, (long)"proc", (flags & 0x80000) ? 1 : 0, 0, 0, 0, 0);
    if (mf >= 0) sc(64, mf, m, w, 0, 0, 0);
  }
  sc(215, m, cap, 0, 0, 0, 0);
  if (mf < 0) return NOFAKE;
  sc(62, mf, 0, 0, 0, 0, 0);
  return mf;
}
/* The root override. The real root may open, write and change any file; the app may not when the owner bits say no (dpkg puts
   files with mode 0444; a postinst then overwrites one with cp). A call of the fake root that gets EACCES on a file of the app
   runs again with the owner bits that it needs, and the mode goes back after it. Without it: EACCES ("cp: cannot create regular file"). */
static int lend(long dfd, const char *p, int follow, uint32_t bits, uint32_t *old) {
  struct { uint64_t dev, ino; uint32_t mode, nlink, uid, gid; char rest[96]; } st;
  if (sc(79, dfd, (long)p, (long)&st, follow ? 0 : 0x100, 0, 0) < 0) return 0;
  if (st.uid != (uint32_t)pod_uid || (st.mode & 0170000) == 0120000 || (st.mode & bits) == bits) return 0;
  if (sc(53, dfd, (long)p, (st.mode & 07777) | bits, 0, 0, 0) < 0) return 0;
  *old = st.mode & 07777; return 1;
}
/* The folder that holds p, in b: a write in it needs w and x (0300), a stat of a name in it needs x (0100). */
static int lend_dir(long dfd, const char *p, char *b, uint32_t bits, uint32_t *old) {
  size_t n = slen(p), k = n; while (k && p[k - 1] == '/') k--; while (k && p[k - 1] != '/') k--;
  /* A name with no folder: the folder of dfd or the working folder by its /proc link. A lookup of "." in it needs x on it.
     Without it: "."; an unlinkat(dirfd, name) of root in a folder with no x got EACCES (LTP tst_rmdir). */
  if (!k) { if (dfd == AT_FDCWD) mcopy(b, "/proc/self/cwd", 15); else fdlink(b, dfd); }
  else { if (k > PATHMAX - 1) return 0; mcopy(b, p, k); b[k] = 0; }
  return lend(dfd, b, 1, bits, old);
}
#define lend_parent(d, p, b, o) lend_dir(d, p, b, 0300, o)
/* chmod of a pty slave (devpts, majors 136 to 143): the kernel refuses setattr on it for the app (SELinux). fchmod and fchmodat give
   EACCES on the slave and on the master, by path and by fd, also to the same mode; fchmodat2 is not in kernel 6.1. sshd chmods its new
   pty to 0620 and stops at the error. The fake root gets 0 and the mode stays (0600). n: the result of the kernel; p = 0: dfd is the fd. */
static long pty_chmod(long n, long dfd, const char *p) {
  if (n != -13 || fid[0][1]) return n;
  kst st;
  if ((p ? sc(79, dfd, (long)p, (long)&st, 0, 0, 0) : sc(80, dfd, (long)&st, 0, 0, 0, 0)) < 0) return n;
  uint64_t rd = *(uint64_t *)st.rest; /* st_rdev */
  uint32_t maj = (uint32_t)(((rd >> 8) & 0xfff) | ((rd >> 32) & ~0xfffUL));
  return (st.mode & 0170000) == 0020000 && maj >= 136 && maj <= 143 ? 0 : n;
}
static long run_root(long nr, long *r, char *b1, char *b2) {
  long n = sc(nr, r[0], r[1], r[2], r[3], r[4], r[5]);
  if (n != -13 || fid[0][1] != 0) return n;
  uint32_t o1 = 0, o2 = 0, o3 = 0; int l1 = 0, l2 = 0, l3 = 0, kind1 = 0; long d1 = AT_FDCWD, d2 = AT_FDCWD; const char *p1 = 0, *p2 = 0;
  switch (nr) {
  case 56: {
    long f = r[2]; uint32_t bits = ((f & 3) != 1 ? 0400 : 0) | ((f & 3) || (f & 01000) ? 0200 : 0) | ((f & 040000) ? 0100 : 0);
    d1 = r[0]; p1 = (const char *)r[1]; l1 = lend(d1, p1, !(f & 0100000), bits, &o1); kind1 = 1;
    if (!l1 && (f & 0100)) { kind1 = 0; l1 = lend_parent(d1, p1, b1, &o1); }
    /* A name in a folder with no x (opendir of mydir1/mydir2 after chmod 0 mydir1, the cleanup of Python regrtest): x on the
       folder, then the bits on the file (a copy of the name in b2). The file goes back first, then the folder. Without it: EACCES. */
    else if (!l1 && (l1 = lend_dir(d1, p1, b1, 0100, &o1))) {
      kind1 = 0; size_t k = slen(p1);
      if (k < PATHMAX) { mcopy(b2, p1, k + 1); d2 = d1; p2 = b2; l2 = lend(d2, b2, !(f & 0100000), bits, &o2); }
    }
    break;
  }
  case 45: case 49: case 5: case 6: case 7: case 8: case 9: case 10: case 14: case 15: case 16: { /* truncate and the xattr writes: w; the xattr reads: r; chdir: x. Else x on the folder */
    int fdc = nr == 7 || nr == 10 || nr == 16;
    if (fdc) { fdlink(b2, r[0]); p1 = b2; } else p1 = (const char *)r[0];
    l1 = lend(d1, p1, nr != 6 && nr != 9 && nr != 15, nr == 49 ? 0100 : nr >= 8 && nr <= 10 ? 0400 : 0200, &o1); kind1 = 1;
    if (!l1 && !fdc) { kind1 = 0; l1 = lend_dir(d1, p1, b1, 0100, &o1); }
    break;
  }
  case 43: case 11: case 12: p1 = (const char *)r[0]; l1 = lend_dir(d1, p1, b1, 0100, &o1); break; /* statfs listxattr */
  case 33: case 34: case 35: d1 = r[0]; p1 = (const char *)r[1]; l1 = lend_parent(d1, p1, b1, &o1); break;
  case 36: d1 = r[1]; p1 = (const char *)r[2]; l1 = lend_parent(d1, p1, b1, &o1); break;
  case 53: case 78: case 79: case 88: case 291: { /* chmod, readlink, stat, utimes of a name in a folder with mode 0. Not "dir/." or "dir/..": the chmod would be undone */
    d1 = r[0]; p1 = (const char *)r[1];
    if (!p1 || !p1[0]) break;
    size_t k = slen(p1); while (k > 1 && p1[k - 1] == '/') k--; size_t b = k; while (b && p1[b - 1] != '/') b--;
    if ((k - b == 1 && p1[b] == '.') || (k - b == 2 && p1[b] == '.' && p1[b + 1] == '.')) break;
    l1 = lend_dir(d1, p1, b1, 0100, &o1); break;
  }
  case 38: case 276:
    d1 = r[0]; p1 = (const char *)r[1]; l1 = lend_parent(d1, p1, b1, &o1);
    d2 = r[2]; p2 = (const char *)r[3]; l2 = lend_parent(d2, p2, b2, &o2);
    /* a folder that gets a new parent: w on the folder itself (mv of a folder 0555: the Go module cache) */
    { kst st; if (sc(79, d1, (long)p1, (long)&st, 0x100, 0, 0) == 0 && (st.mode & 0170000) == 0040000) l3 = lend(d1, p1, 0, 0200, &o3); }
    break;
  }
  if (!l1 && !l2 && !l3) return n;
  n = sc(nr, r[0], r[1], r[2], r[3], r[4], r[5]);
  if (l3) { if (n == 0) sc(53, d2, (long)p2, o3, 0, 0, 0); else sc(53, d1, (long)p1, o3, 0, 0, 0); }
  if (l2) sc(53, d2, (long)b2, o2, 0, 0, 0);
  if (l1) sc(53, d1, (long)(kind1 ? p1 : b1), o1, 0, 0, 0);
  return n;
}
/* The rights of a fake user other than root. The kernel sees the app uid, which owns every file, so it allows all. With
   POD_DAC=1 (the app sets it for a system whose unpack kept the modes: an old unpack made each file 0600) and a fake
   user (euid not 0), sidepod checks the mode bits as Linux does: the owner and group from the stored owner (user.fr.owner,
   else root), the fake ids and groups, x on each folder of the path, w and x on the folder for a new or removed name, the
   sticky bit, and the owner for chmod, chown and utimes. Root does not come here. Without it: nobody could write to /etc. */
static int in_groups_as(uint32_t g, uint32_t eg) { if (g == eg) return 1; for (int i = 0; i < nfgrp; i++) if (fgrp[i] == g) return 1; return 0; }
static int in_groups(uint32_t g) { return in_groups_as(g, fid[1][1]); }
/* 1: a file of the app, with its fake owner in u, g; 0: not a file of the app (the kernel decides); < 0: the stat error. */
static long fowner(long dfd, const char *p, int follow, uint32_t *u, uint32_t *g, uint32_t *mode, char *buf) {
  kst st; long n = sc(79, dfd, (long)p, (long)&st, follow ? 0 : 0x100, 0, 0);
  if (n < 0) return n;
  *mode = st.mode;
  if (st.uid != (uint32_t)pod_uid) return 0;
  uint32_t t = st.mode & 0170000;
  if (t == 0120000) { /* a link (not followed): its owner from the store (sym_set), else root. Without it: the kernel decided (LTP lchown02) */
    uint32_t a = 0, b = 0; long m = mark();
    if (m >= 0 && st.gid == (uint32_t)m) sym_get(st.ino, &a, &b, buf);
    *u = a; *g = b; return 1;
  }
  if (t != 0100000 && t != 0040000) return 0; /* a socket, FIFO or device: no user xattr, so no stored owner; the kernel decides */
  uint32_t a = 0, b = 0; long m = mark();
  if ((st.mode & 0170000) != 0120000 && (m < 0 || st.gid == (uint32_t)m)) owner_get(dfd, p, follow, &a, &b, buf);
  *u = a; *g = b; return 1;
}
static int may_as(uint32_t id, uint32_t eg, uint32_t u, uint32_t g, uint32_t mode, uint32_t want) {
  if (!id) return !(want & 1) || (mode & 0111) || (mode & 0170000) == 0040000;   /* root: x needs one x bit, or a folder */
  uint32_t bits = id == u ? mode >> 6 : in_groups_as(g, eg) ? mode >> 3 : mode;
  return (bits & want) == want;
}
static int may(uint32_t id, uint32_t u, uint32_t g, uint32_t mode, uint32_t want) { return may_as(id, fid[1][1], u, g, mode, want); }
static long check_as(long dfd, const char *p, int follow, uint32_t want, uint32_t id, uint32_t eg, char *buf) {
  uint32_t u, g, mode; long r = fowner(dfd, p, follow, &u, &g, &mode, buf);
  if (r <= 0) return 0;
  return may_as(id, eg, u, g, mode, want) ? 0 : -13;
}
static long check(long dfd, const char *p, int follow, uint32_t want, char *buf) { return check_as(dfd, p, follow, want, fid[0][1], fid[1][1], buf); }
/* The absolute phone path of (dfd, p) in b, or 0. */
static const char *absp(long dfd, const char *p, char *b) {
  if (p[0] == '/') return p;
  long n;
  if (dfd == AT_FDCWD) { n = sc(17, (long)b, PATHMAX, 0, 0, 0, 0); if (n <= 0) return 0; n = slen(b); }
  else { char ln[32]; fdlink(ln, dfd); n = sc(78, AT_FDCWD, (long)ln, (long)b, PATHMAX - 1, 0, 0); if (n <= 0 || b[0] != '/') return 0; b[n] = 0; }
  size_t pl = slen(p); if ((size_t)n + pl + 2 > PATHMAX) return 0;
  b[n] = '/'; mcopy(b + n + 1, p, pl + 1); return b;
}
/* The last folder whose path passed the walk: the next call in the same folder (du, find, ls -l) needs no walk. A chmod,
   chown, rename or unlink of this process empties it; a change by another process is seen at the next folder. */
static char walk_ok[PATHMAX]; static volatile long walk_ok_len; static volatile uint32_t walk_ok_id; /* the uid that passed */
static void walk_forget(void) { walk_ok_len = 0; }
/* x on each folder of the path inside the root, the root itself too. Not the last name. The store /.l2s (mode 0700) is not a folder of
   the path: a hard link is a second name on Linux. Without it: a fake user could not run a program with a hard link (uutils id: su nobody
   -c id said "Permission denied" on a fresh install). */
/* [from]: the length of the folder that a relative path starts from (0: an absolute path). As on Linux, a relative path needs x on that
   folder and on the folders after it, not on the folders above it. Without it: each folder from the root (a fake user in a folder under /root,
   mode 0700, that root gave it with chdir before setuid, could open no file there: coreutils tests with chroot --user). */
static size_t rel_from(const char *a, const char *p) { return a == p || p[0] == '/' ? 0 : slen(a) - slen(p) - 1; }
static long walk_as(const char *a, size_t from, uint32_t id, uint32_t eg, char *t, char *buf) {
  if (!underroot(a)) return 0;
  if (from <= pod_rootlen) from = 0;
  size_t n = slen(a); if (n >= PATHMAX || n <= pod_rootlen) return 0;
  mcopy(t, a, n + 1);
  size_t last = n; while (last > pod_rootlen && t[last - 1] == '/') last--; while (last > pod_rootlen && t[last - 1] != '/') last--;
  int use_cache = id == fid[0][1] && eg == fid[1][1];
  long cl = use_cache ? walk_ok_len : 0;
  if (cl && walk_ok_id == id && (size_t)cl == last && pre(t, walk_ok) && cl == (long)slen(walk_ok)) return 0;
  long e = 0;
  if (!from) { char c = t[pod_rootlen]; t[pod_rootlen] = 0; e = check_as(AT_FDCWD, pod_rootlen ? t : "/", 1, 1, id, eg, buf); t[pod_rootlen] = c; }
  if (e) return e;
  for (size_t i = pod_rootlen + 1; i < last; i++) {
    if (t[i] != '/' || t[i - 1] == '/' || i < from) continue;
    if (i == pod_rootlen + 5 && pre(t + pod_rootlen, "/.l2s/")) continue;
    t[i] = 0; e = check_as(AT_FDCWD, t, 1, 1, id, eg, buf);
    if (e == -13) { kst st; if (sc(79, AT_FDCWD, (long)t, (long)&st, 0, 0, 0) == 0 && (st.mode & 0170000) != 0040000) e = -20; } /* a file in the path: ENOTDIR, as Linux (LTP truncate03) */
    t[i] = '/';
    if (e) return e;
  }
  if (use_cache && !from && last < PATHMAX) { walk_ok_len = 0; mcopy(walk_ok, t, last); walk_ok[last] = 0; walk_ok_id = id; walk_ok_len = last; } /* a full walk only */
  return 0;
}
static long walk(const char *a, size_t from, char *t, char *buf) { return walk_as(a, from, fid[0][1], fid[1][1], t, buf); }
/* The folder of a path: w and x for a new or removed name. A removed name in a sticky folder: the caller must own the file or
   the folder (EPERM). */
static long parent_ok(long dfd, const char *p, int removes, char *b1, char *b2, char *b3) {
  if (!p) return 0;
  const char *a = absp(dfd, p, b1); if (!a) return 0;
  if (!underroot(a)) return 0; /* a bind to a phone folder (/dev/shm, /sdcard): the kernel decides */
  size_t from = rel_from(a, p);
  if (a != b1) { size_t l = slen(a); if (l >= PATHMAX) return 0; mcopy(b1, a, l + 1); }
  long e = walk(b1, from, b2, b3); if (e) return e;
  size_t n = slen(b1), k = n; while (k > 1 && b1[k - 1] == '/') k--; while (k > 1 && b1[k - 1] != '/') k--;
  if (k < 1) return 0;
  uint32_t u, g, mode; long r;
  if (k - 1 == 0) r = fowner(AT_FDCWD, "/", 1, &u, &g, &mode, b3);
  else { b1[k - 1] = 0; r = fowner(AT_FDCWD, b1, 1, &u, &g, &mode, b3); b1[k - 1] = '/'; }
  if (r <= 0) return 0;
  if (!may(fid[0][1], u, g, mode, 3)) return -13;
  if (removes && (mode & 01000) && fid[0][1] != u) {
    uint32_t fu, fg, fm; long q = fowner(AT_FDCWD, b1, 0, &fu, &fg, &fm, b3);
    if (q > 0 && fid[0][1] != fu) return -1;
  }
  return 0;
}
static long path_ok(long dfd, const char *p, int follow, uint32_t want, char *b1, char *b2, char *b3) {
  if (p[0] != '/' && !want) { /* a name in the folder of dfd: x on that folder only (its path passed when it was opened) */
    const char *q = p; while (*q && *q != '/') q++;
    if (!*q) return check(dfd, ".", 1, 1, b3);
  }
  const char *a = absp(dfd, p, b1); if (!a || !underroot(a)) return 0;
  long e = walk(a, rel_from(a, p), b2, b3); if (e) return e;
  return want ? check(AT_FDCWD, a, follow, want, b3) : 0;
}
static long dac(long nr, long *r) {
  if (!fid[0][1] || !pod_dac) return 0;
  if (nr == 53 || nr == 452 || nr == 35 || nr == 38 || nr == 276) walk_forget();
  char b1[PATHMAX], b2[PATHMAX], b3[PATHMAX];
  const char *p = (const char *)r[1];
  switch (nr) {
  case 56: {                                                      /* openat */
    long f = r[2];
    if (!p || (f & 010000000)) return 0;                          /* O_PATH */
    const char *a = absp(r[0], p, b1); if (!a || !underroot(a)) return 0;
    kst st; long ex = sc(79, AT_FDCWD, (long)a, (long)&st, (f & 0100000) ? 0x100 : 0, 0, 0);
    if (ex < 0) return !(f & 0100) ? 0 : parent_ok(r[0], p, 0, b1, b2, b3); /* the path as given: a relative path walks from its folder */
    uint32_t want = ((f & 3) != 1 ? 4 : 0) | ((f & 3) || (f & 01000) ? 2 : 0);
    if ((f & 0300) == 0300) return 0;                             /* O_CREAT|O_EXCL on a name that exists: EEXIST from the kernel */
    long e = walk(a, rel_from(a, p), b2, b3); if (e) return e;
    return want ? check(AT_FDCWD, a, !(f & 0100000), want, b3) : 0;
  }
  case 221: return 0;                                             /* execve: do_execve checks x */
  case 34: case 33: return parent_ok(r[0], p, 0, b1, b2, b3);     /* mkdirat mknodat */
  case 36: return parent_ok(r[1], (const char *)r[2], 0, b1, b2, b3); /* symlinkat */
  case 35: return parent_ok(r[0], p, 1, b1, b2, b3);              /* unlinkat */
  case 37: return parent_ok(r[2], (const char *)r[3], 0, b1, b2, b3); /* linkat: the new name */
  case 38: case 276: { long e = parent_ok(r[0], p, 1, b1, b2, b3); return e ? e : parent_ok(r[2], (const char *)r[3], 1, b1, b2, b3); }
  case 49: return path_ok(AT_FDCWD, (const char *)r[0], 1, 1, b1, b2, b3);  /* chdir */
  case 45: return path_ok(AT_FDCWD, (const char *)r[0], 1, 2, b1, b2, b3);  /* truncate */
  case 53: case 452: {                                            /* fchmodat: the owner only */
    uint32_t u, g, mode; long e = path_ok(r[0], p, 1, 0, b1, b2, b3); if (e) return e;
    { const char *a = absp(r[0], p, b1); if (!a || !underroot(a)) return 0; }
    long q = fowner(r[0], p, nr == 53 || !(r[3] & 0x100), &u, &g, &mode, b3);
    if (q > 0 && u != fid[0][1]) return -1;
    if (q > 0 && !in_groups(g)) r[2] &= ~02000L; /* S_ISGID: only for a member of the group (Linux; LTP chmod05) */
    return 0;
  }
  case 88: {                                                      /* utimensat: the owner; others need w, and only for "now" */
    if (!p) return 0;
    { const char *a = absp(r[0], p, b1); if (!a || !underroot(a)) return 0; }
    uint32_t u, g, mode; long q = fowner(r[0], p, !(r[3] & 0x100), &u, &g, &mode, b3);
    if (q <= 0 || u == fid[0][1]) return 0;
    const long *ts = (const long *)r[2];
    int now = !ts || (ts[1] == 0x3fffffff && ts[3] == 0x3fffffff);
    if (!now) return -1;
    return may(fid[0][1], u, g, mode, 2) ? 0 : -13;
  }
  }
  return 0;
}
/* fchmod: the owner only (fd). */
/* mode: the mode of fchmod; it loses S_ISGID when the fake user is not in the group of the file (LTP fchmod05). */
static long dac_fd_owner(long fd, long *mode) {
  walk_forget();
  if (!fid[0][1] || !pod_dac) return 0;
  char b[PATHMAX]; uint32_t u, g;
  kst st; if (sc(80, fd, (long)&st, 0, 0, 0, 0) < 0 || st.uid != (uint32_t)pod_uid) return 0;
  u = 0; g = 0; long m = mark();
  if ((m < 0 || st.gid == (uint32_t)m)) owner_get(fd, 0, 1, &u, &g, b);
  if (u != fid[0][1]) return -1;
  if (!in_groups(g)) *mode &= ~02000L;
  return 0;
}
/* chown by a fake user: only the owner, only to a group of its own, and the uid stays. */
static long dac_chown(long dfd, const char *p, int follow, uint32_t nu, uint32_t ng) {
  walk_forget();
  if (!fid[0][1] || !pod_dac) return 0;
  char b[PATHMAX]; uint32_t u = 0, g = 0, mode = 0; long q;
  /* A file that is not of the app (/dev/null, a file of the phone): only root changes its owner. Without it: 0, because do_chown gives 0 for
     a device with no xattr (LTP fchownat03). */
  int chg = nu != 0xffffffff || ng != 0xffffffff;
  if (!p) { kst st; if (sc(80, dfd, (long)&st, 0, 0, 0, 0) < 0) return 0; if (st.uid != (uint32_t)pod_uid) return chg ? -1 : 0; long m = mark(); if (m < 0 || st.gid == (uint32_t)m) owner_get(dfd, 0, 1, &u, &g, b); q = 1; }
  else {
    char b2[PATHMAX], b3[PATHMAX]; /* x on the folders first: EACCES comes before EPERM, as Linux (LTP chown04, fchownat03) */
    long e = p[0] ? path_ok(dfd, p, follow, 0, b, b2, b3) : 0; if (e) return e;
    q = fowner(dfd, p, follow, &u, &g, &mode, b);
  }
  if (q == 0 && chg) { kst st; if (sc(79, dfd, (long)p, (long)&st, follow ? 0 : 0x100, 0, 0) == 0 && st.uid != (uint32_t)pod_uid) return -1; }
  if (q <= 0) return 0;
  if (nu != 0xffffffff && nu != u) return -1;
  if (ng != 0xffffffff && ng != g && (u != fid[0][1] || !in_groups(ng))) return -1;
  if ((nu != 0xffffffff || ng != 0xffffffff) && u != fid[0][1]) return -1;
  return 0;
}
/* access, faccessat, faccessat2 for the fake ids: the real uid, or the effective one with AT_EACCESS. The kernel answers for the
   app uid, so root saw EACCES for W_OK on a file with mode 0444 too. */
static long fake_access(long dfd, const char *p, long mode, long flags) {
  char b1[PATHMAX], b2[PATHMAX], b3[PATHMAX];
  uint32_t id = (flags & 0x200) ? fid[0][1] : fid[0][0], gid = (flags & 0x200) ? fid[1][1] : fid[1][0];
  if (p && !p[0] && (flags & 0x1000)) { /* AT_EMPTY_PATH: the file of the fd, by its real path, with no follow. Without it: fstatat with no
                                           AT_EMPTY_PATH gave ENOENT (systemd-analyze verify: "Command ... is not executable"; git t7900) */
    char ln[32]; fdlink(ln, dfd); long k = sc(78, AT_FDCWD, (long)ln, (long)b1, PATHMAX - 1, 0, 0);
    if (k > 0 && b1[0] == '/') { b1[k] = 0; p = b1; dfd = AT_FDCWD; flags |= 0x100; }
  }
  kst st; long n = sc(79, dfd, (long)p, (long)&st, (flags & 0x100) ? 0x100 : 0, 0, 0), res;
  /* Root and a name in a folder with no x: x on the folder for a moment (the root override; b2 is free, root needs no walk).
     Without it: EACCES (LTP access01). */
  uint32_t lo = 0; int lent = 0;
  if (n == -13 && !id && p[0] && (lent = lend_dir(dfd, p, b2, 0100, &lo))) n = sc(79, dfd, (long)p, (long)&st, (flags & 0x100) ? 0x100 : 0, 0, 0);
  if (n < 0) { res = n; goto out; }
  if (!(mode & 7)) { res = 0; goto out; }                         /* F_OK */
  if (st.uid != (uint32_t)pod_uid) { res = 1; goto out; }          /* not ours: the kernel answers */
  if (pod_dac && id) { const char *a = absp(dfd, p, b1); if (a && !underroot(a)) { res = 1; goto out; } } /* a bind: the kernel answers */
  if (id && !pod_dac) { res = 1; goto out; } /* the modes of the system are not kept: the kernel answers, as before */
  if (id) {
    const char *a = absp(dfd, p, b1);
    if (a) { long e = walk_as(a, rel_from(a, p), id, gid, b2, b3); if (e) { res = e; goto out; } }
  }
  { uint32_t u = 0, g = 0; long m = mark();
    if ((st.mode & 0170000) != 0120000 && (m < 0 || st.gid == (uint32_t)m)) owner_get(dfd, p, !(flags & 0x100), &u, &g, b3);
    int ok = may_as(id, gid, u, g, st.mode, mode & 7);
    res = ok ? 0 : -13; }
out:
  if (lent) sc(53, dfd, (long)b2, lo, 0, 0, 0);
  return res;
}
/* A unix socket bound or connected through "/proc/self/fd/N/name" (a long path): the kernel keeps that name, getsockname and
   getpeername must show the path that the program gave. Entries: fd, its inode (an fd number comes back), peer or own, path. */
#define NLSOCK 32
static struct { long fd; unsigned long ino; int peer; char p[108]; } lsock[NLSOCK];
static void lsock_put(long fd, int peer, const char *p, long n) {
  int slot = 0; unsigned long ino = ino_of((int)fd);
  for (int i = 0; i < NLSOCK; i++) if (!lsock[i].ino || (lsock[i].fd == fd && lsock[i].peer == peer) || ino_of((int)lsock[i].fd) != lsock[i].ino) { slot = i; break; }
  if (n > 107) n = 107;
  if (n < 0) n = 0;
  lsock[slot].fd = fd; lsock[slot].ino = ino; lsock[slot].peer = peer; mcopy(lsock[slot].p, p, n); lsock[slot].p[n] = 0;
}
static const char *lsock_get(long fd, int peer) {
  for (int i = 0; i < NLSOCK; i++) if (lsock[i].ino && lsock[i].fd == fd && lsock[i].peer == peer && ino_of((int)fd) == lsock[i].ino) return lsock[i].p;
  return 0;
}
/* The first string argument of a path call, or 0. */
static const char *path_of(long nr, long *r) {
  int pathcall = nr == 56 || nr == 79 || nr == 78 || nr == 48 || nr == 291 || nr == 439 || nr == 437 || nr == 35 || nr == 34 || nr == 33 || nr == 53 || nr == 452 || nr == 88 || nr == 37 || nr == 38 || nr == 276 || nr == 36 || nr == 5 || nr == 6 || nr == 8 || nr == 9 || nr == 11 || nr == 12 || nr == 14 || nr == 15 || nr == 43 || nr == 45 || nr == 49 || nr == 221 || nr == 27;
  int ai = nr == 36 ? 2 : (nr == 5 || nr == 6 || nr == 8 || nr == 9 || nr == 11 || nr == 12 || nr == 14 || nr == 15 || nr == 43 || nr == 45 || nr == 49 || nr == 17 || nr == 221) ? 0 : 1;
  return pathcall ? (const char *)r[ai] : 0;
}
static void put_num(char *m, size_t *k, long v) {
  char d[24]; int dn = 0; if (v < 0) { m[(*k)++] = '-'; v = -v; }
  do { d[dn++] = '0' + v % 10; v /= 10; } while (v);
  while (dn) m[(*k)++] = d[--dn];
}
/* POD_ERRS: one line for each call that gets ENOSYS, EPERM or EACCES: "E <program> <pid> <nr> <errno> <a0> <path>".
   bench/errs.py counts the lines. A program that is not a path call shows its first argument (a socket family, an ioctl number). */
/* The name of this program into m at k: the file name of POD_EXE, else /proc/self/comm. */
static void put_prog(char *m, size_t *kp) {
  size_t k = *kp;
  if (pod_exe[0]) { size_t n = slen(pod_exe); const char *b = pod_exe; for (size_t i = 0; i < n; i++) if (pod_exe[i] == '/') b = pod_exe + i + 1; while (*b && k < *kp + 200) m[k++] = *b++; }
  else { char c[17]; long fd = sc(56, -100, (long)"/proc/self/comm", 0, 0, 0, 0); long n = fd >= 0 ? sc(63, fd, (long)c, 16, 0, 0, 0) : 0; if (fd >= 0) sc(57, fd, 0, 0, 0, 0, 0);
         for (long i = 0; i < n && c[i] != '\n'; i++) m[k++] = c[i] == ' ' ? '_' : c[i];
         if (!n) m[k++] = '?'; }
  *kp = k;
}
/* POD_LOG=<file>: the log of the app (docs/LOGS.md of mtty). One line for each blocked call (ENOSYS) and each failed launch:
   "<UTC time> E sidepod: <program> <pid> <text>". At most 20 lines for each process: a program in a loop cannot fill the disk. */
static int pod_log_n;
void pod_log_init(const char *v) {
  if (!v || v[0] != '/' || slen(v) >= sizeof pod_log_file) return;
  size_t n = slen(v); mcopy(pod_log_file, v, n + 1);
  mcopy(pod_env_log, "POD_LOG=", 8); mcopy(pod_env_log + 8, v, n + 1);
}
void pod_cache_init(const char *v) {
  if (!v || v[0] != '/' || slen(v) >= sizeof pod_cache) return;
  size_t n = slen(v); mcopy(pod_cache, v, n + 1);
  mcopy(pod_env_cache, "POD_CACHE=", 10); mcopy(pod_env_cache + 10, v, n + 1);
}
static void put_2(char *m, size_t *k, long v) { m[(*k)++] = '0' + v / 10 % 10; m[(*k)++] = '0' + v % 10; }
void COLD pod_log(const char *text) {
  if (!pod_log_file[0] || pod_log_n >= 20) return;
  pod_log_n++;
  char m[600]; size_t k = 0;
  long ts[2] = {0, 0}; sc(113, 0, (long)ts, 0, 0, 0, 0); /* clock_gettime(CLOCK_REALTIME) */
  long t = ts[0], days = t / 86400, sec = t % 86400;
  /* days since 1970 to a civil date (H. Hinnant) */
  long z = days + 719468, era = z / 146097, doe = z - era * 146097, yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  long y = yoe + era * 400, doy = doe - (365 * yoe + yoe / 4 - yoe / 100), mp = (5 * doy + 2) / 153, d = doy - (153 * mp + 2) / 5 + 1, mo = mp < 10 ? mp + 3 : mp - 9;
  if (mo <= 2) y++;
  put_num(m, &k, y); m[k++] = '-'; put_2(m, &k, mo); m[k++] = '-'; put_2(m, &k, d); m[k++] = 'T';
  put_2(m, &k, sec / 3600); m[k++] = ':'; put_2(m, &k, sec / 60 % 60); m[k++] = ':'; put_2(m, &k, sec % 60);
  m[k++] = '.'; put_2(m, &k, ts[1] / 10000000); put_num(m, &k, ts[1] / 1000000 % 10); m[k++] = 'Z';
  const char *h = " E sidepod: "; while (*h) m[k++] = *h++;
  put_prog(m, &k);
  m[k++] = ' '; put_num(m, &k, sc(172, 0, 0, 0, 0, 0, 0)); m[k++] = ' ';
  for (int i = 0; text[i] && k < sizeof m - 2; i++) if (text[i] != '\n') m[k++] = text[i];
  m[k++] = '\n';
  long fd = sc(56, -100, (long)pod_log_file, 0x80441, 0644, 0, 0); /* O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC */
  if (fd < 0) return;
  long st[16]; /* struct stat of aarch64: st_size at byte 48. Over 4 MB the file waits for the app to rotate it at its next start. */
  if (sc(80, fd, (long)st, 0, 0, 0, 0) == 0 && st[6] > 4000000) { sc(57, fd, 0, 0, 0, 0, 0); return; }
  sc(64, fd, (long)m, k, 0, 0, 0);
  sc(57, fd, 0, 0, 0, 0, 0);
}
void COLD pod_errlog(long nr, long res, long a0, const char *path) {
  if (!pod_errs || (res != -1 && res != -13 && res != -38)) return;
  char m[700]; size_t k = 0; m[k++] = 'E'; m[k++] = ' ';
  put_prog(m, &k);
  m[k++] = ' '; put_num(m, &k, sc(172, 0, 0, 0, 0, 0, 0));
  m[k++] = ' '; put_num(m, &k, nr); m[k++] = ' '; put_num(m, &k, -res); m[k++] = ' '; put_num(m, &k, a0);
  m[k++] = ' ';
  for (int i = 0; path && i < 400 && path[i]; i++) m[k++] = path[i] == '\n' ? '?' : path[i];
  if (!path) m[k++] = '-';
  m[k++] = '\n';
  long fd = pod_errs_file[0] ? sc(56, -100, (long)pod_errs_file, 0x441, 0666, 0, 0) : 2;
  if (fd < 0) return;
  sc(64, fd, (long)m, k, 0, 0, 0);
  if (pod_errs_file[0]) sc(57, fd, 0, 0, 0, 0, 0);
}
/* The address of a unix socket with a path: the real path, as a new sockaddr in [a], and its length. 0: the address stays as it is.
   < 0: -errno. A real path of 108 bytes or more is named by an O_PATH fd of its folder ("/proc/self/fd/N/name", as proot does):
   [*fdc] is that fd, to close after the call; -1 otherwise. proot does the same. */
static int mem_ok(long p, unsigned long n);
static long unix_addr(const char *sa, long len, int follow, char *a, int *fdc, char *out, char *rest, char *lnk) {
  *fdc = -1;
  if (len > 110) len = 110;
  if (!(sa && len > 3 && mem_ok((long)sa, (unsigned long)len) && *(uint16_t *)sa == 1 && sa[2] == '/')) return 0;
  size_t n = len - 2; if (n > 108) n = 108;
  mcopy(a, sa + 2, n); a[n] = 0;
  long e = resolve(AT_FDCWD, a, follow, out, rest, lnk);
  if (e < 0) return e;
  if (e != 0) return 0;
  size_t ol = slen(out);
  if (ol >= 108) {
    size_t sl = ol; while (sl && out[sl - 1] != '/') sl--;
    if (!sl || ol - sl > 88) return -ENAMETOOLONG_; /* "/proc/self/fd/NNNN/" takes up to 19 of the 108 bytes */
    out[sl - 1] = 0;
    long dfd = sc(56, AT_FDCWD, (long)(sl > 1 ? out : "/"), 0x290000 /* O_PATH|O_DIRECTORY|O_CLOEXEC */, 0, 0, 0);
    if (dfd < 0) return dfd;
    a[0] = 1; a[1] = 0; fdlink(a + 2, dfd);
    size_t al = slen(a + 2); a[2 + al++] = '/'; mcopy(a + 2 + al, out + sl, ol - sl + 1); al += ol - sl;
    *fdc = (int)dfd; return 2 + al + 1;
  }
  a[0] = 1; a[1] = 0; mcopy(a + 2, out, ol + 1);
  return 2 + ol + 1;
}
/* sendto and sendmsg to a unix socket with a path (systemd notify, a datagram server): the same translation as connect.
   0: run the call (r holds the new arguments). 1: done. */
static int send_xlate(long nr, long *r, char *out, char *out2, char *rest, char *lnk) {
  int fdc; long nl;
  if (nr == 206) {
    if (!r[4] || r[5] <= 3) return 0;
    nl = unix_addr((const char *)r[4], r[5], 1, out2, &fdc, out, rest, lnk);
    if (nl < 0) { r[0] = nl; return 1; }
    if (nl == 0) return 0;
    if (fdc >= 0) { r[0] = sc(206, r[0], r[1], r[2], r[3], (long)out2, nl); sc(57, fdc, 0, 0, 0, 0, 0); return 1; }
    r[4] = (long)out2; r[5] = nl; return 0;
  }
  long *mh = (long *)r[1];
  if (!mh || !mh[0] || *(int *)(mh + 1) <= 3) return 0;
  nl = unix_addr((const char *)mh[0], *(int *)(mh + 1), 1, out2, &fdc, out, rest, lnk);
  if (nl < 0) { r[0] = nl; return 1; }
  if (nl == 0) return 0;
  long *m2 = (long *)lnk; /* the copy of the msghdr must live until the call: the scratch of the hook */
  for (int i = 0; i < 7; i++) m2[i] = mh[i];
  m2[0] = (long)out2; *(int *)(m2 + 1) = (int)nl;
  if (fdc >= 0) { r[0] = sc(211, r[0], (long)m2, r[2], 0, 0, 0); sc(57, fdc, 0, 0, 0, 0, 0); return 1; }
  r[1] = (long)m2; return 0;
}
/* readlink of /proc/<pid>/exe of ANOTHER process: the kernel names the launcher. The program of that process is the POD_EXE of its environment
   (same uid, readable). Returns the length of the path put into [dst], or 0 when [p] is no such link or the process has no POD_EXE.
   [chunk]: PATHMAX bytes of scratch. */
static long other_exe(const char *p, char *dst, char *chunk) {
  if (!pre(p, "/proc/")) return 0;
  const char *q = p + 6; long pid = 0;
  while (*q >= '0' && *q <= '9') { if (pid > 0x7fffffff / 10) return 0; pid = pid * 10 + (*q++ - '0'); }
  if (q == p + 6 || !pid || pid > 0x7fffffff || !pre(q, "/exe") || q[4]) return 0;
  char env[40] = "/proc/"; size_t k = 6; char d[12]; int dn = 0; long v = pid;
  do { d[dn++] = '0' + v % 10; v /= 10; } while (v);
  while (dn) env[k++] = d[--dn];
  mcopy(env + k, "/environ", 9);
  long fd = sc(56, AT_FDCWD, (long)env, 0x80000, 0, 0, 0);
  if (fd < 0) return 0;
  long found = 0, carry = 0, off = 0; int at = 1; /* at: chunk[0] is the start of a string */
  for (int it = 0; it < 512 && !found; it++) { /* up to 2 MB of environment */
    long n = sc(67, fd, (long)(chunk + carry), PATHMAX - 1 - carry, off, 0, 0); /* pread64 */
    if (n <= 0) break;
    long tot = carry + n, i = 0; off += n;
    if (!at) { while (i < tot && chunk[i]) i++; i++; } /* the rest of a long string */
    while (i < tot) {
      long l = i; while (l < tot && chunk[l]) l++;
      if (l == tot) break;
      const char *v = pod_var(chunk + i, 0); if (!v) v = pod_var(chunk + i, 1); /* FR_EXE: a process of the old engine */
      if (l - i < 1024 && v && pre(v, "EXE=")) { found = chunk + l - (v + 4); mcopy(dst, v + 4, found + 1); break; }
      i = l + 1;
    }
    /* The string that the chunk cuts comes again with the next one. Without it: only its last 8 bytes; an POD_EXE on the edge of a chunk was
       not found, and the exe link showed the launcher (gdb -p had no program). A string over 1 KB is no POD_EXE. */
    carry = i < tot ? tot - i : 0; at = i <= tot && carry < 1100;
    if (!at) carry = 0;
    for (long k = 0; k < carry; k++) chunk[k] = chunk[i + k];
  }
  sc(57, fd, 0, 0, 0, 0, 0);
  return found;
}
/* The name of the peer that a call returned (a sockaddr_un in [sa], the length in [lp]): the root and the bind folders go, as in getsockname. */
static void peer_fix(char *sa, int *lp) {
  if (sa && lp && *lp > 3 && *(uint16_t *)sa == 1 && sa[2] == '/') {
    long pl = *lp - 2; if (pl > 108) pl = 108;
    while (pl > 0 && !sa[2 + pl - 1]) pl--;
    long l = pl; strip_root(sa + 2, &l);
    if (l != pl) { sa[2 + l] = 0; *lp = 2 + l + 1; }
  }
}
/* Track special directory fds (/, /dev, bind-parent) so getdents64 skips fstat/readlinkat on normal directories.
   close is not hooked: each call that hands out a directory fd (openat, dup, fcntl F_DUPFD, recvmsg) writes the bits of its number again.
   64 fds share a word, so the threads change it with atomics; the test first keeps the common case (no change) a plain load. */
static uint64_t fd_known[16], fd_root[16], fd_dev[16], fd_bindp[16];
#define FD_TST(a, f) ((__atomic_load_n(&(a)[(f) >> 6], __ATOMIC_RELAXED) >> ((f) & 63)) & 1ULL)
#define FD_SET(a, f) do { if (!FD_TST(a, f)) __atomic_fetch_or(&(a)[(f) >> 6], 1ULL << ((f) & 63), __ATOMIC_RELAXED); } while (0)
#define FD_CLR(a, f) do { if (FD_TST(a, f)) __atomic_fetch_and(&(a)[(f) >> 6], ~(1ULL << ((f) & 63)), __ATOMIC_RELAXED); } while (0)
static void fd_clear_all(void) { for (int i = 0; i < 16; i++) __atomic_store_n(&fd_known[i], 0, __ATOMIC_RELAXED); } /* the others count only with fd_known */
static void fd_note_dup(long o, long n) {
  if (n < 0 || n >= 1024) return;
  if (o < 0 || o >= 1024 || !FD_TST(fd_known, o)) { FD_CLR(fd_known, n); return; }
  if (FD_TST(fd_root, o)) FD_SET(fd_root, n); else FD_CLR(fd_root, n);
  if (FD_TST(fd_dev, o)) FD_SET(fd_dev, n); else FD_CLR(fd_dev, n);
  if (FD_TST(fd_bindp, o)) FD_SET(fd_bindp, n); else FD_CLR(fd_bindp, n);
  FD_SET(fd_known, n);
}
/* A SCM_CREDENTIALS control message in a msghdr [mh] holds a ucred {pid, uid, gid}. [recv]: fix the ids the kernel showed.
   Send: the fake uid 0 is not the real uid of the app, so the kernel refuses the message (EPERM). Put the real pid, uid and
   gid in, so the kernel accepts it. Receive: the kernel showed the real ids of the peer; show the fake ids, so D-Bus auth
   EXTERNAL reads the fake uid of the peer (GDBus passes credentials for the session bus; xfconf fails without this).
   Receive of SCM_RIGHTS: the new fds are not known. */
static void cred_fix(const long *mh, int recv) {
  unsigned char *c = (unsigned char *)mh[4];
  long clen = (long)mh[5];                                 /* msg_controllen; the kernel sets it on receive */
  if (!c || clen < 16 || clen > (1 << 20) || (!recv && !mem_ok((long)c, (unsigned long)clen))) return;
  for (long off = 0; off + 16 <= clen; ) {
    unsigned long len = *(unsigned long *)(c + off);
    int level = *(int *)(c + off + 8), type = *(int *)(c + off + 12);
    if (len < 16 || off + (long)len > clen) break;
    if (recv && level == 1 && type == 1) for (unsigned long k = 16; k + 4 <= len; k += 4) { /* SOL_SOCKET, SCM_RIGHTS */
      int f = *(int *)(c + off + k); if (f >= 0 && f < 1024) FD_CLR(fd_known, f);
    }
    if (level == 1 && type == 2 && len >= 16 + 12) {       /* SOL_SOCKET, SCM_CREDENTIALS */
      uint32_t *u = (uint32_t *)(c + off + 16);            /* pid, uid, gid */
      if (recv) fake_owner(u + 1);
      else if (u[1] != (uint32_t)pod_uid) {                 /* a fake uid: the kernel would refuse it */
        u[0] = (uint32_t)sc(172, 0, 0, 0, 0, 0, 0);        /* getpid */
        u[1] = (uint32_t)pod_uid;
        u[2] = (uint32_t)sc(176, 0, 0, 0, 0, 0, 0);        /* getgid */
      }
    }
    off += (len + 7) & ~7UL;                               /* CMSG_ALIGN */
  }
}
/* A path that ends with a slash names a folder. The walk drops that slash, so a call on a file would succeed (test -f file/ was true). */
/* openat2 came with Linux 5.6: phones with an older kernel answer ENOSYS, and GNU tar 1.35 has no fallback ("Cannot open: Function not
   implemented", every unpack fails). An empty call tells it once: a kernel that has it says EINVAL. POD_OLD_KERNEL (a build flag): for the test. */
static int no_openat2(void) {
#ifdef POD_OLD_KERNEL
  return 1;
#endif
  static char known; /* 1: has it, 2: has it not */
  if (!known) known = sc(437, -1, 0, 0, 0, 0, 0) == -38 ? 2 : 1;
  return known == 2;
}
/* The host path of a folder or file fd (AT_FDCWD: the working folder), or an error. */
static long fd_path(long fd, char *b) {
  char n[40] = "/proc/self/cwd";
  if ((int)fd != -100) { size_t k = 14; mcopy(n, "/proc/self/fd/", 14); put_num(n, &k, (int)fd); n[k] = 0; }
  long l = sc(78, -100, (long)n, (long)b, PATHMAX - 1, 0, 0);
  if (l >= 0) b[l] = 0;
  return l;
}
static int fd_inside(long fd, const char *base, long bl, char *b) {
  long l = fd_path(fd, b);
  if (l < bl) return 0;
  for (long i = 0; i < bl; i++) if (b[i] != base[i]) return 0;
  return l == bl || b[bl] == '/' || (bl == 1 && base[0] == '/');
}
/* openat2 with RESOLVE_BENEATH or RESOLVE_IN_ROOT on a kernel without it: the folder of the name opens first, and the call goes on only
   when it is inside the folder of dfd. A link that leads out gives EXDEV, as the kernel does. */
static long open_beneath(long dfd, const char *p, const uint64_t *how, char *base, char *b) {
  if (p[0] == '/') { if (!(how[2] & 0x10)) return -18; while (*p == '/') p++; }
  size_t n = slen(p), i = n;
  if (n >= PATHMAX) return -36;
  if (!n) return (how[2] & 0x10) ? sc(56, dfd, (long)".", (long)how[0], (long)how[1], 0, 0) : -2;
  while (i && p[i - 1] != '/') i--;
  const char *last = p + i; size_t ln = n - i;
  if (!ln || (last[0] == '.' && (ln == 1 || (ln == 2 && last[1] == '.')))) { i = n; last = "."; } /* a folder: all of it is checked */
  long bl = fd_path(dfd, base); if (bl < 0) return bl;
  if (i) { mcopy(b, p, i); b[i] = 0; } else { b[0] = '.'; b[1] = 0; }
  long d = sc(56, dfd, (long)b, 012040000 /* O_PATH | O_CLOEXEC | O_DIRECTORY */, 0, 0, 0);
  if (d < 0) return d;
  long flags = (long)how[0], res = 0;
  if (!fd_inside(d, base, bl, b)) res = -18;
  else if (!(flags & 0100000)) { /* the name can be a link: look where it leads. A name that is not there, or a link to nothing: no follow. */
    long q = sc(56, d, (long)last, 012000000, 0, 0, 0);
    if (q >= 0) { if (!fd_inside(q, base, bl, b)) res = -18; sc(57, q, 0, 0, 0, 0, 0); }
    else flags |= 0100000;
  }
  if (!res) res = sc(56, d, (long)last, flags, (long)how[1], 0, 0);
  sc(57, d, 0, 0, 0, 0, 0);
  return res;
}
static long open2(long dfd, const char *p, const uint64_t *how, long size, char *b1, char *b2) { return no_openat2() ? open_beneath(dfd, p, how, b1, b2) : sc(437, dfd, (long)p, (long)how, size, 0, 0); }
/* BENEATH and IN_ROOT: the path stays as it is, and the kernel resolves it. A hard link is a link to the store on disk, so it leads out of the
   folder: EXDEV, ENOENT, or ELOOP with O_NOFOLLOW. Then the folder of the name opens under the same rules, and the file of the store opens. The hard
   link of a symbolic link keeps the error. */
static long open2_l2s(long dfd, const char *p, const uint64_t *how, long size, char *b1, char *b2, char *lnk) {
  long res = open2(dfd, p, how, size, b1, b2);
  if (res != -18 && res != -2 && res != -40) return res;
  size_t n = slen(p), i = n; while (i && p[i - 1] != '/') i--;
  const char *last = p + i;
  if (i == n || n >= PATHMAX) return res;
  uint64_t dh[3] = {012040000 /* O_PATH | O_CLOEXEC | O_DIRECTORY */, 0, how[2]};
  char d1[PATHMAX]; if (i) mcopy(d1, p, i); else d1[i++] = '.';
  d1[i] = 0;
  long d = open2(dfd, d1, dh, sizeof dh, b1, b2);
  if (d < 0) return res;
  long m = sc(78, d, (long)last, (long)lnk, PATHMAX - 1, 0, 0);
  sc(57, d, 0, 0, 0, 0, 0);
  if (m <= 0) return res;
  lnk[m] = 0;
  if (!is_l2s(lnk) || (l2s_store(lnk, m), lnk[0] != '/')) return res;
  char t; if (sc(78, AT_FDCWD, (long)lnk, (long)&t, 1, 0, 0) > 0) return res;
  return sc(56, AT_FDCWD, (long)lnk, (long)how[0], (long)how[1], 0, 0);
}
/* openat2 with a translated path r[1] (in [out] when the walk made it). */
static long open2_tr(const long *r, const uint64_t *how, const char *out) {
  if (no_openat2()) return sc(56, r[0], r[1], (long)how[0], (long)how[1], 0, 0);
  if (!(how[2] & 1) || r[1] != (long)out || !underroot(out)) return sc(437, r[0], r[1], r[2], r[3], 0, 0);
  /* NO_XDEV: from the folder of the root. Without it: EXDEV always, the path from "/" of the phone goes through /data. */
  long rf = sc(56, AT_FDCWD, (long)pod_root, 012040000, 0, 0, 0);
  if (rf < 0) return rf;
  const char *t = out + pod_rootlen; while (*t == '/') t++;
  long e = sc(437, rf, (long)(*t ? t : "."), r[2], r[3], 0, 0);
  sc(57, rf, 0, 0, 0, 0, 0);
  return e;
}
static int tslash(const char *p) { size_t n = slen(p); return n > 1 && p[n - 1] == '/'; }
/* POD_KEXEC: the file mappings with no PROT_EXEC, so that an mprotect with PROT_EXEC on anonymous memory (a JIT: V8 changes the rights of its
   code often) costs no read of /proc/self/maps. A ring: munmap is not followed, so an old entry costs one read of maps at most. */
#define NFMAP 128
static struct { unsigned long lo, hi; } fmap[NFMAP];
static unsigned fmap_n;
static void fmap_note(unsigned long a, unsigned long len) { unsigned i = __atomic_fetch_add(&fmap_n, 1, __ATOMIC_RELAXED) % NFMAP; fmap[i].lo = a; fmap[i].hi = a + len; }
static int fmap_hit(unsigned long a, unsigned long len) {
  for (int i = 0; i < NFMAP; i++) if (fmap[i].hi > a && fmap[i].lo < a + len) return 1;
  return 0;
}
static unsigned long hexv(const char *b, long *i, long n) { unsigned long v = 0; for (; *i < n; (*i)++) { char c = b[*i]; if (c >= '0' && c <= '9') v = v * 16 + (unsigned long)(c - '0'); else if (c >= 'a' && c <= 'f') v = v * 16 + (unsigned long)(c - 'a' + 10); else break; } return v; }
/* mprotect made [a, a + len) executable: patch each part that maps a file. The lines of /proc/self/maps come in pieces of [buf] (3 * PATHMAX). */
static void prot_exec(unsigned long a, unsigned long len, char *buf) {
  long fd = sc(56, AT_FDCWD, (long)"/proc/self/maps", 0x80000, 0, 0, 0);
  if (fd < 0) return;
  long have = 0, cap = 3 * PATHMAX, k;
  int any = 0;
  while ((k = sc(63, fd, (long)(buf + have), cap - 1 - have, 0, 0, 0)) > 0 || have) {
    if (k > 0) have += k;
    long pos = 0;
    while (pos < have) {
      long e = pos; while (e < have && buf[e] != '\n') e++;
      if (e == have && k > 0 && (pos > 0 || have < cap - 1)) break; /* a part of a line: read more */
      buf[e] = 0;
      long i = pos; unsigned long lo = hexv(buf, &i, e); i++; unsigned long hi = hexv(buf, &i, e);
      while (i < e && buf[i] == ' ') i++;
      i += 5; while (i < e && buf[i] == ' ') i++;            /* the rights */
      unsigned long off = hexv(buf, &i, e);
      while (i < e && buf[i] == ' ') i++;
      while (i < e && buf[i] != ' ') i++;                    /* the device */
      while (i < e && buf[i] == ' ') i++;
      unsigned long ino = 0; while (i < e && buf[i] >= '0' && buf[i] <= '9') ino = ino * 10 + (unsigned long)(buf[i++] - '0');
      while (i < e && buf[i] == ' ') i++;
      if (hi > a && lo < a + len && ino && i < e && buf[i] == '/' && !(e - i > 10 && pre(buf + e - 10, " (deleted)"))) {
        long f = sc(56, AT_FDCWD, (long)(buf + i), 0x80000, 0, 0, 0);
        if (f >= 0) {
          kst st;
          if (sc(80, f, (long)&st, 0, 0, 0, 0) == 0 && st.ino == ino) {
            unsigned long s0 = lo > a ? lo : a, s1 = hi < a + len ? hi : a + len;
            pod_exec_map(s0, s1 - s0, f, off + (s0 - lo));
            any = 1;
          }
          sc(57, f, 0, 0, 0, 0, 0);
        }
      }
      pos = e < have ? e + 1 : have;
    }
    long rest = have - pos;
    if (rest > 0 && pos > 0) for (long j = 0; j < rest; j++) buf[j] = buf[pos + j];
    have = rest;
    if (k <= 0 && !have) break;
  }
  sc(57, fd, 0, 0, 0, 0, 0);
  if (!any) for (int j = 0; j < NFMAP; j++) if (fmap[j].hi > a && fmap[j].lo < a + len) fmap[j].lo = fmap[j].hi = 0; /* anonymous now: forget it */
}
static int hook(long *r, char *scr);
/* The SIGSYS action of the program (kernel layout: handler, flags, restorer, mask). The handler of sidepod stays installed: rt_sigaction
   keeps the action of the program here, and pod_sys_chain calls it. Without it: the action of the program was dropped (Chromium and Firefox sandboxes
   answer their own filter in a SIGSYS handler). */
static unsigned long prog_sys[4];
extern void pod_common(void);
extern char pod_common_end[], pod_svc_hooked[]; /* stub.S */
extern char __ehdr_start[] __attribute__((visibility("hidden"))), __etext[] __attribute__((visibility("hidden")));
/* A SIGSYS handler of sidepod calls this first. Returns 1 when the handler of the program took the signal. si_errno is the data of the
   filter that trapped: the app filter of Android traps with data 0, Chromium with data 1 or more. So data 0 gets ENOSYS (the caller),
   and other data goes to the handler of the program. A call that sidepod itself makes (its text, not pod_common) gets ENOSYS: the program
   does not know that call. A path call that the hook rewrote (pod_svc_hooked) gets the arguments of the program back first. */
/* A call that the hook makes itself (its text) and that the filter of the program traps gets ENOSYS. pod_hook then sees prog_traps change.
   When the trapped call is the call of the program, pod_hook gives the stub the registers of the program back, and the stub makes the call
   at pod_svc_hooked: the filter traps it again, and the handler of the program gets it. One slot for each thread that trapped. */
static volatile int prog_traps;
static struct { volatile int tid, nr; } trap_of[32];
int pod_sys_chain(int sig, char *si, char *uc) {
  unsigned long h = prog_sys[0], *regs = (unsigned long *)(uc + 184), pc = *(unsigned long *)(si + 16); /* uc_mcontext.regs, si_call_addr */
  if (!*(int *)(si + 4) || h <= 1) return 0; /* data 0, or SIG_DFL or SIG_IGN */
  if (pc >= (unsigned long)__ehdr_start && pc < (unsigned long)__etext && !(pc >= (unsigned long)pod_common && pc < (unsigned long)pod_common_end)) {
    int tid = sc(178, 0, 0, 0, 0, 0, 0), i = 0;
    while (i < 31 && trap_of[i].tid && trap_of[i].tid != tid) i++;
    trap_of[i].nr = *(int *)(si + 24); trap_of[i].tid = tid; /* si_syscall; slot 31 is shared when the table is full */
    __atomic_add_fetch(&prog_traps, 1, __ATOMIC_SEQ_CST);
    return 0;
  }
  if (pc == (unsigned long)pod_svc_hooked || pc == (unsigned long)pod_svc_hooked + 4) { /* [sp] is the stub frame: x0..x15 of the program at +160 */
    unsigned long *fr = *(unsigned long **)regs[31];
    for (int i = 0; i < 16; i++) regs[i] = fr[20 + i];
  }
  if (prog_sys[1] & 4) ((void (*)(int, char *, char *))h)(sig, si, uc); /* SA_SIGINFO */
  else ((void (*)(int))h)(sig);
  return 1;
}
/* POD_LOG for a SIGSYS that the handler answers with ENOSYS. Only a block of the app filter (data 0) in a program with no SIGSYS
   handler of its own: a program filter can block openat, and the log write in the handler would then die. Not io_uring (425 to 427):
   libuv probes it at each start of node and falls back. Not set_robust_list and rseq (99, 293): each libc asks at each start. */
void pod_log_sys(long nr, char *si) {
  if (*(int *)(si + 4) || prog_sys[0] > 1 || (nr >= 425 && nr <= 427) || nr == 99 || nr == 293) return;
  char t[48] = "ENOSYS for syscall "; size_t k = 19; put_num(t, &k, nr); t[k] = 0;
  pod_log(t);
}
long pod_sysv(long nr, long *r); void pod_sysv_exit(void); long pod_sysv_proc(int kind, long flags); /* sysv.c */
/* POD_ERRS: the hook runs the call itself, so that it sees the result. Not clone, clone3, rt_sigreturn and exit: they do not
   return to the hook, or return on a new stack. */
static int hook_errs(long *r, char *scr);
/* r is the copy of x0..x15 in the stub frame; r[18 + i] is xi as the program gave it (stub.S). */
/* A traced exec (PTRACE_O_TRACEEXEC: strace -f, gdb after the start) as on Linux. The kernel stops the tracee at its exec event at once,
   when only the launcher is mapped: gdb then reads the auxv of the launcher, and strace shows the calls of the launcher. The launcher
   (or the shim on the old path) marks the point where the program is mapped and pod_auxv is set: getcpu(0, 0, 0) with POD_MARK in x3
   and ~POD_MARK in x4 (pod_exec_mark). The hook of the tracer sees the exec event in wait4, runs the tracee to the entry of that call
   (PTRACE_SYSCALL), and only then gives the exec event to the tracer. The next syscall stop is the exit of the mark, which returns 0
   like the execve. PTRACE_GETEVENTMSG then gives the message of the exec event (the old thread id), not that of the syscall stop. */
#define POD_MARK 0x6672657865632121L
void pod_exec_mark(void) { sc(168, 0, 0, 0, POD_MARK, ~POD_MARK, 0); }
static struct { long pid; unsigned long msg; } exec_msg[8];
static void COLD trace_exec(long pid, int *st) {
  char pth[40], lnk[300]; long k = 6; mcopy(pth, "/proc/", 6); put_dec(pth, &k, (uint32_t)pid); mcopy(pth + k, "/exe", 5);
  long n = sc(78, AT_FDCWD, (long)pth, (long)lnk, sizeof lnk - 1, 0, 0);
  if (n <= 0 || !pod_launch[0]) return;
  lnk[n] = 0;
  if (!streq(lnk, pod_launch)) return; /* the kernel ran the program itself */
  unsigned long msg = 0; sc(117, 0x4201 /* PTRACE_GETEVENTMSG */, pid, 0, (long)&msg, 0, 0);
  long sig = 0;
  for (int i = 0; i < 100000; i++) {
    if (sc(117, 24 /* PTRACE_SYSCALL */, pid, 0, sig, 0, 0)) return;
    int s2 = 0;
    long w = sc(260, pid, (long)&s2, 0x40000000 /* __WALL */, 0, 0, 0);
    if (w != pid) return;
    if ((s2 & 0xff) != 0x7f) { *st = s2; return; } /* the tracee ended before the mark: the tracer gets that */
    int sg = (s2 >> 8) & 0xff; sig = 0;
    if (s2 >> 16) continue; /* an event stop */
    if (sg == 5 || sg == (5 | 0x80)) { /* a syscall stop, or a SIGTRAP: is it the mark? */
      unsigned long rg[34]; struct { void *b; unsigned long l; } io = {rg, sizeof rg};
      if (sc(117, 0x4204 /* PTRACE_GETREGSET */, pid, 1 /* NT_PRSTATUS */, (long)&io, 0, 0) == 0 && rg[8] == 168 && rg[3] == (unsigned long)POD_MARK && rg[4] == ~(unsigned long)POD_MARK) break;
      continue;
    }
    sig = sg; /* a signal for the tracee (SIGSYS of the loader on the old path): give it on */
  }
  for (int i = 0; i < 8; i++) if (!exec_msg[i].pid || exec_msg[i].pid == pid || i == 7) { exec_msg[i].pid = pid; exec_msg[i].msg = msg; break; }
}
int __attribute__((used)) pod_hook(long *r, char *scr) {
  if (prog_sys[0] <= 1) return hook_errs(r, scr);
  int n = prog_traps, done = hook_errs(r, scr);
  if (n == prog_traps) return done;
  int tid = sc(178, 0, 0, 0, 0, 0, 0);
  for (int i = 0; i < 32; i++) if (trap_of[i].tid == tid) {
    int nr = trap_of[i].nr; trap_of[i].nr = -1;
    if (nr == r[8]) { for (int j = 0; j < 16; j++) r[j] = r[18 + j]; return 0; }
  }
  return done;
}
/* open, stat, statx and access of a hard link: another process can replace the name (rename) and delete the old hidden file after the walk read the
   link. ENOENT on a file of the store: walk again. Without it: ENOENT for a name that always exists. */
static int hook_again(long *r, char *scr) {
  for (int i = 0;; i++) {
    int done = hook(r, scr);
    if (i == 9 || !done || r[0] != -2 || r[1] != (long)scr || !underroot(scr) || !pre(scr + pod_rootlen, "/.l2s/.l2s.i")) return done;
    if (!i) l2s_back(scr);
    for (int j = 0; j < 8; j++) r[j] = r[18 + j];
  }
}
static int hook_errs(long *r, char *scr) {
  if (!pod_errs) return hook_again(r, scr);
  long nr = r[8], a0 = nr == 29 ? r[1] : r[0]; const char *p = path_of(nr, r); /* ioctl: the request, not the fd */
  int done = hook_again(r, scr);
  if (!done) {
    if (nr == 220 || nr == 435 || nr == 139 || nr == 93 || nr == 94) return 0;
    r[0] = sc(nr, r[0], r[1], r[2], r[3], r[4], r[5]); done = 1;
  }
  pod_errlog(nr, r[0], a0, p);
  return done;
}
/* /proc/sysvipc/shm, sem or msg (the path in r[1]): 0, 1, 2; else -1. An Android kernel has no such files: sysv.c makes them. */
static long sysvipc_kind(const long *r) {
  if (!r[1] || !pre((const char *)r[1], "/proc/sysvipc/")) return -1;
  const char *k = (const char *)r[1] + 14; return streq(k, "shm") ? 0 : streq(k, "sem") ? 1 : streq(k, "msg") ? 2 : -1;
}
/* A path pointer that the program cannot read gives EFAULT, as the kernel does. Without it: the hook read it and the program died with SIGSEGV
   (LTP: 14 tests with tst_get_bad_addr, a PROT_NONE page). rt_sigprocmask with a bad "how" reads 8 bytes of the set and changes
   nothing: EFAULT when the page cannot be read, else EINVAL. The 8 bytes are aligned, so they never cross into the next page. One call for
   each path (0.2 us of a stat of 6 us). No cache of good pages: after munmap or mprotect the hook read a bad page (SIGSEGV). */
static int page_ok(unsigned long pg) { return pg && sc(135, 99, (long)pg, 0, 8, 0, 0) != -14; }
/* The program can read [p, p + n). For a struct that the hook reads itself: when not, the kernel runs the call and gives its error. */
static int mem_ok(long p, unsigned long n) {
  for (unsigned long g = (unsigned long)p & ~4095UL; g < (unsigned long)p + n; g += 4096) if (!page_ok(g)) return 0;
  return 1;
}
/* The kernel copies a path up to its NUL, at most 4096 bytes (PATH_MAX): no NUL in them is ENAMETOOLONG, a bad page before the NUL is
   EFAULT. A path that runs into a guard page gave SIGSEGV in the hook (LTP mknod06). 0: the path can be read. */
static long bad_path(long p) {
  if (!p) return 0;
  const char *s = (const char *)p; unsigned long pg = (unsigned long)p & ~4095UL;
  for (size_t n = 0; n < 4096; pg += 4096) {
    if (!page_ok(pg)) return -14;
    for (; n < 4096 && (unsigned long)(s + n) < pg + 4096; n++) if (!s[n]) return 0;
  }
  return -36;
}
static long bad_path_args(long nr, const long *r) {
  long e;
  switch (nr) {
  case 78: if ((e = bad_path(r[1]))) return e; /* readlinkat: the buffer too (LTP readlink03) */
    return r[2] && (int)r[3] > 0 && !page_ok((unsigned long)r[2] & ~4095UL) ? -14 : 0;
  case 33: case 34: case 35: case 48: case 53: case 54: case 56: case 79: case 88: case 291: case 437: case 439: case 452: return bad_path(r[1]);
  case 5: case 6: case 8: case 9: case 11: case 12: case 14: case 15: case 43: case 45: case 49: case 51: case 221: return bad_path(r[0]);
  case 36: return (e = bad_path(r[0])) ? e : bad_path(r[2]);
  case 37: case 38: case 276: return (e = bad_path(r[1])) ? e : bad_path(r[3]);
  }
  return 0;
}
/* The guard (POD_GUARD, docs/ARCHITECTURE.md): a call that changes a file of the user outside the folders of POD_GUARD gets EROFS. It stops
   accidents of an agent; it is no security boundary. One check for all calls, before the switch of hook. */
#define EROFS_ 30
#define G_ROOT (pod_env_guard_root + 15) /* the root of the phone path at the start: chroot does not move the guard */
void pod_guard_init(const char *v, const char *root) {
  if (!v || !v[0]) return;
  if (!root) root = pod_root;
  size_t n = slen(v), rl = slen(root);
  if (rl + 16 > sizeof pod_env_guard_root) return;
  mcopy(pod_env_guard_root, "POD_GUARD_ROOT=", 15); mcopy(pod_env_guard_root + 15, root, rl + 1);
  if (n + 11 > sizeof pod_env_guard) { n = sizeof pod_env_guard - 11; while (n && v[n] != ':') n--; } /* too long: the last folders are not allowed */
  mcopy(pod_env_guard, "POD_GUARD=", 10); mcopy(pod_env_guard + 10, v, n); pod_env_guard[10 + n] = 0;
}
/* [p] is the folder [d] (n bytes, no last slash) or in it. */
static int in_dir(const char *p, const char *d, size_t n) { for (size_t i = 0; i < n; i++) if (p[i] != d[i]) return 0; return !p[n] || p[n] == '/'; }
static long g_open(long dfd, const char *p, long flags, uint64_t res, char *b1, char *b2) {
  uint64_t how[3] = {(uint64_t)flags | 012000000 /* O_PATH | O_CLOEXEC */, 0, res};
  return res ? open2(dfd, p, how, sizeof how, b1, b2) : sc(56, dfd, (long)p, (long)how[0], 0, 0, 0);
}
/* The phone path of the file that a call names, in [o], with every link, bind and /proc link on the way resolved: the kernel names the folder.
   The last name stays when it is a hard link (a link to the store on disk): the name decides. [res]: the resolve flags of openat2 that keep the
   path under dfd. < 0: the folder is not there, so the call fails by itself. [p] can be in [b]. */
static long g_where(long dfd, const char *p, int follow, uint64_t res, char *o, char *b, char *rest, char *lnk) {
  if (!res) {
    long e = resolve(dfd, p, follow | KEEP_L2S, o, rest, lnk);
    if (e < 0) return e;
    if (e == 0) { p = o; dfd = AT_FDCWD; }
  } else if (res & 0x10) while (*p == '/') p++; /* IN_ROOT */
  const long nof = (follow & 1) ? 0 : 0100000;
  size_t n = slen(p); while (n > 1 && p[n - 1] == '/') n--;
  size_t i = n; while (i && p[i - 1] != '/') i--;
  if (n >= PATHMAX) return -ENAMETOOLONG_;
  const size_t ll = n - i; const char *last = p + i;
  long d = -1;
  if (!ll || (last[0] == '.' && (ll == 1 || (ll == 2 && last[1] == '.')))) { /* a folder: the kernel names all of it */
    mcopy(rest, p, n); rest[n] = 0; if (!n) { rest[0] = '.'; rest[1] = 0; }
    d = g_open(dfd, rest, 0, res, b, lnk);
    if (d < 0) return d;
    n = (size_t)fd_path(d, o); sc(57, d, 0, 0, 0, 0, 0); return (long)n;
  }
  if (i) { mcopy(rest, p, i); rest[i] = 0; } else { rest[0] = '.'; rest[1] = 0; }
  d = g_open(dfd, rest, 040000 /* O_DIRECTORY */, res, o, lnk); /* with [res] nothing is in o yet */
  if (d == -2 || d == -20 || d == -40 || d == -18 || d == -9) return d;
  size_t l;
  if (d >= 0) { long x = fd_path(d, lnk); if (x < 0) { sc(57, d, 0, 0, 0, 0, 0); return x; } l = (size_t)x; }
  else { /* a folder with no x: its text */
    l = 0; if (p[0] != '/') { long x = fd_path(dfd, lnk); if (x < 0) return x; l = (size_t)x; }
    if (l + i + 1 >= PATHMAX) return -ENAMETOOLONG_;
    lnk[l++] = '/'; mcopy(lnk + l, p, i); l += i; while (l > 1 && lnk[l - 1] == '/') l--; lnk[l] = 0;
  }
  for (size_t k = 0; k < ll; k++) b[k] = last[k]; /* [last] can be in o or b */
  b[ll] = 0;
  /* Outside the root the walk above followed no last link (/proc/self/fd/3, /dev/fd/3). */
  if (d >= 0 && (follow & 1) && (res || !in_dir(lnk, G_ROOT, slen(G_ROOT)))) {
    long q = sc(56, d, (long)b, 012000000 | nof, 0, 0, 0);
    if (q >= 0) { long x = fd_path(q, rest); sc(57, q, 0, 0, 0, 0, 0);
      /* not for a hard link: the file is in the store, and its name decides */
      if (x > 0 && !is_l2s(rest)) { sc(57, d, 0, 0, 0, 0, 0); mcopy(o, rest, (size_t)x + 1); return x; } }
  }
  if (d >= 0) sc(57, d, 0, 0, 0, 0, 0);
  if (l + ll + 2 > PATHMAX) return -ENAMETOOLONG_;
  mcopy(o, lnk, l); if (l > 1) o[l++] = '/'; else l = 1;
  mcopy(o + l, b, ll + 1);
  return (long)(l + ll);
}
/* What the call does to the name. */
#define G_CHANGE 0 /* the file changes or goes: a missing one gives ENOENT by itself */
#define G_MAKE 1   /* a new name: one that exists gives EEXIST by itself */
#define G_MKDIR 2  /* a new folder */
#define G_OPEN 3   /* write to a file: a device, a FIFO and a folder pass, as on a read-only file system */
#define G_CREAT 4  /* open with O_CREAT */
#define G_PUT 5    /* the new name of a rename */
/* May the call change the file with the phone path [o]? 0, or -EROFS. [b]: PATHMAX bytes. */
static long g_may(const char *o, int kind, char *b) {
  const size_t rl = slen(G_ROOT);
  const char *g = o; /* the path in the Linux system */
  if (in_dir(o, G_ROOT, rl)) g = o[rl] ? o + rl : "/";
  else if (vcwd(o, b)) g = b;
  for (const char *a = pod_env_guard + sizeof "POD_GUARD=" - 1; *a;) {
    size_t n = 0; while (a[n] && a[n] != ':') n++;
    size_t m = n; while (m > 1 && a[m - 1] == '/') m--;
    if (m && a[0] == '/' && (in_dir(g, a, m) || in_dir(o, a, m))) return 0;
    a += n; if (*a) a++;
  }
  int top = 0; /* a name directly in /root */
  if (!in_dir(g, "/sdcard", 7) && !in_dir(g, "/storage", 8) && !(g == o && in_dir(o, "/mnt", 4))) {
    if (!in_dir(g, "/root", 5)) return 0;
    if (!g[5]) return kind == G_PUT ? -EROFS_ : 0;
    if (g[6] == '.') return 0;
    size_t k = 6; while (g[k] && g[k] != '/') k++;
    top = !g[k];
  }
  uint64_t st[16]; uint32_t t = 0;
  long e = sc(79, AT_FDCWD, (long)o, (long)st, top ? 0 : 0x100 /* AT_SYMLINK_NOFOLLOW */, 0, 0);
  if (!e) t = ((uint32_t *)st)[4] & 0170000;
  const int there = e != -2 && e != -20;
  if (top && t != 0040000 && kind != G_MKDIR) return 0; /* a plain file of /root */
  switch (kind) {
  case G_CHANGE: return there ? -EROFS_ : 0;
  case G_MAKE: case G_MKDIR: return there ? 0 : -EROFS_;
  case G_OPEN: if (!there) return 0; /* fall through */
  case G_CREAT: return t && t != 0100000 && t != 0120000 ? 0 : -EROFS_; /* 0120000: a hard link */
  }
  return -EROFS_;
}
static long guard(long nr, const long *r, char *o, char *b, char *rest, char *lnk) {
  long dfd = AT_FDCWD, dfd2 = 0; const char *p = 0, *p2 = 0; int follow = 0, kind = G_CHANGE, kind2 = G_PUT, isfd = 0; uint64_t res = 0;
  long fl;
  switch (nr) {
  case 56: case 437: {
    long f = r[2];
    if (nr == 437) { if (!mem_ok(r[2], 24)) return 0; f = (long)((const uint64_t *)r[2])[0]; res = ((const uint64_t *)r[2])[2] & 0x18; }
    if ((f & 010000000) || !((f & 3) || (f & 01100))) return 0; /* O_PATH, or a read: no O_CREAT, no O_TRUNC */
    kind = (f & 0300) == 0300 || !((f & 3) || (f & 01000)) ? G_MAKE : (f & 0100) ? G_CREAT : G_OPEN;
    dfd = r[0]; p = (const char *)r[1]; follow = !(f & 0100000) && (f & 0300) != 0300; break;
  }
  case 33: case 34: dfd = r[0]; p = (const char *)r[1]; kind = nr == 34 ? G_MKDIR : G_MAKE; follow = KEEP_SLASH; break;
  case 35: dfd = r[0]; p = (const char *)r[1]; follow = KEEP_SLASH; break;
  case 36: dfd = r[1]; p = (const char *)r[2]; kind = G_MAKE; follow = KEEP_SLASH; break;
  case 37: dfd = r[0]; p = (const char *)r[1]; follow = !!(r[4] & 0x400); dfd2 = r[2]; p2 = (const char *)r[3]; kind2 = G_MAKE; break; /* the old name too: the file is then in reach by the new one */
  case 38: case 276: dfd = r[0]; p = (const char *)r[1]; follow = KEEP_SLASH; dfd2 = r[2]; p2 = (const char *)r[3]; break;
  case 45: case 5: case 14: p = (const char *)r[0]; follow = 1; break; /* truncate setxattr removexattr */
  case 6: case 15: p = (const char *)r[0]; break;
  case 53: dfd = r[0]; p = (const char *)r[1]; follow = 1; break;
  case 452: case 88: dfd = r[0]; p = (const char *)r[1]; follow = !(r[3] & 0x100); isfd = !p; break;
  case 54: dfd = r[0]; p = (const char *)r[1]; follow = !(r[4] & 0x100); break;
  case 463: case 466: dfd = r[0]; p = (const char *)r[1]; follow = !(r[2] & 0x100); break;
  case 469: dfd = r[0]; p = (const char *)r[1]; follow = !(r[4] & 0x100); break;
  case 48: case 439: if (!(r[2] & 2)) return 0; dfd = r[0]; p = (const char *)r[1]; follow = nr == 48 || !(r[3] & 0x100); break; /* W_OK: as on a read-only file system */
  case 7: case 16: case 52: case 55: dfd = r[0]; isfd = 1; break;
  case 200: { /* bind of a unix socket makes a file */
    long n = r[2] - 2; if (n < 1 || !mem_ok(r[1], (unsigned long)r[2])) return 0;
    const char *sa = (const char *)r[1]; if (*(const uint16_t *)sa != 1 || !sa[2]) return 0;
    if (n > 108) n = 108;
    mcopy(b, sa + 2, (size_t)n); b[n] = 0; p = b; kind = G_MAKE; break;
  }
  default: return 0;
  }
  if (nr == 37 && p && !p[0]) { dfd = dfd2; p = p2; p2 = 0; kind = G_MAKE; follow = 0; } /* AT_EMPTY_PATH: only the new name is a path */
  if (isfd || (p && !p[0])) { /* the file of an fd. One that is open to write stays usable */
    if (p && !p[0] && nr != 54 && nr != 452 && nr != 88 && nr != 463 && nr != 466 && nr != 469) return 0;
    if ((int)dfd != AT_FDCWD && ((fl = sc(25, dfd, 3 /* F_GETFL */, 0, 0, 0, 0)) < 0 || (!(fl & 010000000) && (fl & 3)))) return 0;
    return fd_path(dfd, o) > 0 && o[0] == '/' ? g_may(o, G_CHANGE, b) : 0;
  }
  if (!p) return 0;
  if (g_where(dfd, p, follow, res, o, b, rest, lnk) <= 0) return 0;
  if (nr == 38 || nr == 276) { size_t rl = slen(G_ROOT); if (in_dir(o, G_ROOT, rl) && eqs(o + rl, "/root")) return -EROFS_; } /* /root itself may not move away */
  long e = g_may(o, kind, b);
  if (e || !p2) return e;
  if (nr == 38 || nr == 276) { /* a folder that moves to a new name in /root would be a folder of the user */
    uint64_t st[16]; e = sc(79, AT_FDCWD, (long)o, (long)st, 0x100, 0, 0);
    if (e == -2 || e == -20) return 0;
    if (!e && (((uint32_t *)st)[4] & 0170000) == 0040000) kind2 = G_MKDIR;
  }
  if (g_where(dfd2, p2, kind2 == G_MAKE ? 0 : KEEP_SLASH, 0, o, b, rest, lnk) <= 0) return 0;
  e = g_may(o, kind2, b);
  return e || kind2 != G_MKDIR ? e : g_may(o, G_PUT, b); /* an empty folder there would be replaced */
}
static int is_bind_match(const char *p) {
  for (int i = 0; i < pod_nbind; i++) {
    if (!pre(p, pod_bind_v[i])) continue;
    size_t vl = slen(pod_bind_v[i]);
    if (!p[vl] || p[vl] == '/') return 1;
  }
  return 0;
}
/* The fast way of stat, statx and access [nr, r] of an absolute path: one openat2 finds the file, while the walk needs a readlinkat for each
   folder. It also follows a link at the end of the path, and /bin, /lib, /sbin and /lib64 when they are links. 0: the answer of fstat or statx is
   in [st], md is the mode, and out is the real path. ENOENT or ENOTDIR from the kernel. WALK: the walk must do it (a link in the middle, a
   bind, /proc, "..", a folder with no x, a path of one part: there the walk is faster). nofollow: a link at the end is the answer. */
#define WALK (-4096)
static long quick(long nr, const long *r, void *st, int nofollow, uint32_t *md, char *out, char *rest, char *lnk) {
  const char *rt = pod_root, *p = (const char *)r[1]; const size_t rtl = pod_rootlen;
  if (p[0] != '/' || no_openat2()) return WALK;
  for (int hop = 0; hop < 8; hop++) {
    int dd = 0, sp = 0; size_t pl = scan_path(p, &dd, &sp), f = 1, n;
    while (p[f] && p[f] != '/') f++;
    if (dd || sp || f == 1 || !p[f] || p[pl - 1] == '/' || rtl + pl >= PATHMAX || passthru(p) || (pre(p, rt) && (!p[rtl] || p[rtl] == '/')) || (p[1] == '.' && pre(p, "/.l2s")) || is_bind_match(p)) return WALK;
    mcopy(out, rt, rtl); mcopy(out + rtl, p, pl + 1);
    if ((f == 4 && (pre(p, "/lib") || pre(p, "/bin"))) || (f == 5 && pre(p, "/sbin")) || (f == 6 && pre(p, "/lib64"))) {
      out[rtl + f] = 0; long m = sc(78, AT_FDCWD, (long)out, (long)lnk, 256, 0, 0); out[rtl + f] = '/';
      if (m > 0 && m < 256) {
        if (lnk[0] == '/' || lnk[0] == '.' || (size_t)m + pl + 2 >= PATHMAX) return WALK;
        mcopy(lnk + m, p + f, pl - f + 1); rest[0] = '/'; mcopy(rest + 1, lnk, (size_t)m + pl - f + 1); p = rest;
        continue;
      }
    }
    uint64_t how[3] = {012100000 /* O_PATH|O_CLOEXEC|O_NOFOLLOW */, 0, 0x04 /* RESOLVE_NO_SYMLINKS */}, own[16];
    long fd = sc(437, AT_FDCWD, (long)out, (long)how, 24, 0, 0), e = 0, m = 0;
    if (fd < 0) return fd == -2 || fd == -20 ? fd : WALK;
    /* To follow links, [own] says first what the file is: [st] only gets the values of the end of the path. Without it: a stat of a link to nothing
       gave ENOENT and wrote the values of the link. Cost: 0.2 us of 3.2. */
    if (!nofollow && (e = sc(80, fd, (long)own, 0, 0, 0, 0)) == 0) *md = ((uint32_t *)own)[4];
    if (nofollow || (e == 0 && (*md & 0170000) != 0120000)) {
      e = nr == 291 ? sc(291, fd, (long)"", r[2] | 0x1100, r[3] | 1, (long)st, 0) : sc(80, fd, (long)st, 0, 0, 0, 0);
      if (e == 0) *md = nr == 291 ? *(uint16_t *)((char *)st + 28) : *(uint32_t *)((char *)st + 16);
      if (e == 0 && nr == 291 && !(*(uint32_t *)st & 1)) e = 1;
    }
    if (e == 0 && (*md & 0170000) == 0120000) m = sc(78, fd, (long)"", (long)lnk, PATHMAX - 1, 0, 0);
    sc(57, fd, 0, 0, 0, 0, 0);
    if (e || m < 0) return WALK;
    if (!m) return 0;
    lnk[m] = 0;
    if (is_l2s(lnk)) { /* a hard link: the file of the store. The hard link of a symbolic link goes to the walk, and a name that changes too */
      l2s_store(lnk, m);
      if (!underroot(lnk) || !pre(lnk + rtl, "/.l2s/.l2s.i")) return WALK;
      mcopy(out, lnk, slen(lnk) + 1);
      e = nr == 291 ? sc(291, AT_FDCWD, (long)out, (r[2] & ~0x1000L) | 0x100, r[3] | 1, (long)st, 0) : sc(79, AT_FDCWD, (long)out, (long)st, 0x100, 0, 0);
      if (e) return WALK;
      *md = nr == 291 ? *(uint16_t *)((char *)st + 28) : *(uint32_t *)((char *)st + 16);
      return (*md & 0170000) == 0120000 ? WALK : 0;
    }
    if (nofollow) return 0;
    const char *t = lnk;
    if (*t == '/') { if (m == PATHMAX - 1) return WALK; mcopy(rest, lnk, (size_t)m + 1); p = rest; continue; }
    for (n = pl; n && p[n - 1] != '/'; n--) { } /* the folder of the link: no link in it, so a ".." at the start of the text goes to its parent */
    while (t[0] == '.' && t[1] == '.' && t[2] == '/') { t += 3; while (*t == '/') t++; if (n > 1) { n--; while (n && p[n - 1] != '/') n--; } }
    if (n + (size_t)m >= PATHMAX) return WALK;
    if (p != rest) mcopy(rest, p, n);
    mcopy(rest + n, t, slen(t) + 1); p = rest;
  }
  return WALK;
}
static int is_bind_parent_comp(const char *name) {
  size_t nl = slen(name);
  for (int i = 0; i < pod_nbind; i++) {
    const char *v = pod_bind_v[i];
    for (const char *q = v; *q; q++) {
      if (*q == '/' && pre(q + 1, name) && q[1 + nl] == '/') return 1;
    }
  }
  return 0;
}
static void fd_note_open(long fd, long dfd, const char *p, int is_dir, const char *rt, size_t rtl) {
  if (fd < 0 || fd >= 1024) return;
  FD_CLR(fd_root, fd); FD_CLR(fd_dev, fd); FD_CLR(fd_bindp, fd);
  if (!is_dir || !p) { FD_CLR(fd_known, fd); return; }
  if (p[0] != '/') {
    /* Relative subdir of a known non-root dir: normal unless name could be a bind-parent component. */
    if (dfd >= 0 && dfd < 1024 && FD_TST(fd_known, dfd) && !FD_TST(fd_root, dfd) && p[0] && p[0] != '.') {
      const char *q = p; while (*q && *q != '/') q++;
      if (!*q && (!pod_nbind || !is_bind_parent_comp(p))) { FD_SET(fd_known, fd); return; }
    }
    FD_CLR(fd_known, fd); return;
  }
  size_t pl = slen(p);
  while (pl > 1 && p[pl - 1] == '/') pl--;
  if (pl == rtl && pre(p, rt)) FD_SET(fd_root, fd);
  else if (pl == rtl + 4 && pre(p, rt) && pre(p + rtl, "/dev")) FD_SET(fd_dev, fd);
  if (pod_nbind && pl >= rtl && pre(p, rt) && (pl == rtl || p[rtl] == '/')) {
    const char *vp = p + rtl; size_t vpl = pl - rtl;
    for (int i = 0; i < pod_nbind; i++) {
      const char *v = pod_bind_v[i]; size_t vl = slen(v), cut = vl;
      while (cut > 1 && v[cut - 1] == '/') cut--;
      size_t base = cut; while (base > 0 && v[base - 1] != '/') base--;
      if (base >= cut) continue;
      size_t bpl = base > 1 ? base - 1 : 0;
      if (vpl == bpl && pre(v, vp)) { FD_SET(fd_bindp, fd); break; }
    }
  }
  FD_SET(fd_known, fd);
}
/* An unlink or a rename [nr] that takes the name (dfd, p) of the hidden file [lnk] away, with its count, under the lock. 1: nothing to do. */
static long l2s_gone(long nr, long *r, long dfd, const char *p, char *lnk, char *rest, char *b2) {
  l2slk lk = l2s_lock();
  /* Another process can have replaced the name while this one waited for the lock. Without it: the count of the old file went down two times. */
  int l2s = l2s_target(dfd, p, lnk, rest, b2);
  if (l2s && nr != 35 && !(nr == 276 && (int)r[4]) && l2s_target(r[0], (const char *)r[1], b2, rest, 0) && eqs(b2, lnk)) {
    l2s_unlock(lk); return 1; /* two names of one file: Linux does nothing. Without it: the old name was gone. With flags: the error of the kernel */
  }
  if (l2s) l2s_note(lk, lnk, l2s_get(lnk), dfd, p, rest, b2);
  long n = run_root(nr, r, rest, b2);
  if (n == 0 && l2s) l2s_count(lk, lnk, -1); /* only a count that sidepod keeps (the xattr): the last name deletes the file */
  if (l2s) l2s_noted(lk);
  l2s_unlock(lk);
  return n;
}
static int hook(long *r, char *scr) {
  char *out = scr, *out2 = scr + PATHMAX, *rest = scr + 2 * PATHMAX, *lnk = scr + 3 * PATHMAX;
  long nr = r[8], e;
  if (unlikely(pod_trace)) { /* nr, then the first string argument that looks like a path */
    char m[640]; size_t k = 0; long v = sc(178, 0, 0, 0, 0, 0, 0); /* gettid: the threads show apart */ char d[12]; int dn = 0;
    do { d[dn++] = '0' + v % 10; v /= 10; } while (v);
    while (dn) m[k++] = d[--dn];
    m[k++] = ':'; v = nr; dn = 0;
    do { d[dn++] = '0' + v % 10; v /= 10; } while (v);
    while (dn) m[k++] = d[--dn];
    m[k++] = ' ';
    const char *pp = path_of(nr, r);
    for (int i = 0; pp && i < 500 && pp[i]; i++) m[k++] = pp[i];
    m[k++] = '\n';
    tw(m, k);
  }
  if (unlikely(__atomic_load_n(&pod_nroot, __ATOMIC_ACQUIRE))) roots_sweep();
  const char *rt = pod_root;
  const size_t rtl = pod_rootlen;
  if (unlikely((e = bad_path_args(nr, r)))) { r[0] = e; return 1; } /* EFAULT or ENAMETOOLONG, as the kernel */
#define TR(pi, dfd, follow, buf) do { if (r[pi]) { e = resolve(dfd, (const char *)r[pi], follow, buf, rest, lnk); \
    if (e < 0) { r[0] = e; return 1; } if (e == 0) r[pi] = (long)buf; } } while (0)
  /* AT_FDCWD (-100) can come as a 32-bit value (0xffffff9c): cp -a and others pass the dirfd as an unsigned int. The code compares with the long
     -100 in many places (resolve did, the owner code did not: "cp -a" of a folder said "failed to preserve ownership: No such file"). One place
     makes the dirfd of the path calls a long again. Without it: only resolve did it. */
  switch (nr) {
  case 33: case 34: case 35: case 48: case 53: case 54: case 56: case 78: case 79: case 88: case 281: case 291: case 437: case 439: case 452: case 463: case 464: case 465: case 466: case 467:
    if ((r[0] & 0xffffffff) == 0xffffff9c) r[0] = -100;
    break;
  case 37: case 38: case 276:
    if ((r[0] & 0xffffffff) == 0xffffff9c) r[0] = -100;
    if ((r[2] & 0xffffffff) == 0xffffff9c) r[2] = -100;
    break;
  case 36:
    if ((r[1] & 0xffffffff) == 0xffffff9c) r[1] = -100;
    break;
  }
  if (pod_env_guard[0] && (e = guard(nr, r, out, out2, rest, lnk))) { r[0] = e; return 1; }
  /* /proc/self/exe as a file (open, stat, access): the file of the program, not the launcher. readlink and execve did this already. */
  if (pod_exe[0] && (nr == 56 || nr == 79 || nr == 291 || nr == 48) && r[1]) {
    long nofollow = nr == 56 ? r[2] & 0x8000 : nr == 79 ? r[3] & 0x100 : nr == 291 ? r[2] & 0x100 : 0;
    if (!nofollow && self_exe((const char *)r[1])) r[1] = (long)pod_exe;
  }
  switch (nr) {
  case 25:                                                      /* fcntl: only F_DUPFD and F_DUPFD_CLOEXEC (stub.S) */
    if ((uint32_t)r[1] != 0 && (uint32_t)r[1] != 1030) return 0; /* POD_ERRS sends the others too */
    /* fall through */
  case 23: case 24: {                                           /* dup dup3: propagate special-dir fd bits */
    if (nr == 24 && r[1] >= 0 && r[1] < 1024) FD_CLR(fd_known, r[1]); /* before the call: getdents64 in another thread sees no bits of the old folder */
    long n = sc(nr, r[0], r[1], r[2], 0, 0, 0);
    fd_note_dup(r[0], n);
    r[0] = n; return 1;
  }
  case 93: case 94:                                              /* exit exit_group: SEM_UNDO, and the trace */
    if (nr == 94) pod_sysv_exit();
    if (pod_switch) stack_reset(nr == 93); /* this call goes on without a return to the stub: its stack is free again for a thread with the same id */
    if (pod_trace) {
      char m[96] = "exit "; size_t k = 5; long code = r[0] & 0xff; char d[8]; int dn = 0;
      do { d[dn++] = '0' + code % 10; code /= 10; } while (code);
      while (dn) m[k++] = d[--dn];
      mcopy(m + k, " lr=0x", 6); k += 6;
      unsigned long lr = *(unsigned long *)((char *)r + 288) & 0x7fffffffffUL; /* x30 in the stub frame (stub.S), above the frame of 288 bytes; signed (PAC): keep the 39 address bits */
      for (int sh = 60; sh >= 0; sh -= 4) m[k++] = "0123456789abcdef"[(lr >> sh) & 15];
      if (pod_where) { const char *w = pod_where(lr, m + k + 1, 90); if (w) { m[k++] = ' '; while (*w && k < 94) m[k++] = *w++; } }
      m[k++] = '\n'; tw(m, k);
    }
    return 0;
  case 186: case 187: case 188: case 189: case 190: case 191: case 192: case 193: case 194: case 195: case 196: case 197:
    r[0] = pod_sysv(nr, r); return 1;                             /* SysV IPC: no kernel support in Android (sysv.c) */
  case 51: {                                                    /* chroot: a new root for this process and its programs */
    /* The app filter kills chroot. sidepod changes POD_ROOT and POD_LIBPATH: paths, the loader and the libraries of an execve
       come from the new root. Binds stay. Without it: ENOSYS (debootstrap, arch-chroot, chroot of a build tree). */
    if (fid[0][1]) { r[0] = -1; return 1; }
    if (!r[0]) { r[0] = -14; return 1; }
    TR(0, AT_FDCWD, 1, out);
    const char *h = (const char *)r[0];
    char cw[PATHMAX];
    if (h[0] != '/') { long n = sc(17, (long)cw, PATHMAX, 0, 0, 0, 0); if (n <= 0) { r[0] = n; return 1; } size_t cl = slen(cw), hl = slen(h); if (cl + hl + 2 > PATHMAX) { r[0] = -ENAMETOOLONG_; return 1; } cw[cl] = '/'; mcopy(cw + cl + 1, h, hl + 1); h = cw; }
    long fd = sc(56, AT_FDCWD, (long)h, 040000 | 0x200000 | 0x80000, 0, 0, 0); /* O_DIRECTORY|O_PATH|O_CLOEXEC: the real path of the folder */
    if (fd < 0) { r[0] = fd; return 1; }
    char ln[32]; fdlink(ln, fd); long n = sc(78, AT_FDCWD, (long)ln, (long)lnk, 255, 0, 0); sc(57, fd, 0, 0, 0, 0, 0);
    if (n <= 0 || n >= 250) { r[0] = n <= 0 ? n : -ENAMETOOLONG_; return 1; }
    lnk[n] = 0;
    while (n > 1 && lnk[n - 1] == '/') lnk[--n] = 0;
    if (n == 1) { r[0] = 0; return 1; }                           /* chroot("/") of the phone: not inside a root, nothing to do */
    if (!root_prepare()) { r[0] = -ENOMEM_; return 1; }
    root_known[0] = root_known[1] = 0;
    fd_clear_all();
    mcopy(pod_root, lnk, n + 1); pod_rootlen = n;
    mcopy(pod_env_root, "POD_ROOT=", 9); mcopy(pod_env_root + 9, pod_root, n + 1);
    static const char *const libs[] = {"/usr/lib/aarch64-linux-gnu", "/usr/lib64", "/usr/lib", "/lib/aarch64-linux-gnu", "/lib64", "/lib", 0};
    size_t k = 0;
    for (int i = 0; libs[i]; i++) {
      size_t ll = slen(libs[i]); if (k + n + ll + 2 >= sizeof pod_libpath) break;
      mcopy(cw, pod_root, n); mcopy(cw + n, libs[i], ll + 1);
      long st[16]; if (sc(79, AT_FDCWD, (long)cw, (long)st, 0, 0, 0) < 0 || (((uint32_t *)st)[4] & 0170000) != 0040000) continue;
      if (k) pod_libpath[k++] = ':';
      mcopy(pod_libpath + k, cw, n + ll); k += n + ll;
    }
    pod_libpath[k] = 0;
    if (k + 13 < sizeof pod_env_lib) { mcopy(pod_env_lib, "POD_LIBPATH=", 12); mcopy(pod_env_lib + 12, pod_libpath, k + 1); }
    r[0] = 0; return 1;
  }
  case 18: case 42: case 58: case 99: case 293: r[0] = -38; return 1; /* the app filter kills these (SIGSYS, also when a thread blocks it): ENOSYS */
  /* ids: the root user; a program that drops its rights (apt does) sees what it set. State of this process only. */
  case 174: r[0] = fid[0][0]; return 1;                          /* getuid */
  case 175: r[0] = fid[0][1]; return 1;                          /* geteuid */
  case 176: r[0] = fid[1][0]; return 1;                          /* getgid */
  case 177: r[0] = fid[1][1]; return 1;                          /* getegid */
  case 158: {                                                    /* getgroups(size, list) */
    long n = r[0] & 0xffffffff;
    if (!n) { r[0] = nfgrp; return 1; }
    if (n < nfgrp) { r[0] = -22; return 1; }
    if (nfgrp && !mem_ok(r[1], (unsigned long)nfgrp * 4)) { r[0] = -14; return 1; }
    for (int i = 0; i < nfgrp; i++) ((uint32_t *)r[1])[i] = fgrp[i];
    r[0] = nfgrp; return 1;
  }
  case 159: {                                                    /* setgroups(size, list): kept for this process and its programs */
    ids_prepare();
    long n = r[0] & 0xffffffff;
    if (!capok(CAP_SETGID)) { r[0] = -1; return 1; }           /* EPERM */
    if (n > NGRP) { r[0] = -22; return 1; }
    if (n && !mem_ok(r[1], (unsigned long)n * 4)) { r[0] = -14; return 1; }
    for (long i = 0; i < n; i++) fgrp[i] = ((uint32_t *)r[1])[i];
    nfgrp = (int)n; r[0] = 0; return 1;
  }
  /* The id rules of the kernel (kernel/sys.c): the fake CAP_SETUID and CAP_SETGID belong to a process with the effective uid 0 (that is the
     only fake capability sidepod has). A process without it may only set an id to one of its three. Without it: any id, always; a program that
     dropped root (sshd, tor, apt) could get it back. */
  /* Calls that only a real root may make. A root in a container gets 0 for them (proot does the same): debootstrap, arch-chroot and
     hostname scripts go on. The change has no effect. A user other than root gets EPERM. Without it: ENOSYS. */
  case 39: case 40: case 161: case 162: r[0] = fid[0][1] == 0 ? 0 : -1; return 1; /* umount2 mount sethostname setdomainname */
  case 151: case 152: {                                         /* setfsuid setfsgid: the answer is the old id */
    static uint32_t fsid[2] = {0xffffffff, 0xffffffff};
    int k = nr == 152; uint32_t id = r[0] & 0xffffffff, old = fsid[k] == 0xffffffff ? fid[k][1] : fsid[k];
    if (capok(k ? CAP_SETGID : CAP_SETUID) || id == fid[k][0] || id == fid[k][1] || id == fid[k][2]) fsid[k] = id;
    r[0] = old; return 1; }
  case 146: case 144: {                                         /* setuid setgid */
    ids_prepare();
    int k = nr == 144; uint32_t id = r[0] & 0xffffffff, o[3] = {fid[0][0], fid[0][1], fid[0][2]};
    if (capok(k ? CAP_SETGID : CAP_SETUID)) fid[k][0] = fid[k][1] = fid[k][2] = id;
    else if (id == fid[k][0] || id == fid[k][2]) fid[k][1] = id;
    else { r[0] = -1; return 1; }                               /* EPERM */
    if (!k) cap_setxuid(o);
    r[0] = 0; return 1; }
  case 145: case 143: {                                         /* setreuid setregid */
    ids_prepare();
    int k = nr == 143; uint32_t re = r[0] & 0xffffffff, ee = r[1] & 0xffffffff, *f = fid[k], o[3] = {fid[0][0], fid[0][1], fid[0][2]};
    if (!capok(k ? CAP_SETGID : CAP_SETUID)) {
      if (re != 0xffffffff && re != f[0] && re != f[1]) { r[0] = -1; return 1; }
      if (ee != 0xffffffff && ee != f[0] && ee != f[1] && ee != f[2]) { r[0] = -1; return 1; }
    }
    if (re != 0xffffffff || (ee != 0xffffffff && ee != f[0])) f[2] = ee != 0xffffffff ? ee : f[1]; /* the saved id follows the effective id */
    if (re != 0xffffffff) f[0] = re;
    if (ee != 0xffffffff) f[1] = ee;
    if (!k) cap_setxuid(o);
    r[0] = 0; return 1; }
  case 147: case 149: {                                         /* setresuid setresgid */
    ids_prepare();
    int k = nr == 149; uint32_t *f = fid[k], o[3] = {fid[0][0], fid[0][1], fid[0][2]};
    if (!capok(k ? CAP_SETGID : CAP_SETUID)) for (int i = 0; i < 3; i++) { uint32_t v = r[i] & 0xffffffff; if (v != 0xffffffff && v != f[0] && v != f[1] && v != f[2]) { r[0] = -1; return 1; } }
    for (int i = 0; i < 3; i++) if ((r[i] & 0xffffffff) != 0xffffffff) f[i] = r[i] & 0xffffffff;
    if (!k) cap_setxuid(o);
    r[0] = 0; return 1; }
  case 148: case 150: { int k = nr == 150; for (int i = 0; i < 3; i++) if (!mem_ok(r[i], 4)) { r[0] = -14; return 1; } for (int i = 0; i < 3; i++) ((uint32_t *)r[i])[0] = fid[k][i]; r[0] = 0; return 1; } /* getresuid getresgid */
  case 54: {                                                    /* fchownat(dfd, path, uid, gid, flags) */
    if ((int)r[4] & ~(0x100 | 0x1000)) { r[0] = -22; return 1; } /* EINVAL, as the kernel (LTP fchownat03) */
    if (r[1] && !((const char *)r[1])[0] && (r[4] & 0x1000)) { /* AT_EMPTY_PATH */
      /* An O_PATH fd has no fsetxattr and no fchmod (EBADF): its name in /proc/self/fd leads to the file. Without it: EBADF; Linux changes the owner. */
      long fl = sc(25, r[0], 3, 0, 0, 0, 0);
      if (fl < 0 && (int)r[0] != AT_FDCWD) { r[0] = fl; return 1; }
      if ((int)r[0] == AT_FDCWD || (fl & 0x200000)) { /* fcntl F_GETFL: O_PATH, or AT_FDCWD (/proc/self/cwd) */
        fdlink(out, (int)r[0]);
        kst ls; int lk = sc(80, r[0], (long)&ls, 0, 0, 0, 0) == 0 && (ls.mode & 0170000) == 0120000; /* an O_PATH fd of a link: the link */
        if ((e = lk ? dac_chown(r[0], 0, 1, r[2], r[3]) : dac_chown(AT_FDCWD, out, 1, r[2], r[3])) < 0) { r[0] = e; return 1; }
        r[0] = lk ? do_chown(r[0], 0, 0, r[2], r[3], out2, 1) : do_chown(AT_FDCWD, out, 1, r[2], r[3], out2, 1); return 1;
      }
      if ((e = dac_chown(r[0], 0, 1, r[2], r[3])) < 0) { r[0] = e; return 1; }
      r[0] = do_chown(r[0], 0, 1, r[2], r[3], out2, 1); return 1;
    }
    TR(1, r[0], !(r[4] & 0x100), out);
    if ((e = dac_chown(r[0], (const char *)r[1], !(r[4] & 0x100), r[2], r[3])) < 0) { r[0] = e; return 1; }
    r[0] = do_chown(r[0], (const char *)r[1], !(r[4] & 0x100), r[2], r[3], out2, 1); return 1;
  }
  case 55: if ((e = dac_chown(r[0], 0, 1, r[1], r[2])) < 0) { r[0] = e; return 1; } r[0] = do_chown(r[0], 0, 1, r[1], r[2], out2, 1); return 1; /* fchown */
  case 61: {                                                      /* getdents64 */
    /* A bind whose folder is not in the root (/system, /data/app) is not in the listing of its parent. proot shows it, so
       does sidepod: at the end of a listing, one entry for each such bind. dents_done keeps "added" for each fd until the
       next listing starts (a listing starts with data: "." and ".."). */
    static unsigned char dents_done[1024];
    long fd = r[0], n;
    int known = fd >= 0 && fd < 1024 && FD_TST(fd_known, fd);
    int k_root = known ? (int)FD_TST(fd_root, fd) : -1;
    int k_dev = known ? (int)FD_TST(fd_dev, fd) : -1;
    int k_bindp = known ? (int)FD_TST(fd_bindp, fd) : -1;
    for (int again = 1; again;) {
      again = 0;
      n = sc(61, fd, r[1], r[2], 0, 0, 0);
      /* A hard link of --link2symlink is a symbolic link on disk: the entry says DT_LNK. Linux says DT_REG, and find, fd, Python
         scandir and Node readdir trust it (find -type f found 0 of 2 files). One readlinkat for each DT_LNK entry; other entries cost nothing.
         The store /.l2s is an engine file: the listing of the root of the Linux system leaves it out (ls -a /, du, tar and find of / counted it). */
      int in_root = n > 0 && rtl && (k_root >= 0 ? k_root : is_root_dir(fd, "", 0, out));
      long total = n;
      for (long off = 0; off < n;) {
        unsigned char *d = (unsigned char *)r[1] + off; unsigned short rl = *(unsigned short *)(d + 16);
        if (rl < 19 || off + rl > n) break;
        if (unlikely(in_root) && d[19] == '.' && d[20] == 'l' && d[21] == '2' && d[22] == 's' && !d[23]) { /* ".l2s": close the gap */
          for (long k = off + rl; k < n; k++) ((unsigned char *)r[1])[k - rl] = ((unsigned char *)r[1])[k];
          n -= rl; continue;
        }
        if (unlikely(d[18] == 10 /* DT_LNK */)) {
          long m = sc(78, fd, (long)(d + 19), (long)lnk, PATHMAX - 1, 0, 0);
          if (m > 0) { lnk[m] = 0; if (is_l2s(lnk)) { m = l2s_store(lnk, m); d[18] = 8; /* DT_REG */ /* d_type and d_ino of the hidden file, as lstat shows them (Python scandir) */
            uint64_t ls[16];
            if (sc(79, fd, (long)lnk, (long)ls, 0x100 /* AT_SYMLINK_NOFOLLOW */, 0, 0) == 0) {
              int hl = (((uint32_t *)ls)[4] & 0170000) == 0120000; /* a hidden symbolic link: DT_LNK */
              if (hl) { long t = sc(78, fd, (long)lnk, (long)rest, PATHMAX - 1, 0, 0); if (t > 0) { rest[t] = 0; if (is_l2s(rest)) hl = 0; } }
              if (hl) { *(uint64_t *)d = ls[1]; d[18] = 10; }
              else if ((((uint32_t *)ls)[4] & 0170000) != 0120000) *(uint64_t *)d = ls[1];
              else if (sc(79, fd, (long)(d + 19), (long)ls, 0, 0, 0) == 0) *(uint64_t *)d = ls[1]; /* the chain of proot: the file at its end */
            } } }
        }
        off += rl;
      }
      if (n == 0 && total > 0) again = 1; /* the buffer held only ".l2s": 0 would mean the end of the listing */
    }
    if (k_dev != 0) { /* the folder dev of the Linux system, opened for /dev: after its own entries, the device nodes of the phone that work */
      static unsigned char dev_done[1024];
      if (fd >= 0 && fd < 1024) {
        if (n > 0) dev_done[fd] = 0;
        else if (n == 0 && !dev_done[fd] && r[2] >= 1024 && rtl + 5 < PATHMAX) {
          if (k_dev > 0 || is_root_dir(fd, "/dev", 1, out)) {
            static const char *const nm[] = {"null", "zero", "full", "random", "urandom", "tty", "ptmx", "shm", "fd", "stdin", "stdout", "stderr", 0};
            static const unsigned char ty[] = {2, 2, 2, 2, 2, 2, 2, 4, 10, 10, 10, 10};
            long off = 0;
            for (int i = 0; nm[i]; i++) {
              int bound = 0; /* a bind (shm, fd, stdin ...) has its own placeholder in the folder: no second entry */
              for (int b = 0; b < pod_nbind; b++) if (pre(pod_bind_v[b], "/dev/") && streq(pod_bind_v[b] + 5, nm[i])) bound = 1;
              if (bound) continue;
              long l = slen(nm[i]), rl = (19 + l + 1 + 7) & ~7L;
              unsigned char *d = (unsigned char *)r[1] + off;
              *(uint64_t *)d = 0x7000 + i; *(uint64_t *)(d + 8) = off + rl; *(uint16_t *)(d + 16) = (uint16_t)rl; d[18] = ty[i];
              mcopy((char *)d + 19, nm[i], l + 1);
              for (long z = 19 + l + 1; z < rl; z++) d[z] = 0;
              off += rl;
            }
            n = off; dev_done[fd] = 1;
          }
        }
      }
    }
    if (!pod_nbind || fd < 0 || fd >= 1024 || k_bindp == 0) { r[0] = n; return 1; }
    if (n != 0) { if (n > 0) dents_done[fd] = 0; r[0] = n; return 1; }
    if (dents_done[fd]) { r[0] = 0; return 1; }
    char *link = out2; fdlink(link, fd);
    long m = sc(78, AT_FDCWD, (long)link, (long)lnk, PATHMAX - 1, 0, 0);
    if (m <= 0) { r[0] = 0; return 1; }
    lnk[m] = 0;
    long used = 0, cap = r[2];
    for (int i = 0; i < pod_nbind; i++) {
      const char *v = pod_bind_v[i]; size_t vl = slen(v), cut = vl;
      while (cut > 1 && v[cut - 1] == '/') cut--;
      size_t base = cut; while (base > 0 && v[base - 1] != '/') base--;
      if (base >= cut) continue;
      size_t pl = base > 1 ? base - 1 : 0;                         /* the parent without its last slash: "" for "/" */
      mcopy(out, rt, rtl); mcopy(out + rtl, v, pl); out[rtl + pl] = 0;
      size_t dl = rtl + pl; /* the real path of the parent */
      if ((size_t)m != dl || !pre(lnk, out)) continue;             /* this fd is not that folder */
      mcopy(out, rt, rtl); mcopy(out + rtl, v, cut); out[rtl + cut] = 0;
      if (sc(79, AT_FDCWD, (long)out, (long)rest, 0, 0, 0) == 0) continue; /* the root has it: the kernel listed it */
      size_t nl = cut - base, rl = (19 + nl + 1 + 7) & ~7UL;
      if (used + (long)rl > cap) break;
      unsigned char *e = (unsigned char *)r[1] + used;
      for (size_t j = 0; j < rl; j++) e[j] = 0;
      e[0] = 1; e[8] = 0xff; e[9] = 0xff; e[10] = 0xff; e[11] = 0x7f;  /* d_ino 1, d_off high */
      e[16] = rl; e[17] = rl >> 8; e[18] = 4;                          /* d_reclen, DT_DIR */
      mcopy((char *)e + 19, v + base, nl);
      used += rl;
    }
    dents_done[fd] = 1;
    r[0] = used; return 1;
  }
  case 80: {                                                      /* fstat */
    long n = sc(80, r[0], r[1], 0, 0, 0, 0);
    if (n == 0) { l2s_nlink_fd(r[0], *(uint32_t *)((char *)r[1] + 16), (uint32_t *)((char *)r[1] + 20)); stat_owner(r[0], 0, 1, *(uint32_t *)((char *)r[1] + 16), (uint32_t *)((char *)r[1] + 24), out2); }
    r[0] = n; return 1;
  }
  case 56: openat_:                                             /* openat */
    if (unlikely((r[2] & 0x404000) == 0x404000)) { r[0] = -95; return 1; }   /* O_TMPFILE: Qt then makes a named temp file; linkat of /proc/self/fd/N would make a dangling link */
    if (unlikely(r[1] && ((const char *)r[1])[0] == '/' && ((const char *)r[1])[1] == 'p' && (e = sysvipc_kind(r)) >= 0)) { r[0] = pod_sysv_proc((int)e, r[2]); return 1; } /* ipcs: the SysV objects of sysv.c */
    if (r[1] && (e = fake_cmdline(r[0], (const char *)r[1], r[2], lnk)) != NOFAKE) { r[0] = e; return 1; }
    int ts56 = r[1] && tslash((const char *)r[1]);
    /* The folder /dev of the phone cannot be listed by an app (EACCES). A listing opens the folder dev of the Linux system instead, and
       getdents64 adds the device nodes that work (dev_entries). The nodes themselves are still the phone's. */
    if (unlikely(r[1] && (r[2] & 040000) && rtl + 5 < PATHMAX && (streq((const char *)r[1], "/dev") || streq((const char *)r[1], "/dev/")))) {
      mcopy(out, rt, rtl); mcopy(out + rtl, "/dev", 5); r[1] = (long)out;
      long fd = sc(56, AT_FDCWD, r[1], r[2], r[3], 0, 0);
      fd_note_open(fd, AT_FDCWD, out, 1, rt, rtl);
      r[0] = fd; return 1;
    }
    const char *vp56 = (const char *)r[1];
    /* Fast path: absolute path, fake root, no O_CREAT, no trailing slash, no "..", no /proc|/dev|/sys|bind|/.l2s -> 1 openat2(RESOLVE_NO_SYMLINKS) syscall. */
    if (likely(!pod_trace && !fid[0][1] && !(r[2] & 0100) && vp56 && vp56[0] == '/' && vp56[1] && vp56[1] != '/' && !ts56 && !no_openat2())) {
      int dd = 0, sp = 0;
      size_t pl = scan_path(vp56, &dd, &sp);
      if (likely(!dd && !sp && rtl + pl < PATHMAX && !passthru(vp56) && !(pre(vp56, rt) && (!vp56[rtl] || vp56[rtl] == '/')) && !(vp56[1] == '.' && pre(vp56, "/.l2s")) && !is_bind_match(vp56))) {
        mcopy(out, rt, rtl); mcopy(out + rtl, vp56, pl + 1);
        uint64_t how[3] = {(uint64_t)(uint32_t)r[2], 0, 0x04 /* RESOLVE_NO_SYMLINKS */};
        long fd = sc(437, AT_FDCWD, (long)out, (long)how, 24, 0, 0);
        if (likely(fd >= 0)) { fd_note_open(fd, AT_FDCWD, out, !!(r[2] & 040000), rt, rtl); r[0] = fd; return 1; }
        if (fd == -2) { r[0] = gdb_script(vp56, r[2], -2); return 1; }
        if (fd != -40 && fd != -13 && fd != -22 && fd != -38) { r[0] = fd; return 1; }
      }
    }
    /* O_CREAT|O_EXCL does not follow a last symbolic link: EEXIST from the kernel. Without it: the walk followed it and made the target
       (git apply --reject wrote through a .rej link: t4115). */
    TR(1, r[0], !(r[2] & 0x8000) && (r[2] & 0300) != 0300, out);
    if (r[1] == (long)out && pre(out, "/proc/") && (e = fake_cmdline(AT_FDCWD, out, r[2], lnk)) != NOFAKE) { r[0] = e; return 1; } /* a link led there: /etc/mtab */
    if (fid[0][1] && (e = dac(nr, r)) < 0) { r[0] = e; return 1; }
    if (fid[0][1] && pod_dac && (r[2] & 01000000) && r[1]) { /* O_NOATIME: only the owner (Linux). Without it: 0 for a fake user (LTP open02) */
      uint32_t u, g, md; if (fowner(r[0], (const char *)r[1], !(r[2] & 0100000), &u, &g, &md, rest) > 0 && u != fid[0][1]) { r[0] = -1; return 1; }
    }
    if (ts56 && !(r[2] & 040000)) { /* "name/" before the open: the translation drops the slash. Without it: O_CREAT made a file "name" and
                                      O_TRUNC emptied a file, then the open gave ENOTDIR (Python shutil.copyfile to "nodir/"). */
      uint64_t fs[16]; long n = sc(79, r[0], r[1], (long)fs, 0, 0, 0);
      if (n == -20 || (n == 0 && (((uint32_t *)fs)[4] & 0170000) != 0040000)) { r[0] = -20; return 1; } /* ENOTDIR */
      if (n == -2 && (r[2] & 0100)) { /* no such name and O_CREAT: Linux gives EISDIR when the folder exists, else the error of the folder */
        const char *p = (const char *)r[1]; size_t k = slen(p); while (k > 1 && p[k - 1] == '/') k--; while (k && p[k - 1] != '/') k--;
        if (!k) { rest[0] = '.'; rest[1] = 0; } else { if (k >= PATHMAX) { r[0] = -36; return 1; } mcopy(rest, p, k); rest[k] = 0; }
        n = sc(79, r[0], (long)rest, (long)fs, 0, 0, 0);
        r[0] = n < 0 ? n : (((uint32_t *)fs)[4] & 0170000) == 0040000 ? -21 /* EISDIR */ : -20; return 1;
      }
    }
    if ((fid[0][1] || fid[1][1]) && (r[2] & 0100) && r[1]) {       /* O_CREAT by a fake user other than root: a new file gets its owner */
      int had = sc(48, r[0], r[1], 0, 0, 0, 0) == 0;
      long fd = sc(56, r[0], r[1], r[2], r[3], 0, 0);
      if (fd >= 0) { if (!had) new_owner(r[0], (const char *)r[1], fd, 0, rest, out2); fd_note_open(fd, r[0], (const char *)r[1], !!(r[2] & 040000), rt, rtl); }
      r[0] = fd; return 1;
    }
    long d56 = r[0]; r[0] = run_root(56, r, rest, lnk);
    if (r[0] >= 0 && (r[2] & 0100) && r[1]) new_owner(d56, (const char *)r[1], r[0], 1, rest, out2); /* a new file in a setgid folder */
    if (r[0] == -2 && vp56) r[0] = gdb_script(vp56, r[2], r[0]); /* vp56: the path of the program (TR changed r[1]) */
    if (r[0] >= 0 && ts56 && !(r[2] & 040000)) { /* "file/": not a folder */
      uint64_t fs[16];
      if (sc(80, r[0], (long)fs, 0, 0, 0, 0) == 0 && (((uint32_t *)fs)[4] & 0170000) != 0040000) { sc(57, r[0], 0, 0, 0, 0, 0); r[0] = -20; } /* ENOTDIR */
    }
    if (r[0] >= 0) fd_note_open(r[0], d56, (const char *)r[1], !!(r[2] & 040000), rt, rtl);
    return 1;
  case 437:                                                     /* openat2 */
    /* A resolve flag (RESOLVE_BENEATH, RESOLVE_IN_ROOT, ...) keeps the path inside the folder of the dirfd, a host folder already.
       A translated path is absolute and fails (GNU tar 1.35: "Cannot open: Invalid cross-device link"). So the path stays as it is.
       Without it: ENOSYS; tar has no fallback for it. */
    if (!mem_ok(r[2], 24)) break; /* the kernel gives the error */
    const uint64_t *how = (const uint64_t *)r[2];
    if (!how[2] && r[3] == 24 && !(how[0] & ~037777703UL) && !(how[1] & ~07777UL) && (!how[1] || (how[0] & 020000100)) && !((how[0] & 010000000) && (how[0] & ~012140000UL))) {
      r[2] = (long)how[0]; r[3] = (long)how[1]; nr = 56; goto openat_; /* no resolve flag: openat, with all its rules. Bad flags: EINVAL from the kernel */
    }
    long a[4] = {r[0], r[1], (long)how[0], (long)how[1]}; const int inr = !!(how[2] & 0x10);
    if (r[1] && fid[0][1]) { /* a fake user with a resolve flag: its rights, and its new file */
      if (!(how[2] & 0x18)) { TR(1, r[0], !(how[0] & 0x8000), out); a[1] = r[1]; }
      while (inr && *(const char *)a[1] == '/') a[1]++;
      if (!*(const char *)a[1]) a[1] = (long)".";
      if ((e = dac(56, a)) < 0) { r[0] = e; return 1; }
      int had = !(how[0] & 0100) || sc(48, a[0], a[1], 0, 0, 0, 0) == 0;
      long fd = how[2] & 0x18 ? open2_l2s(r[0], (const char *)r[1], how, r[3], out2, rest, lnk) : open2_tr(r, how, out);
      if (fd >= 0 && !had) new_owner(a[0], (const char *)a[1], fd, 0, rest, out2);
      if (fd >= 0 && fd < 1024) FD_CLR(fd_known, fd);
      r[0] = fd; return 1;
    }
    /* BENEATH, IN_ROOT: the path is relative to a folder of the host. The others (NO_SYMLINKS, NO_MAGICLINKS, NO_XDEV, CACHED): translate. Without
       it: no resolve flag got a translation. EACCES of the fake root: again with the bits it needs, as run_root does for openat. */
    if (!r[1]) break;
    const int raw = !!(how[2] & 0x18);
    if (!raw) TR(1, r[0], !(how[0] & 0x8000), out);
    long fd = raw ? open2_l2s(r[0], (const char *)r[1], how, r[3], out, out2, lnk) : open2_tr(r, how, out);
    if (fd == -13 && !fid[0][1]) {
      const long f = (long)how[0]; uint32_t old; const char *lp = (const char *)r[1];
      while (inr && *lp == '/') lp++;
      int l = lend(r[0], lp, !(f & 0100000), ((f & 3) != 1 ? 0400 : 0) | ((f & 3) || (f & 01000) ? 0200 : 0) | ((f & 040000) ? 0100 : 0), &old);
      if (!l && (l = lend_dir(r[0], lp, rest, (f & 0100) ? 0300 : 0100, &old))) lp = rest;
      if (l) { fd = raw ? open2_l2s(r[0], (const char *)r[1], how, r[3], out, out2, lnk) : open2_tr(r, how, out); sc(53, r[0], (long)lp, old, 0, 0, 0); }
    }
    if (fd >= 0 && fd < 1024) FD_CLR(fd_known, fd);
    r[0] = fd; return 1;
  case 79: case 291: case 48: case 439:
    if ((e = sysvipc_kind(r)) >= 0) { /* stat and access of a /proc/sysvipc file: a stat of the made file, mode 0444 (uutils cat stats first).
                                         Without it: ENOENT. */
      if (nr == 48 || nr == 439) { r[0] = (r[2] & 1) ? -13 : 0; return 1; }
      long fd = pod_sysv_proc((int)e, 0x80000);
      if (fd < 0) { r[0] = fd; return 1; }
      long n = nr == 79 ? sc(79, fd, (long)"", r[2], 0x1000, 0, 0) : sc(291, fd, (long)"", 0x1000, r[3], r[4], 0);
      sc(57, fd, 0, 0, 0, 0, 0);
      if (n == 0) { if (nr == 79) *(uint32_t *)((char *)r[2] + 16) = 0100444; else *(uint16_t *)((char *)r[4] + 28) = 0100444; }
      r[0] = n; return 1;
    }
    const char *pp = (const char *)r[1]; if (pp && pp[0] && pp[0] != '/') pp = proc_abs(r[0], pp, lnk);
    if (pp && pre(pp, "/proc/sys/kernel/") && (e = sys_uname(pp, 0x80000, lnk)) != NOFAKE) {
      /* stat and access of a uname file: the made file, mode 0644 of root (uutils cat stats first) */
      if (nr == 48 || nr == 439) { sc(57, e, 0, 0, 0, 0, 0); r[0] = (r[2] & 1) || ((r[2] & 2) && fid[0][1]) ? -13 : 0; return 1; }
      long n = nr == 79 ? sc(79, e, (long)"", r[2], 0x1000, 0, 0) : sc(291, e, (long)"", 0x1000, r[3], r[4], 0);
      sc(57, e, 0, 0, 0, 0, 0);
      if (n == 0) { if (nr == 79) { *(uint32_t *)((char *)r[2] + 16) = 0100644; *(uint64_t *)((char *)r[2] + 24) = 0; } /* uid, gid: root */
                    else { *(uint16_t *)((char *)r[4] + 28) = 0100644; *(uint64_t *)((char *)r[4] + 20) = 0; } }
      r[0] = n; return 1;
    }
    if (nr == 291) goto statx_;
    if (nr == 48 || nr == 439) goto access_;
  {                                                    /* newfstatat */
    const char *p79 = (const char *)r[1];
    int ts = p79 && tslash(p79);
    /* AT_SYMLINK_NOFOLLOW-first fast path: skip readlinkat on last component; if result is not a symlink (or ENOENT/ENOTDIR), done! */
    if (likely(!pod_trace && (!fid[0][1] || !pod_dac) && !ts && p79 && p79[0])) {
      uint32_t qm; long q = r[3] & ~0x1900L ? WALK : quick(79, r, (void *)r[2], !!(r[3] & 0x100), &qm, out, rest, lnk); /* a bad flag: EINVAL from the kernel */
      if (q == 0) { stat_owner(AT_FDCWD, out, 0, qm, (uint32_t *)((char *)r[2] + 24), out2); if ((qm & 0170000) != 0120000) l2s_nlink(out, (uint32_t *)((char *)r[2] + 20)); }
      if (q != WALK) { r[0] = q; return 1; }
      long e79 = resolve(r[0], p79, (!(r[3] & 0x100)) | NO_LAST_LNK, out, rest, lnk);
      if (e79 < 0) { r[0] = e79; return 1; }
      const char *tp = e79 == 0 ? out : p79;
      long n = sc(79, r[0], (long)tp, r[2], r[3] | 0x100, 0, 0);
      if (likely(n == 0)) {
        uint32_t md = *(uint32_t *)((char *)r[2] + 16);
        if (likely((md & 0170000) != 0120000)) {
          stat_owner(r[0], tp, 0, md, (uint32_t *)((char *)r[2] + 24), out2);
          l2s_nlink(tp, (uint32_t *)((char *)r[2] + 20));
          r[0] = 0; return 1;
        }
        if (r[3] & 0x100) {
          long rl = sc(78, r[0], (long)tp, (long)lnk, PATHMAX - 1, 0, 0);
          if (rl >= 0) {
            lnk[rl] = 0;
            if (!is_l2s(lnk)) { stat_owner(r[0], tp, 0, md, (uint32_t *)((char *)r[2] + 24), out2); r[0] = 0; return 1; }
          }
        }
      } else if (n == -2 || n == -20) { r[0] = n; return 1; }
    }
    TR(1, r[0], !(r[3] & 0x100), out);
    if (fid[0][1] && pod_dac && r[1] && ((const char *)r[1])[0] && (e = path_ok(r[0], (const char *)r[1], 0, 0, out2, rest, lnk)) < 0) { r[0] = e; return 1; } /* x on the folders */
    long n = run_root(79, r, rest, lnk);
    if (n == 0 && ts && !(r[3] & 0x100) && (*(uint32_t *)((char *)r[2] + 16) & 0170000) != 0040000) n = -20; /* ENOTDIR */
    if (n == 0) { stat_owner(r[0], (r[3] & 0x1000) && !((const char *)r[1])[0] ? 0 : (const char *)r[1], !(r[3] & 0x100), *(uint32_t *)((char *)r[2] + 16), (uint32_t *)((char *)r[2] + 24), out2); if ((r[3] & 0x1000) && !((const char *)r[1])[0]) l2s_nlink_fd(r[0], *(uint32_t *)((char *)r[2] + 16), (uint32_t *)((char *)r[2] + 20)); else l2s_nlink((const char *)r[1], (uint32_t *)((char *)r[2] + 20)); }
    r[0] = n; return 1;
  }
  statx_: {                                                     /* statx: uid at 20, gid at 24 */
    const char *p291 = (const char *)r[1];
    int ts = p291 && tslash(p291);
    if (likely(!pod_trace && (!fid[0][1] || !pod_dac) && !ts && p291 && p291[0])) {
      uint32_t qm; long q = (r[2] & ~0x7900L) || (r[2] & 0x6000) == 0x6000 || (r[3] & 0x80000000L) ? WALK : quick(291, r, (void *)r[4], !!(r[2] & 0x100), &qm, out, rest, lnk);
      if (q == 0) { stat_owner(AT_FDCWD, out, 0, qm, (uint32_t *)((char *)r[4] + 20), out2); if ((qm & 0170000) != 0120000) l2s_nlink(out, (uint32_t *)((char *)r[4] + 16)); }
      if (q != WALK) { r[0] = q; return 1; }
      long e291 = resolve(r[0], p291, (!(r[2] & 0x100)) | NO_LAST_LNK, out, rest, lnk);
      if (e291 < 0) { r[0] = e291; return 1; }
      const char *tp = e291 == 0 ? out : p291;
      long n = sc(291, r[0], (long)tp, r[2] | 0x100, r[3] | 1, r[4], 0);
      if (likely(n == 0)) {
        uint16_t md = *(uint16_t *)((char *)r[4] + 28);
        if (likely((*(uint32_t *)r[4] & 1) && (md & 0170000) != 0120000)) {
          stat_owner(r[0], tp, 0, md, (uint32_t *)((char *)r[4] + 20), out2);
          l2s_nlink(tp, (uint32_t *)((char *)r[4] + 16));
          r[0] = 0; return 1;
        }
        if ((*(uint32_t *)r[4] & 1) && (r[2] & 0x100)) {
          long rl = sc(78, r[0], (long)tp, (long)lnk, PATHMAX - 1, 0, 0);
          if (rl >= 0) {
            lnk[rl] = 0;
            if (!is_l2s(lnk)) { stat_owner(r[0], tp, 0, md, (uint32_t *)((char *)r[4] + 20), out2); r[0] = 0; return 1; }
          }
        }
      } else if (n == -2 || n == -20) { r[0] = n; return 1; }
    }
    TR(1, r[0], !(r[2] & 0x100), out);
    if (fid[0][1] && pod_dac && r[1] && ((const char *)r[1])[0] && (e = path_ok(r[0], (const char *)r[1], 0, 0, out2, rest, lnk)) < 0) { r[0] = e; return 1; }
    long n = run_root(291, r, rest, lnk);
    if (n == 0 && ts && !(r[2] & 0x100) && (r[3] & 1) && (*(uint16_t *)((char *)r[4] + 28) & 0170000) != 0040000) n = -20; /* ENOTDIR */
    if (n == 0) { stat_owner(r[0], (r[2] & 0x1000) && !((const char *)r[1])[0] ? 0 : (const char *)r[1], !(r[2] & 0x100), *(uint16_t *)((char *)r[4] + 28), (uint32_t *)((char *)r[4] + 20), out2); if ((r[2] & 0x1000) && !((const char *)r[1])[0]) l2s_nlink_fd(r[0], *(uint16_t *)((char *)r[4] + 28), (uint32_t *)((char *)r[4] + 16)); else l2s_nlink((const char *)r[1], (uint32_t *)((char *)r[4] + 16)); }
    r[0] = n; return 1;
  }
  access_: {                                                    /* faccessat faccessat2: for the fake ids (fake_access) */
    /* A bad mode or flag gives EINVAL before the path, as the kernel does (do_faccessat). Without it: EACCES or 0 (LTP access04, faccessat202). */
    if (((int)r[2] & ~7) || (nr == 439 && ((int)r[3] & ~(0x100 | 0x200 | 0x1000)))) { r[0] = -22; return 1; }
    if (r[1] && !pod_trace && !fid[0][0] && !fid[0][1]) { /* root needs only the mode of the file */
      kst st; uint32_t qm; long q = quick(48, r, &st, nr == 439 && (r[3] & 0x100), &qm, out, rest, lnk);
      if (q < 0 && q != WALK) { r[0] = q; return 1; }
      if (q == 0 && st.uid == (uint32_t)pod_uid && (qm & 0170000) != 0120000) { r[0] = may_as(0, 0, 0, 0, qm, r[2] & 7) ? 0 : -13; return 1; }
    }
    TR(1, r[0], nr == 48 || !(r[3] & 0x100), out);
    if (!r[1]) return 0;
    long n = fake_access(r[0], (const char *)r[1], r[2], nr == 439 ? r[3] : 0);
    if (n == 1) return 0;
    r[0] = n; return 1;
  }
  case 35: {                                                    /* unlinkat: the link goes, not the file */
    if ((r[2] & 0x200) && r[1]) { /* rmdir of "." or "x/.": EINVAL, as the kernel; the translation drops the ".". Without it: ENOTEMPTY (LTP rmdir02) */
      const char *q = (const char *)r[1]; size_t k = slen(q); while (k > 1 && q[k - 1] == '/') k--;
      if (k && q[k - 1] == '.' && (k == 1 || q[k - 2] == '/')) { r[0] = -22; return 1; }
    }
    TR(1, r[0], KEEP_L2S | KEEP_SLASH | NO_LAST_LNK, out);
    if (fid[0][1] && (e = dac(nr, r)) < 0) { r[0] = e; return 1; }
    if ((r[2] & 0x200) /* AT_REMOVEDIR */ || !r[1] || !l2s_target(r[0], (const char *)r[1], lnk, rest, out2)) { r[0] = run_root(35, r, rest, out2); return 1; }
    r[0] = l2s_gone(35, r, r[0], (const char *)r[1], lnk, rest, out2); return 1;
  }
  case 34: {                                                    /* mkdirat */
    TR(1, r[0], KEEP_SLASH | NO_LAST_LNK, out);
    if (fid[0][1] && (e = dac(nr, r)) < 0) { r[0] = e; return 1; }
    long n = run_root(34, r, rest, lnk);
    if (n == 0) new_owner(r[0], (const char *)r[1], -1, 0, rest, out2);
    r[0] = n; return 1;
  }
  case 33: {                                                    /* mknodat */
    TR(1, r[0], (r[1] && tslash((const char *)r[1])) ? 0 : NO_LAST_LNK, out);
    if (fid[0][1] && (e = dac(nr, r)) < 0) { r[0] = e; return 1; }
    long n = run_root(33, r, rest, lnk);
    /* A device node (dpkg, tar of a root file system): the app may not make one. The fake root gets an empty file, as with proot -0. */
    uint32_t t = r[2] & 0170000;
    if (n == -1 && (t == 0020000 || t == 0060000) && !fid[0][1]) n = sc(56, /* a fake user gets EPERM, as on Linux (LTP mknod07) */ r[0], r[1], 0x80000 | 0100 | 0200 | 1 /* O_CLOEXEC|O_CREAT|O_EXCL|O_WRONLY */, r[2] & 07777, 0, 0);
    if (n > 0) { sc(57, n, 0, 0, 0, 0, 0); n = 0; }
    if (n == 0) new_owner(r[0], (const char *)r[1], -1, 0, rest, out2);
    r[0] = n; return 1;
  }
  case 53: TR(1, r[0], 1, out); if (fid[0][1] && (e = dac(nr, r)) < 0) { r[0] = e; return 1; } e = run_root(53, r, rest, lnk); r[0] = pty_chmod(e, r[0], (const char *)r[1]); return 1; /* fchmodat */
  case 52: if (fid[0][1] && (e = dac_fd_owner(r[0], &r[1])) < 0) { r[0] = e; return 1; } /* fchmod: the owner only */
    if (fid[0][1]) return 0;
    e = sc(52, r[0], r[1], 0, 0, 0, 0); r[0] = pty_chmod(e, r[0], 0); return 1;
  case 452: TR(1, r[0], !(r[3] & 0x100), out); if (fid[0][1] && (e = dac(nr, r)) < 0) { r[0] = e; return 1; } break;           /* fchmodat2 (kernel 6.6): glibc uses it for AT_SYMLINK_NOFOLLOW; was not translated */
  case 88: TR(1, r[0], !(r[3] & 0x100), out); if (fid[0][1] && (e = dac(nr, r)) < 0) { r[0] = e; return 1; } r[0] = run_root(88, r, rest, lnk); return 1; /* utimensat */
  case 36: TR(2, r[1], (r[2] && tslash((const char *)r[2])) ? 0 : NO_LAST_LNK, out); if (fid[0][1] && (e = dac(nr, r)) < 0) { r[0] = e; return 1; } r[0] = run_root(36, r, rest, lnk);
    if (r[0] == 0) new_owner(r[1], (const char *)r[2], -1, 0, rest, out2); /* a link of a fake user, or in a setgid folder: its owner */
    return 1; /* symlinkat: the target text stays */
  case 37: {                                                    /* linkat */
    TR(1, r[0], (!!(r[4] & 0x400)) | FORCE_ABS | KEEP_L2S, out);
    TR(3, r[2], FORCE_ABS, out2);
    if (fid[0][1] && (e = dac(nr, r)) < 0) { r[0] = e; return 1; }
    long n = sc(37, r[0], r[1], r[2], r[3], r[4], 0); char fb[PATHMAX];
    /* Another process that links the same file moves it to the store: for a moment the old name does not exist (ENOENT), and its
       count is not set yet. The move holds the store lock, so ENOENT asks again under that lock. uv and pnpm link one cache file
       from many workers. Without it: 5 waits of 0.1 ms; 8 parallel ln lost 1 link in 40 rounds (ENOENT). */
    if (n == -2 || n == -13 || n == -1) {
      l2slk lk = l2s_lock();
      if (n == -2) { if (r[1] && l2s_target(r[0], (const char *)r[1], lnk, rest, fb)) l2s_back(lnk); n = sc(37, r[0], r[1], r[2], r[3], r[4], 0); }
      tnum("linkat", n);
      /* A relative name stays relative in a folder on a bind; [out] and [out2] are free then. Without it: EACCES for "ln a b" there. */
      const char *op = abspath(r[0], (const char *)r[1], out), *np = abspath(r[2], (const char *)r[3], out2);
      if ((n == -13 || n == -1) && op && np && op[0] == '/' && np[0] == '/') n = emulate_link(lk, op, np, rest, lnk, fb);
      l2s_unlock(lk);
    }
    r[0] = n; return 1;
  }
  case 38: case 276: {                                          /* renameat renameat2: the names move */
    TR(1, r[0], KEEP_L2S | KEEP_SLASH | NO_LAST_LNK, out); TR(3, r[2], KEEP_L2S | KEEP_SLASH, out2);
    if (fid[0][1] && (e = dac(nr, r)) < 0) { r[0] = e; return 1; }
    /* A name that this rename replaces can be a link of --link2symlink: its hidden file loses one name. Linux lowers the count of the
       replaced inode. Without it: the count stayed, and the old data stayed in /.l2s with no name (dpkg replaces each file this way). The
       path of the hidden file waits in [lnk]: nothing between here and l2s_count writes to it. */
    char b2[PATHMAX]; /* run_root writes into its buffers, and [lnk] has the path. Without it: a rename in a folder 0555 left the count and the old data */
    int hid = r[1] && r[3] && !(nr == 276 && (r[4] & 2)) /* not RENAME_EXCHANGE */ && l2s_target(r[2], (const char *)r[3], lnk, rest, b2);
    long n = hid ? l2s_gone(nr, r, r[2], (const char *)r[3], lnk, rest, b2) : run_root(nr, r, rest, b2);
    if (n == 1) n = 0; /* no name moved. Without it: l2s_moved gave the new name a wrong text (a bind, names in folders of another depth) */
    else if (n == 0 && r[1] && r[3] && !(nr == 276 && (r[4] & 2))) l2s_moved(r[0], (const char *)r[1], r[2], (const char *)r[3], out, rest, lnk); /* not RENAME_EXCHANGE */
    r[0] = n; return 1;
  }
  case 5: case 6: case 7: {                                     /* setxattr lsetxattr fsetxattr */
    if (nr != 7) TR(0, AT_FDCWD, nr == 5, out);
    const char *nm = (const char *)r[1]; const char *o = OWNX; int i = 0;
    while (nm && o[i] && nm[i] == o[i]) i++;
    if (!nm || o[i] || nm[i]) { r[0] = run_root(nr, r, rest, lnk); return 1; }
    /* a copy of a stored owner (cp -a, tar --xattrs, rsync -X): the file gets the mark too */
    long n = sc(nr, r[0], r[1], r[2], r[3], r[4], 0), m = mark();
    if (n == 0 && m >= 0) { if (nr == 7) sc(55, r[0], -1, m, 0, 0, 0); else sc(54, AT_FDCWD, r[0], -1, m, nr == 6 ? 0x100 : 0, 0); }
    r[0] = n; return 1;
  }
  case 45: case 49: TR(0, AT_FDCWD, 1, out); if (fid[0][1] && (e = dac(nr, r)) < 0) { r[0] = e; return 1; } r[0] = run_root(nr, r, rest, lnk); return 1; /* truncate chdir */
  case 10: case 16: r[0] = run_root(nr, r, rest, lnk); return 1; /* fgetxattr fremovexattr */
  case 8: case 11: case 14: case 43: TR(0, AT_FDCWD, 1, out); r[0] = run_root(nr, r, rest, lnk); return 1; /* getxattr listxattr removexattr statfs */
  case 9: case 12: case 15: TR(0, AT_FDCWD, 0, out); r[0] = run_root(nr, r, rest, lnk); return 1; /* lgetxattr llistxattr lremovexattr: the link itself (cp -a on a folder uses them) */
  case 27: TR(1, AT_FDCWD, 1, out); break;                      /* inotify_add_watch */
  /* Path calls of newer kernels; glibc 2.42 uses none of them yet. Without it: not translated. */
  case 263: TR(4, r[3], !(r[1] & 0x4), out); break;              /* fanotify_mark: FAN_MARK_DONT_FOLLOW */
  case 264: TR(1, r[0], !!(r[4] & 0x400), out); break;           /* name_to_handle_at: AT_SYMLINK_FOLLOW */
  case 428: TR(1, r[0], !(r[2] & 0x100), out); break;            /* open_tree */
  case 463: case 464: case 465: case 466: case 467: TR(1, r[0], !(r[2] & 0x100), out); break; /* setxattrat getxattrat listxattrat removexattrat (6.13) open_tree_attr (6.15) */
  case 468: case 469: TR(1, r[0], !(r[4] & 0x100), out); break;  /* file_getattr file_setattr (6.17) */
  /* Capabilities of the fake root. The app has none: setpriv, su and daemons that drop them got EPERM. */
  case 167: {                                                    /* prctl */
    long n = sc(167, r[0], r[1], r[2], r[3], r[4], 0); int o = (int)r[0];
    if (o == 8) fkeepcaps = r[1] != 0;
    if (n == -1 && (o == 8 /* PR_SET_KEEPCAPS */ || (!fid[0][1] && (o == 24 /* PR_CAPBSET_DROP */ || o == 28 /* PR_SET_SECUREBITS */ || o == 47 /* PR_CAP_AMBIENT */)))) n = 0;
    r[0] = n; return 1;
  }
  case 90: {                                                     /* capget(header, data): the fake capabilities of this process */
    long n = sc(90, r[0], r[1], 0, 0, 0, 0);
    if (n == 0 && r[1]) { uint32_t *d = (uint32_t *)r[1]; uint32_t v = ((uint32_t *)r[0])[0], *c = fcap;
      int two = v == 0x20071026 || v == 0x20080522; d[0] = c[0]; d[1] = c[2]; d[2] = 0; if (two) { d[3] = c[1]; d[4] = c[3]; d[5] = 0; } }
    r[0] = n; return 1;
  }
  case 91: {                                                     /* capset: the rules of the kernel on the fake capabilities */
    long n = sc(91, r[0], r[1], 0, 0, 0, 0);
    if ((n == -1 || n == 0) && r[1]) {
      uint32_t *d = (uint32_t *)r[1], v = ((uint32_t *)r[0])[0], *c = fcap;
      int two = v == 0x20071026 || v == 0x20080522;
      uint32_t ne[2] = {d[0], two ? d[3] : 0}, np[2] = {d[1], two ? d[4] : 0};
      if ((np[0] & ~c[2]) || (np[1] & ~c[3]) || (ne[0] & ~np[0]) || (ne[1] & ~np[1])) n = -1; /* EPERM: more than the permitted set, or e not in p */
      else { c[0] = ne[0]; c[1] = ne[1]; c[2] = np[0]; c[3] = np[1]; n = 0; }
    }
    r[0] = n; return 1;
  }
  case 78: {                                                    /* readlinkat: strip the root from the answer */
    int sz = (int)r[3];
    if (sz <= 0) { r[0] = -22; return 1; }
    if (pod_exe[0] && r[1] && self_exe((const char *)r[1])) {
      long n = slen(pod_exe); if (n > sz) n = sz;
      if (!r[2]) { r[0] = -14; return 1; }
      mcopy((char *)r[2], pod_exe, n); r[0] = n; return 1;
    }
    { long el = r[1] ? other_exe((const char *)r[1], out2, rest) : 0; /* the program of another process */
      if (el > 0) { if (el > sz) el = sz; if (!r[2]) { r[0] = -14; return 1; } mcopy((char *)r[2], out2, el); r[0] = el; return 1; } }
    TR(1, r[0], 0, out);
    if (sz < PATHMAX) { /* a small buffer: strip the root from all of the link, then cut it */
      long a[6] = {r[0], r[1], (long)lnk, PATHMAX - 1}, n = run_root(78, a, rest, out2);
      if (n > 0) { if (!r[2]) { r[0] = -14; return 1; } strip_root(lnk, &n); if (n > sz) n = sz; mcopy((char *)r[2], lnk, n); }
      r[0] = n; return 1;
    }
    long n = run_root(78, r, rest, out2);
    if (n > 0) strip_root((char *)r[2], &n);
    r[0] = n; return 1;
  }
  case 200: case 203: {                                         /* bind connect: the path of a unix socket */
    fakent fe; if (maybe_fake(r[0]) && is_fake(r[0] & 0xffffffff, &fe)) { r[0] = 0; return 1; } /* the fake netlink socket: nothing to bind */
    int fdc; long nl = unix_addr((const char *)r[1], r[2], nr == 203, out2, &fdc, out, rest, lnk);
    if (nl < 0) { r[0] = nl; return 1; }
    if (nl > 0) {
      if (fdc >= 0) { /* a long path: the call runs here, while the O_PATH fd of the folder is open */
        long sfd = r[0];
        r[0] = sc(nr, sfd, (long)out2, nl, 0, 0, 0);
        sc(57, fdc, 0, 0, 0, 0, 0);
        if (r[0] == 0 || r[0] == -115 /* EINPROGRESS */) lsock_put(sfd, nr == 203, (const char *)r[1] + 2, r[2] - 2);
        return 1;
      }
      r[1] = (long)out2; r[2] = nl;
    }
    break;
  }
  case 205: sockname: {                                          /* getsockname getpeername: a unix socket path without the root */
    int cap0 = r[2] ? *(int *)r[2] : 0;                          /* the size of the buffer: the kernel writes the length over it */
    long n = sc(nr, r[0], r[1], r[2], 0, 0, 0);
    char *sa = (char *)r[1]; int *lp = (int *)r[2];
    const char *lp_name = n == 0 && sa && lp && *lp > 3 && *(uint16_t *)sa == 1 ? lsock_get(r[0], nr == 205) : 0;
    if (lp_name) { long l = slen(lp_name); long c = cap0 - 2 < l + 1 ? cap0 - 2 : l + 1; if (c > 0) mcopy(sa + 2, lp_name, c); *lp = 2 + l + 1; r[0] = 0; return 1; }
    if (n == 0 && sa && lp && *lp > 3 && *(uint16_t *)sa == 1 && sa[2] == '/') {
      long pl = *lp - 2; if (pl > 108) pl = 108;
      while (pl > 0 && !sa[2 + pl - 1]) pl--;                         /* the length counts the NUL when there is one */
      long l = pl; strip_root(sa + 2, &l);
      if (l != pl) { sa[2 + l] = 0; *lp = 2 + l + 1; }
    }
    r[0] = n; return 1;
  }
  case 202: case 242: {                                         /* accept: the app filter answers ENOSYS for it, accept4 works; accept4 and accept name the peer */
    long n = sc(242, r[0], r[1], r[2], nr == 242 ? r[3] : 0, 0, 0);
    if (n >= 0) peer_fix((char *)r[1], (int *)r[2]);
    r[0] = n; return 1;
  }
  case 1000: recvfix: {                                         /* recvfrom recvmsg of a socket that is not fake: the sender name */
    long n = sc(nr, r[0], r[1], r[2], r[3], r[4], r[5]);
    if (n >= 0) {
      if (nr == 207) peer_fix((char *)r[4], (int *)r[5]);
      else { long *mh = (long *)r[1]; peer_fix((char *)mh[0], (int *)((char *)mh + 8)); cred_fix(mh, 1); }
    }
    r[0] = n; return 1;
  }
  case 29: {                                                    /* ioctl: the app does not allow the termios2 calls of glibc 2.42, the old ones work */
    uint32_t cmd = (uint32_t)r[1];
    /* A tty request on a file, a pipe or a socket: SELinux says EACCES, Linux says ENOTTY (Python get_terminal_size with stdout to a
       file). Only when the fd is no char device: on a tty an EACCES stays. Not FIONREAD and FIONBIO: they work on other files too. */
#define TTYERR(n) ((n) == -13 && sc(80, r[0], (long)fs29, 0, 0, 0, 0) == 0 && (((uint32_t *)fs29)[4] & 0170000) != 0020000 ? -25 : (n))
    uint64_t fs29[16];
    if (cmd > 0x5400 && cmd < 0x5440 && cmd != 0x541b && cmd != 0x5421) { long n = sc(29, r[0], r[1], r[2], 0, 0, 0); r[0] = TTYERR(n); return 1; }
    if (cmd == 0x40049409 || cmd == 0x4020940d) {                /* FICLONE FICLONERANGE: SELinux says EACCES; cp --reflink must see "not supported" */
      long n = sc(29, r[0], r[1], r[2], 0, 0, 0); r[0] = n == -13 ? -95 : n; return 1;
    }
    if (cmd == 0x802c542a) {                                      /* TCGETS2 -> TCGETS; the speeds come from the flags */
      unsigned char t[44];
      long n = sc(29, r[0], 0x5401, (long)t, 0, 0, 0);
      if (n == 0) { for (int i = 0; i < 36; i++) ((unsigned char *)r[2])[i] = t[i];
        uint32_t cf = *(uint32_t *)(t + 8), sp = cf & 0x100f; /* CBAUD and CBAUDEX */
        static const uint32_t baud[] = {0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400};
        static const uint32_t baudx[] = {0, 57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000, 2500000, 3000000, 3500000, 4000000};
        uint32_t b = (sp & 0x1000) ? baudx[sp & 0xf] : (sp & 0xf) ? baud[sp & 0xf] : 0;
        *(uint32_t *)((unsigned char *)r[2] + 36) = b; *(uint32_t *)((unsigned char *)r[2] + 40) = b; }
      r[0] = TTYERR(n); return 1;
    }
    if (cmd == 0x402c542b || cmd == 0x402c542c || cmd == 0x402c542d) { /* TCSETS2 TCSETSW2 TCSETSF2 -> TCSETS TCSETSW TCSETSF */
      long n = sc(29, r[0], 0x5402 + (cmd - 0x402c542b), r[2], 0, 0, 0); r[0] = TTYERR(n); return 1;
    }
#undef TTYERR
    return 0;
  }
  case 198:                                                      /* socket: a netlink route socket is faked */
    if ((r[0] & 0xffffffff) == 16 && (r[2] & 0xffffffff) == 0) {
      purge_fake(); /* a program (Go) opens and closes one socket for each request: the table must not fill up */
      int sv[2]; long t = (r[1] & 0x80800) | 2; /* SOCK_DGRAM + CLOEXEC/NONBLOCK of the request */
      long e2 = sc(199, 1, t, 0, (long)sv, 0, 0);
      uint64_t sm; int held = fake_lock(&sm);
      int slot = nfake;
      if (!held || e2 < 0 || slot < 0 || slot >= MAXFAKE) { fake_unlock(held, sm); if (e2 >= 0) { sc(57, sv[0], 0, 0, 0, 0, 0); sc(57, sv[1], 0, 0, 0, 0, 0); } r[0] = !held ? -11 : e2 < 0 ? e2 : -24; return 1; }
      fake[slot].fd = sv[0]; fake[slot].peer = sv[1]; fake[slot].ino = ino_of(sv[0]); fake[slot].pino = ino_of(sv[1]); nfake = slot + 1;
      fake_mask_sync();
      pod_tab[64] = pod_errs ? 1 : 5; fake_unlock(held, sm); /* write goes through the hook (fast-masked in stub.S) from now on */
      r[0] = sv[0]; return 1;
    }
    if ((r[0] & 0xffffffff) == 16) { /* another netlink protocol: SELinux says EACCES. libaudit (groupadd, useradd, su) goes on
                                        only for EPROTONOSUPPORT, as on a kernel without it (proot gives that). Without it: "Cannot open audit interface". */
      long n = sc(198, r[0], r[1], r[2], 0, 0, 0); r[0] = n == -13 ? -93 : n; return 1;
    }
    return 0;
  case 64: { /* write: only to a fake netlink socket */
    static unsigned nw; fakent fe;
    if (!nfake) return 0;
    if (!is_fake(r[0] & 0xffffffff, &fe)) { if (!(++nw & 63)) purge_fake(); return 0; } /* a closed socket: write leaves the hook. Without it: each write of the process went through it for ever */
    r[0] = fake_request(&fe, (const unsigned char *)r[1], r[2], (unsigned char *)out2); return 1;
  }
  case 204: case 208: case 207: case 212: case 206: case 211: case 209: {
    if ((nr == 211 || nr == 212) && !mem_ok(r[1], 56)) return 0; /* a bad msghdr */
    fakent fe; const fakent *i = &fe;
    if (!maybe_fake(r[0]) || !is_fake(r[0] & 0xffffffff, &fe)) { if (nr == 209) goto peercred; if (nr == 204) goto sockname; if (nr == 211) cred_fix((long *)r[1], 0); if (nr == 206 || nr == 211) return send_xlate(nr, r, out, out2, rest, lnk); if (nr == 207 || nr == 212) goto recvfix; return 0; }
    if (nr == 204) { /* getsockname: nl_family, pad, nl_pid, nl_groups */
      unsigned char *sa = (unsigned char *)r[1]; put16(sa, 16); put16(sa + 2, 0); put32(sa + 4, (unsigned)sc(172, 0, 0, 0, 0, 0, 0)); put32(sa + 8, 0);
      if (r[2]) *(int *)r[2] = 12;
      r[0] = 0; return 1;
    }
    if (nr == 208 || nr == 209) { r[0] = 0; return 1; }
    if (nr == 206) { r[0] = fake_request(i, (const unsigned char *)r[1], r[2], (unsigned char *)out2); return 1; } /* sendto */
    if (nr == 211) { /* sendmsg: the first iovec */
      long *mh = (long *)r[1]; long *iov = (long *)mh[2];
      r[0] = fake_request(i, (const unsigned char *)iov[0], iov[1], (unsigned char *)out2); return 1;
    }
    if (nr == 207) { /* recvfrom: the reply comes from the kernel (pid 0) */
      long n = sc(207, i->fd, r[1], r[2], r[3], 0, 0);
      if (n >= 0 && r[4] && r[5]) { unsigned char *sa = (unsigned char *)r[4]; put16(sa, 16); put16(sa + 2, 0); put32(sa + 4, 0); put32(sa + 8, 0); *(int *)r[5] = 12; }
      r[0] = n; return 1;
    }
    { /* recvmsg */
      long *mh = (long *)r[1];
      long n = sc(212, i->fd, r[1], r[2], 0, 0, 0);
      if (n >= 0 && mh[0]) { /* the kernel set msg_namelen to 0 for the unnamed peer: the caller gave room for 12 bytes */ unsigned char *sa = (unsigned char *)mh[0]; put16(sa, 16); put16(sa + 2, 0); put32(sa + 4, 0); put32(sa + 8, 0); *(int *)((char *)mh + 8) = 12; }
      r[0] = n; return 1;
    }
  }
  peercred:
    if (nr == 209) {                                             /* getsockopt SO_PEERCRED: the peer is a root user too */
      long n = sc(209, r[0], r[1], r[2], r[3], r[4], 0);
      if (n == 0 && r[1] == 1 && r[2] == 17 && r[3]) fake_owner((uint32_t *)((char *)r[3] + 4));
      r[0] = n; return 1;
    }
    return 0;
  case 17: {                                                    /* getcwd */
    if (r[1] < PATHMAX && r[0]) { /* a small buffer: the real path (with the root) can be longer than the virtual one, so ask for all of it */
      long n = sc(17, (long)out, PATHMAX, 0, 0, 0, 0);
      if (n > 0) { long l = n - 1; strip_root(out, &l); if (l + 1 > r[1]) n = -34; /* ERANGE */ else { mcopy((char *)r[0], out, l); ((char *)r[0])[l] = 0; n = l + 1; } }
      r[0] = n; return 1;
    }
    long n = sc(17, r[0], r[1], 0, 0, 0, 0);
    if (n > 0) { long l = n - 1; strip_root((char *)r[0], &l); ((char *)r[0])[l] = 0; n = l + 1; }
    r[0] = n; return 1;
  }
  case 281: {                                                   /* execveat(dfd, path, argv, envp, flags): as execve of one path */
    /* Without it: not hooked. The kernel ran the ELF itself and did not find its loader (ENOENT); glibc fexecve has no fallback. */
    const char *p = (const char *)r[1]; char vb[PATHMAX], *v = vb; /* do_execve uses all four scratch buffers */
    if (!p) { r[0] = -14; return 1; }
    if (!p[0] && (r[4] & 0x1000)) fdlink(v, r[0]);                /* AT_EMPTY_PATH: the fd is the program */
    else if (p[0] == '/' || r[0] == AT_FDCWD) v = (char *)p;
    else { size_t k = fd_vpath(r[0], v), pl = slen(p); if (!k) { r[0] = -9; return 1; } if (k + pl + 2 > PATHMAX) { r[0] = -ENAMETOOLONG_; return 1; } v[k++] = '/'; mcopy(v + k, p, pl + 1); }
    long x[9] = {(long)v, r[2], r[3]};
    r[0] = do_execve(x, v == p ? -1 : (int)r[0], p, out, out2, rest, lnk); tnum("execveat failed", r[0]); return 1;
  }
  case 221:
    if (fid[0][1] && pod_dac && r[0]) { /* x for a fake user other than root */
      long e2 = resolve(AT_FDCWD, (const char *)r[0], 1, out, rest, lnk);
      if (e2 >= 0 && (e = path_ok(AT_FDCWD, e2 == 1 ? (const char *)r[0] : out, 1, 1, out2, rest, lnk)) < 0) { r[0] = e; return 1; }
    }
    r[0] = do_execve(r, -1, r[0] ? (const char *)r[0] : "", out, out2, rest, lnk); tnum("execve failed", r[0]); return 1;
  /* POD_KEXEC: a text that the loader (or the program) maps from a file gets its sites patched after the call (static.c). stub.S sends only an
     mmap of a file and an mprotect with PROT_EXEC. A file mapping with no PROT_EXEC is noted: a later mprotect can make it
     a text. An execute-only or shared text is not patched (the patch reads the text, and a copy of a shared page would lose the writes). */
  case 222: {
    if (!pod_exec_map) return 0;
    if (r[2] == 0x15 && (r[3] & 0x1f) == 0x12 && (int)r[4] >= 0 && pod_exec_same(r[0], r[1], (int)r[4], r[5]) /* R|X|BTI, PRIVATE|FIXED */
        && !sc(226, r[0], (r[1] + pod_pg - 1) & ~(pod_pg - 1), r[2], 0, 0, 0)) return 1;
    long ad = sc(222, r[0], r[1], r[2], r[3], r[4], r[5]);
    if (!(ad < 0 && ad > -4096) && !(r[3] & 0x20) && (int)r[4] >= 0) {
      if (!(r[2] & 4)) fmap_note(ad, r[1]);
      else if ((r[2] & 1) && (r[3] & 0xf) != 1) pod_exec_map(ad, r[1], (int)r[4], r[5]);
    }
    r[0] = ad; return 1;
  }
  case 226: {
    if (!pod_exec_map) return 0;
    long x = sc(226, r[0], r[1], r[2], 0, 0, 0);
    if (!x && (r[2] & 5) == 5 && fmap_hit(r[0], r[1])) prot_exec(r[0], r[1], out);
    r[0] = x; return 1;
  }
  /* The app filter kills a blocked call (SIGSYS); sidepod answers it with ENOSYS in a handler. A program must not replace that handler
   * or block the signal: bash -i installs its own handler for SIGSYS (it counts as a terminating signal) and then dies. The action of the
   * program is kept (prog_sys) and gets the SIGSYS of its own seccomp filter (pod_sys_chain). */
  case 260: { /* wait4(pid, status, options, rusage): the exec event of a traced exec comes after the map (trace_exec) */
    int ls = 0, *st = r[1] ? (int *)r[1] : &ls;
    long w = sc(260, r[0], (long)st, r[2], r[3], 0, 0);
    if (w > 0) {
      for (int i = 0; i < 8; i++) if (exec_msg[i].pid == w) exec_msg[i].pid = 0;
      if (*st == 0x4057f /* stopped, SIGTRAP | PTRACE_EVENT_EXEC << 8 */) trace_exec(w, st);
    }
    r[0] = w; return 1;
  }
  case 117: /* ptrace: PTRACE_GETEVENTMSG after a traced exec gives the message of the exec event */
    if (r[0] == 0x4201 && r[3]) for (int i = 0; i < 8; i++) if (exec_msg[i].pid == r[1] && r[1]) { *(unsigned long *)r[3] = exec_msg[i].msg; r[0] = 0; return 1; }
    return 0;
  case 134: /* rt_sigaction(sig, act, oact, size) */
    if ((r[0] & 0xffffffff) == 31 && (r[1] || r[2])) { /* the action of the program goes to prog_sys; pod_sys_chain calls it */
      unsigned long old[4] = {prog_sys[0], prog_sys[1], prog_sys[2], prog_sys[3]};
      if (r[1]) for (int i = 0; i < 4; i++) prog_sys[i] = ((unsigned long *)r[1])[i];
      if (r[2]) for (int i = 0; i < 4; i++) ((unsigned long *)r[2])[i] = old[i];
      r[0] = 0; return 1;
    }
    /* SIGCANCEL of glibc (32): its handler cancels only when the pc is in __syscall_cancel_arch, but the call waits in pod_common or in the hook.
       With no SA_RESTART the call ends with EINTR, and glibc then cancels by itself (__internal_syscall_cancel). Without it: the kernel
       started the call again, and pthread_cancel never woke a thread in read or recv. */
    if ((r[0] & 0xffffffff) == 32 && r[1] && page_ok((unsigned long)r[1] & ~4095UL)) {
      unsigned long a[4]; for (int i = 0; i < 4; i++) a[i] = ((unsigned long *)r[1])[i];
      a[1] &= ~0x10000000UL; /* SA_RESTART */
      r[0] = sc(134, r[0], (long)a, r[2], r[3], 0, 0); return 1;
    }
    return 0;
  case 135: /* rt_sigprocmask(how, set, oset, size): SIG_BLOCK 0, SIG_SETMASK 2 */
    if (r[1] && r[3] == 8 && ((r[0] & 0xffffffff) == 0 || (r[0] & 0xffffffff) == 2)) {
      uint64_t m = *(uint64_t *)r[1] & ~(1UL << 30);
      r[0] = sc(135, r[0], (long)&m, r[2], 8, 0, 0); return 1;
    }
    return 0;
  }
  if (pod_trace && (nr == 34 || nr == 56 || nr == 79 || nr == 291 || nr == 48 || nr == 78 || nr == 35 || nr == 276 || nr == 38)) { /* POD_TRACE: run the call here and print its result */
    long x = sc(nr, r[0], r[1], r[2], r[3], r[4], r[5]); tnum("  =", x); r[0] = x; return 1;
  }
  return 0;
}

/* The compiler calls these for a copy or a clear of a larger object, also with -fno-builtin. Without them the launcher has none (no libc), and the
   hook of the shim called the memset of glibc, which changes the FP registers that the stub does not save. The Makefile looks for such a call. */
void *__attribute__((used)) memset(void *d, int c, size_t n) {
  unsigned char *p = d; unsigned char b = (unsigned char)c;
  if (n >= 16) {
    while ((uintptr_t)p & 7) { *p++ = b; n--; }
    uint64_t w = (uint64_t)b * 0x0101010101010101ULL;
    while (n >= 8) { *(uint64_t *)p = w; p += 8; n -= 8; }
  }
  while (n--) *p++ = b;
  return d;
}
void *__attribute__((used)) memcpy(void *d, const void *s, size_t n) {
  unsigned char *a = d; const unsigned char *b = s;
  if (n >= 16) {
    while (n >= 8) { *(uint64_t *)a = *(const uint64_t *)b; a += 8; b += 8; n -= 8; }
  }
  while (n--) *a++ = *b++;
  return d;
}
void *__attribute__((used)) memmove(void *d, const void *s, size_t n) {
  unsigned char *a = d; const unsigned char *b = s;
  if (a <= b) {
    while (n >= 8) { *(uint64_t *)a = *(const uint64_t *)b; a += 8; b += 8; n -= 8; }
    while (n--) *a++ = *b++;
  } else {
    a += n; b += n;
    while (n >= 8) { a -= 8; b -= 8; *(uint64_t *)a = *(const uint64_t *)b; n -= 8; }
    while (n--) *--a = *--b;
  }
  return d;
}
