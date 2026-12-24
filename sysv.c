// fastroot: System V IPC (shared memory, semaphores, message queues) for the programs of the root. Licence: Apache-2.0.
//
// An Android kernel has no SysV IPC (ENOSYS), and the app filter kills some of its calls. proot --sysvipc keeps the state in
// its tracer; fastroot has no process of its own. So each object is a file in <the /dev/shm of the root>/.fr-sysv, and each
// process maps it with MAP_SHARED:
//   shm.<id>   a page of header, then the data (shmat maps the data)
//   sem.<id>   a header, then the semaphores
//   msg.<id>   a header, then the messages, one after the other
//   shmk.<key>, semk.<key>, msgk.<key>   a symbolic link to "<id>": the key of the object
// A header has a lock (a futex word) and a sequence number. A process that must wait (semop, msgsnd, msgrcv) waits on the
// sequence with FUTEX_WAIT; a change bumps it and wakes all. Futexes on a shared file mapping work across processes.
// The root user owns all: no permission checks. SEM_UNDO is undone at exit_group (not after a kill by a signal, not after exec).
// A removed segment that a killed process left behind goes when the next object is made.
// /proc/sysvipc/{shm,sem,msg} are made from the files (ipcs). The header lock holds the pid of its owner, and a segment keeps the pids
// that attached: a killed process leaves no lock and no attach. nattch comes from the mappings in /proc/<pid>/maps (fork, exec, kill
// as on Linux). Not done: MSG_COPY.
#include <stdint.h>
#include <stddef.h>
#include "sys.h"
#define AT_FDCWD (-100)

extern char fr_root[256]; extern size_t fr_rootlen;
extern char fr_bind_v[][128], fr_bind_h[][256]; extern int fr_nbind;

#define E(x) (-(long)(x))
enum { EPERM_ = 1, ENOENT_ = 2, EINTR_ = 4, E2BIG_S = 7, EAGAIN_ = 11, ENOMEM_ = 12, EFAULT_ = 14, EEXIST_ = 17, EINVAL_ = 22,
       EFBIG_ = 27, ENOSPC_ = 28, ERANGE_ = 34, ENOMSG_ = 42, EIDRM_ = 43, ETIMEDOUT_ = 110 };
enum { IPC_CREAT = 01000, IPC_EXCL = 02000, IPC_NOWAIT = 04000, IPC_RMID = 0, IPC_SET = 1, IPC_STAT = 2, IPC_INFO = 3 };
#define MAGIC 0x76737266u /* "frsv" */
extern unsigned long fr_pg; /* translate.c */
#define PG fr_pg

static size_t ln(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static void cp(void *d, const void *s, size_t n) { char *a = d; const char *b = s; if (a < b) for (size_t i = 0; i < n; i++) a[i] = b[i]; else while (n--) a[n] = b[n]; }
static void zero(void *d, size_t n) { char *a = d; for (size_t i = 0; i < n; i++) a[i] = 0; }
static long now(void) { long ts[2] = {0, 0}; sc(113, 0, (long)ts, 0, 0, 0, 0); return ts[0]; }
static long pid(void) { return sc(172, 0, 0, 0, 0, 0, 0); }

/* The header at the start of each file. */
typedef struct {
  uint32_t magic, lock, seq, removed;
  int32_t key; uint32_t mode;
  int64_t size;                 /* shm: bytes; sem: nsems; msg: qbytes */
  int64_t atime, dtime, ctime;  /* shm: at, dt, change; sem: op, -, change; msg: snd, rcv, change */
  int32_t cpid, lpid;           /* shm: creator, last at/dt; sem: -, last op; msg: last snd, last rcv */
  uint64_t nattch;              /* shm: attaches; msg: number of messages */
  uint64_t used;                /* msg: bytes in the file (with the entry headers); sem: a random stamp of the set (SEM_UNDO) */
  uint64_t cbytes;              /* msg: bytes of text in the queue */
} hdr;
#define MSGCAP 65536UL /* the room for messages in a queue file: qbytes is at most this */
#define MSGHDR 16      /* mtype, length */

/* A process is gone when kill(pid, 0) says ESRCH (EPERM: it lives, with another uid). */
static int gone_pid(int p) { return p > 0 && sc(129, p, 0, 0, 0, 0, 0) == -3; }
/* The lock word holds the pid of the owner, and bit 31 when a process waits. A process that dies with the lock (a kill of the app)
   does not block the object for ever: a waiter checks the owner every second and takes the lock of a dead owner. Without it: 0, 1, 2 (no
   owner), and PostgreSQL hung on the old semaphores after a kill. Values 1 and 2 of an old version count as an owner that is gone. */
#define WAITERS 0x80000000u
/* Signals are blocked while a lock is held (not SIGSYS: the seccomp filter of Android sends it). A handler that called semop or
   _exit inside the lock of its own thread waited for itself for ever. */
static uint64_t block(void) { uint64_t all = ~(1ULL << (31 - 1)), old = 0; sc(135, 0 /* SIG_BLOCK */, (long)&all, (long)&old, 8, 0, 0); return old; }
static void restore(uint64_t m) { sc(135, 2 /* SIG_SETMASK */, (long)&m, 0, 8, 0, 0); }
/* Returns the signal mask for unlock. */
static uint64_t lock(hdr *h) {
  uint64_t m = block(); uint32_t me = (uint32_t)pid(), c = 0;
  if (__atomic_compare_exchange_n(&h->lock, &c, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return m;
  for (;;) {
    if (!c) { if (__atomic_compare_exchange_n(&h->lock, &c, me | WAITERS, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return m; continue; }
    if (!(c & WAITERS) && !__atomic_compare_exchange_n(&h->lock, &c, c | WAITERS, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) continue;
    c |= WAITERS;
    long ts[2] = {1, 0};
    if (sc(98, (long)&h->lock, 0 /* FUTEX_WAIT */, c, (long)ts, 0, 0) == E(ETIMEDOUT_)) {
      uint32_t o = c & ~WAITERS;
      if ((o <= 2 || gone_pid((int)o)) && __atomic_compare_exchange_n(&h->lock, &c, me | WAITERS, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return m;
    }
    c = __atomic_load_n(&h->lock, __ATOMIC_RELAXED);
  }
}
static void unlock(hdr *h, uint64_t m) {
  if (__atomic_exchange_n(&h->lock, 0, __ATOMIC_RELEASE) & WAITERS) sc(98, (long)&h->lock, 1 /* FUTEX_WAKE */, 1, 0, 0, 0);
  restore(m);
}
static void changed(hdr *h) { __atomic_add_fetch(&h->seq, 1, __ATOMIC_RELEASE); sc(98, (long)&h->seq, 1, 0x7fffffff, 0, 0, 0); }
/* Waits until seq changes from s (the lock is not held). deadline: 0 = none, else CLOCK_MONOTONIC in ns.
   The wait always has a timeout: the kernel restarts a FUTEX_WAIT without one after a handler with SA_RESTART, and Linux never
   restarts semop, msgsnd and msgrcv. Without it: a program with signal() and alarm() as its timeout hung. */
static long wait_seq(hdr *h, uint32_t s, long deadline) {
  long ts[2] = {3600, 0};
  if (deadline) {
    long t[2]; sc(113, 1, (long)t, 0, 0, 0, 0);
    long left = deadline - (t[0] * 1000000000L + t[1]);
    if (left <= 0) return E(EAGAIN_);
    ts[0] = left / 1000000000L; ts[1] = left % 1000000000L;
  }
  long r = sc(98, (long)&h->seq, 0, s, (long)ts, 0, 0);
  if (r == E(EINTR_)) return r;
  if (r == E(ETIMEDOUT_) && deadline) return E(EAGAIN_);
  return 0;
}

/* The folder: the phone folder of the bind /dev/shm, else <root>/dev/shm. */
static char dir[400]; static size_t dirlen;
static int setdir(void) {
  if (dirlen) return 0;
  const char *h = 0;
  for (int i = 0; i < fr_nbind; i++) { const char *v = fr_bind_v[i]; if (v[0] == '/' && v[1] == 'd' && v[2] == 'e' && v[3] == 'v' && v[4] == '/' && v[5] == 's' && v[6] == 'h' && v[7] == 'm' && !v[8]) h = fr_bind_h[i]; }
  size_t n = 0;
  if (h) { size_t l = ln(h); if (l > 300) return -1; cp(dir, h, l); n = l; }
  else { if (fr_rootlen > 300) return -1; cp(dir, fr_root, fr_rootlen); n = fr_rootlen; cp(dir + n, "/dev/shm", 8); n += 8; }
  cp(dir + n, "/.fr-sysv", 10); n += 9;
  sc(34, AT_FDCWD, (long)dir, 01777, 0, 0, 0); /* mkdirat; EEXIST is fine */
  dirlen = n;
  return 0;
}
static void hexs(char *m, size_t *k, uint32_t v) { for (int sh = 28; sh >= 0; sh -= 4) m[(*k)++] = "0123456789abcdef"[(v >> sh) & 15]; }
static void decs(char *m, size_t *k, long v) { char d[24]; int n = 0; do { d[n++] = '0' + v % 10; v /= 10; } while (v); while (n) m[(*k)++] = d[--n]; }
static void name(char *b, const char *kind, long id) { size_t k = dirlen; cp(b, dir, k); b[k++] = '/'; while (*kind) b[k++] = *kind++; b[k++] = '.'; decs(b, &k, id); b[k] = 0; }
static void keyname(char *b, const char *kind, int32_t key) { size_t k = dirlen; cp(b, dir, k); b[k++] = '/'; while (*kind) b[k++] = *kind++; b[k++] = 'k'; b[k++] = '.'; hexs(b, &k, (uint32_t)key); b[k] = 0; }

static long mapfile(long fd, size_t len, long off) {
  long m = sc(222, 0, len, 3, 1 /* MAP_SHARED */, fd, off);
  return m;
}

/* The objects that this process mapped: [kind][slot]. kind 0 shm (header only), 1 sem, 2 msg.
   A thread may still use a header that another thread drops (a removed object, a full table): the mapping of a dropped header
   goes to a short list of the dead and is unmapped only when 32 others came after it. Without it: unmapped at once, and a thread that woke
   from semop on a removed set used the unmapped page (SIGSEGV). The table has a lock (a short spin: get is not used in handlers). */
#define NC 64
static struct { long id; hdr *h; size_t len; } cache[3][NC];
static const char *const KIND[3] = {"shm", "sem", "msg"};
static uint32_t cache_lk;
static struct { hdr *h; size_t len; } dead[32]; static unsigned ndead;
static uint64_t cache_lock(void) { uint64_t m = block(); for (int n = 0; n < 200000 && __atomic_exchange_n(&cache_lk, 1, __ATOMIC_ACQUIRE); n++) if (n > 100) sc(124, 0, 0, 0, 0, 0, 0); return m; }
static void cache_unlock(uint64_t m) { __atomic_store_n(&cache_lk, 0, __ATOMIC_RELEASE); restore(m); }
static void bury(hdr *h, size_t len) { /* [cache_lk] is held */
  unsigned i = ndead++ % 32;
  if (dead[i].h) sc(215, (long)dead[i].h, dead[i].len, 0, 0, 0, 0);
  dead[i].h = h; dead[i].len = len;
}

static size_t flen(int kind, int64_t size) {
  if (kind == 0) return PG;
  if (kind == 1) return (sizeof(hdr) + (size_t)size * 20 + PG - 1) & ~(PG - 1); /* 16 bytes of sem, then 4 of its SETVAL count */
  return (sizeof(hdr) + MSGCAP + PG - 1) & ~(PG - 1);
}
/* The header of object id, mapped; or an error. A removed object is dropped from the cache (its id can come back). A removed
   segment of shared memory is mapped again as long as its file is there: it stays valid until its last detach, as on Linux.
   ENOENT: there is no such object. Other errors (EMFILE, ENOMEM) say nothing about it. */
static long find(int kind, long id, hdr **out) {
  if (id < 0) return E(EINVAL_);
  long res;
  uint64_t sm = cache_lock();
  for (int i = 0; i < NC; i++) if (cache[kind][i].h && cache[kind][i].id == id) {
    hdr *h = cache[kind][i].h;
    if (!__atomic_load_n(&h->removed, __ATOMIC_ACQUIRE)) { *out = h; cache_unlock(sm); return 0; }
    bury(h, cache[kind][i].len); cache[kind][i].h = 0;
  }
  char p[440]; name(p, KIND[kind], id);
  long fd = sc(56, AT_FDCWD, (long)p, 2 | 0x80000, 0, 0, 0);
  if (fd < 0) { cache_unlock(sm); return fd; }
  hdr t; long n = sc(67, fd, (long)&t, sizeof t, 0, 0, 0);
  if (n != sizeof t || t.magic != MAGIC) { sc(57, fd, 0, 0, 0, 0, 0); cache_unlock(sm); return n < 0 ? n : E(ENOENT_); }
  size_t len = flen(kind, t.size);
  if (kind == 1) sc(46, fd, len, 0, 0, 0, 0); /* a set of an older build is shorter: room for the SETVAL counts (it only grows) */
  long m = mapfile(fd, len, 0);
  sc(57, fd, 0, 0, 0, 0, 0);
  if (m < 0 && m > -4096) { cache_unlock(sm); return m; }
  hdr *h = (hdr *)m;
  if (kind != 0 && h->removed) { sc(215, m, len, 0, 0, 0, 0); cache_unlock(sm); return E(EIDRM_); }
  int slot = -1;
  for (int i = 0; i < NC && slot < 0; i++) if (!cache[kind][i].h) slot = i;
  if (slot < 0) { slot = (int)(id % NC); bury(cache[kind][slot].h, cache[kind][slot].len); }
  cache[kind][slot].id = id; cache[kind][slot].h = h; cache[kind][slot].len = len;
  *out = h; res = 0; cache_unlock(sm);
  return res;
}
/* find for a call with an id: no such object is EINVAL. */
static long get(int kind, long id, hdr **out) { long e = find(kind, id, out); return e == E(ENOENT_) ? E(EINVAL_) : e; }

/* The key link goes when it still points to id. It is read again: another process can have made a new one. */
static void unkey(int kind, int32_t key, long id) {
  if (!key) return;
  char kp[440], t[32]; keyname(kp, KIND[kind], key);
  long n = sc(78, AT_FDCWD, (long)kp, (long)t, sizeof t - 1, 0, 0);
  long v = 0; for (long i = 0; i < n; i++) v = v * 10 + (t[i] - '0');
  if (n > 0 && v == id) sc(35, AT_FDCWD, (long)kp, 0, 0, 0, 0);
}
static void rmfile(int kind, long id) { char p[440]; name(p, KIND[kind], id); sc(35, AT_FDCWD, (long)p, 0, 0, 0, 0); }
/* The id of the file name "<kind>.<id>", else -1. */
static long idof(const char *nm, int kind) {
  const char *p = KIND[kind]; while (*p) if (*nm++ != *p++) return -1;
  if (*nm++ != '.' || !*nm) return -1;
  long id = 0; while (*nm >= '0' && *nm <= '9') id = id * 10 + (*nm++ - '0');
  return *nm ? -1 : id;
}
static void sweep(void);

/* shmget semget msgget. size: shm bytes, sem nsems, msg 0. */
static long xget(int kind, int32_t key, int64_t size, long flg) {
  if (setdir()) return E(ENOMEM_);
  char kp[440], p[440], t[32];
  for (int tries = 0; tries < 20; tries++) {
    if (key != 0) {
      keyname(kp, KIND[kind], key);
      long n = sc(78, AT_FDCWD, (long)kp, (long)t, sizeof t - 1, 0, 0); /* readlinkat */
      if (n < 0 && n != E(ENOENT_)) return n;
      if (n > 0) {
        t[n] = 0; long id = 0; for (long i = 0; i < n; i++) id = id * 10 + (t[i] - '0');
        hdr *h; long e = find(kind, id, &h);
        if (e == 0) {
          if ((flg & IPC_CREAT) && (flg & IPC_EXCL)) return E(EEXIST_);
          if (kind == 0 && size > h->size) return E(EINVAL_);
          if (kind == 1 && size > h->size) return E(EINVAL_);
          return id;
        }
        if (e != E(ENOENT_) && e != E(EIDRM_)) return e; /* EMFILE, ENOMEM: the object lives, its key stays */
        unkey(kind, key, id); /* a key of an object that is gone */
        continue;
      }
      if (!(flg & IPC_CREAT)) return E(ENOENT_);
    }
    if (kind == 0 && (size < 1 || size > (1L << 40))) return E(EINVAL_);
    if (kind == 1 && (size < 1 || size > 32000)) return E(EINVAL_);
    sweep();
    /* a new id: a file made with O_EXCL */
    long id = -1, fd = -1, start = (pid() * 7919) % 30000;
    for (long i = 0; i < 32768 && fd < 0; i++) {
      id = (start + i) % 32768 + 1; name(p, KIND[kind], id);
      fd = sc(56, AT_FDCWD, (long)p, 2 | 0100 | 0200 | 0x80000, 0600, 0, 0);
      if (fd < 0 && fd != E(EEXIST_)) return fd;
    }
    if (fd < 0) return E(ENOSPC_);
    size_t len = flen(kind, size);
    long total = kind == 0 ? (long)(PG + ((size + PG - 1) & ~(PG - 1))) : (long)len;
    long e = sc(46, fd, total, 0, 0, 0, 0); /* ftruncate */
    hdr h; zero(&h, sizeof h);
    if (kind == 1) sc(278, (long)&h.used, sizeof h.used, 1 /* GRND_NONBLOCK */, 0, 0, 0); /* the stamp of SEM_UNDO */
    h.magic = MAGIC; h.key = key; h.mode = flg & 0777; h.size = kind == 2 ? 16384 : size; h.ctime = now(); h.cpid = (int32_t)pid();
    if (e == 0) e = sc(68, fd, (long)&h, sizeof h, 0, 0, 0) == sizeof h ? 0 : E(ENOSPC_); /* pwrite64 */
    sc(57, fd, 0, 0, 0, 0, 0);
    if (e < 0) { sc(35, AT_FDCWD, (long)p, 0, 0, 0, 0); return e; }
    if (key == 0) return id;
    size_t k = 0; decs(t, &k, id); t[k] = 0;
    e = sc(36, (long)t, AT_FDCWD, (long)kp, 0, 0, 0); /* symlinkat: the key, published after the header is complete */
    if (e == 0) return id;
    sc(35, AT_FDCWD, (long)p, 0, 0, 0, 0);
    if (e != E(EEXIST_)) return e;
    /* another process made the key at the same time: take its object */
  }
  return E(EAGAIN_);
}

static void perm_out(char *b, hdr *h, long id) { /* struct ipc64_perm: key uid gid cuid cgid mode, seq at 24 */
  zero(b, 48); *(int32_t *)b = h->key; *(uint32_t *)(b + 20) = h->mode; *(uint16_t *)(b + 24) = (uint16_t)(id >> 15);
}

/* ---- shared memory ---- */
#define NATT 256
static struct { unsigned long addr, len; long id; int pid; } att[NATT]; /* pid: the process that attached (a fork child inherits the entry and the mapping) */
static uint32_t att_lock; /* the pid of the owner */
/* The lock is memory of this process: another pid in it was copied by a fork while a thread held it. Without it: the child
   spun for ever on a full core. */
static uint64_t att_take(void) {
  uint64_t m = block(); uint32_t me = (uint32_t)pid(), c = 0;
  while (!__atomic_compare_exchange_n(&att_lock, &c, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
    if (c != me && __atomic_compare_exchange_n(&att_lock, &c, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) break;
    sc(124, 0, 0, 0, 0, 0, 0); c = 0;
  }
  return m;
}
static void att_drop(uint64_t m) { __atomic_store_n(&att_lock, 0, __ATOMIC_RELEASE); restore(m); }

/* The attaches of each process, in the header page of a segment (offset 1024; the old header page has zeros there). nattch counts
   them; prune drops the attaches of a process that is gone (a kill: no exit_group). Without it: a killed process kept its attaches, and
   PostgreSQL refused to start on its old segment ("pre-existing shared memory block is still in use"). [lock] is held. */
#define NAP 64
typedef struct { int32_t pid; uint32_t n; } apid;
#define APIDS(h) ((apid *)((char *)(h) + 1024))
static void att_count(hdr *h, int p, int d) {
  apid *a = APIDS(h); int f = -1;
  for (int i = 0; i < NAP; i++) { if (a[i].pid == p) { f = i; break; } if (f < 0 && !a[i].pid) f = i; }
  if (f >= 0 && (a[f].pid == p || d > 0)) { a[f].pid = p; a[f].n += d; if (!a[f].n) a[f].pid = 0; }
}
static void prune(hdr *h) {
  apid *a = APIDS(h);
  for (int i = 0; i < NAP; i++) if (a[i].pid && gone_pid(a[i].pid)) { h->nattch -= a[i].n < h->nattch ? a[i].n : h->nattch; a[i].pid = 0; a[i].n = 0; }
}
/* The attaches of segment id as the kernel counts them: the mappings of its file at offset PG in /proc/<pid>/maps of each process.
   A fork child has the mappings of its parent; exec and a kill drop them. skip: leave this process out (exit_group). -1: no scan.
   Without it: the pids in the header only; a fork child was not counted, and a process kept its count after exec. */
static int maps_hit(const char *l, size_t n, const char *p, size_t pl, unsigned long ino) {
  if (n < pl + 1) return 0;
  for (size_t i = 0; i < pl; i++) if (l[n - pl + i] != p[i]) return 0;
  unsigned long f[5] = {0}; size_t i = 0;                        /* address, perms, offset (hex), device, inode (decimal) */
  for (int k = 0; k < 5; k++) {
    for (; i < n && l[i] != ' '; i++) if (k == 2) f[2] = f[2] * 16 + (unsigned long)(l[i] <= '9' ? l[i] - '0' : (l[i] | 32) - 'a' + 10);
                                      else if (k == 4) f[4] = f[4] * 10 + (unsigned long)(l[i] - '0');
    i++;
  }
  return f[2] == PG && f[4] == ino;
}
static long users(long id, int skip) {
  char p[440]; name(p, "shm", id);
  uint64_t st[16]; if (sc(79, AT_FDCWD, (long)p, (long)st, 0, 0, 0) < 0) return -1;
  size_t pl = ln(p), d = pl; while (d && p[d - 1] != '/') d--; d--; /* "/shm.<id>": the kernel can show the root with another prefix */
  long pf = sc(56, AT_FDCWD, (long)"/proc", 040000 | 0x80000 /* O_DIRECTORY|O_CLOEXEC; not 0x10000, that is O_DIRECT on aarch64: /proc refuses it */, 0, 0, 0);
  if (pf < 0) return -1;
  const size_t cap = 256 << 10, dl = 8192, room = cap - dl;
  long m = sc(222, 0, cap, 3, 0x22, -1, 0);
  if (m < 0 && m > -4096) { sc(57, pf, 0, 0, 0, 0, 0); return -1; }
  char *b = (char *)m, *dents = b + room; unsigned long ino = st[1];
  long me = pid(), cnt = 0;
  for (long n; (n = sc(61, pf, (long)dents, dl, 0, 0, 0)) > 0;)
    for (long o = 0; o < n;) {
      const char *nm = dents + o + 19; o += *(uint16_t *)(dents + o + 16);
      long v = 0; const char *q = nm; if (*q < '0' || *q > '9') continue;
      while (*q >= '0' && *q <= '9') v = v * 10 + (*q++ - '0');
      if (*q || (skip && v == me)) continue;
      char mp[40]; size_t k = 0; cp(mp, "/proc/", 6); k = 6; decs(mp, &k, v); cp(mp + k, "/maps", 6);
      long fd = sc(56, AT_FDCWD, (long)mp, 0x80000, 0, 0, 0);
      if (fd < 0) continue;
      size_t have = 0;
      for (long r; (r = sc(63, fd, (long)(b + have), room - have, 0, 0, 0)) > 0;) {
        have += (size_t)r; size_t s0 = 0;
        for (size_t i = 0; i < have; i++) if (b[i] == '\n') { cnt += maps_hit(b + s0, i - s0, p + d, pl - d, ino); s0 = i + 1; }
        cp(b, b + s0, have - s0); have -= s0;
        if (have == room) have = 0; /* a line longer than the buffer: no segment file */
      }
      sc(57, fd, 0, 0, 0, 0, 0);
    }
  sc(57, pf, 0, 0, 0, 0, 0); sc(215, m, cap, 0, 0, 0, 0);
  return cnt;
}
/* nattch from the scan; the pids of the header when there is no scan. The scan runs before the lock: it reads many files. */
static void recount(hdr *h, long id, int skip) {
  uint64_t sm;
  long n = users(id, skip);
  sm = lock(h); if (n >= 0) h->nattch = (uint64_t)n; else prune(h); unlock(h, sm);
}
static long x_shmat(long id, unsigned long addr, long flg) {
  hdr *h; long e = get(0, id, &h); if (e) return e;
  if (setdir()) return E(ENOMEM_);
  char p[440]; name(p, "shm", id);
  long fd = sc(56, AT_FDCWD, (long)p, ((flg & 010000) ? 0 : 2) | 0x80000, 0, 0, 0);
  if (fd < 0) return fd == E(ENOENT_) ? E(EIDRM_) : fd; /* EMFILE: the segment is not gone */
  if (flg & 020000) addr &= ~(4 * PG - 1); /* SHM_RND, SHMLBA */
  else if (addr & (PG - 1)) { sc(57, fd, 0, 0, 0, 0, 0); return E(EINVAL_); }
  size_t len = ((size_t)h->size + PG - 1) & ~(PG - 1);
  long prot = (flg & 010000) ? 1 : 3; if (flg & 0100000) prot |= 4;
  long mf = 1 | (addr ? ((flg & 040000) ? 0x10 /* MAP_FIXED */ : 0x100000 /* MAP_FIXED_NOREPLACE */) : 0);
  long m = sc(222, addr, len, prot, mf, fd, PG);
  sc(57, fd, 0, 0, 0, 0, 0);
  if (m < 0 && m > -4096) return m == E(EEXIST_) ? E(EINVAL_) : m;
  uint64_t sm = att_take();
  int ok = 0;
  for (int i = 0; i < NATT && !ok; i++) if (!att[i].addr) { att[i].addr = m; att[i].len = len; att[i].id = id; att[i].pid = (int)pid(); ok = 1; }
  att_drop(sm);
  if (!ok) { sc(215, m, len, 0, 0, 0, 0); return E(ENOMEM_); }
  sm = lock(h); h->nattch++; att_count(h, (int)pid(), 1); h->atime = now(); h->lpid = (int32_t)pid(); unlock(h, sm);
  return m;
}
/* One attach less: the header of segment id, and the file goes when the segment is removed and the last attach is gone. */
static void shm_detach_hdr(long id, int skip) {
  uint64_t sm;
  char p[440]; name(p, "shm", id);
  long fd = sc(56, AT_FDCWD, (long)p, 2 | 0x80000, 0, 0, 0);
  if (fd < 0) return;
  long m = mapfile(fd, PG, 0); sc(57, fd, 0, 0, 0, 0, 0);
  if (m < 0 && m > -4096) return;
  hdr *h = (hdr *)m; int gone = 0;
  sm = lock(h); if (h->nattch) h->nattch--; att_count(h, (int)pid(), -1); h->dtime = now(); h->lpid = (int32_t)pid(); gone = h->removed && !h->nattch; unlock(h, sm);
  if (h->removed) { recount(h, id, skip); gone = !h->nattch; } /* a fork child can still map it */
  sc(215, m, PG, 0, 0, 0, 0);
  if (gone) rmfile(0, id);
}
static long x_shmdt(unsigned long addr) {
  long id = -1; unsigned long len = 0; int mine = 0, me = (int)pid();
  uint64_t sm = att_take();
  for (int i = 0; i < NATT; i++) if (att[i].addr == addr) { id = att[i].id; len = att[i].len; mine = att[i].pid == me; att[i].addr = 0; break; }
  att_drop(sm);
  if (id < 0) return E(EINVAL_);
  sc(215, addr, len, 0, 0, 0, 0);
  /* An attach that a fork child inherited was counted by its parent only: no change of the count. Without it: the child's detach
     took one from the parent's count. */
  if (mine) shm_detach_hdr(id, 0);
  return 0;
}
/* At exit_group: the attaches of this process go (a program does not call shmdt before it ends). Without it: the count stayed, and a removed
   segment kept its file in /dev/shm/.fr-sysv for ever. */
static void shm_exit(void) {
  int me = (int)pid();
  for (int i = 0; i < NATT; i++) {
    long id = -1;
    uint64_t sm = att_take();
    if (att[i].addr && att[i].pid == me) { id = att[i].id; att[i].addr = 0; }
    att_drop(sm);
    if (id >= 0) shm_detach_hdr(id, 1);
  }
}
/* A segment that was removed while attached goes at its last detach. A process that is killed has none: its file stayed for ever.
   So before a new object is made, removed segments with no user go. Cheap first: no /proc scan while a pid that attached lives. */
static void sweep(void) {
  long dfd = sc(56, AT_FDCWD, (long)dir, 040000 | 0x80000, 0, 0, 0);
  if (dfd < 0) return;
  char buf[1024];
  for (long n; (n = sc(61, dfd, (long)buf, sizeof buf, 0, 0, 0)) > 0;)
    for (long o = 0; o < n;) {
      long id = idof(buf + o + 19, 0); o += *(uint16_t *)(buf + o + 16);
      if (id < 0) continue;
      char p[440]; name(p, "shm", id);
      long fd = sc(56, AT_FDCWD, (long)p, 2 | 0x80000, 0, 0, 0);
      if (fd < 0) continue;
      hdr t; long m = -1; /* read before the map: a file that another process makes now is still empty */
      if (sc(67, fd, (long)&t, sizeof t, 0, 0, 0) == sizeof t && t.magic == MAGIC && t.removed) m = mapfile(fd, PG, 0);
      sc(57, fd, 0, 0, 0, 0, 0);
      if (m < 0 && m > -4096) continue;
      hdr *h = (hdr *)m; int live = 0;
      for (int i = 0; i < NAP; i++) { int q = APIDS(h)[i].pid; if (q && !gone_pid(q)) live = 1; }
      if (!live) { recount(h, id, 0); if (!h->nattch) rmfile(0, id); } /* a fork child can still map it */
      sc(215, m, PG, 0, 0, 0, 0);
    }
  sc(57, dfd, 0, 0, 0, 0, 0);
}
static long x_shmctl(long id, long cmd, char *buf) {
  uint64_t sm;
  cmd &= ~0x100L; /* IPC_64 */
  if (setdir()) return E(ENOMEM_);
  if (cmd == IPC_INFO || cmd == 14 /* SHM_INFO */) {
    if (!buf) return E(EFAULT_);
    if (cmd == IPC_INFO) { unsigned long *v = (unsigned long *)buf; zero(buf, 72); v[0] = 1UL << 40; v[1] = 1; v[2] = 4096; v[3] = 4096; v[4] = 1UL << 28; }
    else zero(buf, 48);
    return 32767;
  }
  hdr *h; long e = get(0, id, &h); if (e) return e;
  switch (cmd) {
  case IPC_STAT: case 13: case 15: /* SHM_STAT SHM_STAT_ANY */
    if (!buf) return E(EFAULT_);
    recount(h, id, 0);
    zero(buf, 112); perm_out(buf, h, id);
    *(int64_t *)(buf + 48) = h->size; *(int64_t *)(buf + 56) = h->atime; *(int64_t *)(buf + 64) = h->dtime; *(int64_t *)(buf + 72) = h->ctime;
    *(int32_t *)(buf + 80) = h->cpid; *(int32_t *)(buf + 84) = h->lpid; *(uint64_t *)(buf + 88) = h->nattch;
    return cmd == IPC_STAT ? 0 : id;
  case IPC_SET: if (!buf) return E(EFAULT_); sm = lock(h); h->mode = *(uint32_t *)(buf + 20) & 0777; h->ctime = now(); unlock(h, sm); return 0;
  case IPC_RMID: {
    recount(h, id, 0);
    sm = lock(h); int gone = !h->nattch; h->removed = 1; unkey(0, h->key, id); unlock(h, sm);
    if (gone) rmfile(0, id);
    return 0;
  }
  case 11: case 12: return 0; /* SHM_LOCK SHM_UNLOCK */
  }
  return E(EINVAL_);
}

/* ---- semaphores: 16 bytes each: value, pid of the last op, waiters for more, waiters for zero ---- */
typedef struct { int32_t val, pid, ncnt, zcnt; } sem;
#define SEMS(h) ((sem *)((char *)(h) + sizeof(hdr)))

/* The SETVAL and SETALL count of each semaphore, after the semaphores. With the random stamp of the set it says whether an undo
   entry is still valid: SETVAL drops the undo of all processes, and an id comes back at once after IPC_RMID. Without it: the undo of
   an old value or of an old set changed the new one. */
#define SETS(h) ((uint32_t *)(SEMS(h) + (h)->size))
static uint64_t stamp(hdr *h, int num) { return h->used + SETS(h)[num]; }

/* SEM_UNDO: the changes of this process, undone at its exit. pid: the process that made the entry (a fork child has none). */
#define NUNDO 256
static struct { long id; int num, adj, pid; uint64_t stamp; } undo[NUNDO];
static void undo_add(hdr *h, long id, int num, int op) {
  int me = (int)pid(), free = -1; uint64_t st = stamp(h, num);
  for (int i = 0; i < NUNDO; i++) {
    if (undo[i].pid == me && undo[i].id == id && undo[i].num == num) {
      if (undo[i].stamp != st) { undo[i].stamp = st; undo[i].adj = 0; }
      undo[i].adj -= op; return;
    }
    if (free < 0 && undo[i].pid != me) free = i;
  }
  if (free >= 0) { undo[free].id = id; undo[free].num = num; undo[free].adj = -op; undo[free].pid = me; undo[free].stamp = st; }
}
void fr_sysv_exit(void) {
  uint64_t sm;
  shm_exit();
  int me = (int)pid();
  for (int i = 0; i < NUNDO; i++) {
    if (undo[i].pid != me || !undo[i].adj) continue;
    hdr *h; if (get(1, undo[i].id, &h)) continue;
    sm = lock(h);
    if (!h->removed && undo[i].num < h->size && stamp(h, undo[i].num) == undo[i].stamp) { sem *s = SEMS(h) + undo[i].num; int v = s->val + undo[i].adj; s->val = v < 0 ? 0 : v > 32767 ? 32767 : v; changed(h); }
    unlock(h, sm);
    undo[i].adj = 0;
  }
}

static long x_semop(long id, const uint16_t *ops, long nops, const long *timeout) {
  uint64_t sm;
  if (nops < 1 || nops > 500) return nops < 1 ? E(EINVAL_) : E(E2BIG_S);
  if (!ops) return E(EFAULT_);
  hdr *h; long e = get(1, id, &h); if (e) return e;
  long deadline = 0;
  if (timeout) {
    if (timeout[1] < 0 || timeout[1] >= 1000000000L || timeout[0] < 0) return E(EINVAL_);
    long t[2]; sc(113, 1, (long)t, 0, 0, 0, 0);
    deadline = t[0] * 1000000000L + t[1] + timeout[0] * 1000000000L + timeout[1]; if (!deadline) deadline = 1;
  }
  for (long i = 0; i < nops; i++) if (ops[i * 3] >= h->size) return E(EFBIG_);
  for (;;) {
    sm = lock(h);
    if (h->removed) { unlock(h, sm); return E(EIDRM_); }
    sem *s = SEMS(h); long block = -1, done = 0, err = 0;
    /* One after the other, each on the result of those before it; when one cannot go on, those before it are taken back. */
    for (; done < nops; done++) {
      int n = ops[done * 3]; int16_t op = (int16_t)ops[done * 3 + 1];
      if (op ? s[n].val + op < 0 : s[n].val != 0) { block = done; break; }
      if (s[n].val + op > 32767) { err = E(ERANGE_); break; }
      s[n].val += op;
    }
    if (done < nops) for (long i = done; i--;) s[ops[i * 3]].val -= (int16_t)ops[i * 3 + 1];
    if (err) { unlock(h, sm); return err; }
    if (block < 0) {
      for (long i = 0; i < nops; i++) s[ops[i * 3]].pid = (int32_t)pid();
      for (long i = 0; i < nops; i++) if ((ops[i * 3 + 2] & 0x1000) && (int16_t)ops[i * 3 + 1]) undo_add(h, id, ops[i * 3], (int16_t)ops[i * 3 + 1]);
      h->atime = now(); changed(h); unlock(h, sm);
      return 0;
    }
    if (ops[block * 3 + 2] & IPC_NOWAIT) { unlock(h, sm); return E(EAGAIN_); }
    int n = ops[block * 3]; int z = (int16_t)ops[block * 3 + 1] == 0;
    if (z) s[n].zcnt++; else s[n].ncnt++;
    uint32_t q = h->seq; unlock(h, sm);
    long w = wait_seq(h, q, deadline);
    sm = lock(h); if (z) s[n].zcnt--; else s[n].ncnt--; unlock(h, sm);
    if (w) return w;
  }
}
static long x_semctl(long id, long n, long cmd, long arg) {
  uint64_t sm;
  cmd &= ~0x100L;
  if (setdir()) return E(ENOMEM_);
  if (cmd == IPC_INFO || cmd == 19 /* SEM_INFO */) {
    if (!arg) return E(EFAULT_);
    int32_t *v = (int32_t *)arg; int32_t d[10] = {32000, 32000, 1024000000, 32000, 32000, 500, 500, 20, 32767, 32767};
    for (int i = 0; i < 10; i++) v[i] = d[i];
    return 32767;
  }
  hdr *h; long e = get(1, id, &h); if (e) return e;
  sem *s = SEMS(h); long r = 0;
  int one = cmd == 11 || cmd == 12 || cmd == 14 || cmd == 15 || cmd == 16;
  if (one && (n < 0 || n >= h->size)) return E(EINVAL_);
  sm = lock(h);
  switch (cmd) {
  case 11: r = s[n].pid; break;                                   /* GETPID */
  case 12: r = s[n].val; break;                                   /* GETVAL */
  case 14: r = s[n].ncnt; break;                                  /* GETNCNT */
  case 15: r = s[n].zcnt; break;                                  /* GETZCNT */
  case 16:                                                        /* SETVAL */
    if ((int)arg < 0 || (int)arg > 32767) { r = E(ERANGE_); break; }
    s[n].val = (int)arg; SETS(h)[n]++; s[n].pid = (int32_t)pid(); h->ctime = now(); changed(h); break;
  case 13: if (!arg) { r = E(EFAULT_); break; } for (long i = 0; i < h->size; i++) ((uint16_t *)arg)[i] = (uint16_t)s[i].val; break; /* GETALL */
  case 17:                                                        /* SETALL */
    if (!arg) { r = E(EFAULT_); break; }
    for (long i = 0; i < h->size; i++) if (((uint16_t *)arg)[i] > 32767) r = E(ERANGE_);
    if (!r) { for (long i = 0; i < h->size; i++) { s[i].val = ((uint16_t *)arg)[i]; SETS(h)[i]++; } h->ctime = now(); changed(h); }
    break;
  case IPC_STAT: case 18: case 20: {                              /* IPC_STAT SEM_STAT SEM_STAT_ANY */
    char *b = (char *)arg; if (!b) { r = E(EFAULT_); break; }
    zero(b, 88); perm_out(b, h, id); *(int64_t *)(b + 48) = h->atime; *(int64_t *)(b + 56) = h->ctime; *(uint64_t *)(b + 64) = h->size;
    r = cmd == IPC_STAT ? 0 : id; break;
  }
  case IPC_SET: if (!arg) { r = E(EFAULT_); break; } h->mode = *(uint32_t *)((char *)arg + 20) & 0777; h->ctime = now(); break;
  case IPC_RMID: h->removed = 1; unkey(1, h->key, id); changed(h); unlock(h, sm); rmfile(1, id); return 0;
  default: r = E(EINVAL_);
  }
  unlock(h, sm);
  return r;
}

/* ---- message queues: entries of [mtype 8][length 8][text, padded to 8] ---- */
#define MSGS(h) ((char *)(h) + sizeof(hdr))
static long x_msgsnd(long id, const char *mp, long sz, long flg) {
  uint64_t sm;
  if (sz < 0 || sz > 8192) return E(EINVAL_);
  if (!mp) return E(EFAULT_);
  long type = *(const long *)mp; if (type < 1) return E(EINVAL_);
  hdr *h; long e = get(2, id, &h); if (e) return e;
  size_t need = MSGHDR + (((size_t)sz + 7) & ~7UL);
  for (;;) {
    sm = lock(h);
    if (h->removed) { unlock(h, sm); return E(EIDRM_); }
    if (h->used + need <= MSGCAP && h->cbytes + (uint64_t)sz <= (uint64_t)h->size) {
      char *q = MSGS(h) + h->used; *(long *)q = type; *(long *)(q + 8) = sz; cp(q + 16, mp + 8, sz);
      h->used += need; h->cbytes += sz; h->nattch++; h->atime = now(); h->cpid = (int32_t)pid(); changed(h); unlock(h, sm);
      return 0;
    }
    if (flg & IPC_NOWAIT) { unlock(h, sm); return E(EAGAIN_); }
    uint32_t s = h->seq; unlock(h, sm);
    long w = wait_seq(h, s, 0); if (w) return w;
  }
}
static long x_msgrcv(long id, char *mp, long sz, long type, long flg) {
  uint64_t sm;
  if (sz < 0) return E(EINVAL_);
  if (!mp) return E(EFAULT_);
  if (flg & 040000) return E(EINVAL_); /* MSG_COPY: not done */
  hdr *h; long e = get(2, id, &h); if (e) return e;
  for (;;) {
    sm = lock(h);
    if (h->removed) { unlock(h, sm); return E(EIDRM_); }
    char *base = MSGS(h), *pick = 0; long best = 0;
    for (char *q = base; q < base + h->used; q += MSGHDR + ((*(long *)(q + 8) + 7) & ~7L)) {
      long t = *(long *)q;
      if (type == 0) { pick = q; break; }
      if (type > 0 && ((flg & 020000) ? t != type : t == type)) { pick = q; break; }
      if (type < 0 && t <= -type && (!pick || t < best)) { pick = q; best = t; }
    }
    if (pick) {
      long l = *(long *)(pick + 8);
      if (l > sz && !(flg & 010000)) { unlock(h, sm); return E(E2BIG_S); }
      long n = l > sz ? sz : l;
      *(long *)mp = *(long *)pick; cp(mp + 8, pick + 16, n);
      size_t ent = MSGHDR + ((l + 7) & ~7L);
      cp(pick, pick + ent, (base + h->used) - (pick + ent));
      h->used -= ent; h->cbytes -= l; h->nattch--; h->dtime = now(); h->lpid = (int32_t)pid(); changed(h); unlock(h, sm);
      return n;
    }
    if (flg & IPC_NOWAIT) { unlock(h, sm); return E(ENOMSG_); }
    uint32_t s = h->seq; unlock(h, sm);
    long w = wait_seq(h, s, 0); if (w) return w;
  }
}
static long x_msgctl(long id, long cmd, char *buf) {
  uint64_t sm;
  cmd &= ~0x100L;
  if (setdir()) return E(ENOMEM_);
  if (cmd == IPC_INFO || cmd == 12 /* MSG_INFO */) {
    if (!buf) return E(EFAULT_);
    int32_t *v = (int32_t *)buf; int32_t d[7] = {1024, 16384, 8192, 16384, 32000, 16, 16384};
    for (int i = 0; i < 7; i++) v[i] = d[i];
    *(uint16_t *)(buf + 28) = 16384;
    return 32767;
  }
  hdr *h; long e = get(2, id, &h); if (e) return e;
  long r = 0;
  sm = lock(h);
  switch (cmd) {
  case IPC_STAT: case 11: case 13: {                              /* IPC_STAT MSG_STAT MSG_STAT_ANY */
    if (!buf) { r = E(EFAULT_); break; }
    zero(buf, 120); perm_out(buf, h, id);
    *(int64_t *)(buf + 48) = h->atime; *(int64_t *)(buf + 56) = h->dtime; *(int64_t *)(buf + 64) = h->ctime;
    *(uint64_t *)(buf + 72) = h->cbytes; *(uint64_t *)(buf + 80) = h->nattch; *(uint64_t *)(buf + 88) = h->size;
    *(int32_t *)(buf + 96) = h->cpid; *(int32_t *)(buf + 100) = h->lpid;
    r = cmd == IPC_STAT ? 0 : id; break;
  }
  case IPC_SET: {
    if (!buf) { r = E(EFAULT_); break; }
    uint64_t qb = *(uint64_t *)(buf + 88);
    if (qb > MSGCAP / 2) { r = E(EPERM_); break; } /* room for the entry headers too */
    h->mode = *(uint32_t *)(buf + 20) & 0777; if (qb) h->size = qb; h->ctime = now(); changed(h); break;
  }
  case IPC_RMID: h->removed = 1; unkey(2, h->key, id); changed(h); unlock(h, sm); rmfile(2, id); return 0;
  default: r = E(EINVAL_);
  }
  unlock(h, sm);
  return r;
}

/* /proc/sysvipc/shm, sem, msg: the table that ipcs reads, made from the files. kind: 0 shm, 1 sem, 2 msg. Returns a memfd, or < 0. */
static void pad(char *m, size_t *k, long v, int w, int oct) {
  char d[24]; int n = 0; unsigned long u = v < 0 ? -v : v;
  do { d[n++] = '0' + (oct ? u % 8 : u % 10); u = oct ? u / 8 : u / 10; } while (u);
  if (v < 0) d[n++] = '-';
  for (int i = n; i < w; i++) m[(*k)++] = ' ';
  while (n) m[(*k)++] = d[--n];
}
long fr_sysv_proc(int kind, long flags) {
  static const char *const head[3] = {
    "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n",
    "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n",
    "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n"};
  if (setdir()) return E(ENOMEM_);
  long mf = sc(279, (long)"sysvipc", (flags & 0x80000) ? 1 : 0, 0, 0, 0, 0);
  if (mf < 0) return mf;
  sc(64, mf, (long)head[kind], ln(head[kind]), 0, 0, 0);
  long dfd = sc(56, AT_FDCWD, (long)dir, 040000 | 0x80000, 0, 0, 0);
  char buf[4096], m[400];
  for (long n; dfd >= 0 && (n = sc(61, dfd, (long)buf, sizeof buf, 0, 0, 0)) > 0;) {
    for (long o = 0; o < n;) {
      uint16_t rl = *(uint16_t *)(buf + o + 16); const char *nm = buf + o + 19; o += rl;
      long id = idof(nm, kind);
      hdr *h; if (id < 0 || get(kind, id, &h)) continue;
      size_t k = 0;
      pad(m, &k, h->key, 10, 0); m[k++] = ' '; pad(m, &k, id, 10, 0); m[k++] = ' '; m[k++] = ' '; pad(m, &k, h->mode, 4, 1); m[k++] = ' ';
      if (kind == 0) { recount(h, id, 0); pad(m, &k, h->size, 21, 0); m[k++] = ' '; pad(m, &k, h->cpid, 5, 0); m[k++] = ' '; pad(m, &k, h->lpid, 5, 0); m[k++] = ' '; m[k++] = ' '; pad(m, &k, h->nattch, 5, 0); }
      else if (kind == 1) pad(m, &k, h->size, 10, 0);
      else { m[k++] = ' '; pad(m, &k, h->cbytes, 10, 0); m[k++] = ' '; pad(m, &k, h->nattch, 10, 0); m[k++] = ' '; pad(m, &k, h->cpid, 5, 0); m[k++] = ' '; pad(m, &k, h->lpid, 5, 0); }
      for (int j = 0; j < 4; j++) { m[k++] = ' '; pad(m, &k, 0, 5, 0); }                /* uid gid cuid cgid: root */
      if (kind == 0) { m[k++] = ' '; pad(m, &k, h->atime, 10, 0); m[k++] = ' '; pad(m, &k, h->dtime, 10, 0); m[k++] = ' '; pad(m, &k, h->ctime, 10, 0);
                       m[k++] = ' '; pad(m, &k, h->size, 21, 0); m[k++] = ' '; pad(m, &k, 0, 21, 0); }
      else if (kind == 1) { m[k++] = ' '; pad(m, &k, h->atime, 10, 0); m[k++] = ' '; pad(m, &k, h->ctime, 10, 0); }
      else { m[k++] = ' '; pad(m, &k, h->atime, 10, 0); m[k++] = ' '; pad(m, &k, h->dtime, 10, 0); m[k++] = ' '; pad(m, &k, h->ctime, 10, 0); }
      m[k++] = '\n';
      sc(64, mf, (long)m, k, 0, 0, 0);
    }
  }
  if (dfd >= 0) sc(57, dfd, 0, 0, 0, 0, 0);
  sc(62, mf, 0, 0, 0, 0, 0);
  return mf;
}

/* The hook calls this for the numbers 186 to 197. r: the registers. */
long fr_sysv(long nr, long *r) {
  switch (nr) {
  case 186: return xget(2, (int32_t)r[0], 0, r[1]);                         /* msgget */
  case 187: return x_msgctl(r[0], r[1], (char *)r[2]);                      /* msgctl */
  case 188: return x_msgrcv(r[0], (char *)r[1], r[2], r[3], r[4]);          /* msgrcv */
  case 189: return x_msgsnd(r[0], (const char *)r[1], r[2], r[3]);          /* msgsnd */
  case 190: return xget(1, (int32_t)r[0], (int32_t)r[1], r[2]);             /* semget */
  case 191: return x_semctl(r[0], r[1], r[2], r[3]);                        /* semctl */
  case 192: return x_semop(r[0], (const uint16_t *)r[1], r[2], (const long *)r[3]); /* semtimedop */
  case 193: return x_semop(r[0], (const uint16_t *)r[1], r[2], 0);          /* semop */
  case 194: return xget(0, (int32_t)r[0], (int64_t)r[1], r[2]);             /* shmget */
  case 195: return x_shmctl(r[0], r[1], (char *)r[2]);                      /* shmctl */
  case 196: return x_shmat(r[0], (unsigned long)r[1], r[2]);                /* shmat */
  case 197: return x_shmdt((unsigned long)r[0]);                            /* shmdt */
  }
  return E(EINVAL_);
}
