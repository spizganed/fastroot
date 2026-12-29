// sidepod: the sweep of the hard link store. "launch --sweep <root> <top> list|due|now|counts [seconds]". Licence: Apache-2.0.
// A hidden file of /.l2s with no name is dead: only a name leads to it. The hook deletes it with its last name, but a delete that the hook does
// not see (adb, the app), an old version or a restore with no counts leaves it there. The launcher makes raw calls, so this code sees the links
// as they are on disk. "due" and "list" also run beside the programs of the root, "now" and "counts" do not (EMBED.md).
// The rule: in doubt a file stays. An error in the walk ends the sweep before it changes anything. A dead file goes to /.l2s/old first, and a
// later sweep deletes it there after [seconds], or moves it back when a name turned up.
// Beside programs a name can move from a folder that is not read yet to one that is read already. So the walk runs two times and adds up what it
// finds: a name is missed only when it moves that way in both. The files were still for [seconds], the hook brings a file back when a program uses
// a name of it (translate.c l2s_back), and the delete needs a second sweep. One walk is enough when it finds a name of each file.
#include <stddef.h>
#include <stdint.h>
#include "sys.h"
#include "env.h"

typedef unsigned long u64;
typedef uint32_t u32;
typedef struct { u64 dev, ino; u32 mode, nlink, uid, gid; u64 rdev, pad; long size; int blksize, pad2; long blocks, at, atn, mt, mtn, ct, ctn; u32 unused[2]; } fst;
#define FD_CWD (-100)
#define PMAX 4096
#define NF 0x100 /* AT_SYMLINK_NOFOLLOW */
#define XN "user.fr.nlink" /* the name of 0.1 and 0.2: it stays (translate.c OWNX) */

static size_t sl(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static int pre(const char *s, const char *p) { while (*p) if (*s++ != *p++) return 0; return 1; }
static int eq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static void cp(char *d, const char *s, size_t n) { while (n--) *d++ = *s++; }
static const char *base(const char *p) { const char *b = p; for (; *p; p++) if (*p == '/') b = p + 1; return b; }

static char obuf[8192]; static size_t on;
static void flush_out(void) { sc(64, 1, (long)obuf, (long)on, 0, 0, 0); on = 0; }
static void out(const char *s) { for (; *s; s++) { if (on == sizeof obuf) flush_out(); obuf[on++] = *s; } }
static void num(long v) { char d[24]; int n = 24; d[--n] = 0; int neg = v < 0; if (neg) v = -v; do { d[--n] = (char)('0' + v % 10); v /= 10; } while (v); if (neg) d[--n] = '-'; out(d + n); }
static void end(int code) { flush_out(); sc(94, code, 0, 0, 0, 0, 0); }
static void give_back(int n);
static void stop(const char *why, const char *what, long e) { give_back(0); out("sweep: stopped, nothing changed: "); out(why); out(" "); out(what); if (e) { out(" "); num(e); } out("\n"); end(1); }

/* Memory that grows: a mapping that mremap can move. */
typedef struct { char *p; size_t n, cap; } arena;
static size_t grow(arena *a, size_t k) {
  if (a->n + k > a->cap) {
    size_t c = a->cap ? a->cap : 1UL << 20; while (c < a->n + k) c *= 2;
    long m = a->cap ? sc(216, (long)a->p, (long)a->cap, (long)c, 1, 0, 0) : sc(222, 0, (long)c, 3, 0x22, -1, 0);
    if (m < 0 && m > -4096) stop("no memory", "", m);
    a->p = (char *)m; a->cap = c;
  }
  size_t at = a->n; a->n += k; return at;
}

/* A hidden file, in the store or in /.l2s/old. */
typedef struct { u32 name, refs, next, old, seen, ok; } rec; /* refs: the names that the last walk found. seen: any walk found one. ok: nothing to do */
static arena names, recs, hash_, dirs;
static u32 nrec, hmask;
#define REC(i) ((rec *)recs.p + (i))
static u32 hashof(const char *s) { u32 h = 2166136261u; while (*s) h = (h ^ (unsigned char)*s++) * 16777619u; return h; }
static void add(const char *name, int old) {
  size_t k = sl(name) + 1, at = grow(&names, k); cp(names.p + at, name, k);
  grow(&recs, sizeof(rec)); rec *r = REC(nrec++); r->name = (u32)at; r->refs = r->seen = r->ok = 0; r->old = (u32)old; r->next = 0;
}
static void index_all(void) {
  u32 cap = 1024; while (cap < nrec * 2) cap *= 2;
  hmask = cap - 1; grow(&hash_, cap * 4ul);
  for (u32 i = 0; i < nrec; i++) { u32 *h = (u32 *)hash_.p + (hashof(names.p + REC(i)->name) & hmask); REC(i)->next = *h; *h = i + 1; }
}
static void ref(const char *name) { for (u32 i = ((u32 *)hash_.p)[hashof(name) & hmask]; i; i = REC(i - 1)->next) if (eq(names.p + REC(i - 1)->name, name)) { REC(i - 1)->refs++; REC(i - 1)->seen = 1; } }
static int hidden(const char *n) { size_t k = sl(n); return pre(n, ".l2s.") && !(k > 2 && eq(n + k - 2, ".n")); }

static char dents[1 << 16] __attribute__((aligned(8)));
static long links, folders;
static void list(long fd, int old) {
  long n;
  while ((n = sc(61, fd, (long)dents, sizeof dents, 0, 0, 0)) > 0)
    for (long o = 0; o < n; o += *(uint16_t *)(dents + o + 16)) if (hidden(dents + o + 19)) add(dents + o + 19, old);
  if (n < 0) stop("cannot read", "the store", n);
}
static void push(const char *dir, size_t dl, const char *name) {
  size_t k = sl(name);
  if (dl + k + 2 > PMAX) stop("the path is too long:", dir, 0);
  size_t at = grow(&dirs, dl + k + 2); cp(dirs.p + at, dir, dl); dirs.p[at + dl] = '/'; cp(dirs.p + at + dl + 1, name, k + 1);
}
/* A name that went away or changed its kind during the walk: ENOENT, ENOTDIR, ELOOP, EINVAL (readlinkat of no link). */
static int went(long e) { return e == -2 || e == -20 || e == -40 || e == -22; }
static long hold = 3 * 86400, began; /* [seconds], the time of the start */
static int ls, alone, again, met;    /* list; no program of the root runs; the second walk; the walk came by the store */
static u64 rdev, rino, sdev, sino;   /* the root and the store. A path can have more than one text, so they are compared as files */
/* A folder of the app with no r or no x lends them until the folders in it are read (stop gives them back too). Beside programs only a folder that
   did not change for [seconds] does, in the first walk, and a mode that a program set in between stays. "list" changes nothing. */
static struct { long fd, ct, ctn; u32 mode, set; } lent[16];
static int nlent;
static long at_fd(long nr, long fd, long b, long c) { /* chmod and open of the file of an O_PATH fd: a program can put another file at its path */
  char p[40] = "/proc/self/fd/", d[12]; size_t k = 14; int dn = 0; do { d[dn++] = (char)('0' + fd % 10); fd /= 10; } while (fd); while (dn) p[k++] = d[--dn];
  return sc(nr, FD_CWD, (long)p, b, c, 0, 0);
}
static void give_back(int n) {
  while (nlent > n) {
    fst st; nlent--;
    if (sc(79, lent[nlent].fd, (long)"", (long)&st, 0x1000, 0, 0) == 0 && st.ct == lent[nlent].ct && st.ctn == lent[nlent].ctn && (st.mode & 07777) == lent[nlent].set) at_fd(53, lent[nlent].fd, lent[nlent].mode, 0);
    sc(57, lent[nlent].fd, 0, 0, 0, 0, 0);
  }
}
static int lend(long fd, const fst *st) {
  if (ls || nlent == 16 || (!alone && began - st->ct < hold)) return 0;
  u32 set = (st->mode & 07777) | 0500; fst now;
  if (at_fd(53, fd, set, 0) || sc(79, fd, (long)"", (long)&now, 0x1000, 0, 0)) return 0;
  lent[nlent].fd = fd; lent[nlent].ct = now.ct; lent[nlent].ctn = now.ctn; lent[nlent].mode = st->mode & 07777; lent[nlent++].set = set; return 1;
}
static void walk(size_t from);
static void folder(const char *dir) {
  static char ln[PMAX];
  const size_t dl = sl(dir), from = dirs.n; const int depth = nlent; fst st;
  long fd = sc(56, FD_CWD, (long)dir, 040000 | 0100000 | 0x80000 /* O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC */, 0, 0, 0), n;
  if (went(fd)) return;
  if (fd == -13 || (fd >= 0 && sc(80, fd, (long)&st, 0, 0, 0, 0) == 0 && (st.mode & 0500) != 0500)) {
    if (again) { if (fd >= 0) sc(57, fd, 0, 0, 0, 0, 0); return; } /* the first walk read it, and no program can move a name in it */
    long p = sc(56, FD_CWD, (long)dir, 010000000 | 040000 | 0100000 | 0x80000 /* O_PATH */, 0, 0, 0);
    if (p >= 0 && sc(79, p, (long)"", (long)&st, 0x1000, 0, 0) == 0 && lend(p, &st)) { if (fd >= 0) sc(57, fd, 0, 0, 0, 0, 0); fd = at_fd(56, p, 040000 | 0x80000, 0); }
    else if (p >= 0) sc(57, p, 0, 0, 0, 0, 0);
  }
  if (fd < 0) stop("cannot open", dir, fd);
  const int in = st.dev == sdev && st.ino == sino; met |= in;
  folders++;
  while ((n = sc(61, fd, (long)dents, sizeof dents, 0, 0, 0)) > 0)
    for (long o = 0; o < n; o += *(uint16_t *)(dents + o + 16)) {
      const char *nm = dents + o + 19; unsigned char t = (unsigned char)dents[o + 18];
      if (eq(nm, ".") || eq(nm, "..")) continue;
      if (t == 0) { long e = sc(79, fd, (long)nm, (long)&st, NF, 0, 0); if (went(e)) continue; if (e) stop("cannot read", dir, e); t = (st.mode & 0170000) == 0040000 ? 4 : (st.mode & 0170000) == 0120000 ? 10 : 8; }
      if (t == 4 && !in) push(dir, dl, nm);
      if (t != 10 || (in && pre(nm, "tmp."))) continue; /* tmp.<tid>: the new text of a name that kept its old one (l2s_moved) */
      long m = sc(78, fd, (long)nm, (long)ln, PMAX - 1, 0, 0);
      if (went(m)) continue;
      if (m < 0) stop("cannot read a link in", dir, m);
      ln[m] = 0; links++;
      const char *b = base(ln);
      if (pre(b, ".l2s.") && !(in && eq(b, nm))) ref(b);
    }
  if (n < 0 && !went(n)) stop("cannot read", dir, n);
  sc(57, fd, 0, 0, 0, 0, 0);
  if (nlent > depth) { walk(from); give_back(depth); }
}
/* The folders of the list from [from] on, the last one first: the list stays short. */
static void walk(size_t from) {
  static char dir[PMAX];
  while (dirs.n > from) {
    size_t e = dirs.n - 1, s = e; while (s && dirs.p[s - 1]) s--;
    cp(dir, dirs.p + s, e - s + 1); dirs.n = s;
    folder(dir);
  }
}

/* [v], the POD_ROOT of a program, is the root or a folder in it (chroot). Yes also when the path is gone. */
static int in_root(char *v) {
  fst st;
  for (size_t i = 1; v[0]; i++) {
    const char c = v[i]; if (c && c != '/') continue;
    v[i] = 0; long e = sc(79, FD_CWD, (long)v, (long)&st, 0, 0, 0); v[i] = c;
    if (e == 0 && st.dev == rdev && st.ino == rino) return 1;
    if (!c) return e != 0;
  }
  return 1;
}
/* A program of the root that runs: 1. Every process of this user counts that runs the launcher, unless its environment names another root, and
   every one that it cannot look at, but its own parents. */
static int busy(void) {
  static char b[1 << 16]; long mine[64]; int nm = 0;
  long pid = sc(172, 0, 0, 0, 0, 0, 0); mine[nm++] = pid;
  for (long p = pid; nm < 64 && p > 1;) { /* the chain of parents, from /proc/<pid>/stat */
    char f[32] = "/proc/"; size_t k = 6; char d[12]; int dn = 0; for (long v = p; v; v /= 10) d[dn++] = (char)('0' + v % 10); while (dn) f[k++] = d[--dn]; cp(f + k, "/stat", 6);
    long fd = sc(56, FD_CWD, (long)f, 0x80000, 0, 0, 0), n = fd < 0 ? 0 : sc(63, fd, (long)b, 1000, 0, 0, 0); if (fd >= 0) sc(57, fd, 0, 0, 0, 0, 0);
    while (n > 0 && b[n - 1] != ')') n--;
    if (n <= 0) break;
    b[1000] = 0; const char *q = b + n + 3; p = 0; while (*q >= '0' && *q <= '9') p = p * 10 + (*q++ - '0');
    if (p) mine[nm++] = p;
  }
  long max = 32768; { long fd = sc(56, FD_CWD, (long)"/proc/sys/kernel/pid_max", 0x80000, 0, 0, 0), n = fd < 0 ? 0 : sc(63, fd, (long)b, 15, 0, 0, 0); if (fd >= 0) sc(57, fd, 0, 0, 0, 0, 0); if (n > 0) { max = 0; for (long i = 0; i < n && b[i] >= '0' && b[i] <= '9'; i++) max = max * 10 + (b[i] - '0'); } else if (pid > 32768) max = 4194304; }
  for (long p = 2; p <= max; p++) {
    if (sc(129, p, 0, 0, 0, 0, 0)) continue; /* kill(p, 0): not of this user, or gone */
    int own = 0; for (int i = 0; i < nm; i++) own |= mine[i] == p;
    char f[40] = "/proc/"; size_t k = 6; char d[12]; int dn = 0; for (long v = p; v; v /= 10) d[dn++] = (char)('0' + v % 10); while (dn) f[k++] = d[--dn];
    cp(f + k, "/exe", 5);
    long n = sc(78, FD_CWD, (long)f, (long)b, PMAX, 0, 0);
    for (int i = 0; n < 0 && i < nm; i++) own |= sc(131, mine[i], p, 0, 0, 0, 0) == 0; /* tgkill: a thread of a parent (the app, which hides its /proc) */
    if (n < 0) { if (own || sc(129, p, 0, 0, 0, 0, 0)) continue;
      cp(f + k, "/status", 8); long fd = sc(56, FD_CWD, (long)f, 0x80000, 0, 0, 0), m = fd < 0 ? 0 : sc(63, fd, (long)b, 2000, 0, 0, 0); if (fd >= 0) sc(57, fd, 0, 0, 0, 0, 0);
      int z = 0; b[m > 0 ? m : 0] = 0; for (const char *q = b; *q; q++) if (pre(q, "\nState:\tZ") || pre(q, "\nState:\tX")) z = 1;
      if (z) continue;
      return 1; }
    b[n] = 0; int la = 0; for (const char *q = b; *q; q++) if (pre(q, "sidepod-launch") || pre(q, "fastroot-launch")) la = 1; /* fastroot: a program of the version before 0.3 can still run after an update */
    if (!la || p == pid) continue;
    cp(f + k, "/environ", 9);
    long fd = sc(56, FD_CWD, (long)f, 0x80000, 0, 0, 0), have = 0;
    if (fd < 0) { if (sc(129, p, 0, 0, 0, 0, 0)) continue; return 1; }
    while (have < (long)sizeof b - 1 && (n = sc(63, fd, (long)(b + have), (long)sizeof b - 1 - have, 0, 0, 0)) > 0) have += n;
    sc(57, fd, 0, 0, 0, 0, 0); b[have] = 0;
    char *r = 0;
    for (int old = 1; old >= 0; old--) for (long i = 0; i < have; i += (long)sl(b + i) + 1) { const char *v = pod_var(b + i, old); if (v && pre(v, "ROOT=")) r = (char *)v + 5; }
    if (!r || in_root(r)) return 1;
  }
  return 0;
}
static long count_of(long d, const char *name, char *p, size_t sdl) { /* the count of a file of the store; 0: none. p: "<store>/" */
  (void)d; char v[16]; size_t k = sl(name); cp(p + sdl, name, k + 1);
  long n = sc(9, (long)p, (long)XN, (long)v, 15, 0, 0), c = 0;
  if (n <= 0) { cp(p + sdl + k, ".n", 3); n = sc(9, (long)p, (long)XN, (long)v, 15, 0, 0); p[sdl + k] = 0; }
  for (long i = 0; i < n && v[i] >= '0' && v[i] <= '9'; i++) c = c * 10 + (v[i] - '0');
  return c;
}
/* The count of a file with fewer than its names, or with none. One that is too high stays: a name can be where the walk does not look. */
static int count_set(char *p, size_t sdl, const char *name, long c) {
  char v[16]; int k = 0; char d[12]; int dn = 0; do { d[dn++] = (char)('0' + c % 10); c /= 10; } while (c); while (dn) v[k++] = d[--dn];
  size_t nl = sl(name); cp(p + sdl, name, nl + 1);
  fst st; if (sc(79, FD_CWD, (long)p, (long)&st, NF, 0, 0)) return 0;
  if ((st.mode & 0170000) == 0120000) {
    cp(p + sdl + nl, ".n", 3); long fd = sc(56, FD_CWD, (long)p, 0x80000 | 0100 | 1, 0600, 0, 0); if (fd < 0) return 0;
    long e = sc(7, fd, (long)XN, (long)v, k, 0, 0); sc(57, fd, 0, 0, 0, 0, 0); return e == 0;
  }
  long e = sc(6, (long)p, (long)XN, (long)v, k, 0, 0);
  if (e == -13 && sc(53, FD_CWD, (long)p, (st.mode & 07777) | 0200, 0, 0, 0) == 0) { e = sc(6, (long)p, (long)XN, (long)v, k, 0, 0); sc(53, FD_CWD, (long)p, st.mode & 07777, 0, 0, 0); }
  return e == 0;
}
static int move(long from, long to, const char *name) { /* the file and its count file; never over another one. 1: done */
  char n2[300]; size_t k = sl(name); if (k > 290) return 0;
  if (sc(276, from, (long)name, to, (long)name, 1 /* RENAME_NOREPLACE */, 0)) return 0;
  cp(n2, name, k); cp(n2 + k, ".n", 3); sc(276, from, (long)n2, to, (long)n2, 1, 0); return 1;
}
/* The hidden file [r] was still for [seconds]. The move to /.l2s/old set st_ctime. */
static int still(const rec *r, long dir, fst *st) {
  return sc(79, dir, (long)(names.p + r->name), (long)st, NF, 0, 0) == 0 && began - (r->old || st->ct > st->mt ? st->ct : st->mt) >= hold;
}
void pod_sweep(long argc, char **argv) {
  if (argc < 5) { out("usage: launch --sweep <root> <top> list|due|now|counts [seconds]\n"); end(2); }
  const char *root = argv[2], *top = argv[3], *mode = argv[4];
  if (argc > 5) { const char *q = argv[5]; for (hold = 0; *q >= '0' && *q <= '9' && q - argv[5] < 10; q++) hold = hold * 10 + (*q - '0'); if (*q || q == argv[5]) stop("no number of seconds:", argv[5], 0); }
  ls = eq(mode, "list"); const int due = eq(mode, "due"), counts = eq(mode, "counts");
  if (!ls && !due && !counts && !eq(mode, "now")) stop("unknown mode", mode, 0);
  static char store[PMAX + 300]; size_t rl = sl(root);
  if (root[0] != '/' || top[0] != '/' || rl > 1000) stop("no full path:", root, 0);
  cp(store, root, rl); cp(store + rl, "/.l2s", 6);
  long d = sc(56, FD_CWD, (long)store, 040000 | 0100000 | 0x80000, 0, 0, 0), t[2] = {0, 0}, t1[2]; fst st;
  if (d == -2) { out("sweep: no store\n"); end(0); }
  if (d < 0 || sc(80, d, (long)&st, 0, 0, 0, 0)) stop("cannot open", store, d);
  sdev = st.dev; sino = st.ino;
  if (sc(79, FD_CWD, (long)root, (long)&st, 0, 0, 0)) stop("cannot open", root, 0);
  rdev = st.dev; rino = st.ino;
  sc(113, 0, (long)t, 0, 0, 0, 0); began = t[0];
  long old = sc(56, d, (long)"old", 040000 | 0100000 | 0x80000, 0, 0, 0);
  if (old >= 0) list(old, 1);
  const int first = sc(79, d, (long)"swept", (long)&st, NF, 0, 0) != 0;
  if (due && !first && st.mt <= t[0] && t[0] - st.mt < (nrec ? hold : 14 * 86400L)) { out("sweep: not due\n"); end(0); }
  alone = !ls && !due;
  if (alone && (sc(32, d, 2 | 4 /* LOCK_EX|LOCK_NB */, 0, 0, 0, 0) || busy())) { out("sweep: busy\n"); end(3); }
  if (due) { sc(140, 0, 0, 19, 0, 0, 0); sc(30, 1, 0, 3 << 13, 0, 0, 0); } /* setpriority, ioprio_set: only what nobody else wants */
  list(d, 0); index_all();
  for (int pass = 0; pass < 2 - alone; pass++) {
    if (pass) { u32 i = 0; while (i < nrec && (REC(i)->seen || !still(REC(i), REC(i)->old ? old : d, &st))) i++; if (i == nrec) break; } /* no file to move or to delete */
    again = pass; links = folders = 0; for (u32 i = 0; i < nrec; i++) REC(i)->refs = 0;
    size_t k = sl(top); while (k > 1 && top[k - 1] == '/') k--; size_t at = grow(&dirs, k + 1); cp(dirs.p + at, top, k); dirs.p[at + k] = 0;
    walk(0);
  }
  if (!met) stop("the store is not in the folder that is searched:", top, 0);
  if (alone && busy()) { out("sweep: busy\n"); end(3); }
  /* The lock only now, for a short time and with a normal priority: each ln and rm of a hard link waits for it. So the counts are read before it. */
  size_t sdl = rl + 6; store[rl + 5] = '/';
  if (due) {
    for (u32 i = 0; i < nrec; i++) { rec *r = REC(i); if (r->seen && !r->old) { const char *nm = names.p + r->name; const long c = first && pre(nm, ".l2s.i") ? count_of(d, nm, store, sdl) : 0; r->ok = !c || c >= (long)r->refs; } }
    sc(30, 1, 0, 0, 0, 0, 0); sc(140, 0, 0, 0, 0, 0, 0);
    long e;
    while ((e = sc(32, d, 2 /* LOCK_EX */, 0, 0, 0, 0)) == -4) { } if (e) stop("no lock", store, e);
  }
  long moved = 0, mb = 0, gone = 0, gb = 0, back = 0, fixed = 0, young = 0;
  if (!ls && old < 0 && !counts) { sc(34, d, (long)"old", 0700, 0, 0, 0); old = sc(56, d, (long)"old", 040000 | 0100000 | 0x80000, 0, 0, 0); if (old < 0) stop("cannot make", "/.l2s/old", old); }
  for (u32 i = 0; i < nrec; i++) {
    rec *r = REC(i); const char *nm = names.p + r->name;
    if (r->ok) continue;
    if (r->old) {
      if (counts || ls || sc(79, d, (long)nm, (long)&st, NF, 0, 0) == 0) continue; /* the store has a file of that name again: in doubt it stays */
      if (!r->seen) {
        if (still(r, old, &st) && sc(35, old, (long)nm, 0, 0, 0, 0) == 0) { gone++; gb += st.blocks * 512; char n2[300]; size_t k = sl(nm); if (k < 290) { cp(n2, nm, k); cp(n2 + k, ".n", 3); sc(35, old, (long)n2, 0, 0, 0, 0); } }
        continue;
      }
      if (!move(old, d, nm)) continue;
      back++;
    }
    if (r->seen) { /* Beside programs a count only goes up, and a file with none gets none: a new name that the walk did not see would make it too low */
      long c; if (!ls && (counts || first || r->old) && pre(nm, ".l2s.i") && (c = count_of(d, nm, store, sdl)) < (long)r->refs && (alone || c)) fixed += count_set(store, sdl, nm, r->refs);
      continue;
    }
    if (counts) continue;
    if (!still(r, d, &st)) { young++; continue; }
    if (ls) { out(nm); out(" "); num(st.blocks * 512); out(" "); num(count_of(d, nm, store, sdl)); out(" "); num(st.ct); out("\n"); } else if (!move(d, old, nm)) continue;
    moved++; mb += st.blocks * 512;
  }
  if (!ls) {
    sc(35, d, (long)"op", 0, 0, 0, 0); /* a note of a killed process (translate.c l2s_note): the counts can be new now */
    if (!counts) { long f = sc(56, d, (long)"swept", 01 | 0100 | 0100000 | 0x80000, 0600, 0, 0); if (f >= 0) { sc(88, f, 0, 0, 0, 0, 0); sc(57, f, 0, 0, 0, 0, 0); } }
  }
  sc(113, 0, (long)t1, 0, 0, 0, 0);
  out("sweep: "); num(nrec); out(" files, "); num(links); out(" links, "); num(folders); out(" folders, "); num((t1[0] - t[0]) * 1000 + (t1[1] - t[1]) / 1000000);
  out(" ms; no name: "); num(moved); out(" ("); num(mb >> 20); out(" MB), too new: "); num(young); out(", deleted: "); num(gone); out(" ("); num(gb >> 20); out(" MB), back: "); num(back); out(", counts: "); num(fixed); out("\n");
  end(0);
}
