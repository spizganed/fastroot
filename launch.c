// sidepod launcher: runs a loader (ld.so, a static-PIE ELF) without execve of its file. Usage: launch <ld.so> <args...>.
// An app may not execve a file of its data folder (SELinux), but it may map it with PROT_EXEC. The launcher lives in the
// native library folder of the app, where execve is allowed. It maps the loader, builds the stack as the kernel does for
// "ld.so args" and jumps to the entry. No libc. Licence: Apache-2.0.
// "launch --static <program> <argv0> <args>": a static program (Go, busybox) has no loader. The launcher maps it, patches its
// syscall sites (static.c) and jumps to its entry.
// "launch --sweep <root> <top> <mode>": the sweep of the hard link store (sweep.c). It runs no program.
#include "env.h"
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned short u16;

static long sc(long n, long a, long b, long c, long d, long e, long f) {
  register long x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d, x4 __asm__("x4") = e,
                x5 __asm__("x5") = f, x8 __asm__("x8") = n;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8) : "memory");
  return x0;
}
void pod_log(const char *text); void pod_log_init(const char *v); void pod_log_sys(long nr, char *si); /* translate.c: POD_LOG */
static void __attribute__((cold, noinline)) die(const char *m) {
  pod_log(m);
  u64 n = 0; while (m[n]) n++;
  sc(64, 2, (long)m, n, 0, 0, 0); sc(94, 127, 0, 0, 0, 0, 0);
}

extern void pod_static_setup(char **envp, int kexec);
extern int pod_patch_map(u64 addr, u64 len, long fd, u64 off);
extern char pod_switch, pod_errs, pod_use_tpidr;
extern unsigned char pod_tab[512];
extern unsigned long *pod_auxv;
extern void pod_exec_mark(void);
extern void pod_sweep(long argc, char **argv);

typedef struct { unsigned char ident[16]; u16 type, machine; u32 version; u64 entry, phoff, shoff; u32 flags; u16 ehsize, phentsize, phnum, shentsize, shnum, shstrndx; } Ehdr;
typedef struct { u32 type, flags; u64 offset, vaddr, paddr, filesz, memsz, align; } Phdr;

// The seccomp filter of an app kills a program with SIGSYS when it makes a call that is not allowed. proot answers ENOSYS. So do we,
// from the first instruction. The handler stays installed when the loader runs. launch prints the number when POD_DEBUG is set.
static int dbg_on, novdso;
static const char *execfn; /* AT_EXECFN: POD_FN, the path of the execve; else POD_EXE */
void pod_errlog(long nr, long res, long a0, const char *path); /* translate.c */
int pod_sys_chain(int sig, char *si, char *uc); /* translate.c: the SIGSYS of a filter of the program goes to its handler */
static void on_sys(int sig, char *si, char *uc) {
  if (pod_sys_chain(sig, si, uc)) return;
  if (dbg_on) {
    char m[40] = "launch: ENOSYS for syscall "; u64 k = 27; int v = *(int *)(si + 24); char d[12]; int dn = 0;
    unsigned int uv = v < 0 ? 0u - (unsigned int)v : (unsigned int)v;
    if (v < 0) m[k++] = '-';
    do { d[dn++] = (char)('0' + uv % 10); uv /= 10; } while (uv);
    while (dn) m[k++] = d[--dn];
    m[k++] = '\n';
    sc(64, 2, (long)m, k, 0, 0, 0);
  }
  pod_log_sys(*(int *)(si + 24), si);
  pod_errlog(*(int *)(si + 24), -38, *(long *)(uc + 184), 0);
  *(long *)(uc + 184) = -38;
}

// POD_DEBUG: on SIGILL, SIGSEGV or SIGBUS print the signal, the pc and the line of /proc/self/maps that holds the pc.
static char altstack[65536];
static void __attribute__((cold, noinline)) on_crash(int sig, char *si, char *uc) {
  (void)si;
  u64 pc = *(u64 *)(uc + 184 + 31 * 8 + 8); /* regs[31] = sp, then pc */
  static char m[200]; const char *hd = "launch: signal "; u64 k = 0; while (hd[k]) { m[k] = hd[k]; k++; }
  m[k++] = '0' + sig / 10; m[k++] = '0' + sig % 10; m[k++] = ' '; m[k++] = 'p'; m[k++] = 'c'; m[k++] = '=';
  for (int sh = 60; sh >= 0; sh -= 4) m[k++] = "0123456789abcdef"[(pc >> sh) & 15];
  m[k++] = '\n';
  sc(64, 2, (long)m, k, 0, 0, 0);
  long fd = sc(56, -100, (long)"/proc/self/maps", 0, 0, 0, 0);
  static char buf[65536];
  long n = fd >= 0 ? sc(63, fd, (long)buf, sizeof buf - 1, 0, 0, 0) : 0;
  for (long i = 0, ls = 0; i < n; i++) {
    if (buf[i] != '\n') continue;
    u64 lo = 0, hi = 0; long j = ls;
    for (; j < i && buf[j] != '-'; j++) lo = lo * 16 + (buf[j] <= '9' ? buf[j] - '0' : buf[j] - 'a' + 10);
    for (j++; j < i && buf[j] != ' '; j++) hi = hi * 16 + (buf[j] <= '9' ? buf[j] - '0' : buf[j] - 'a' + 10);
    if (pc >= lo && pc < hi) { sc(64, 2, (long)buf + ls, i - ls + 1, 0, 0, 0); break; }
    ls = i + 1;
  }
  sc(94, 128 + sig, 0, 0, 0, 0, 0);
}

extern unsigned long pod_pg; /* translate.c: the page size */
#define PAGE pod_pg
#define PROT_R 1
#define PROT_W 2
#define PROT_X 4

static int streq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static int pre(const char *s, const char *p) { while (*p) if (*s++ != *p++) return 0; return 1; }

/* One ELF image, mapped as the kernel maps it. */
typedef struct { u64 base, entry, phdr, lo, hi; u16 phnum, phent; int sites; } Img;
static char hdr[64 + 65536]; /* the file header, then the program headers (the kernel takes up to 64 KB of them, at any place of the file) */
/* patch: 1 the main program (patch, and pod_switch when it has sites), 0 the loader (patch), -1 no patch (the old path). static_ok: ET_EXEC
   is allowed (a static program, or a program that is not PIE). */
static void map_elf(long fd, int patch, int static_ok, Img *im) {
  long got = sc(67, fd, (long)hdr, 4096, 0, 0, 0);
  if (got < (long)sizeof(Ehdr)) die("launch: short read\n"); /* pread64 */
  Ehdr *eh = (Ehdr *)hdr;
  if (eh->ident[0] != 0x7f || eh->ident[1] != 'E' || eh->machine != 183 || (eh->type != 3 && !(static_ok && eh->type == 2))) die("launch: not an aarch64 ELF that can run\n");
  long tl = (long)eh->phnum * (long)sizeof(Phdr);
  if (eh->phentsize != sizeof(Phdr) || tl > 65536) die("launch: bad program headers\n");
  if ((eh->phoff != 64 || 64 + tl > got) && sc(67, fd, (long)(hdr + 64), tl, (long)eh->phoff, 0, 0) != tl) die("launch: short read of the program headers\n");
  Phdr *ph = (Phdr *)(hdr + 64);
  u64 lo = ~0UL, hi = 0, al = PAGE;
  for (int i = 0; i < eh->phnum; i++) {
    if (ph[i].type != 1) continue;
    u64 a = ph[i].vaddr & ~(PAGE - 1), b = (ph[i].vaddr + ph[i].memsz + PAGE - 1) & ~(PAGE - 1);
    if (a < lo) lo = a;
    if (b > hi) hi = b;
    if (ph[i].align > al) al = ph[i].align;
  }
  u64 base = 0;
  if (eh->type == 3) {
    long m = sc(222, 0, hi - lo + al, 0, 0x22, -1, 0); /* a span with room to align the base */
    if (m < 0 && m > -4096) die("launch: no address space\n");
    u64 st = ((u64)m + al - 1) & ~(al - 1);
    if (st > (u64)m) sc(215, m, st - (u64)m, 0, 0, 0, 0); /* the room in front and behind goes back */
    if ((u64)m + hi - lo + al > st + hi - lo) sc(215, st + hi - lo, (u64)m + hi - lo + al - (st + hi - lo), 0, 0, 0, 0);
    base = st - lo;
  }
  for (int i = 0; i < eh->phnum; i++) {
    if (ph[i].type != 1) continue;
    int prot = (ph[i].flags & 4 ? PROT_R : 0) | (ph[i].flags & 2 ? PROT_W : 0) | (ph[i].flags & 1 ? PROT_X : 0);
    u64 a = base + (ph[i].vaddr & ~(PAGE - 1)), off = ph[i].offset & ~(PAGE - 1), len = ph[i].filesz + (ph[i].vaddr & (PAGE - 1));
    if (len && (u64)sc(222, a, len, prot, 0x12 /* PRIVATE|FIXED */, fd, off) != a) die("launch: mmap failed\n");
    if (ph[i].memsz > ph[i].filesz) {
      u64 end = base + ph[i].vaddr + ph[i].filesz, pg = (end + PAGE - 1) & ~(PAGE - 1), top = (base + ph[i].vaddr + ph[i].memsz + PAGE - 1) & ~(PAGE - 1);
      if ((ph[i].flags & 2) && pg > end) { char *z = (char *)end; for (u64 k = 0; k < pg - end; k++) z[k] = 0; }
      if (top > pg && (u64)sc(222, pg, top - pg, prot | PROT_W, 0x32 /* PRIVATE|FIXED|ANON */, -1, 0) != pg) die("launch: bss failed\n");
    }
  }
  /* The gaps between the segments go back, as the kernel leaves them. The stub areas can then go there. Without it the span keeps them
     reserved: agy (182 MB of text, 117 MB of data above it) found no free place in reach of the top of its text, and 133 sites made native
     path calls ("mkdir /root: read-only file system"). The ELF spec puts PT_LOAD in vaddr order. */
  if (eh->type == 3) {
    u64 prev = 0;
    for (int i = 0; i < eh->phnum; i++) {
      if (ph[i].type != 1) continue;
      u64 a = base + (ph[i].vaddr & ~(PAGE - 1)), b = base + ((ph[i].vaddr + ph[i].memsz + PAGE - 1) & ~(PAGE - 1));
      if (prev && a > prev) sc(215, prev, a - prev, 0, 0, 0, 0);
      if (b > prev) prev = b;
    }
  }
  /* All segments are mapped: the stubs go next to the text, not over a segment. A text with the w flag is not patched (B35: a copy
     would lose the writes). The site cache of pod_patch_map knows the file. */
  int sites = 0;
  for (int i = 0; i < eh->phnum && patch >= 0; i++) {
    if (ph[i].type != 1 || !(ph[i].flags & 1) || (ph[i].flags & 2) || !ph[i].filesz) continue;
    u64 a = base + (ph[i].vaddr & ~(PAGE - 1)), off = ph[i].offset & ~(PAGE - 1), len = ph[i].filesz + (ph[i].vaddr & (PAGE - 1));
    int d = pod_patch_map(a, len, fd, off);
    if (d < 0) die("launch: cannot patch the program\n");
    sites += d;
  }
  if (patch == 1 && sites) pod_switch = 1; /* a main program with sites (Go, Bun) has small stacks: the hook gets a stack of its own */
  im->base = base; im->entry = base + eh->entry; im->phnum = eh->phnum; im->phent = eh->phentsize; im->lo = base + lo; im->hi = base + hi; im->sites = sites;
  im->phdr = 0;
  for (int i = 0; i < eh->phnum; i++) if (ph[i].type == 6 /* PT_PHDR */) im->phdr = base + ph[i].vaddr;
  for (int i = 0; i < eh->phnum && !im->phdr; i++) if (ph[i].type == 1 && eh->phoff >= ph[i].offset && eh->phoff < ph[i].offset + ph[i].filesz) im->phdr = base + ph[i].vaddr - ph[i].offset + eh->phoff;
}

void __attribute__((used)) start_c(u64 *sp) {
  long argc = (long)sp[0];
  char **argv = (char **)(sp + 1);
  char **envp = argv + argc + 1;
  char **ep = envp;
  const char *e_log = 0, *e_kexec = 0, *e_sw = 0, *e_comm = 0, *e_exe = 0, *e_fn = 0, *e_trap = 0;
  while (*ep) ep++;
  for (int old = 1; old >= 0; old--) for (char **v = envp; *v; v++) { /* the old names first: a new one wins (env.h) */
    const char *q = pod_var(*v, old);
    if (!q) continue;
    if (pre(q, "DEBUG=")) dbg_on = 1;
    else if (pre(q, "LOG=")) e_log = q + 4;
    else if (pre(q, "NOVDSO=")) novdso = 1;
    else if (pre(q, "KEXEC=")) e_kexec = q + 6;
    else if (pre(q, "SWITCH=")) e_sw = q + 7;
    else if (pre(q, "COMM=")) e_comm = q + 5;
    else if (pre(q, "EXE=")) e_exe = q + 4;
    else if (pre(q, "FN=")) e_fn = q + 3;
    else if (pre(q, "TRAP=")) e_trap = q + 5;
  }
  u64 *aux = (u64 *)(ep + 1);
  for (u64 *a = aux; a[0]; a += 2) if (a[0] == 6 /* AT_PAGESZ */ && a[1] >= 4096) pod_pg = a[1];
  if (argc < 2) die("usage: launch <ld.so> <args>\n");
  pod_log_init(e_log);
  if (streq(argv[1], "--sweep")) pod_sweep(argc, argv); /* sweep.c */
  { u64 act[4] = {(u64)on_sys, 4 | 0x40000000, 0, 0}; sc(134, 31, (long)act, 0, 8, 0, 0); } /* rt_sigaction(SIGSYS) */
  if (dbg_on) { u64 ss[3] = {(u64)altstack, 0, sizeof altstack}; sc(132, (long)ss, 0, 0, 0, 0, 0); /* sigaltstack: a stack overflow can still be reported */
    u64 act[4] = {(u64)on_crash, 4 | 0x40000000 | 0x08000000, 0, 0}; sc(134, 4, (long)act, 0, 8, 0, 0); sc(134, 11, (long)act, 0, 8, 0, 0); sc(134, 7, (long)act, 0, 8, 0, 0); }
  /* The forms of the command line:
       launch <ld.so> <args>                          the loader as a program (the old path: --library-path, --preload)
       launch --static <program> <argv0> <args>       a program with no loader (Go, busybox)
       launch --exec <ld.so> <program> <argv0> <args> kexec: the program and its loader, as the kernel maps them (the default)
     Unless POD_KEXEC=0, the first form "ld.so [--library-path L] [--preload S] [--argv0 A] <program> <args>" runs as --exec (the first
     process of the app starts this way). */
  const char *st = argv[1], *loader = 0, *prog;
  long pargc; char **pargv;
  int kexec = !(e_kexec && e_kexec[0] == '0'); /* on by default; POD_KEXEC=0: the old path */
  if (argc >= 4 && streq(st, "--static")) { prog = argv[2]; pargc = argc - 3; pargv = argv + 3; }
  else if (argc >= 5 && streq(st, "--exec")) { loader = argv[2]; prog = argv[3]; pargc = argc - 4; pargv = argv + 4; kexec = 1; }
  else if (kexec) {
    long i = 2; const char *a0 = 0;
    while (i < argc && argv[i][0] == '-' && argv[i][1] == '-') {
      if (streq(argv[i], "--argv0") && i + 1 < argc) a0 = argv[i + 1];
      i += streq(argv[i], "--library-path") || streq(argv[i], "--preload") || streq(argv[i], "--argv0") || streq(argv[i], "--audit") ? 2 : 1;
    }
    if (i >= argc) die("launch: no program\n");
    loader = argv[1]; prog = argv[i];
    if (a0) argv[i] = (char *)a0; /* the program sees argv0 as argv[0] */
    pargc = argc - i; pargv = argv + i;
  } else { prog = argv[1]; pargc = argc - 1; pargv = argv + 1; }
  int engine = loader || prog != argv[1]; /* the launcher holds the hook: a static program, or kexec */
  if (engine) { pod_static_setup(envp, kexec); pod_switch = !pod_errs || e_sw != 0; } /* the hook on a stack of its own (translate.c) */
  { /* the name of the process: POD_COMM (the file of execve, translate.c), else the last part of POD_EXE */
    const char *cm = e_comm, *ex = e_exe;
    execfn = e_fn ? e_fn : ex;
    if (!cm && ex) { cm = ex; for (const char *q = ex; *q; q++) if (*q == '/' && q[1]) cm = q + 1; }
    if (cm && *cm) { char nm[16]; int k = 0; while (cm[k] && cm[k] != '/' && k < 15) { nm[k] = cm[k]; k++; } nm[k] = 0; sc(167, 15, (long)nm, 0, 0, 0, 0); } /* PR_SET_NAME */
  }
  long fd = sc(56, -100, (long)prog, 0x80000, 0, 0, 0); /* openat O_RDONLY|O_CLOEXEC */
  if (fd < 0) die("launch: cannot open the program\n");
  Img pm, lm = {0, 0, 0, 0, 0, 0, 0, 0};
  map_elf(fd, engine ? 1 : -1, engine, &pm); /* the old path maps the loader as the program, with no patch (the shim patches) */
  sc(57, fd, 0, 0, 0, 0, 0);
  if (loader) {
    long lf = sc(56, -100, (long)loader, 0x80000, 0, 0, 0);
    if (lf < 0) die("launch: cannot open the loader\n");
    map_elf(lf, 0, 0, &lm);
    sc(57, lf, 0, 0, 0, 0, 0);
    if (engine && !pm.sites) pod_use_tpidr = 1; /* glibc dynamic binary with no raw svc in main: unique tpidr_el0 per thread */
  }
  if (kexec && pod_errs && !pod_switch) {
    for (int i = 0; i < 512; i++) if (i != 220 && i != 435 && i != 139 && i != 93 && i != 94) pod_tab[i] = 1;
    pod_tab[220] = pod_tab[435] = 2;
  }
  /* The new stack goes below this one: argc, argv, env, auxv with the entries of the program (and its loader). */
  u64 na = 0; while (aux[2 * na]) na++;
  u64 words = 1 + pargc + 1 + (u64)(ep - envp) + 1 + 2 * (na + 8);
  u64 *nsp = (u64 *)(((u64)sp - 16384 - words * 8) & ~15UL);
  u64 *w = nsp;
  *w++ = pargc;
  for (long i = 0; i < pargc; i++) *w++ = (u64)pargv[i];
  *w++ = 0;
  for (char **e = envp; *e; e++) *w++ = (u64)*e;
  *w++ = 0;
  u64 *nauxv = w;
  for (u64 i = 0; i < na; i++) {
    u64 t = aux[2 * i];
    if (t == 3 || t == 4 || t == 5 || t == 7 || t == 9 || t == 31) continue;
    if (t == 33 && novdso) continue; /* AT_SYSINFO_EHDR */
    *w++ = t; *w++ = aux[2 * i + 1];
  }
  *w++ = 3; *w++ = pm.phdr;
  *w++ = 4; *w++ = pm.phent;
  *w++ = 5; *w++ = pm.phnum;
  *w++ = 7; *w++ = lm.base; /* AT_BASE: the loader, 0 without one */
  *w++ = 9; *w++ = pm.entry;
  *w++ = 31; *w++ = (u64)(execfn ? execfn : prog); /* AT_EXECFN: the path in the root, not the loader on the phone. Without it: the phone path */
  *w++ = 0; *w++ = 0;
  if (engine) pod_auxv = nauxv; /* /proc/self/auxv shows this one */
  /* POD_TRAP=1: the hook blocked SIGTRAP for the exec (translate.c do_execve). The SIGTRAP of the exec for a tracer (gdb) comes now,
     with the program and its loader mapped and the auxv of the program in pod_auxv. On the old path the shim unblocks it. */
  if (engine && e_trap) { u64 t = 1UL << 4; sc(135, 1 /* SIG_UNBLOCK */, (long)&t, 0, 8, 0, 0); }
  if (engine) pod_exec_mark(); /* a tracer with PTRACE_O_TRACEEXEC gets the exec event here (translate.c trace_exec) */
  u64 entry = loader ? lm.entry : pm.entry;
  __asm__ volatile("mov sp, %0\n\tmov x0, xzr\n\tbr %1" : : "r"(nsp), "r"(entry) : "memory");
  for (;;) { }
}

#ifdef POD_PIE
/* The test build (make sidepod-launch-pie): a static-PIE that the launcher of the app maps as its "ld.so" (POD_VIA), so a new launcher
   runs in the app with no APK. It applies its own R_AARCH64_RELATIVE entries before other code runs. */
extern u64 _DYNAMIC[] __attribute__((visibility("hidden")));
extern char __ehdr_start[] __attribute__((visibility("hidden")));
void __attribute__((used)) pod_reloc(void) {
  u64 base = (u64)__ehdr_start, rela = 0, sz = 0;
  for (u64 *d = _DYNAMIC; d[0]; d += 2) { if (d[0] == 7) rela = d[1]; else if (d[0] == 8) sz = d[1]; }
  for (u64 *r = (u64 *)(base + rela); r < (u64 *)(base + rela + sz); r += 3) if ((u32)r[1] == 1027) *(u64 *)(base + r[0]) = base + r[2];
}
__asm__(".globl _start\n_start:\n\tmov x19, sp\n\tbl pod_reloc\n\tmov x0, x19\n\tbl start_c\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tbl start_c\n");
#endif
