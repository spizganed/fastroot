// sidepod: raw aarch64 syscalls. The shim cannot call libc inside the hook: the patched sites of libc would call the hook again.
// Licence: Apache-2.0.
static inline long sc(long n, long a, long b, long c, long d, long e, long f) {
  register long x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d, x4 __asm__("x4") = e,
                x5 __asm__("x5") = f, x8 __asm__("x8") = n;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8) : "memory");
  return x0;
}
/* Signals are blocked while a lock of the hook is held (not SIGSYS: the seccomp filter of Android sends it). A handler that makes a call which
   needs the lock of its own thread would wait for itself for ever, or see a half-written table. block returns the mask for restore. */
static inline uint64_t block(void) { uint64_t all = ~(1ULL << (31 - 1)), old = 0; sc(135, 0 /* SIG_BLOCK */, (long)&all, (long)&old, 8, 0, 0); return old; }
static inline void restore(uint64_t m) { sc(135, 2 /* SIG_SETMASK */, (long)&m, 0, 8, 0, 0); }
