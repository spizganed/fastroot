// fastroot: find the syscall number of a "svc #0" site in aarch64 code. Licence: Apache-2.0.
#include <stddef.h>
#include <stdint.h>

#define FR_SVC0 0xd4000001u
#define FR_LOOKBACK 12 /* instructions to look back for the write to x8 */

// movz w8|x8, #imm16 (shift 0): the number, or -1 for any other word.
static inline int fr_movz_x8(uint32_t w) {
  if ((w & 0x7fe0001fu) != 0x52800008u) return -1;
  return (w >> 5) & 0xffff;
}

// A rough test: does the word write to x8 in another way? Then a scan cannot know the number.
static inline int fr_writes_x8(uint32_t w) {
  uint32_t op = w >> 24;
  if ((op & 0x3e) == 0x28 && (w & 0x00400000) && ((w >> 10) & 0x1f) == 8) return 1; /* ldp: x8 is the second register */
  if ((w & 0x1f) != 8) return 0;
  if ((op & 0x3b) == 0x39 || (op & 0x3f) == 0x38) return (w & 0x00c00000) != 0; /* loads, also ldrsb, ldrsh and ldrsw; stores are not writes */
  if ((op & 0x3f) == 0x29) return (w & 0x00400000) != 0;
  return 1;
}

// The code after this word is not reached from it (b, br, ret), or x8 is lost (bl, blr).
static inline int fr_no_fall(uint32_t w) { return (w & 0x7c000000) == 0x14000000 || (w & 0xff9ffc1f) == 0xd61f0000; }

// code[j] is a "svc #0": the number from the "mov x8, #nr" before it, or -1 when x8 comes from a register.
static inline long fr_site_nr(const uint32_t *code, size_t j) {
  for (size_t k = 1; k <= FR_LOOKBACK && k <= j; k++) {
    int v = fr_movz_x8(code[j - k]);
    if (v >= 0) return v;
    if (fr_writes_x8(code[j - k]) || fr_no_fall(code[j - k])) break;
  }
  return -1;
}

// Two calls can share one svc (tail merge): a branch comes in between the "mov x8" that fr_site_nr found (number nr) and the svc, with another
// number. True for such a site: its number is not known. A patcher asks only for a site that it would leave alone. n: the words of the text.
#define FR_BRANCHES 256 /* the words before and after the svc where it looks for the branch */
static inline int fr_site_merged(const uint32_t *code, size_t n, size_t j, long nr) {
  size_t m = j; while (m && fr_movz_x8(code[m]) != nr) m--;
  size_t a = j > FR_BRANCHES ? j - FR_BRANCHES : 0, b = n - j > FR_BRANCHES ? j + FR_BRANCHES : n;
  for (size_t i = a; i < b; i++) {
    uint32_t w = code[i]; long d;
    if ((w & 0x1c000000) != 0x14000000) continue; /* no branch of any kind */
    if (w >> 26 == 5) d = (long)((int32_t)(w << 6) >> 6);                                            /* b */
    else if (w >> 24 == 0x54 || (w & 0x7e000000) == 0x34000000) d = (long)((int32_t)(w << 8) >> 13); /* b.cond cbz cbnz */
    else if ((w & 0x7e000000) == 0x36000000) d = (long)((int32_t)(w << 13) >> 18);                   /* tbz tbnz */
    else continue;
    long t = (long)i + d;
    if (t > (long)m && t <= (long)j && fr_site_nr(code, i) != nr) return 1;
  }
  return 0;
}
