// fastroot: find the syscall number of a "svc #0" site in aarch64 code. Licence: AGPL-3.0-or-later.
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
  if ((w & 0x1f) != 8) return 0;
  uint32_t op = w >> 24;
  if ((op & 0x3b) == 0x39 || (op & 0x3f) == 0x38 || (op & 0x3f) == 0x29) return (w & 0x00400000) != 0; /* loads; stores are not writes */
  return 1;
}

// code[j] is a "svc #0": the number from the "mov x8, #nr" before it, or -1 when x8 comes from a register.
static inline long fr_site_nr(const uint32_t *code, size_t j) {
  for (size_t k = 1; k <= FR_LOOKBACK && k <= j; k++) {
    int v = fr_movz_x8(code[j - k]);
    if (v >= 0) return v;
    if (fr_writes_x8(code[j - k])) break;
  }
  return -1;
}
