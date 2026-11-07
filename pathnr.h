// fastroot: the aarch64 syscall numbers that the hook handles (paths and a few more). Licence: Apache-2.0.
static const int FR_PATHNR[] = {134, 135, 198, 204, 205, 206, 207, 208, 211, 212, 202, 29, 94, 209, 200, 203, 18, 42, 51, 58, 99, 293, 159, 158, 80, 55, 143, 144, 145, 146, 147, 148, 149, 150, 174, 175, 176, 177, 5, 8, 11, 14, 17, 27, 33, 34, 35, 36, 37, 38, 43, 45, 48, 49, 53, 54, 56, 78, 79, 88, 221, 276, 291, 437, 439, 61, 6, 9, 12, 15, 281, 452, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197};
#define FR_NPATH (sizeof FR_PATHNR / sizeof *FR_PATHNR)
