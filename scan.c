// fastroot scanner: finds the "svc #0" sites in an aarch64 ELF and reads the syscall number
// from the "mov x8, #nr" (or "mov w8, #nr") before each site. No glibc offset table is needed.
// Build: aarch64-linux-gnu-gcc -O2 -o scan scan.c   Run: qemu-aarch64-static -L /usr/aarch64-linux-gnu ./scan <elf>
// Licence: AGPL-3.0-or-later.
#include <elf.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "scan.h"

int main(int argc, char **argv) {
  if (argc < 2) { fprintf(stderr, "usage: scan <elf>\n"); return 2; }
  int fd = open(argv[1], O_RDONLY);
  struct stat st;
  if (fd < 0 || fstat(fd, &st)) { perror(argv[1]); return 1; }
  uint8_t *m = mmap(0, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  if (m == MAP_FAILED) { perror("mmap"); return 1; }
  Elf64_Ehdr *eh = (Elf64_Ehdr *)m;
  if (st.st_size < sizeof *eh || memcmp(m, ELFMAG, 4) || eh->e_machine != EM_AARCH64) { fprintf(stderr, "not an aarch64 ELF\n"); return 1; }
  Elf64_Phdr *ph = (Elf64_Phdr *)(m + eh->e_phoff);
  int total = 0, known = 0;
  for (int i = 0; i < eh->e_phnum; i++) {
    if (ph[i].p_type != PT_LOAD || !(ph[i].p_flags & PF_X)) continue;
    uint32_t *code = (uint32_t *)(m + ph[i].p_offset);
    size_t n = ph[i].p_filesz / 4;
    for (size_t j = 0; j < n; j++) {
      if (code[j] != FR_SVC0) continue;
      total++;
      long nr = fr_site_nr(code, j);
      if (nr >= 0) known++;
      printf("0x%lx %ld\n", (unsigned long)(ph[i].p_vaddr + j * 4), nr);
    }
  }
  fprintf(stderr, "%d svc sites, %d with a known number\n", total, known);
  return 0;
}
