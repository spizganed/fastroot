#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/auxv.h>
int main(int c, char **v) {
  char b[512]; ssize_t n = readlink("/proc/self/exe", b, sizeof b - 1); b[n > 0 ? n : 0] = 0;
  printf("argc=%d", c); for (int i = 0; i < c; i++) printf(" [%s]", v[i]);
  printf("\nexe=%s\nexecfn=%s\n", b, (char *)getauxval(AT_EXECFN));
  n = readlink("/usr/bin/ls", b, sizeof b - 1); printf("readlink /usr/bin/ls = %zd\n", n);
  n = readlink("/usr/lib/cargo/bin/coreutils/ls", b, sizeof b - 1); printf("readlink coreutils/ls = %zd\n", n);
  char *rp = realpath("/usr/bin/ls", 0); printf("realpath = %s\n", rp ? rp : "(null)");
  struct stat st; lstat("/usr/lib/cargo/bin/coreutils/ls", &st); printf("lstat mode %o nlink %lu\n", st.st_mode, (unsigned long)st.st_nlink);
  return 0; }
