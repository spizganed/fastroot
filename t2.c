#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
static void show(const char *p) { char b[64] = {0}; int fd = open(p, O_RDONLY); int n = fd < 0 ? -1 : read(fd, b, 63); printf("open %-12s -> %d '%s'\n", p, n, n > 0 ? strtok(b, "\n") : ""); if (fd >= 0) close(fd); }
int main(int c, char **v) {
  char b[256]; struct stat st;
  if (c > 1) { printf("child argv0=%s argc=%d\n", v[0], c); return 0; }
  show("/etc/hello"); show("/lnk/file"); show("/lnk2/file"); show("/data/../etc/hello"); show("/nonexistent");
  printf("stat /lnk %d\n", lstat("/lnk", &st)); printf("lstat is link %d\n", S_ISLNK(st.st_mode));
  ssize_t n = readlink("/lnk", b, sizeof b - 1); b[n > 0 ? n : 0] = 0; printf("readlink /lnk = %s\n", b);
  chdir("/lnk"); printf("cwd %s\n", getcwd(b, sizeof b)); show("file");
  n = readlink("/proc/self/exe", b, sizeof b - 1); b[n > 0 ? n : 0] = 0; printf("exe %s\n", b);
  if (!fork()) { execl("/bin/t2", "t2", "x", (char *)0); _exit(9); }
  int s; wait(&s); printf("child status %d\n", WEXITSTATUS(s));
  if (!fork()) { execl("/bin/script", "script", "y", (char *)0); _exit(9); }
  wait(&s); printf("script status %d\n", WEXITSTATUS(s));
  return 0;
}
