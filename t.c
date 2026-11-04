#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
int main() {
  char b[256], l[256]; struct stat st;
  int fd = open("/etc/os-release", O_RDONLY);
  int n = read(fd, b, 20); close(fd);
  printf("open+read %d\nstat %d\naccess %d\n", n, stat("/etc", &st), access("/etc/passwd", R_OK));
  printf("cwd %s\nreadlink %zd\n", getcwd(b, sizeof b) ? "ok" : "fail", readlink("/proc/self/exe", l, sizeof l));
  FILE *f = fopen("/nonexistent", "r"); printf("fopen %p\n", (void *)f);
  return 0;
}
