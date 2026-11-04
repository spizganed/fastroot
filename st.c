#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
int main(int c, char **v) { char b[64] = {0}; int fd = open("/etc/hostname", O_RDONLY); int n = fd < 0 ? -1 : read(fd, b, 63); printf("static: argc=%d read=%d '%s'", c, n, b); return 0; }
