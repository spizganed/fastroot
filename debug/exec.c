#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <signal.h>
int main(int c, char **v) {
  if (c > 1 && v[1][0] == 'c') clearenv();
  if (c > 1 && v[1][0] == 'f') closefrom(3);
  if (c > 1 && v[1][0] == 's') { sigset_t s; sigfillset(&s); sigprocmask(SIG_SETMASK, &s, 0); sigemptyset(&s); sigprocmask(SIG_SETMASK, &s, 0); }
  if (c > 1 && v[1][0] == 'a') { setenv("A", "b", 1); }
  execl("/bin/bash", "bash", "-c", "echo EXECL-OK", (char *)0);
  printf("execl failed: %s\n", strerror(errno));
  return 1;
}
