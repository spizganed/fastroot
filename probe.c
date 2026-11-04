// Lists the syscalls that the seccomp filter of the app kills (SIGSYS). Run it through the launcher inside the app.
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>
#include <sys/syscall.h>
static volatile int hit;
static void h(int s, siginfo_t *si, void *u) { hit = 1; ((ucontext_t *)u)->uc_mcontext.regs[0] = -38; }
int main(void) {
  struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_sigaction = h; sa.sa_flags = SA_SIGINFO | SA_NODEFER; sigaction(SIGSYS, &sa, 0);
  static const int skip[] = {93, 94, 139, 220, 142, 104, 105, 106, 41, 40, 39, 91, 135, 133, 130, 131, 129, 117, 0};
  setvbuf(stdout, 0, _IONBF, 0); printf("blocked:");
  for (int nr = 0; nr <= 460; nr++) {
    int sk = 0; for (int i = 0; skip[i]; i++) if (skip[i] == nr) sk = 1;
    if (sk || nr == 63 || nr == 64 || nr == 57 || nr == 56) continue;
    hit = 0; syscall(nr, 0, 0, 0, 0, 0, 0);
    if (hit) printf(" %d", nr);
  }
  printf("\n"); return 0;
}
