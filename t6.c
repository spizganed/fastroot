#include <stdio.h>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <net/if.h>
int main() {
  struct ifaddrs *a, *p;
  if (getifaddrs(&a)) { perror("getifaddrs"); return 1; }
  for (p = a; p; p = p->ifa_next) {
    char b[64] = "-";
    if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET) inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, b, sizeof b);
    if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET6) inet_ntop(AF_INET6, &((struct sockaddr_in6 *)p->ifa_addr)->sin6_addr, b, sizeof b);
    printf("%s fam=%d %s flags=%x\n", p->ifa_name, p->ifa_addr ? p->ifa_addr->sa_family : -1, b, p->ifa_flags);
  }
  return 0;
}
