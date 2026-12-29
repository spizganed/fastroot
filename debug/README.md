# Debug probes

Small programs that print what sidepod shows them. Build them with `make debug` (on an arm64 machine: `make CC=gcc debug`).
Run them inside a Linux system under sidepod, and again under proot or a real Linux, and compare the output.
They check nothing by themselves: the test suite is `compat.sh` ([TESTING.md](../TESTING.md)).

| Probe | What it prints |
|---|---|
| `scan <elf>` | the `svc #0` sites of a program and the call number of each (the same scan as the shim) |
| `paths` | open, stat, access, getcwd and `/proc/self/exe` of a few system paths |
| `links` | symbolic links inside the root, `..` at the root, `chdir` into a link. It needs a small root of its own with `/etc/hello`, `/lnk`, `/lnk2`, `/bin/t2` and `/bin/script`: in a normal system it starts the real `script` and waits |
| `exe` | argv, `/proc/self/exe`, AT_EXECFN, `realpath` of a multi-call program (uutils) |
| `exec <c, f, s or a>` | `execl` after `clearenv`, `closefrom`, a full signal mask or a new variable |
| `pty` | the SELinux context, `/dev/ptmx`, `setsid`, `TIOCSCTTY`, `tcgetattr` |
| `ifaddrs` | `getifaddrs`: the fake netlink list (`lo`, `wlan0`) |
| `seccomp` | the system calls that the seccomp filter of the app kills (run it with no hook: under sidepod the hook answers first and the list stays empty; it also waits for ever at `pselect6`) |
| `static` | a static program: the static launcher path (`launch --static`) |
