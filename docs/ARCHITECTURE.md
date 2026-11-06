# Architecture

fastroot runs the programs of a root file system (a Linux system in an app folder) so that they see that folder as
`/`. It does the job of proot with no ptrace.

## The parts

- `launch.c`, built as `fastroot-launch` (`libfastroot-launch.so` in the app): the launcher. It has no libc. It maps the
  loader of the root (`ld.so`), builds the stack as the kernel does, and jumps to the entry.
  `launch --static <program>` maps a static program (Go, busybox) and patches it (`static.c`).
- `libfastroot.so`: the shim. The loader preloads it into each program (`--preload`).
  - `scan.c`, `scan.h`: find the `svc #0` sites and the `mov x8, #nr` before each one.
  - `patch.c`, `stub.S`: put a branch to a stub at each site that makes a path call. The patched text goes into
    anonymous memory, and `mremap` puts it over the original pages.
  - `translate.c`: `fr_hook`, called by the stub. It rewrites path arguments (the root prefix, links resolved inside
    the root, `..` clamped at the root), and runs `execve` through the loader. It also fakes what an app cannot see:
    the root user, `/proc/stat` and friends, a NETLINK_ROUTE socket, link2symlink hard links, binds. A bind whose folder
    the root lacks is added to the listing of its parent (`getdents64`) and found by a lookup with a directory fd (`bind_by_name`).
- `termux/`: `fastroot-proot` takes the proot options of proot-distro, and `install.sh` sets `PD_PROOT_BIN`.
- `compat.sh`: 49 programs to run under fastroot. `bench/`: fastroot against proot, 29 tasks.
- Debug: `probe.c` lists the calls that the app filter blocks. `t*.c` are small tests.

## Main flow

1. The host (the MeowTTY app, `Userland.kt`) sets `FR_ROOT`, `FR_SHIM` and `FR_LIBPATH`. It runs
   `libfastroot-launch.so <root>/…/ld-linux-aarch64.so.1 --library-path … --preload <shim> <program>`.
2. The launcher maps the loader and jumps to it. The loader maps the program and the shim.
3. At load time the shim patches libc, ld.so and the main program.
4. A path call jumps to the stub, then to `fr_hook`. The hook makes the real call with the real path and gives back
   the result. A call that the app filter blocks gets ENOSYS, as with proot.
5. An `execve` of a program in the root goes again through the launcher and the loader, so the child is patched too.

## Why it is built this way

- **No ptrace.** proot stops each system call in a tracer process. That is slow on file work: `du` is 64 to 94 times
  faster with fastroot. The cost moves to the start of each program (the patch), so 200 starts of `/bin/true` are
  about as fast as proot.
- **A scan, not a table.** The `mov x8, #nr` before a site gives the call number. One build works for each glibc
  version.
- **Anonymous text and `mremap`.** SELinux of an app does not let a changed file page become executable again.
- **A launcher in the native library folder.** An app cannot `execve` a file of its data folder, but it can `execve`
  a file of its native library folder and map a data file with `PROT_EXEC`.
- **ENOSYS, not SIGSYS.** The seccomp filter of an app kills a blocked call. The launcher and the shim answer ENOSYS,
  so programs fall back as they do under proot.
- **proot stays.** A system with no glibc loader (Alpine) and a call with extra binds use proot. In MeowTTY the switch
  is Settings, Linux systems, "Fast files (fastroot)".
