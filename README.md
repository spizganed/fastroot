# fastroot

Private repo until the public release of MeowTTY. License: Apache-2.0 (`LICENSE`). A copy keeps the `NOTICE` file and the credit; a fork has its own name.
The MeowTTY app uses this repo as the folder `tools/fastroot` (a git submodule).

A proot replacement with no ptrace. It runs a program of a root file system (a Linux system in the app) so that the program sees the root as "/".

Status (2026-11-07): in use behind a switch in MeowTTY (Settings, Linux systems, "Fast files (fastroot)"). `compat.sh` runs 66 checks; all pass in the Dev app (Ubuntu). `docs/ARCHITECTURE.md` has the parts and the reasons. `docs/GAPS.md` lists what differs from Linux and how to find it (`FR_ERRS`).
Speed on 75 378 files: `find` 0.16 to 0.37 s (native 0.36 s), `du` 0.44 s (native 0.26 s).

## How it works

- `libfastroot.so` is an `LD_PRELOAD` shim. At load time it patches the `svc #0` sites of libc and ld.so that make a path call (`patch.c`, `stub.S`, `scan.h`).
  The scan reads `mov x8, #nr` before each site. No table for each glibc version is needed.
- The patched site jumps to a stub. The stub calls `fr_hook` (`translate.c`). The hook rewrites the path argument: root prefix, symbolic links resolved inside the root, `..` clamped at the root.
- `execve` runs the loader of the root (`ld.so --library-path ... --preload shim program`). The kernel would look for the loader outside the root. Scripts (`#!`) are handled in the hook.
- A page that holds a site is copied into anonymous memory, patched there, and `mremap` puts it over the original page (only these pages: a text of 337 MB with a few thousand sites copies a few MB). SELinux of an app does not allow a modified file page to become executable again.
- Links of `--link2symlink` (`.l2s.NAME`) look like files: no `readlink`, `lstat` follows them.
- `/proc/self/exe` shows the path that the caller gave to `execve`, not the loader.

## Use

Set `FR_ROOT` (the root directory), `FR_SHIM` (the path of `libfastroot.so`) and `FR_LIBPATH` (library directories of the root, as real paths). Then run the loader of the root:

    $FR_ROOT/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 --library-path $FR_LIBPATH --preload $FR_SHIM $FR_ROOT/usr/bin/bash

`FR_DEBUG=1` prints the patch counts. `FR_TRACE=1` prints each path call.

## Build and test

`make` needs `aarch64-linux-gnu-gcc`. `make test` runs a small test with `qemu-aarch64-static`.

## In the app (Dev app, 2026-11-04)

`Userland.kt` starts fastroot instead of proot when the file `files/fastroot-on` exists, the APK has `libfastroot.so` and
`libfastroot-launch.so` (`make -C tools/fastroot install-app` puts them in `jniLibs`), and the system has a glibc loader.
It is off by default. The app cannot `execve` a file of its data folder (SELinux), so `launch.c` maps the loader and jumps to it.
The seccomp filter of an app kills a call that it blocks (SIGSYS); the launcher and the shim answer ENOSYS, like proot.
The shim also answers for `getuid` and friends (the root user), `ioctl` TCGETS2 (blocked in an app), `SO_PEERCRED`, unix socket paths and binds.

Works in the app: agentd, tmux sessions, bash, node, python3, git. The agentd protocol tests give the same result as with proot (5 of 16 fail with both).
Two causes took long to find: python and gcc are not PIE and want the addresses at 0x400000, so the launcher is linked at 0x1000000000;
and the app filter answers ENOSYS for `accept` (202), which the hook turns into `accept4`.
Debug tools: `FR_DEBUG=1` (patch counts, blocked calls), `FR_TRACE=<file>` (each hooked call with its pid, exits with the module and offset, crashes), `FR_ERRS=<file>` (each ENOSYS, EPERM and EACCES; `bench/errs.py` counts them), `probe.c` (lists the calls the app filter blocks: 18, 42, 51, 58), `t5.c` (pty test).

## Open

- Netlink: a fake NETLINK_ROUTE socket answers the link and address dumps (`getifaddrs`, node `os.networkInterfaces`, Go `net.Interfaces`): `lo` and one `wlan0` with the address of the phone. A route dump gives only the end mark; a route lookup for one IPv4 address (`RTM_GETROUTE`, `ip route get`) gets one `RTM_NEWROUTE` (interface 2, the phone address as source; interface 1 for 127.x) and the ack, and IPv6 gets ENETUNREACH; there are no notifications. A program can send its requests with `write()` (Firefox does): the shim patches the `write` sites too, but `fr_tab[64]` stays 0 until the first fake socket exists, so no other program pays for it (400 000 one-byte writes: 0.25 s with and without). Was: Firefox wrote the route lookup, nothing answered, the Socket Thread blocked in `read` and every HTTPS page hung (HTTP worked). Is: the answer; `compat.sh` check `netlink-route`. Was: a Go program opened and closed a socket for each request, the fd number came back, and the table held the old entry first, so the second request went to the real kernel (EINVAL: tailscaled did not start). Is: `purge_fake` removes entries of closed fds when a socket opens, and `is_fake` checks the entries that follow a dead one.
- Other legacy calls that the app filter answers with ENOSYS may exist (accept was one). `probe.c` finds only the calls that kill a process.
- Raw syscalls in the main program (Zig, Bun, Rust): `patch.c` patches the main program too, not only libc and ld.so. OpenCode (Bun) needed it: its `statx` saw the real file system. `FR_TRACE` prints the result of a path call (`  = -17`).
- SIGSYS: a program must not replace the ENOSYS handler or block the signal. `rt_sigaction` and `rt_sigprocmask` are hooked for that. Was: `bash -i` set its own SIGSYS handler and died on a blocked call (Codex start script, `exec $SHELL`). `FR_ALL=1` hooks every syscall site (a trace then shows the last call before a crash).
- Binds (`/dev/shm`, `/sdcard`): a link of `--link2symlink` as the last name is followed. `sem_open` links in `/dev/shm` and opens with `O_NOFOLLOW` (Python `multiprocessing`). `/proc/self/exe` shows the file after its symbolic links (Firefox).
- Static programs (Go, busybox) and Go programs with glibc (Syncthing): no proot. `execve` of a static ELF runs `launch --static <program> <argv0> <args>` (`launch.c`, `static.c`). The launcher maps the ELF (the executable segments in anonymous memory), patches the `svc #0` sites of the program like the shim does for libc, and jumps to its entry. A Go program has stacks of 2 KiB to 16 KiB, so the hook runs on a stack of its own for each thread (`fr_switch`, `fr_stack_for`: the key is the thread pointer; a vfork child has the one of its parent, which sleeps). The shim does the same for a dynamic program whose main program has syscall sites (`fr_switch` is set then).
- The stub keeps the return address in x16 and uses no stack for a call that takes no path. A program can share its stack with a child (vfork through `clone`), and a frame on it would break. A path call gets a frame of 160 bytes on the caller stack; no FP register is saved (`fr_hook` is built with `-mgeneral-regs-only`). A patched site clobbers x16 and x17.
- The static launcher has no libc: `static.c` has `memset`, `memcpy` and `memmove`; the build uses `-mno-outline-atomics`.
- O_TMPFILE: `openat` answers EOPNOTSUPP. Qt (KConfig, QSaveFile) then uses a named temp file. Before, `linkat("/proc/self/fd/N")` made a dangling link and Plasma lost its config.
- Hard links: `ln` works as proot `--link2symlink` does. The xattr `user.fr.nlink` of the hidden file keeps the count: `stat` shows it, and the last `unlink` deletes the file. A link that proot made shows the count of its name; its hidden file stays.
- The fake root: `chown` keeps the owner in the xattr `user.fr.owner`, and `stat` shows it (a file with a stored owner has the shared group of the app as a mark, so other files cost nothing). The ids and the groups of `setuid` and `setgroups` go through `execve` (`FR_IDS`). A call of the root that gets EACCES runs again with the owner bits it needs. With `FR_DAC=1`, a fake user other than root gets the rights of the mode bits, as on Linux (`docs/GAPS.md`).
- SysV IPC (`sysv.c`): shared memory, semaphores and message queues are files in `/dev/shm/.fr-sysv` of the root, mapped by each process. PostgreSQL 18 runs on it.
- `clone`, `clone3` and `rt_sigreturn` called through a generic wrapper such as `syscall()` break: the stub frame is on the stack.
- AT_EXECFN and `/proc/self/maps` show paths in the root (`/proc` files that show fastroot are memfds: `cmdline`, `maps`, `environ`, `status`). `getcwd` in a bound folder shows the phone path.
- `chroot` gives the process and its programs a new root (`FR_ROOT`, `FR_LIBPATH`).
- Tested 2026-11-05 in the Dev app (Ubuntu 26.04, a copy of the main system): Syncthing (GUI, relay, folder scan and file watcher), tailscaled with headscale as the control server (two nodes, direct ping 2 ms, Tailscale SSH with and without a pty), headscale itself. compat.sh on Debian 13: 34 pass.
- Not tested: the desktop under load, Fedora, Alpine, the speed of a real agent session.
- The app switch is the file `files/fastroot-on`, set by the Settings switch. It is off by default; the default is decided after more use.

## Benchmarks (bench/)

fastroot against proot, on the same Linux system of the MeowTTY Dev app, through `adb run-as`. 29 tasks: file work (tree, find,
du, unpack, rm, rg), packages (dpkg, npm ci), program starts (true, python3, node, agent CLIs), git, Firefox, ffmpeg (control),
and builds in C, C++, Rust, Go, Java, TypeScript, Python, C# and Kotlin/Android. No task uses the network.

1. `bash bench/bench.sh setup` once (network; tools and sources at fixed versions). Only the Gradle step is heavy.
2. `bash bench/bench.sh [-n 3] [-m proot,fastroot] [task...]`: a Markdown table, the median of each task. Raw times go to `bench/results/`.
3. `-s libfastroot.so` tests a new build of the shim without an app build.

Run it only when the phone is free: the builds use all cores, and Gradle uses up to 1 GB.
`python3 bench/merge.py 'bench/results/*.tsv'` joins several runs into one table.

### Results (preliminary, 2026-11-06)

Nothing Phone 3a, MeowTTY Dev app, Ubuntu 26.04, fastroot at the commit `6539f6d` or the commit before it (see below). The median of 3 runs for each task (the Gradle
build of MeowTTY: 1 run; Firefox: with the variables below). Raw runs: `bench/data/2026-11-06-preliminary.tsv`.

**These numbers are preliminary.** A video played on the phone during the whole run and other apps ran in the background, so each
time can be off by some percent. Trust the large ratios (file work, git, packages). A ratio between 0.8x and 1.3x is inside the noise.
The tasks from tree to ffmpeg (except npm-ci) ran with the shim of the commit `1c65bdc`; npm-ci and the build tasks with the fix `6539f6d`.

| Task | proot | fastroot | Speed-up |
|---|---:|---:|---:|
| tree | 133.1 s | 6.2 s | 21.3x |
| find | 87.1 s | 920 ms | 94.7x |
| du | 71.1 s | 918 ms | 77.4x |
| untar | 93 ms | 54 ms | 1.7x |
| rm | 74 ms | 41 ms | 1.8x |
| rg | 3.4 s | 201 ms | 17.1x |
| dpkg | 35.1 s | 7.1 s | 4.9x |
| npm-ci | 8.8 s | 3.7 s | 2.3x |
| true-200 | 2.1 s | 2.4 s | 0.9x |
| python-20 | 2.4 s | 1.1 s | 2.2x |
| node-20 | 4.7 s | 3.5 s | 1.3x |
| agent-cli | 2.2 s | 4.0 s | 0.5x |
| git-clone | 2.6 s | 887 ms | 2.9x |
| git-status | 1.2 s | 321 ms | 3.6x |
| git-checkout | 1.7 s | 215 ms | 7.8x |
| git-log | 2.4 s | 734 ms | 3.3x |
| firefox | 3.6 s | 1.6 s | 2.2x |
| ffmpeg | 2.4 s | 2.0 s | 1.2x |
| c-lua | 6.3 s | 4.6 s | 1.4x |
| c-sqlite | 182.1 s | 163.5 s | 1.1x |
| cpp-fmt | 203.7 s | 195.8 s | 1.0x |
| rust-ripgrep | 86.2 s | 82.8 s | 1.0x |
| go-fzf | 30.6 s | 15.6 s | 2.0x |
| java-commons-lang | 11.7 s | 9.5 s | 1.2x |
| ts-vite | 9.9 s | 5.7 s | 1.7x |
| python-pyyaml | 11.0 s | 4.3 s | 2.6x |
| csharp-dotnet | 12.1 s | 3.6 s | 3.4x |
| kotlin-android | 487.1 s | 470.6 s | 1.0x |

How to read it:
- **File work is where fastroot wins** (find 95x, du 77x, tree 21x, rg 17x, git 3 to 8x, dpkg 5x): proot stops at each file call.
- **Compilers hide the gain** (C, C++, Rust, the Gradle build, about 1.0x to 1.4x): their time is the CPU, not the file calls.
- **Starting programs is the weak point**: `/bin/true` 200 times 0.9x, an agent CLI start 0.5x (fastroot is slower). The launcher and
  the patch of each new program cost time on every `exec`. This is the first speed target.
- **Firefox needs two settings.** Android's SELinux denies reopening a memfd through `/proc/self/fd`, so Firefox 157 and later crash their
  content processes with "Shared memory PlatformHandle is not safe to map" (proot and fastroot alike). With `MOZ_SHM_NO_SEALS=1` and the
  `MOZ_DISABLE_*_SANDBOX` variables, the headless screenshot works: proot 3.6 s, fastroot 1.6 s. The benchmark sets them; the desktop does too.
- `c-lua`, `c-sqlite` and all other build tasks failed under fastroot before `6539f6d`: `cp -a folder/.` printed an error
  (the xattr calls of the `l` family were not hooked). The benchmark found it.

## Termux (drop-in proot for proot-distro)

One line, after the public release (it needs `libfastroot.so`, `fastroot-launch` and `fastroot-proot` as release files):

    curl -fsSL https://raw.githubusercontent.com/spizganed/fastroot/main/termux/install.sh | sh

It sets `PD_PROOT_BIN` in `.bashrc` (and fish), so `proot-distro login ubuntu` runs fastroot. `sh install.sh --remove` undoes it.
A system with no glibc loader (Alpine) goes to the real proot by itself. Tested 2026-11-05 with a local copy of the files.

`termux/fastroot-proot` takes the proot options of proot-distro and runs the command under fastroot. proot-distro picks it with
`PD_PROOT_BIN`. Put `libfastroot.so` and `fastroot-launch` in `$PREFIX/lib/fastroot`, the script in `$PREFIX/bin`, then:

    PD_PROOT_BIN=$PREFIX/bin/fastroot-proot proot-distro login ubuntu

Tested 2026-11-05: Termux 0.118.3 (GitHub build), proot-distro 5.10.3, Ubuntu 26.04. Same container, same data in both modes:
`du -sh /usr` (1.3 GB) proot 4.16 s, fastroot 0.065 s (64x); `ls -lR /usr/share` proot 8.98 s, fastroot 0.28 s (32x);
200 starts of `/bin/true` proot 2.45 s, fastroot 2.37 s.
Only glibc systems work (Debian, Ubuntu and Fedora; no Alpine). Fedora has its loader in `usr/lib` and its libraries in `usr/lib64`: `Userland.loader()` finds both (2026-11-06; compat.sh in Fedora 45: 32 pass, 16 skip, and 2 fail with proot too: no agentd there). A bind whose folder is not in the rootfs (`/system`, `/data/app`) works for its path and shows in `ls` of its parent
(Was: not listed. Is: `getdents64` adds it at the end of the listing, and `fstatat(dirfd, "name")` finds it; tested 2026-11-06 with `ls`, `find`, `ls -l`).
proot-distro passes about 30 binds: the limit is 48 (was 16).
