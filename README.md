# fastroot

Private repo until the public release of MeowTTY. License: Apache-2.0 (`LICENSE`). A copy keeps the `NOTICE` file and the credit; a fork has its own name.
The MeowTTY app uses this repo as the folder `tools/fastroot` (a git submodule).

A proot replacement with no ptrace. It runs a program of a root file system (a Linux system in the app) so that the program sees the root as "/".

Status (2026-11-10): the default engine of MeowTTY (Settings, Linux systems, "Fast files (fastroot)" turns it off). `compat.sh` runs 66 checks (all pass in the Dev app, Ubuntu). `docs/ARCHITECTURE.md` has the parts and the reasons. `docs/GAPS.md` lists what differs from Linux and how to find it (`FR_ERRS`).
Speed on 75 378 files: `find` 0.16 to 0.37 s (native 0.36 s), `du` 0.44 s (native 0.26 s).

## How it works

- `libfastroot.so` is an `LD_PRELOAD` shim. At load time it patches the `svc #0` sites of libc and ld.so that make a path call (`patch.c`, `stub.S`, `scan.h`).
  The scan reads `mov x8, #nr` before each site. No table for each glibc version is needed.
- The patched site jumps to a stub. The stub calls `fr_hook` (`translate.c`). The hook rewrites the path argument: root prefix, symbolic links resolved inside the root, `..` clamped at the root.
- `execve` runs the loader of the root (`ld.so --library-path ... --preload shim program`). The kernel would look for the loader outside the root. Scripts (`#!`) are handled in the hook.
- A page that holds a site is copied into anonymous memory, patched there, and `mremap` puts it over the original (SELinux does not allow a modified file page to become executable). Only these pages are copied.
- Links of `--link2symlink` (`.l2s.NAME`) look like files: no `readlink`, `lstat` follows them.
- `/proc/self/exe` shows the path that the caller gave to `execve`, not the loader.

## Use

Set `FR_ROOT` (the root directory), `FR_SHIM` (the path of `libfastroot.so`) and `FR_LIBPATH` (library directories of the root, as real paths). Then run the loader of the root:

    $FR_ROOT/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 --library-path $FR_LIBPATH --preload $FR_SHIM $FR_ROOT/usr/bin/bash

`FR_DEBUG=1` prints the patch counts. `FR_TRACE=1` prints each path call.

## Build and test

`make` needs `aarch64-linux-gnu-gcc`. `make test` runs a small test with `qemu-aarch64-static`.

## In the app (Dev app, 2026-11-04)

`Userland.kt` starts fastroot instead of proot unless the file `files/fastroot-off` exists, the APK has `libfastroot.so` and
`libfastroot-launch.so` (`make -C tools/fastroot install-app` puts them in `jniLibs`), and the system has a glibc loader.
The app cannot `execve` a file of its data folder (SELinux), so `launch.c` maps the loader and jumps to it.
The seccomp filter of an app kills a call that it blocks (SIGSYS); the launcher and the shim answer ENOSYS, like proot.
The shim also answers for `getuid` and friends (the root user), `ioctl` TCGETS2 (blocked in an app), `SO_PEERCRED`, unix socket paths and binds.

Works in the app: meowttyd, tmux sessions, bash, node, python3, git. The meowttyd protocol tests give the same result as with proot (5 of 16 fail with both).
Two causes took long to find: python and gcc are not PIE and want the addresses at 0x400000, so the launcher is linked at 0x1000000000;
and the app filter answers ENOSYS for `accept` (202), which the hook turns into `accept4`.
Debug tools: `FR_DEBUG=1` (patch counts, blocked calls), `FR_TRACE=<file>` (each hooked call, crashes), `FR_ERRS=<file>` (each ENOSYS, EPERM and EACCES). `FR_TIME=1` prints the time of each patched object, `FR_NOCACHE=1` turns off the site cache.

## Open

- Netlink: a fake NETLINK_ROUTE socket (a socket pair) answers the link and address dumps (`getifaddrs`, node `os.networkInterfaces`, Go `net.Interfaces`): `lo` and one `wlan0` with the address of the phone, one route for a route lookup, no notifications. A program can send its requests with `write()` (Firefox does): `fr_tab[64]` stays 0 until the first fake socket exists. The table has a lock (`docs/GAPS.md`).
- Other legacy calls that the app filter answers with ENOSYS may exist (accept was one). `probe.c` finds only the calls that kill a process.
- Raw syscalls in the main program (Zig, Bun, Rust): `patch.c` patches the main program too, not only libc and ld.so. OpenCode (Bun) needed it: its `statx` saw the real file system. `FR_TRACE` prints the result of a path call (`  = -17`).
- SIGSYS: a program must not replace the ENOSYS handler or block the signal: `rt_sigaction` and `rt_sigprocmask` keep it (the filter of the app kills a program that uses a blocked call).
- Binds (`/dev/shm`, `/sdcard`): a link of `--link2symlink` as the last name is followed. `sem_open` links in `/dev/shm` and opens with `O_NOFOLLOW` (Python `multiprocessing`). `/proc/self/exe` shows the file after its symbolic links (Firefox).
- Static programs (Go, busybox) and Go programs with glibc (Syncthing): no proot. `execve` of a static ELF runs `launch --static` (`launch.c`, `static.c`): it patches the `svc #0` sites of the program and jumps to its entry.
- The stub keeps the return address in x16 and uses no stack for a call that takes no path; a path call gets a frame of 160 bytes. A patched site clobbers x16 and x17.
- The static launcher has no libc: `static.c` has `memset`, `memcpy` and `memmove`; the build uses `-mno-outline-atomics`.
- O_TMPFILE: `openat` answers EOPNOTSUPP. Qt (KConfig, QSaveFile) then uses a named temp file. Before, `linkat("/proc/self/fd/N")` made a dangling link and Plasma lost its config.
- Hard links: `ln` works as proot `--link2symlink` does, with one change: the hidden file goes to the store `/.l2s` (`.l2s.i<inode>`), not next to the first name. Each name is a relative symlink to it, and a rename into another folder writes the new path. The xattr `user.fr.nlink` of the hidden file keeps the count: `stat` shows it, and the last `unlink` deletes the file. A link that proot made shows the count of its name; its hidden file stays.
- The fake root: `chown` keeps the owner in the xattr `user.fr.owner`; the ids and groups go through `execve` (`FR_IDS`), and a setuid file gives its owner as the effective id (`sudo` works); with `FR_DAC=1` a fake user gets the rights of the mode bits (`docs/GAPS.md`).
- SysV IPC (`sysv.c`): shared memory, semaphores and message queues are files in `/dev/shm/.fr-sysv` of the root, mapped by each process. PostgreSQL 18 runs on it.
- `clone`, `clone3` and `rt_sigreturn` called through a generic wrapper such as `syscall()` break: the stub frame is on the stack.
- AT_EXECFN and `/proc/self/maps` show paths in the root (`/proc` files that show fastroot are memfds: `cmdline`, `maps`, `environ`, `status`, `auxv`). `getcwd` in a bound folder shows the phone path.
- `chroot` gives the process and its programs a new root (`FR_ROOT`, `FR_LIBPATH`).
- Tested 2026-11-05 in the Dev app (Ubuntu 26.04): Syncthing (GUI, relay, folder scan, file watcher), tailscaled with headscale (direct ping 2 ms, Tailscale SSH), headscale itself. compat.sh on Debian 13: 34 pass.
- Not tested: the desktop under load, Fedora, Alpine, the speed of a real agent session.
- The app switch is on by default (since 2026-11-08); the Settings switch writes the file `files/fastroot-off` when off.

## Benchmarks (bench/)

fastroot against proot, on the same Linux system of the MeowTTY Dev app, through `adb run-as`. 28 tasks: file work (tree, find,
du, unpack, rm, rg), packages (dpkg, npm ci), program starts (true, python3, node, agent CLIs), git, Firefox, ffmpeg (control),
and builds in C, C++, Rust, Go, Java, TypeScript, Python, C# and Kotlin/Android. No task uses the network.

1. `bash bench/bench.sh setup` once (network; tools and sources at fixed versions). Only the Gradle step is heavy.
2. `bash bench/bench.sh [-n 3] [-m proot,fastroot] [task...]`: a Markdown table, the median of each task. Raw times go to `bench/results/`.
3. `-s libfastroot.so` tests a new build of the shim without an app build.

Run it only when the phone is free: the builds use all cores, and Gradle uses up to 1 GB.
`python3 bench/merge.py 'bench/results/*.tsv'` joins several runs into one table.

### Results (clean run, 2026-11-07)

Nothing Phone 3a, MeowTTY Dev app, Ubuntu 26.04, fastroot at the commit `e3e0f0b`. The median of 5 runs for each task, run in 2 hours with the
screen off and no other work on the phone. Raw runs and conditions: `bench/data/2026-11-07-clean.tsv`.
The Gradle build (`kotlin-android`) did not finish: the phone got hot and the run stopped after 2 proot runs (419 s and 470 s).
The earlier preliminary run (2026-11-06, a video played) had it at 487 s for proot and 471 s for fastroot, about 1.0x.

| Task | proot | fastroot | Speed-up |
|---|---:|---:|---:|
| tree | 136.4 s | 6.4 s | 21.3x |
| find | 91.8 s | 1.1 s | 85.9x |
| du | 73.2 s | 1.1 s | 66.9x |
| untar | 126 ms | 49 ms | 2.6x |
| rm | 108 ms | 59 ms | 1.8x |
| rg | 3.0 s | 210 ms | 14.5x |
| dpkg | 37.5 s | 6.5 s | 5.8x |
| npm-ci | 8.9 s | 3.4 s | 2.6x |
| true-200 | 2.4 s | 2.0 s | 1.2x |
| python-20 | 2.5 s | 1.1 s | 2.4x |
| node-20 | 4.7 s | 3.3 s | 1.4x |
| agent-cli | 2.2 s | 2.0 s | 1.1x |
| git-clone | 3.1 s | 734 ms | 4.3x |
| git-status | 1.2 s | 240 ms | 4.9x |
| git-checkout | 1.5 s | 185 ms | 8.2x |
| git-log | 2.8 s | 719 ms | 3.9x |
| firefox | 3.7 s | 1.6 s | 2.3x |
| ffmpeg | 2.1 s | 1.5 s | 1.3x |
| c-lua | 5.9 s | 3.9 s | 1.5x |
| c-sqlite | 178.6 s | 154.6 s | 1.2x |
| cpp-fmt | 173.1 s | 175.7 s | 1.0x |
| rust-ripgrep | 83.1 s | 79.4 s | 1.0x |
| go-fzf | 27.6 s | 13.3 s | 2.1x |
| java-commons-lang | 11.3 s | 8.8 s | 1.3x |
| ts-vite | 9.3 s | 6.2 s | 1.5x |
| python-pyyaml | 9.5 s | 4.7 s | 2.0x |
| csharp-dotnet | 11.9 s | 3.1 s | 3.9x |
| kotlin-android | not finished | not run |  |

How to read it:
- **File work is where fastroot wins** (find 86x, du 67x, tree 21x, rg 15x, git 4 to 8x, dpkg 6x): proot stops at each file call.
- **Compilers hide the gain** (C, C++, Rust, the Gradle build, about 1.0x to 1.4x): their time is the CPU, not the file calls.
- **Starting programs is the weak point**: `/bin/true` 200 times 1.2x, an agent CLI start 1.1x, `node` 1.4x. The launcher and
  the patch of each new program cost time on every `exec`. This is the first speed target.
  Was: an agent CLI start 0.5x in the preliminary run. Is: 1.1x (the clean run, no video).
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
Only glibc systems work (Debian, Ubuntu and Fedora; no Alpine). Fedora has its loader in `usr/lib` and its libraries in `usr/lib64`: `Userland.loader()` finds both. A bind whose folder is not in the rootfs (`/system`, `/data/app`) works for its path and shows in `ls` of its parent.
proot-distro passes about 30 binds: the limit is 48.
