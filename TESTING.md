# Testing

sidepod runs inside every program of a Linux system. One wrong line in the hook can break all of them, or break one program in a way that shows only weeks later.
So each change gets tests on a real arm64 phone. An emulator, qemu or a PC is not enough: the seccomp filter, SELinux and the kernel of Android are part of what sidepod must handle.

## Test levels

Find the level of your change, then run every step of that level and of the levels below it.

### Level 1: every change

1. `make` prints no warning ([README.md](README.md#build)).
2. `sh compat.sh` inside a Linux system under sidepod. No check may go from PASS to FAIL. Compare with the output before your change.
   Each line says PASS, FAIL or SKIP (the program for the check is not installed). `sh compat.sh <text>` runs only the checks with that text in the name.
   Run it on both paths: kexec (the default) and the old shim path (`POD_KEXEC=0 sh compat.sh`). [Test a new build](#test-a-new-build) shows how to run a build that no app ships yet.
3. The program that your change is for works (the bug is gone, or the new feature works).

#### Test a new build

An app cannot start a file of its data folder, so a new launcher cannot run by itself inside the app. The launcher of the app maps it instead:

```sh
make CC=gcc all sidepod-launch-pie
P=$POD_ROOT$PWD    # POD_VIA and POD_SHIM take paths of the phone
POD_VIA=$P/sidepod-launch-pie POD_SHIM=$P/libsidepod.so POD_KEXEC=0v sh compat.sh
```

In an app that still has fastroot (mtty up to 3.9.0), write these variables with `FR_` in place of `POD_`: its launcher knows only the old names.

For the old path, set only `POD_SHIM` and `POD_KEXEC=0`. The first program (`sh`) still runs on the build of the app; its children run on the new one.
How it works: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#test-launcher).

### Level 2: risky changes

A change is risky when it touches one of these:
- `stub.S`, `patch.c`, `scan.h`, `launch.c`, `static.c` (the patch and the start of each program);
- `execve`, `clone`, signals, threads, the stack, memory maps;
- path translation, symbolic links, hard links, binds, `..` at the root;
- `/proc` emulation, the fake root (owners, ids, setuid), the fake netlink, SysV IPC;
- a change of more than about 50 lines of the hook, or of the order of the checks in `pod_hook`.

Run, on a real phone:
1. `compat.sh` on two distributions: Ubuntu and one of Debian, Arch or Fedora.
2. A fresh install of a distribution from its tarball, then its package update (`apt update && apt full-upgrade`, `pacman -Syu`, `dnf upgrade`).
3. Real work:
   - install packages (`apt install build-essential python3-venv nodejs`, or the same for the distribution);
   - `git clone` a big repo, then `git status`, `git log`, a checkout;
   - build a C project with `make -j4` (many short programs, `posix_spawn` and `vfork`);
   - `python3 -m venv`, `pip install` of a package with C code;
   - `npm ci` of a project with native modules;
   - start a coding agent (Claude Code, Codex or OpenCode) and let it run a shell command;
   - `sudo -n true` with a normal user.
4. The edge cases below that your change can reach.
5. The benchmark tasks that your change can slow down (`bench/README.md`). A task more than 10 % slower needs a reason in the pull request.

### Level 3: a release

1. Level 2 on **two phones** with different chips or Android versions (for example a Snapdragon phone on Android 15 and a MediaTek or Tensor phone on Android 16).
2. Both ways to run it: the mtty app, and Termux with proot-distro (`termux/install.sh` from the release files).
3. The full benchmark, compared with the last release.
4. One long session: an agent works for at least one hour (builds, tests, git) with no crash.

Write the results (phones, Android versions, distributions, the compat output, the benchmark table) into the release notes.

## Edge cases

- Paths: very long paths (near 4096 bytes), names with spaces and Unicode, `..` above the root, a symbolic link loop, an absolute link that points outside the root.
- Links: a hard link moved into another folder, `rm -rf` of the folder of the first name, `cp -a` of a folder with links.
- Programs: a static program (Go, busybox), a program with an absolute `RUNPATH`, a multi-call program (uutils `coreutils`), a musl program, a setuid program (`sudo`), a library loaded with `dlopen`.
- Processes: `posix_spawn` children, `vfork`, many threads that end (musl frees the stack of a thread), a large `argv` and environment.
- Files and sockets: a unix socket with a long path, `O_TMPFILE`, `flock`, a bind of `/sdcard`.
- The first start after a fresh install, when caches are empty.

## How to report a test

Give the phone model, the Android version, the distribution and its version, the sidepod commit, and the whole output of `compat.sh`. For a failure, add the output of `POD_ERRS` or `POD_TRACE` ([environment variables](docs/ARCHITECTURE.md#environment-variables)) and the result of the same command under proot.
