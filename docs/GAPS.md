# Gaps

fastroot must be a full replacement for proot: no proot fallback. This file lists what differs from Linux, what is fixed,
and what Android does not allow at all. Write a new finding here, with the program that showed it.

## How to find gaps

- `FR_ERRS=<file>` (or `FR_ERRS=1` for stderr): one line for each call that gets ENOSYS, EPERM or EACCES:
  `E <program> <pid> <nr> <errno> <a0> <path>`. For `ioctl`, `a0` is the request. The hook then runs every call itself
  (not `clone`, `clone3`, `rt_sigreturn`, `exit`), so it sees all results; a program with small stacks (Go, Bun) logs
  only the calls that fastroot hooks anyway. A call that the app filter kills (SIGSYS) is logged too.
- `python3 bench/errs.py <file>...`: counts the lines by call and error, with the programs and sample paths.
- `bench/suspects.py`: 72 probes of known suspects, one line each (`name: answer`). Run it under fastroot and under
  proot (`bench/run-in.sh`) and compare. Real Linux is the reference: a line that differs from Linux is a gap.
- `compat.sh`: 62 checks; the score is the PASS count. Add a check for each fixed gap.
- `bench/run-in.sh` takes `SHIM=` and `LAUNCH=`: test a new build with `adb run-as` and no app build.

Noise in a log: `set_robust_list` ENOSYS (fastroot answers it, see the limits), `ioctl` 0x5413 and 0x802c542a EACCES on
the stdin of `adb` (SELinux; in the app it is ENOTTY), `/proc/sys/vm/overcommit_memory` and the cgroup files (programs fall back).

## Fixed (2026-11-07)

- Process name. Was: every process was `libfastroot-lau` in `ps`, `pgrep`, `killall` and tmux window names. Is: `execve`
  passes `FR_COMM` (the file name, as the kernel takes it) and the launcher sets it with `PR_SET_NAME`.
- `/proc/<pid>/cmdline`. Was: the launcher, the loader and its options (`pgrep -f`, `pkill -f`, `ps -o args`, htop).
  Is: an open of that file gets a memfd with `argv0 args`. Check `proc-cmdline`.
- Unix socket paths. Was: ENAMETOOLONG when the real path was over 108 bytes. Is: bind and connect name the folder by an
  `O_PATH` fd (`/proc/self/fd/N/name`), as proot does. `getsockname` and `getpeername` give the path without the root.
- `execveat` and `fexecve`. Was: not hooked; the kernel ran the ELF and did not find its loader (ENOENT). Is: handled as
  `execve` of the path of the fd.
- `fchmodat2` (kernel 6.6 and later; glibc uses it for `AT_SYMLINK_NOFOLLOW`). Was: not translated: the call went to a phone path.
  Is: translated as `fchmodat`. This phone has kernel 6.1 (ENOSYS), so only a newer phone tests it.
- `mknod` of a device node: the fake root gets an empty file (proot `-0` does the same). Was: EPERM (dpkg, tar of a root file system).
- `FICLONE`: EOPNOTSUPP instead of the EACCES of SELinux, so `cp --reflink` says "not supported".
- SysV IPC (`sysv.c`). Was: ENOSYS. Is: shared memory, semaphores and message queues in files of `/dev/shm/.fr-sysv`.
  `bench/sysv-test.py` (25 tests); PostgreSQL 18: `initdb` with the default 128 MB, pgbench with 4 clients 2092 tps.
  Not done: `SEM_UNDO` (ignored), `MSG_COPY`, `/proc/sysvipc` (`ipcs` shows nothing), `nattch` after `fork`.
- Netlink audit. Was: EACCES, and libaudit stopped `groupadd`, `useradd` and `su` ("Cannot open audit interface"). Is: EPROTONOSUPPORT, as proot gives.
- Hard link count. Was: `st_nlink` 1; the lock of shadow-utils checks for 2. Is: a count in the xattr `user.fr.nlink` (see the README).
- Fake ids through `execve`. Was: each new program was root again (`initdb`: "cannot be run as root"). Is: `FR_IDS` in the env.
- Owner of the app files. Was: always 0. Is: the effective fake ids, as with proot `-0`.

## Limits of Android (no fix possible, or a fake only)

- The app seccomp filter kills `chroot`, `set_robust_list`, `rseq`, `vhangup`, `lookup_dcookie` and `nfsservctl` (`probe.c`
  finds them). fastroot answers ENOSYS. Robust mutexes are not cleaned up when a thread dies. `accept` gets ENOSYS: fastroot uses `accept4`.
- SELinux: no `io_uring` (Node falls back), no `perf_event_open`, no `bpf`, no `userfaultfd`, no raw and packet sockets,
  no NETLINK other than the fake route socket, no other uid in `/proc/<pid>`, no `security.*` xattr writes.
- A memfd cannot be opened again through `/proc/self/fd`, so the exec of a memfd fails (EACCES). Firefox needs `MOZ_SHM_NO_SEALS=1`.
- No user namespaces (`unshare` EINVAL), no mounts. `ptrace` works.
- The fake root: `chown` changes nothing, and `stat` shows the effective fake ids as the owner of every file; `/proc/self/status` shows the real uid.

## Open, in order

1. **Stored owners**: `chown` keeps nothing. A program that checks owners as root fails: `pg_ctlcluster` as root
   ("must not be owned by root"); PostgreSQL with SSL ("private key file has group or world access"). A fix: the owner in an xattr
   at `chown`, read at each `stat`. It costs one call more for each `stat`: measure `du` and `find` first. Also `prctl(PR_SET_KEEPCAPS)` gets EPERM (`setpriv`).
2. **musl systems (Alpine)**: they still go to proot. The plan is the static path of the launcher for the musl loader.
3. **`chroot`**: ENOSYS. proot emulates it. A fake needs a new root for the process and its children (`FR_ROOT`, the loader, `FR_LIBPATH`).
4. **Path calls of new kernels**: `getxattrat` and friends (6.13), `file_getattr` (6.17), `name_to_handle_at`, `fanotify_mark`.
   glibc 2.42 does not use them yet.
5. **Leaks of the host**: `/proc/self/maps` and `AT_EXECFN` show real paths; `/proc/self/environ` shows the `FR_` variables;
   `getsockname` of a socket with a long path shows `/proc/self/fd/N/name`.
6. **Borrowed test suites**: LTP (the syscalls part), Debian autopkgtest of coreutils, git, Python and Node. Run them under fastroot
   with `FR_ERRS`, and the same suites on Linux on the PC, then compare.
