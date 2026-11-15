# Gaps

Goal: fastroot covers every case, so proot can go. This file lists what differs from Linux, what is fixed,
and what Android does not allow at all. Write a new finding here, with the program that showed it.

## How to find gaps

- `FR_ERRS=<file>` (or `FR_ERRS=1` for stderr): one line for each call that gets ENOSYS, EPERM or EACCES:
  `E <program> <pid> <nr> <errno> <a0> <path>`. For `ioctl`, `a0` is the request. The hook then runs every call itself
  (not `clone`, `clone3`, `rt_sigreturn`, `exit`), so it sees all results; a program with small stacks (Go, Bun) logs
  only the calls that fastroot hooks anyway. A call that the app filter kills (SIGSYS) is logged too.
- `python3 bench/errs.py <file>...`: counts the lines by call and error, with the programs and sample paths.
- `bench/suspects.py`: 72 probes of known suspects, one line each (`name: answer`). Run it under fastroot and under
  proot (`bench/run-in.sh`) and compare. Real Linux is the reference: a line that differs from Linux is a gap.
- `compat.sh`: 66 checks (`user-rights` only with `FR_DAC=1`); the score is the PASS count. Add a check for each fixed gap.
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
- Stored owners. Was: `chown` kept nothing, and `stat` showed one owner for all files (`pg_ctlcluster` as root: "must not be owned
  by root"). Is: the xattr `user.fr.owner`, set by `chown` and by a new file of a fake user other than root. A file with a stored
  owner has the shared group of the app (all_aNNN) as its real group, so `stat` reads the xattr only for those files.
  Measured on 75 000 files (median of 5): find 0.95 s and du 1.06 s with no store; 1.15 s and 1.58 s with a `getxattr` for each `stat`;
  0.95 s and 1.10 s with the mark. A file with mode 0 gets the owner bits for a moment: a user xattr needs read and write rights.
- Root override. Was: the fake root got EACCES where the real root does not (`cp` over a file with mode 0444, a write in a folder
  with mode 0555). Is: `openat`, `mkdirat`, `mknodat`, `unlinkat`, `symlinkat` and `renameat` run again with the owner bits that they need.
- Supplementary groups. Was: `setgroups` kept nothing, so postgres was not in `ssl-cert` and PostgreSQL had no SSL. Is: kept, and passed through `execve` in `FR_IDS`.
  PostgreSQL 18 now runs as on Linux: `pg_ctlcluster` as root, SSL (TLS 1.3), pgbench 2507 tps.
- Rights of fake users other than root (`dac` in `translate.c`). Was: the kernel sees the app uid, which owns all files, so
  `nobody` could write to `/etc`. Is: with `FR_DAC=1`, fastroot checks the mode bits as Linux does: x on each folder of the path,
  r and w at open, w and x on the folder for a new or removed name, the sticky bit, the owner for chmod, chown and utimes,
  `access` with the real ids, x at `execve`. Root never comes there (no cost). A bind to a phone folder and a socket, FIFO
  or device (no user xattr) go to the kernel. `access` of root now says yes for W_OK on a file with mode 0444, as on Linux.
  Cost for a fake user: pgbench as postgres the same (about 2000 tps, within the noise); `find` +45 %, `du` +12 % as `nobody`.
  `FR_DAC=1` only for a system whose unpack kept the modes: the old unpack of the app made each file without x 0600, and
  a fake user could then read nothing. The app sets it when `/var/lib/fastroot/modes-kept` exists.
- Capabilities of the fake root: `capget` shows all, `capset` and `prctl` (KEEPCAPS, CAPBSET_DROP, SECUREBITS, CAP_AMBIENT) succeed;
  after `setuid` with KEEPCAPS the caps stay. Was: EPERM (`setpriv`).
- Path calls of newer kernels: `fanotify_mark`, `name_to_handle_at`, `open_tree`, `getxattrat` and friends (6.13), `file_getattr` (6.17).
- `getsockname` and `getpeername` of a socket with a long path show the path of the program (a table of 32 sockets).
- `/proc`: `maps` without the root prefix, `environ` without the `FR_` variables, `status` of the process with the fake ids
  and groups, and `AT_EXECFN` (getauxval) is the path in the root. The launcher sets it, and the shim sets it again after glibc's loader.
  `/proc/self/auxv` is the auxv on the stack (with that `AT_EXECFN`). Was: the kernel auxv of the launcher, and uutils coreutils 0.7
  (the Ubuntu 26.04 base tarball) said "unknown program 'libfastroot-launch'".
- SysV: `SEM_UNDO` is undone at `exit_group` (not after a kill by a signal or an exec); `/proc/sysvipc/*` lists the objects (`ipcs`).
- `chroot`: a new root for the process and its programs (`FR_ROOT`, `FR_LIBPATH` from the new root). Was: ENOSYS.
- With `FR_DAC=1`, `stat` checks x on the folders of its path. A one-entry cache (the last folder that passed) keeps
  `du` as `nobody` at +26 % (root: no change).

## Fixed (2026-11-15, bug hunt)

- `..` and links at pass-through folders and binds. Was: `cd /dev; ls ..` showed the real Android `/`; `/etc/mtab` (a link to `../proc/self/mounts`)
  gave ENOENT; `/proc/../etc` and `//proc/self/fd` left the root or missed `/proc`. Is: `resolve` walks the path part by part and, when the walk
  reaches `/proc`, `/dev`, `/sys` or a bind (also through a link or `..`), folds the rest of the path and goes to the real folder or back into the root.
  A relative path with `..` in a pass-through or bind folder starts from the virtual folder.
- A fork child no longer takes an attach from its parent; `exit_group` detaches the attaches of the process (SysV `nattch`, files of removed segments);
  `shmat` after `IPC_RMID` works. The header cache keeps dropped mappings (no use after unmap) and has a lock.
- `sendto` and `sendmsg` to a unix socket with a path are translated like `connect`.
- The hook stack of a thread has a level for each nested call (a signal handler that makes a hooked call no longer overwrites the call it interrupted).
- The link count of `--link2symlink` changes under `flock`; `link` of a folder gives EPERM; the netlink answer buffer is per call;
  `getcwd` and `readlink` with a small buffer see the whole real path; `execve(NULL)` gives EFAULT; `MAXSITES` of the shim is 16384;
  a library that is unloaded and loaded again is patched again; TCGETS2 shows the right speed for 115200 and higher.

## Limits of Android (no fix possible, or a fake only)

- The app seccomp filter kills `chroot` (fastroot emulates it), `set_robust_list`, `rseq`, `vhangup`, `lookup_dcookie` and `nfsservctl` (`debug/seccomp.c`
  finds them). fastroot answers ENOSYS. Robust mutexes are not cleaned up when a thread dies. `accept` gets ENOSYS: fastroot uses `accept4`.
- SELinux: no `io_uring` (Node falls back), no `perf_event_open`, no `bpf`, no `userfaultfd`, no raw and packet sockets,
  no NETLINK other than the fake route socket, no other uid in `/proc/<pid>`, no `security.*` xattr writes.
- A memfd cannot be opened again through `/proc/self/fd`, so the exec of a memfd fails (EACCES). Firefox needs `MOZ_SHM_NO_SEALS=1`.
- No user namespaces (`unshare` EINVAL), no mounts. `ptrace` works.
- The fake root: `/proc/self/status` shows the real uid. A symbolic link always belongs to root (no user xattr on a link).

## Fixed 2026-11-07: a race in the fake netlink table

Go (syncthing 2.1.7, go 1.27.3) crashed in the first path call. The table of fake netlink sockets (`fake[]`, `nfake`) had no lock: two threads
dropped the same entry, `nfake` went to -1, and the next `fake[nfake]` write landed on `fr_rootlen` (the inode of the socket pair). Then `mcopy(out, fr_root, fr_rootlen)`
read far past the data. Was: no lock. Is: `fake_lock` (a bounded spin) and clamps on `nfake`. Found with a debug launcher that checked `fr_rootlen`, and `addr2line` on the fault.
`compat.sh` had a bug too: `W` was not exported, so the `syncthing-gui` check used the home `/st` of the Syncthing of the app. Is: `export W`.

## Open, in order

0. **16 KB pages** (found 2026-11-12, not tested): fastroot assumes 4 KB pages: `PAGE 4096UL` in `launch.c`, the `0xfff` masks and
   `+ 0x1000` steps in `patch.c` and `translate.c`. A kernel with 16 KB pages (some Android 15 and newer phones, and the developer
   option of Pixel 8 and newer) refuses a `mmap` or `mprotect` that is not 16 KB aligned, so the launcher and the patch fail.
   Fix: read the page size from AT_PAGESZ, align every map and patch to it, and link the shim and the launcher with
   `-Wl,-z,max-page-size=16384` (Google Play also needs that alignment for the native libraries of the app). Test on a 16 KB phone.
1. **Old systems** (their files are 0600 from the old unpack of the app): Settings, Linux systems, "Fix file modes" downloads the
   tarball again and gives each unchanged file its mode and owner (`Userland.fixModes`). Tested 2026-11-07 in the Dev app on Debian: a file that the tarball lacks gets a mode from its content (ELF library 0644, program 0755), and Debian has a wider mismatch limit.
2. **Borrowed test suites**: LTP (the syscalls part), Debian autopkgtest of coreutils, git, Python and Node. Run them under fastroot
   with `FR_ERRS`, and the same suites on Linux on the PC, then compare.
3. **Other systems**: Arch next (glibc, so the same path), then musl (Alpine): its loader must be patched at each `mmap` of a text.
4. **Small**: a symbolic link always belongs to root (no user xattr on a link); `status` of another process shows the real ids;
   `stat` in a folder of another process sees a change of rights only at the next folder (the walk cache).

## Fixed 2026-11-09: a program with its loader path far from the start (`agy`)

`agy` (Google Antigravity CLI, 235 MB, Go with cgo, dynamic glibc) crashed at start with SIGSEGV. Cause: `translate.c` (execve) read only the first
4096 bytes of the file and looked for the `PT_INTERP` string there. In `agy` the string is at file offset 0xe0b5118, near the end. No string found, so
the program counted as a static one (Go): the launcher mapped it with no `ld.so` and no libc, and the first call (`__libc_start_main@plt`) jumped to a GOT slot
that nobody had relocated (`pc` = the address of `.plt`). Fix: when the header of `PT_INTERP` points past the first block, read the string with `pread` (`ibuf`, up to 255 bytes).
How it showed: gdb `pc` at the link-time address of `.plt`, and no `ld.so` or libc in `info proc mappings`. Seen in the Dev app (fastroot, Ubuntu): `agy --version` prints 1.5.3, `agy acp --help` works, `agy -p` asks for a sign-in. The shim prints "89 sites out of branch range, not patched" for `agy`: its text is 170 MB, and those 89 raw `svc` sites keep their native path calls (not translated). Open: check that no needed call is among them.

## Fixed 2026-11-09: a hard link did not survive the rename of a folder (uv, Hermes)

`link()` is emulated (`--link2symlink`): the file moves to `.l2s.NAME.0001` and both names become symlinks with an **absolute** path. A program that links
files in a temp folder and then renames the folder (uv: a wheel is unpacked in a temp folder, then renamed into its cache) left every link pointing into the old folder.
Hermes: `packaging` was "broken or incomplete (unable to read METADATA)". Now the old name links to the hidden file by its bare name, and a new name by a
relative path (`relpath` in `translate.c`). A link made by an older build keeps its absolute path and still works. Seen with a test on the Dev app:
link in a folder, rename the folder, link again: all three names read the data and `stat` shows 3 links.
Open: `ls -la NAME` (an explicit name) gives EINVAL when the first name of a link is removed and the other names stay. Old and new build do it; `ls` of the folder and `cat` work.

## Fixed 2026-11-11: hard links broke on a move into another folder and on rm -rf of the first folder (esbuild, uv, Hermes)

Was: the hidden file of a link sat next to the first name, and each name held a relative path. esbuild links its binary to `bin-esbuild` and renames it to `bin/esbuild`: the text stayed, so the link pointed nowhere ("spawnSync bin/esbuild ENOENT"). Hermes prunes its uv cache: the hidden files went with the cache folder, and the venv lost its `METADATA` files.
Is: the hidden file goes to the store `/.l2s` of the Linux system (a file on a bind keeps the old place). A rename of a link into another folder writes the new relative path (`l2s_moved`). Checks: `compat.sh` `hardlink-rename` and `hardlink-rmdir` (FAIL on the old build, PASS on the new one).
Open: a folder that moves to another depth keeps the old text in the links inside it. Hermes and uv rename at the same depth.

## Fixed 2026-11-11: a library loaded with dlopen kept its raw calls (rolldown)

Was: the shim patched the svc sites of libc, ld.so and the main program at start only. A Node addon (`.node`) loads later with `dlopen`; rolldown (Rust, raw calls) saw phone paths, and vite said "Cannot resolve entry module web/index.html" (Hermes web UI). Is: the shim exports `dlopen`; after the real one, it patches each new object (`cb_new` in `patch.c`). proot builds the Hermes web UI; fastroot did not before (0 of 6 runs).
Was also: about half of the fresh runs failed. The stubs must lie within 128 MB of the text, and `alloc_near` tried only 1 MB steps beside it; in a busy Node process each step hit a mapping ("fastroot: no memory near libc"), so rolldown stayed unpatched. Is: `alloc_gap` takes the closest free gap from `/proc/self/maps`. 10 of 10 fresh runs build. Bisect a missing call with `FR_ADD=a-b` (also hook the numbers a to b); `FR_TRACE` prints the thread id.
Cost: a big library scans its text at each `dlopen` (no site cache, as for the main program).
