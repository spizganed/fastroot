# Gaps

Differences between fastroot and real Linux. The goal is that fastroot covers every case, so proot can go. Write a new finding here, with the program that showed it.

## How to find gaps

- `FR_ERRS=<file>` (or `FR_ERRS=1` for stderr): one line for each call that gets ENOSYS, EPERM or EACCES: `E <program> <pid> <nr> <errno> <a0> <path>`. For `ioctl`, `a0` is the request. The hook then runs every call itself (not `clone`, `clone3`, `rt_sigreturn`, `exit`); a program with small stacks (Go, Bun) logs only the calls that fastroot hooks anyway. A call that the app filter kills (SIGSYS) is logged too.
- `python3 bench/errs.py <file>...`: counts the lines by call and error.
- `bench/suspects.py`: 72 probes of known suspects (`name: answer`). Run it under fastroot and under proot (`bench/run-in.sh`) and compare. Real Linux is the reference.
- `compat.sh`: 100 checks (`user-rights` only with `FR_DAC=1`). Add a check for each fixed gap.
- `bench/run-in.sh` takes `SHIM=` and `LAUNCH=`: test a new build with `adb run-as` and no app build.

Noise in a log: `set_robust_list` ENOSYS, `ioctl` 0x5413 and 0x802c542a EACCES on the stdin of `adb` (SELinux; ENOTTY in the app), `/proc/sys/vm/overcommit_memory` and the cgroup files (programs fall back).

## Open, in order

0. **16 KB pages** (not tested on such a phone): the page size comes from the kernel (`fr_pg`: AT_PAGESZ in the launcher, `sysconf` in the shim) and the libraries are linked with `max-page-size=16384`. A kernel with 16 KB pages also needs 16 KB aligned programs. Test on a 16 KB phone.
0b. **Orphans in `/.l2s`**: older versions leaked hidden files (fixed 2026-11-16). A sweep must find files that no link names. `ls /` no longer lists the store (fixed 2026-11-16). Under fastroot `lstat` hides the links, so `find -type l` finds none: the scan needs a raw view of the file system.
1. **Old systems** (files 0600 from the old unpack): Settings, Linux systems, "Fix file modes" downloads the tarball again and gives each unchanged file its mode and owner (`Userland.fixModes`). A file that the tarball lacks gets a mode from its content (ELF library 0644, program 0755).
2. **Borrowed test suites**: LTP (syscalls), Debian autopkgtest of coreutils, git, Python and Node. Run them under fastroot with `FR_ERRS` and on Linux on the PC, then compare.
3. **Other systems**: Arch next (glibc), then musl (Alpine): its loader must be patched at each `mmap` of a text.
3b. **The loader in the launcher** (audit step 4, kexec, the default; `FR_KEXEC=0` gives the old path): tested in the Dev app with `FR_VIA` (`compat.sh` and the real work pass on both paths; a program start is as fast). It takes effect when the app ships the new launcher. Not tested: the first process of the app through the new launcher (the Dev app has the old one), and a soak test of days. Open: gdb runs a program and shows a crash, but a breakpoint in the program fails. gdb reads the kernel auxv (that of the launcher), and the program is not mapped at the exec stop.
4. **Small**: `ld.so /usr/bin/prog` gives AT_EXECFN as the launcher path (Linux: the loader path; uutils refuses on both, only the name differs); `status` of another process shows the real ids; `stat` in a folder of another process sees a change of rights only at the next folder (the walk cache).
5. **`agy` sites out of range** (a check, not a fix): the shim prints "89 sites out of branch range, not patched" for `agy` (text 170 MB), so those raw `svc` sites keep native path calls. Check that no needed call is among them.
6. **`ls -la NAME`** gives EINVAL when the first name of a hard link is removed and other names stay. `ls` of the folder and `cat` work.
7. **A folder that moves to another depth** keeps the old text in the links inside it. Hermes and uv rename at the same depth.

## Limits of Android (no fix possible, or a fake only)

- The app seccomp filter kills `chroot` (fastroot emulates it), `set_robust_list`, `rseq`, `vhangup`, `lookup_dcookie` and `nfsservctl` (`debug/seccomp.c` finds them). fastroot answers ENOSYS. Robust mutexes are not cleaned up when a thread dies. `accept` gets ENOSYS: fastroot uses `accept4`.
- SELinux: no `io_uring` (Node falls back), `perf_event_open`, `bpf`, `userfaultfd`, raw and packet sockets, NETLINK other than the fake route socket, other uids in `/proc/<pid>`, `security.*` xattr writes.
- A memfd cannot be opened again through `/proc/self/fd`, so the exec of a memfd fails (EACCES). Firefox needs `MOZ_SHM_NO_SEALS=1`.
- No user namespaces (`unshare` EINVAL), no mounts. `ptrace` works.
- Fake root: `/proc/self/status` shows the real uid. A symbolic link always belongs to root (no user xattr on a link).

## Behaviors that fix a past gap

Each line is how fastroot works now. Do not undo it.
- **Process name**: `execve` passes `FR_COMM`; the launcher sets it with `PR_SET_NAME` (else every process is `libfastroot-lau`). `/proc/<pid>/cmdline` opens as a memfd with `argv0 args` (check `proc-cmdline`).
- **Unix socket paths** over 108 bytes: bind and connect name the folder by an `O_PATH` fd (`/proc/self/fd/N/name`). `getsockname` and `getpeername` show the path without the root (table of 32 sockets). `sendto` and `sendmsg` translate like `connect`.
- `execveat`, `fexecve` and `fchmodat2` (kernel 6.6+; this phone has 6.1) are translated like `execve` and `fchmodat`. The path calls of newer kernels (`fanotify_mark`, `name_to_handle_at`, `open_tree`, `getxattrat`, `file_getattr`) are translated.
- `mknod` of a device node gives an empty file (as proot `-0`). `FICLONE` gives EOPNOTSUPP. Netlink audit gives EPROTONOSUPPORT (else libaudit stops `useradd` and `su`).
- **SysV IPC** (`sysv.c`): shared memory, semaphores and queues in files of `/dev/shm/.fr-sysv`; `SEM_UNDO` is undone at `exit_group` (not after a kill or exec); `/proc/sysvipc/*` lists the objects. Test: `bench/sysv-test.py` (25 tests). The header lock holds the pid of its owner: a waiter takes the lock of a dead owner after 1 s. A segment keeps the pids that attached; `IPC_STAT`, `IPC_RMID` and `/proc/sysvipc/shm` drop the attaches of a dead process (check `sysv-killed`). Not done: `MSG_COPY`, `nattch` after `fork` and after `exec`.
- **Hard link count**: `st_nlink` comes from the xattr `user.fr.nlink` (shadow-utils needs 2). `getdents64` shows a link as `DT_REG`, `fstat` and `statx` on an fd show the count, a rename lowers the count of the name it replaces, `linkat` asks again under the store lock when another process moves the file to the store, and `ls /` hides `/.l2s`.
- **Ids belong to a process** (`idrec`): a vfork child that calls `setuid` gets a record of its own, so the parent keeps its ids. The id calls follow the kernel rules (EPERM without the fake capability, saved id). `mount`, `umount2`, `sethostname` answer 0 for root; `setfsuid` returns the old id.
- **Bind folders and the way back**: `strip_root` also maps a bind folder to its virtual name (`getcwd`, `readlink`, socket names of `accept` and `recvfrom`). The app gives canonical host paths (`/data/data/...`) in `FR_BINDS`: fastroot compares strings.
- **`/proc` and `/dev`**: `/proc/self/exe` opens the program file, `readlink /proc/<pid>/exe` of another process reads its `FR_EXE`, `mounts` and `mountinfo` are a small virtual table, `ls /dev` lists the device nodes that work.
- **`execve` tests**: ENOEXEC for a file that is no script and no aarch64 ELF. `LD_LIBRARY_PATH` and `LD_PRELOAD` are translated into `--library-path` and `--preload`; the program keeps its variables (they travel as `FR_LD_*`, the shim moves the pointers back in the environment array).
- **Path rules**: a trailing slash needs a folder, a `..` needs an existing folder, `openat2` is translated unless BENEATH or IN_ROOT, AT_FDCWD as a 32-bit value is made a long in one place.
- **Resources**: the `execve` work area and the hook stacks of a finished spawn are reused (no growth per spawn).
- **Fake ids** pass through `execve` in `FR_IDS`, with the supplementary groups (`setgroups` is kept; PostgreSQL needs `ssl-cert`).
- **Stored owners**: the xattr `user.fr.owner`, set by `chown` and by a new file of a fake user other than root. A file with a stored owner has the shared app group as real group, so `stat` reads the xattr only for those files (a `getxattr` on every `stat` costs +20 to +50 % on `find` and `du`). A file with mode 0 gets the owner bits for a moment: a user xattr needs read and write rights.
- **Root override**: `openat`, `mkdirat`, `mknodat`, `unlinkat`, `symlinkat` and `renameat` run again with the owner bits they need (fake root writes where mode 0444 or 0555 says no). `access` of root says yes for W_OK on mode 0444.
- **Rights of fake users** (`dac` in `translate.c`, `FR_DAC=1`): fastroot checks the mode bits as Linux does (x on each folder, r and w at open, w and x on the folder for a new or removed name, sticky bit, owner for chmod, chown and utimes, `access` with the real ids, x at `execve`, x on the folders of a `stat` path with a one-entry cache). Root never comes there. A bind to a phone folder and a socket, FIFO or device go to the kernel. Cost: `find` +45 %, `du` +12 to +26 % as `nobody`.
  Set `FR_DAC=1` only for a system whose unpack kept the modes (the old unpack made each file without x 0600, so a fake user read nothing). The app sets it when `/var/lib/fastroot/modes-kept` exists.
- **Fake root capabilities**: `capget` shows all; `capset` and `prctl` (KEEPCAPS, CAPBSET_DROP, SECUREBITS, CAP_AMBIENT) succeed.
- **`/proc`**: `maps` without the root prefix, `environ` without the `FR_` variables, `status` with the fake ids and groups, `auxv` with `AT_EXECFN` as the path in the root (set by the launcher and again by the shim after glibc's loader; uutils coreutils 0.7 of Ubuntu 26.04 needs it).
- **`chroot`**: a new root for the process and its programs (`FR_ROOT`, `FR_LIBPATH` from the new root).
- **`..` and links at pass-through folders and binds**: `resolve` walks the path part by part. At `/proc`, `/dev`, `/sys` or a bind (also through a link or `..`), it folds the rest of the path and goes to the real folder or back into the root. A relative path with `..` there starts from the virtual folder.
- **The SIGSYS handler of the program** (check `sigsys-chain`): `rt_sigaction(SIGSYS)` keeps the action of the program in `prog_sys`, and the handler of fastroot stays installed. A trap with filter data 0 (the app filter) gets ENOSYS. A trap with other data (the filter of the program: Chromium and Firefox sandboxes) goes to the handler of the program, with the registers of the program. When the hook made the trapped call itself, the stub makes the call again with the registers of the program. Limit: a path call that the hook answers with no kernel call of the same number (a missing path, `access` of root, a fake `/proc` file) does not reach the filter of the program. After `execve` the new image does not know the old filter (only a trap shows it).
- **The hook stack**: each thread runs the hook on a stack of its own (`fr_switch`; check `altstack-hook`). The hook needs about 17 KB; a path call in a handler on a 16 KB `sigaltstack` died with SIGSEGV. Cost: one `gettid` for each hooked call (a loop of 50000 `stat` +5 %; program starts the same). Off with `FR_ERRS` (`FR_SWITCH=1` keeps it). More than 2048 threads: the hook runs on the stack of the caller (check `threads-2100`). Was: `exit_group(127)`.
- **`fchownat(fd, "", AT_EMPTY_PATH)` on an O_PATH fd** works through `/proc/self/fd/N` (check `chown-opath`). Was: EBADF.
- **Parallel `ln` of one file**: the move to the store and the count run under a flock of `/.l2s` (check `hardlink-parallel`, 10 rounds). Was: about 1 `ln` of 40 got ENOENT, and the count could miss a link.
- **Hooks**: the hook stack of a thread has a level for each nested call. A fork child takes no attach from its parent; `exit_group` detaches the attaches (SysV `nattch`). The header cache keeps dropped mappings and has a lock. `MAXSITES` is 16384. A library that is unloaded and loaded again is patched again. `getcwd` and `readlink` with a small buffer see the whole real path. `execve(NULL)` gives EFAULT. `link` of a folder gives EPERM. The `--link2symlink` count changes under `flock`.

## Lessons from hard problems

- **A race in the fake netlink table**: Go (syncthing) crashed in the first path call. `fake[]` and `nfake` had no lock, so two threads dropped the same entry and a write landed on `fr_rootlen`. Is: `fake_lock` (bounded spin) and clamps on `nfake`. `compat.sh` exports `W`, so `syncthing-gui` does not use the Syncthing of the app.
- **A loader path far from the start (`agy`)**: `translate.c` read only the first 4096 bytes of a file to find `PT_INTERP`. In `agy` (Go with cgo, 235 MB) the string is near the end, so the program counted as static and crashed. Is: `pread` when the header points past the first block (`ibuf`, 255 bytes).
- **Hard links and the rename of a folder (uv, Hermes)**: `link()` is emulated (`--link2symlink`): the file moves to `.l2s.NAME.0001` and the names become symlinks. Was: absolute paths, so a renamed folder left every link in the old folder. Is: the old name links to the hidden file by its bare name, a new name by a relative path (`relpath`).
- **Hard links across folders (esbuild, uv, Hermes)**: Was: the hidden file sat next to the first name, so a move or an `rm -rf` of the first folder broke the links. Is: the hidden file goes to the store `/.l2s` (a file on a bind keeps the old place), and a rename of a link writes the new relative path (`l2s_moved`). Checks: `hardlink-rename`, `hardlink-rmdir`.
- **A library loaded with `dlopen` (rolldown, Hermes web UI)**: Was: the shim patched libc, ld.so and the main program at start only, so a Node addon kept raw calls. Is: the shim exports `dlopen` and patches each new object (`cb_new` in `patch.c`; a big library scans its text at each `dlopen`). `alloc_near` tried only 1 MB steps, so half of the runs failed: stubs must lie within 128 MB of the text. Is: `alloc_gap` takes the closest free gap from `/proc/self/maps`. Bisect a missing call with `FR_ADD=a-b`; `FR_TRACE` prints the thread id.
