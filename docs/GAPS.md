# Gaps

Where sidepod differs from real Linux, what Android does not allow, and the behaviors that a change must keep. The goal is that a program sees no difference. How it all works: [ARCHITECTURE.md](ARCHITECTURE.md). Write a new finding here, with the program that showed it.

## How to find gaps

- **`POD_ERRS`** logs each call that gets ENOSYS, EPERM or EACCES: `E <program> <pid> <nr> <errno> <a0> <path>`. For `ioctl`, `a0` is the request. The hook then runs every call itself (not `clone`, `clone3`, `rt_sigreturn`, `exit`). A program with system calls of its own (Go, Bun) logs only the calls that sidepod hooks anyway. `python3 bench/errs.py <file>...` counts the lines by call and error.
- **`POD_TRACE`** shows the path calls of a program, up to its crash. Both take a path of the phone: [environment variables](ARCHITECTURE.md#environment-variables).
- **`bench/suspects.py`**: 72 probes of known suspects (`name: answer`). Run it under sidepod and under proot, and compare. Real Linux is the reference.
- **`compat.sh`**: add a check for each fixed gap. `user-rights` and its neighbours run only with `POD_DAC=1`.
- **Borrowed test suites** ([below](#borrowed-test-suites)).

Noise in a log: `set_robust_list` ENOSYS, `/proc/sys/vm/overcommit_memory` and the cgroup files (programs fall back), and `ioctl` 0x5413 and 0x802c542a on the stdin of `adb` (SELinux).

## Open

- **16 KB pages** are not tested on such a phone. The code takes the page size from the kernel; the programs of the Linux system must be 16 KB aligned too.
- **musl**: a system like Alpine does not run. Static musl programs do.
- **Orphans in `/.l2s`**: a delete that the hook does not see leaves the hidden file. The host must run the [sweep](ARCHITECTURE.md#the-sweep). A process that cannot open the store (too many open files) does not lower the count, and a file on a bind has no note: a kill there can leave it.
- **A file whose other names are gone** stays in the store, and its last name stays a link: `open` and `stat` of it cost more (20 against 5 us). A move back needs the last name, and the hook does not know it at the `unlink`. At a later use of the name the move would change the time of its folder during a read, and another program can have the old link text in its hand.
- **A `svc #0` in the data of an executable segment**: a program linked with its constants in the text segment (the default of `ld` on arm64) and a table that holds the word 0xd4000001 gets a branch in that place. Seen in a test program that writes machine code.
- **A hard link on a bind** (its hidden file is not in the store): a move of a name into a folder of another depth, with the folder, breaks it. `stat` with a relative name shows 1 link when the working folder is on a bind.
- **An fd for a moment**: `open`, `stat` and `access` of a path use an fd that the program does not know (`openat2`, then `close`). When another thread closes all fds or puts a file on that number (`close_range`, `dup2`) between the two calls, the hook closes the file of that thread.
- **`chroot`**: the new root lists the top folders of the binds, which Linux does not.
- **`/proc`**: `status` of another process shows the real ids. `/proc/self/root` works in an absolute path only (`cd /proc/self; ls root/` is the root of the phone: EACCES), and not for another process. `ld.so /usr/bin/prog` gives AT_EXECFN as the launcher.
- **Rights of fake users**: a `stat` of a user sees a change of rights by another process only at the next folder (the walk cache). The root override reaches a name in a folder with mode 0, not deeper.
- **The first `ln` of a file**: an `lstat` or an `open` with O_NOFOLLOW at that moment can see the link on disk.
- **Directory fds**: two rare ways give a wrong listing of `/` or `/dev`: `recvmmsg` with SCM_RIGHTS, and a vfork child that opens a directory over an fd number of its parent.
- **SysV IPC**: `MSG_COPY` is missing, there are no permission checks, and `SEM_UNDO` is not undone after a kill or an exec.
- **A filter of the program** (its own seccomp) does not see a path call that the hook answers with no kernel call of the same number: a missing path, `access` of root, a fake `/proc` file. After `execve` the new program does not know the old filter.
- **strace and gdb**: strace shows the `execve` of the launcher and the calls of the hook, with phone paths. A backtrace of a waiting thread has one frame more (`?? ()`), and in the hook x19 to x28 of the frames above are those of the hook. `waitid` gives the event of a traced exec at once, before the program is mapped (only `wait4` is hooked), and so does a tracer that does not run under sidepod.
- **Two signals on a `sigaltstack`**: the handler of the first signal is in a hooked call (on the hook stack) when the second signal comes. The kernel sees an `sp` outside the sigaltstack and starts the second handler at its top, over the frames of the first. A program with nested SA_ONSTACK handlers that make path calls can crash.
- **`siglongjmp` with `_FORTIFY_SOURCE` from a handler with no SA_ONSTACK**: when the signal interrupts a hooked call of a thread, the handler runs on the hook stack. If that lies above the stack of the thread, `____longjmp_chk` ends the program ("longjmp causes uninitialized stack frame").
- **`pthread_cancel` in the short time between the cancel check of glibc and the `svc`**: the signal comes before the call waits, so it does not end the call.

## Limits of Android

sidepod cannot fix these. Some have a fake.

- **Blocked calls.** The app filter kills `chroot` and `accept` (sidepod emulates both), `set_robust_list`, `rseq`, `vhangup`, `lookup_dcookie` and `nfsservctl` (ENOSYS). A robust mutex is not cleaned up when its thread dies.
- **SELinux** refuses `io_uring` (Node falls back), `perf_event_open`, `bpf`, `userfaultfd`, raw and packet sockets, netlink, the `/proc` of other uids, `security.*` xattrs, and most files of `/proc/sys/kernel` (`pid_max`, `threads-max`).
- **A memfd cannot be opened again** through `/proc/self/fd`, so the exec of a memfd fails (EACCES). Firefox needs `MOZ_SHM_NO_SEALS=1`.
- **No namespaces and no mounts.** `unshare` fails. `mount`, `umount2` and `sethostname` give 0 to the fake root and change nothing, so scripts go on.
- **No device nodes.** `mknod` of a device by the fake root makes an empty file.
- **ETXTBSY**: the kernel does not know which file runs, so a running program can be overwritten.
- **f2fs** (the data partition of the test phone): a folder has the size 3452, not 4096, and a hole punched into a whole file keeps 8 blocks.
- **The `POD_` variables** are in the environment of each program (`env`). They carry the state through `execve`. `/proc/<pid>/environ` leaves them out. A program that uses one of the same names for itself (`POD_ROOT`, `POD_LOG`) changes the engine.

## The guard

[`POD_GUARD`](ARCHITECTURE.md#the-guard) stops accidents, not a program that wants to get out. What still changes a protected file:

- a system call that the scan does not patch (code made at run time);
- an fd that was open to write before, also one that another process sends over a socket, and a shared mapping of it;
- a file with a hard link, through an fd (`/proc/self/fd/N`, `fchmod` of an fd that is open to read) or by its path in `/.l2s`: both name the store, not the protected name;
- `ptrace`, or a write to the memory of a process with no guard;
- a program that someone else starts: a service, `adb`, a daemon that was there before (`tmux`, a language server). It has no guard.

## Borrowed test suites

Results of 2026-11-16 and 2026-11-17, before release 0.1.0. No later run is recorded. What fails is a limit above, except where noted.

| Suite | Result |
| --- | --- |
| LTP, 198 tests of 43 path calls (`bench/ltp-paths.sh`) | 19 have a TFAIL: read-only mounts, device nodes, ETXTBSY |
| GNU coreutils 9.7, `make check` as root, 658 tests | 9 failed, 2 of them fixed since. The rest: `env-null`, `env-S`, `printenv` (the `POD_` variables), `cp/sparse`, `du/threshold` (f2fs), `du/bind-mount-dir-cycle`, `ls/stat-free-symlinks` (it counts calls with `strace`) |
| git 2.53, 1027 scripts | 77 scripts failed; all of them pass after the fixes |
| Node 22.22.1, 999 tests of fs, process, os, net, worker and cluster | 1 fails: the build of Ubuntu has other library versions |
| Python 3.14, 20 modules of the OS part | `test_fileio` (it reads `strace`), `test_socket` (interface names, `sethostname`) and small gaps above |

Run a test with stdin from `/dev/null`: `timeout` puts it in a background group, and `stty` then stops it, as on Linux.

## Behaviors to keep

Each line closed a gap that a real program showed. The names are checks of `compat.sh`. Do not undo one.

**Paths**

- `stat`, `statx` and `access` give the same answers with and without the fast way (`stat-fast`).
- The walk: `..` and links at `/proc`, `/dev`, `/sys` and binds go to the real folder or back into the root ([how](ARCHITECTURE.md#path-walk-and-pass-through-folders)).
- Slashes: `stat link/` of a link to a file gives ENOTDIR (`stat-slash`). `open("name/", O_CREAT)` gives EISDIR and makes no file, O_TRUNC of `file/` keeps the data (`trailing-slash-open`). "link/" in `rmdir`, `rename` and `mkdir` is the link (`link-slash`).
- `open` with O_CREAT and O_EXCL does not follow a last link: EEXIST (`open-excl-link`; git `apply --reject`).
- `openat2` follows the rules of `openat` (`openat2-rules`). BENEATH and IN_ROOT work with hard links (`openat2-hardlink`) and on a kernel before 5.6 (`openat2-beneath`: GNU tar has no fallback).
- Bad pointers and arguments give the error of the kernel, not a crash (`efault-path`, `efault-struct`, `errno-args`). `faccessat2` with AT_EMPTY_PATH takes the file of the fd (`access-empty-path`).
- AT_FDCWD can come as a 32-bit value (`cp -a`).
- Path calls of newer kernels are translated: `fchmodat2`, `fanotify_mark`, `name_to_handle_at`, `open_tree`, `setxattrat` and its kin, `file_getattr`.

**Hard links** ([how](ARCHITECTURE.md#hard-links))

- Data loss when wrong: the count goes up again after a name is gone (`hardlink-relink`), a third name does not run through the folder of the second (`hardlink-move-rmdir`; git `receive-pack`), a folder moves to another depth (`hardlink-move-deeper`, `hardlink-exec-moved`), the count is right after a kill (`hardlink-kill`), it changes only under the lock (`hardlink-lock-signal`, `hardlink-handler`, `hardlink-flock`, `hardlink-parallel`).
- A reader always finds the name (`hardlink-first-reader`, `hardlink-rename-reader`), also after the first name is gone (`hardlink-first-gone`).
- The count is right for a read-only file (`hardlink-ro`; git objects), a name in a folder with no x (`hardlink-dir-nox`), a rename over a name, a rename of one name over another (`hardlink-rename-same`), and a copy of the xattr by `cp -a` (`hardlink-copy-count`). `d_ino` is that of `lstat` (`hardlink-dino`).
- A symbolic link can have a second name (`hardlink-symlink`, `hardlink-symlink-rel`, `hardlink-symlink-fstat`).
- A fake user can use a file of the store, whose folder has mode 0700 (`fake-user-hardlink`). `link` of a folder gives EPERM.

**Owners and rights** ([how](ARCHITECTURE.md#the-fake-root))

- Owners of links, FIFOs and sockets (`symlink-owner`, `symlink-owner-user`, `symlink-owner-opath`, `fifo-owner`), of an O_PATH fd (`chown-opath`), of a device (`chown-special`: `sudo` chowns its new pty).
- `chown` changes `st_ctime` (`chown-ctime`) and clears the set-id bits.
- A setgid folder gives its group to a new name (`setgid-dir-group`).
- The root override: `opendir`, `stat` and more in a folder with mode 0 (`root-mode0-opendir`, `root-mode0-dir`, `root-more-calls`).
- Rules for a fake user: `user-chmod-sgid`, `user-chown-foreign`, `user-cwd-relative`, `user-mknod-noatime`, `user-walk-cache`.
- Capabilities and groups follow the kernel, so `setpriv` and `chroot --userspec` work (`setpriv-ids`, `setres-order`, `setres-keepcaps`, `groups-root`).
- The ids and the root belong to a process, not to its memory: a vfork child that calls `setuid` or `chroot` leaves its parent alone (`vfork-ids`, `ids-root-processes`). At most 4 vfork children of one process can be between `chroot` and `execve`; the next one gets ENOMEM.

**Programs**

- `execve` of a file with no x bit gives EACCES (`exec-no-x`), a bare name works on the old path (`exec-bare-name`), the program headers can be anywhere in the file (`phdr-far`, `phdr-far-static`).
- Sites: a number that a branch, `ldrsw` or `ldp` brings gets a stub (`svc-shapes`). Every site of a very large program gets one (`agy-sites`, `far-sites`).
- Registers: a hooked call changes only x0 and keeps the condition flags; a fork keeps x16 and x17 (`svc-regs`). x18 too: `zig build` read a wrong fd out of it and died with SIGSEGV or `WriteFailed`. The hook never uses x28, where Go keeps its goroutine (`svc-x28`).
- The patch cache is swept (`cache-sweep`), and a start with known libraries writes nothing (`small-text-table`). A long library list does not stop the hook (`libpath-long`).

**Signals, threads and stacks**

- Each list of interfaces has the address of that moment (`netlink-fresh`).
- The locks of the netlink table and of the patcher are held with the signals blocked (`signal-lock-netlink`, `signal-lock-map`), and a closed netlink socket leaves no trace (`netlink-threads`).
- `pthread_cancel` wakes a thread that waits in `read` or `recv` (`cancel-blocked`).
- The SIGSYS handler of the program gets the traps of its own filter (`sigsys-chain`).
- **The hook stacks and signals** (checks `hook-stack-spin`, `hook-stack-jump`, `hook-stack-dead`, `hook-stack-threads`, `hook-stack-daemon`, `hook-stack-spawn`, `signal-vfork-exec`, `exec-sigmask`): the stub leaves the hook stack before it gives it back; levels lost by `siglongjmp`, by `pthread_exit` in a handler or by the `execve` of a vfork child come back. Without it: SIGSEGV in a program with two timer signals, a hang after 3 jumps, hung threads after some thousand spawns, and SIGSEGV or SIGBUS when 8 threads spawn or a daemon starts threads (the stacks of a live thread went to a new one).
- **The stack of the caller** (check `hook-stack-use`): the stub and `pod_stack_for` run on the stack of the program until the hook has its own. A goroutine stack can have about 600 bytes left there, so this code holds no buffer: `tid_alive` asks with `tkill`. Without it: a Go program died now and then with "unexpected return pc" (the text of `/proc/<tid>` went into the goroutine below).
- **The hook stack**: each thread runs the hook on a stack of its own (`pod_switch`; check `altstack-hook`). The hook needs about 17 KB; a path call in a handler on a 16 KB `sigaltstack` died with SIGSEGV. Cost: one `gettid` for each hooked call (a loop of 50000 `stat` +5 %; program starts the same). Off with `POD_ERRS` (`POD_SWITCH=1` keeps it). More than 2048 threads: the hook runs on the stack of the caller (check `threads-2100`). Without it: `exit_group(127)`.

**`/proc`, terminals and sockets**

- `/proc/<pid>/cmdline` (`proc-cmdline`), relative paths (`proc-relative`), `/proc/self/root` (`proc-self-root`), the uname files (`proc-sys-uname`), a fake file on fd 0 (`proc-fake-fd0`).
- The root line of `/proc/mounts` has the real type, and that of `mountinfo` the real mount id and device, so `df` and `findmnt -T` find it (`mounts-root-type`, `mountinfo-root`).
- The listings of `/` and `/dev` stay right when fds are reused (`dirfd-reuse`, `dirfd-threads`), and a `chroot` hides its store (`chroot-store-hidden`).
- A tty `ioctl` on a file gives ENOTTY (`tty-ioctl-file`). FICLONE gives EOPNOTSUPP (`cp-reflink`).
- `sudo`, `script` and `ssh -t` work in a terminal (`sudo`, `sudo-pty`, `script-c`, `sshd-pty`, `pty-pair`). The mode of a pty stays 0600, so `mesg y` of a fake user fails.
- Credentials over a unix socket: without them D-Bus and the XFCE desktop fail (`scm-credentials`, `so-peercred`).
- SysV IPC: `nattch` after fork, exec and kill (`sysv-killed`, `sysv-fork-exec`), `ipcs` (`sysvipc-cat`), and `bench/sysv-test.py`.

**gdb and strace** ([how](ARCHITECTURE.md#gdb-and-strace))

- `gdb-break`, `gdb-crash`, `gdb-attach`, `gdb-attach-hook`, `gdb-catch-syscall`, `gdb-follow-exec`, `proc-auxv-other`, `strace-exec`.
