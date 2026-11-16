# Architecture

This is an explanation of how fastroot works: its parts, the main flow and the reasons for each choice. It is for developers who change `translate.c`, `patch.c` or the launcher. For the user view, read `README.md`.

fastroot runs the programs of a root file system (a Linux system in an app folder) so that they see that folder as
`/`. It does the job of proot with no ptrace.

## The parts

- `launch.c`, built as `fastroot-launch` (`libfastroot-launch.so` in the app): the launcher. It has no libc. It maps the
  loader of the root (`ld.so`), builds the stack as the kernel does, and jumps to the entry.
  `launch --static <program>` maps a static program (Go, busybox, Codex) from its file and patches it (`static.c`).
- `libfastroot.so`: the shim. The loader preloads it into each program (`--preload`).
  - `scan.h`: find the `svc #0` sites and the `mov x8, #nr` before each one (`debug/scan.c` prints them for any program).
  - `patch.c`, `stub.S`: put a branch to a stub at each site that makes a path call. A page with a site is copied into
    anonymous memory, patched there, and `mremap` puts it over the original page. Only these pages are copied.
  - `translate.c`: `fr_hook`, called by the stub. It rewrites path arguments (the root prefix, links resolved inside
    the root, `..` clamped at the root), and runs `execve` through the loader. It also fakes what an app cannot see:
    the root user, `/proc/stat` and friends, a NETLINK_ROUTE socket, link2symlink hard links (the hidden files in the store `/.l2s`, so an `rm -rf` of the first folder keeps them), binds. A bind whose folder
    the root lacks is added to the listing of its parent (`getdents64`) and found by a lookup with a directory fd (`bind_by_name`).
    It names each process after its file (`FR_COMM`, set by the launcher) and gives `/proc/<pid>/cmdline` without the
    launcher and the loader (a memfd). The hook runs on the stack of the caller: the child of `posix_spawn` has about 36 KiB,
    so a big buffer of `do_execve` goes into its mmap area, not on the stack. With `FR_ERRS` the hook runs every call itself and logs the errors (`fr_errlog`).
- Site cache (`patch.c`, `cache_key`, `cache_load`, `cache_save`): the main program of a text over 1 MB (Bun, Go) keeps the list of its patched
  sites in `<root>/var/cache/fastroot/<key>`. The key is a hash of the segment layout, the build id and 64 words of the text, not of the path (the shim
  does not know the real file). A load checks that each site is still a `svc #0`, else the scan runs. Was: a scan of the whole text at each start
  (Bun, 113 MB: 12 ms warm, 160 ms with a cold page cache). Is: 4 ms warm. `FR_NOCACHE=1` turns it off, `FR_TIME=1` prints the time of each object.
- The fake root (`translate.c`): `chown` keeps the owner in the xattr `user.fr.owner`, and `stat` shows it (a file with a stored owner has the shared group of the app as a mark, so other files cost nothing). A call of the root that gets EACCES runs again with the owner bits it needs.
- The stub (`stub.S`) keeps x16, x17 and x30 in a frame of 32 bytes on the stack. A patched site changes only x0, as a real svc does: LLVM code (Bun) keeps values in x16 and x17 across a syscall. A path call gets a frame of 288 bytes: the registers for the hook, and the registers of the program, which come back after the call (the hook rewrites x1 to a path in its scratch). No FP register is saved (`-mgeneral-regs-only`).
  `clone` and `clone3` can start the child on a new stack: `fr_common` drops the stub frame before the svc and returns to a second tail of the stub that uses no stack. Was: the stub kept the return address in x16 and used no stack; Claude Code then read no file above 256 KB.
- `sysv.c`: SysV IPC for the hook (calls 186 to 197). Each object is a file in `/dev/shm/.fr-sysv` that each process maps
  with `MAP_SHARED`; a futex in its header is the lock, a second one the wait for a change. A key is a symbolic link to the id.
- `termux/`: `fastroot-proot` takes the proot options of proot-distro, and `install.sh` sets `PD_PROOT_BIN`.
- `compat.sh`: 79 checks to run under fastroot. `bench/`: fastroot against proot, 28 tasks (`merge.py` makes the table, `data/` keeps the raw runs);
  `suspects.py` and `errs.py` for the gap hunt (`docs/GAPS.md`).
- `debug/`: probes that print what fastroot shows a program (`debug/README.md`); `debug/seccomp.c` lists the calls that the app filter kills.

## Main flow

1. The host (the MeowTTY app, `Userland.kt`) sets `FR_ROOT`, `FR_SHIM` and `FR_LIBPATH`. It runs
   `libfastroot-launch.so <root>/…/ld-linux-aarch64.so.1 --library-path … --preload <shim> <program>`.
2. The launcher maps the loader and jumps to it. The loader maps the program and the shim.
3. At load time the shim patches libc, ld.so and the main program.
4. A path call jumps to the stub, then to `fr_hook`. The hook makes the real call with the real path and gives back
   the result. A call that the app filter blocks gets ENOSYS, as with proot.
5. An `execve` of a program in the root goes again through the launcher and the loader, so the child is patched too. The loader runs before the shim, so `execve` puts the `RUNPATH` folders of the program (inside the root) in front of `--library-path`. A set-user-ID or set-group-ID file gives its owner as the effective id in `FR_IDS`, as the kernel does (`sudo`).

## Why it is built this way

- **No ptrace.** proot stops each system call in a tracer process. That is slow on file work: `du` is about 67 times
  faster with fastroot (`bench/README.md`). The cost moves to the start of each program (the patch), so 200 starts of `/bin/true` are
  about as fast as proot.
- **A scan, not a table.** The `mov x8, #nr` before a site gives the call number. One build works for each glibc
  version.
- **Anonymous copy of a page and `mremap`.** SELinux of an app does not let a changed file page become executable again.
  Was: a copy of the whole text at each start (337 MB for Bun, 260 MB for Codex: about 200 ms). Is: a copy of the pages with a site only.
- **A launcher in the native library folder.** An app cannot `execve` a file of its data folder, but it can `execve`
  a file of its native library folder and map a data file with `PROT_EXEC`.
- **ENOSYS, not SIGSYS.** The seccomp filter of an app kills a blocked call. The launcher and the shim answer ENOSYS,
  so programs fall back as they do under proot.
- **proot stays as the fallback.** A system with no glibc loader uses proot. So does a start of meowttyd that dies under
  fastroot (`fastrootFailed`, until the app restarts). Extra binds run under fastroot too (`FR_BINDS`). In MeowTTY the switch
  is Settings, Linux systems, "Fast files (fastroot)".
- **Stored owners in an xattr, with a group as the mark.** proot `-0` keeps no owners, or keeps them in meta files. An xattr goes with
  the file (rename, `cp -a`, tar). A `getxattr` for each `stat` made du 46 % slower, so a file with a stored owner gets the shared
  group of the app (an app may give its files that group) and `stat` reads the xattr only then.
- **Rights checks only for fake users, only with `FR_DAC=1`.** Root pays nothing. The app sets the variable only for a
  system that kept its modes: an old unpack made files 0600, and a check would lock every fake user out.
- **SysV IPC in files, not in a server.** fastroot has no process of its own (proot keeps the state in its tracer). A file that all
  processes map needs no server, and a futex on a shared mapping works across processes. Was: ENOSYS.
- **Thread `exit` (93) is not hooked.** A musl thread ends in `__unmapself`: `munmap` of its own stack, then `exit`. A hook frame for that
  `exit` lands on the freed stack and the program dies with SIGSEGV (Codex, on the first thread that ended). Was: 93 and 94 hooked for the trace.
  Is: only 94 (`exit_group`, a thread has no problem there).

## Details

Smaller facts that a developer needs.
- **Launcher address.** python and gcc are not PIE and want 0x400000, so the launcher is linked at 0x1000000000.
- **`accept`.** The app filter answers ENOSYS for `accept` (202); the hook turns it into `accept4`.
- **O_TMPFILE.** `openat` answers EOPNOTSUPP. Qt (KConfig, QSaveFile) then uses a named temp file. Was: a dangling link from `linkat("/proc/self/fd/N")`, and Plasma lost its config.
- **Hard links.** Each name is a relative symlink to a hidden file `/.l2s/.l2s.i<inode>`; the xattr `user.fr.nlink` keeps the count, `stat` shows it, and the last `unlink` deletes the file. A link that proot made shows the count of its name.
- **`/proc`.** `cmdline`, `maps`, `environ`, `status` and `auxv` of a process are memfds with paths inside the root; AT_EXECFN shows the program. `getcwd` in a bound folder shows the phone path.
- **Binds.** A link as the last name of a bind is followed. `sem_open` links in `/dev/shm` and opens with `O_NOFOLLOW` (Python `multiprocessing`).
- **Netlink.** A fake NETLINK_ROUTE socket (a socket pair) answers the link and address dumps (`getifaddrs`, node, Go): `lo` and one `wlan0` with the address of the phone, one route, no notifications. `write()` requests work (Firefox). The table has a lock (`docs/GAPS.md`).
- **`chroot`** gives the process and its children a new root (`FR_ROOT`, `FR_LIBPATH`).
- **Known break.** `clone`, `clone3` and `rt_sigreturn` through a generic wrapper such as `syscall()` break: the stub frame is on the stack.
- **SIGSYS.** `rt_sigaction` and `rt_sigprocmask` keep the ENOSYS handler: a program must not replace or block it.
- **Tested.** Syncthing, tailscaled with headscale and Tailscale SSH; PostgreSQL 18 on the SysV IPC; Termux 0.118.3 with proot-distro 5.10.3 and Ubuntu 26.04: `du -sh /usr` 64 times faster than proot.
- **Not tested.** The desktop under load, Fedora in Termux.

## Path walk and pass-through folders

`resolve` (translate.c) walks a path part by part. After each part it asks `special_at`: is the virtual path now exactly `/proc`, `/dev`, `/sys` or a bind?
If so (also after a link or a `..`), it folds the rest of the path (`fold`) and maps it with `bind_map` or the pass-through rule, or goes back to the root
when the `..` leaves the folder. A relative path with `..` whose folder is outside the root starts from the virtual folder (`vcwd`).
Was: only the start of an absolute path was tested, so `/proc/../etc`, a link to `/proc/...` and `cd /dev; ls ..` used the phone tree.
The hook stack of a thread (fr_switch) has `NLVL` levels; the stub gives a level back after the call, so a signal handler that makes a hooked call uses the next one.
