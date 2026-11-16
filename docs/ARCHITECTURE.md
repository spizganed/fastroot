# Architecture

How fastroot works: parts, main flow and the reasons. For developers who change `translate.c`, `patch.c` or the launcher. User view: `README.md`.

fastroot runs the programs of a root file system (a Linux system in an app folder) so that they see that folder as `/`. It does the job of proot with no ptrace.

## The parts

- `launch.c`, built as `fastroot-launch` (`libfastroot-launch.so` in the app): the launcher, with no libc. It maps the loader of the root (`ld.so`), builds the stack as the kernel does and jumps to the entry. `launch --static <program>` maps a static program (Go, busybox, Codex) and patches it (`static.c`).
  `launch --exec <ld.so> <program> <argv0> <args>` (kexec, the default; `FR_KEXEC=0` gives the old path): the launcher maps the program and its loader as the kernel does, patches both, builds the auxv (`AT_PHDR`, `AT_PHNUM`, `AT_ENTRY` of the program, `AT_BASE` of the loader, `AT_EXECFN`) and jumps to the loader. The launcher then holds the hook (`translate.c`, `static.c`); no shim, no `--library-path`, no `--preload`. Unless `FR_KEXEC=0`, the first form `launch ld.so --library-path … --preload … <program>` of `Userland.kt` runs as `--exec`.
- `libfastroot.so`: the shim. The loader preloads it into each program (`--preload`).
  - `scan.h`: find the `svc #0` sites and the `mov x8, #nr` before each (`debug/scan.c` prints them for any program).
  - `patch.c`, `stub.S`: put a branch to a stub at each site that makes a path call. A page with a site is copied into anonymous memory, patched there, and `mremap` puts it over the original. Only these pages are copied.
  - `translate.c`: `fr_hook`, called by the stub. It rewrites path arguments (root prefix, links resolved inside the root, `..` clamped at the root) and runs `execve` through the loader. It also fakes what an app cannot see: the root user, `/proc/stat` and friends, a NETLINK_ROUTE socket, link2symlink hard links (hidden files in the store `/.l2s`), binds. A bind whose folder the root lacks is added to the listing of its parent (`getdents64`) and found by a lookup with a directory fd (`bind_by_name`). It names each process after its file (`FR_COMM`) and gives `/proc/<pid>/cmdline` without the launcher and loader (a memfd).
  - The hook runs on the stack of the caller: the child of `posix_spawn` has about 36 KiB, so a big buffer of `do_execve` goes into its mmap area. With `FR_ERRS` the hook runs every call itself and logs the errors (`fr_errlog`).
- **Site cache** (`patch.c`): the main program of a text over 1 MB (Bun, Go) keeps its patched sites in `<root>/var/cache/fastroot/<key>`. The key hashes the segment layout, build id and 64 words of the text, not the path (the shim does not know the real file). A load checks that each site is still a `svc #0`, else it scans. Was: a scan of the whole text at each start (Bun, 113 MB: 12 ms warm, 160 ms cold). Is: 4 ms warm. `FR_NOCACHE=1` turns it off, `FR_TIME=1` prints the time of each object.
- **Patch at `mmap`** (kexec, `static.c` `fr_patch_map`): `stub.S` sends to the hook only an `mmap` with `PROT_EXEC` or of a file, and an `mprotect` with `PROT_EXEC`. The hook makes the call, then patches the text that a file mapping holds. A file mapping with no `PROT_EXEC` is noted (a ring of 128), so a later `mprotect` that makes it a text finds the file in `/proc/self/maps`; an `mprotect` of anonymous memory (a JIT) costs nothing more. The site cache of the launcher keeps the sites of a text of 128 KB or more in `<root>/var/cache/fastroot/m<key>`; the key is the file (device, inode, size, mtime), the mapped range and the table of call numbers. A 100 MB library costs one open and one read.
- **Fake root** (`translate.c`): `chown` keeps the owner in the xattr `user.fr.owner`, and `stat` shows it. A call of the root that gets EACCES runs again with the owner bits it needs.
- **Stub** (`stub.S`): keeps x16, x17 and x30 in a 32-byte frame on the stack. A patched site changes only x0, as a real svc does (LLVM code keeps values in x16 and x17 across a syscall). A path call gets a 288-byte frame (registers for the hook, and the program's registers, which come back after the call). No FP register is saved (`-mgeneral-regs-only`).
  `clone` and `clone3` can start the child on a new stack: `fr_common` drops the stub frame before the svc and returns to a second stub tail that uses no stack. Was: the return address in x16 and no stack; Claude Code then read no file above 256 KB.
- `sysv.c`: SysV IPC for the hook (calls 186 to 197). Each object is a file in `/dev/shm/.fr-sysv` that each process maps with `MAP_SHARED`; a futex in its header is the lock (it holds the pid of the owner), a second one the wait for a change. A key is a symbolic link to the id. `nattch` comes from the mappings of the segment file in `/proc/<pid>/maps` of each process, so fork, exec and a kill change it as on Linux. The header page also keeps the pids that attached: the fallback when `/proc` cannot be read.
- `termux/`: `fastroot-proot` takes the proot options of proot-distro; `install.sh` sets `PD_PROOT_BIN`.
- `compat.sh` (105 checks), `bench/` (fastroot against proot, 28 tasks; `suspects.py` and `errs.py` for the gap hunt, `docs/GAPS.md`), `debug/` (probes, `debug/README.md`; `debug/seccomp.c` lists the calls that the app filter kills).

## Main flow

1. The host (`Userland.kt`) sets `FR_ROOT`, `FR_SHIM` and `FR_LIBPATH` and runs `libfastroot-launch.so <root>/…/ld-linux-aarch64.so.1 --library-path … --preload <shim> <program>`.
2. The launcher maps the loader and jumps to it. The loader maps the program and the shim.
3. At load time the shim patches libc, ld.so and the main program.
4. A path call jumps to the stub, then to `fr_hook`. The hook makes the real call with the real path. A call that the app filter blocks gets ENOSYS, as with proot.
With kexec (the default), steps 2 and 3 change: the launcher maps the program and the loader and patches both; the hook patches each library that the loader maps (`dlopen` too), at the `mmap`.
5. An `execve` of a program in the root goes through the launcher and loader again, so the child is patched too. The loader runs before the shim, so `execve` puts the `RUNPATH` folders of the program (inside the root) in front of `--library-path`. A set-user-ID or set-group-ID file gives its owner as the effective id in `FR_IDS` (`sudo`).

## Why it is built this way

- **No ptrace.** proot stops each system call in a tracer: slow on file work (`du` is about 67 times faster with fastroot, `bench/README.md`). The cost moves to program start (the patch), so 200 starts of `/bin/true` are about as fast as proot.
- **A scan, not a table.** The `mov x8, #nr` before a site gives the call number. One build works for each glibc version.
- **Anonymous copy of a page and `mremap`.** SELinux of an app does not let a changed file page become executable again. Was: a copy of the whole text at each start (337 MB for Bun: about 200 ms). Is: only pages with a site.
- **A launcher in the native library folder.** An app cannot `execve` a file of its data folder, but can `execve` a file of its native library folder and map a data file with `PROT_EXEC`.
- **The loader in the launcher (kexec), the default.** The shim path patches only after the loader ran: gdb died with SIGSYS, the loader and the libraries it maps run unpatched until the shim starts, a `dlopen` caller needs the shim's own `dlopen`, and `LD_LIBRARY_PATH` and `LD_PRELOAD` need a translation. With kexec the loader sees a normal start. `PR_SET_MM_MAP` cannot give the kernel auxv and cmdline of the program (EPERM: no `CONFIG_CHECKPOINT_RESTORE`), so `/proc/<pid>/auxv` and `cmdline` stay faked. Was: behind `FR_KEXEC=1`. Is: the default, because `compat.sh` and the real work pass on both paths and a program start is as fast (node +1 %, gh and python faster). `FR_KEXEC=0` gives the old path (shim, `--preload`); the old path stays tested.
- **Stub areas and text copies are mapped R|W|X, then made R|X.** Was: R|W, then `mprotect` to R|X. A new anonymous mapping can merge with the stack mapping of the thread (a hook stack, a pthread stack); SELinux then checks execstack and refuses (EACCES), and the text stays unpatched. The removal of W adds no exec right, so SELinux checks nothing. glibc maps a BTI text a second time (`mmap` with `PROT_BTI`), so kexec patches libc twice in each process: gh died 2 times in 15 before this fix.
- **ENOSYS, not SIGSYS.** The seccomp filter of an app kills a blocked call. The launcher and shim answer ENOSYS, so programs fall back as under proot.
- **proot stays as the fallback.** A system with no glibc loader uses proot. So does a meowttyd start that dies under fastroot (`fastrootFailed`, until the app restarts). Extra binds run under fastroot too (`FR_BINDS`). Switch: Settings, Linux systems, "Fast files (fastroot)".
- **Stored owners in an xattr, with a group as the mark.** proot `-0` keeps no owners, or keeps them in meta files. An xattr goes with the file (rename, `cp -a`, tar). A `getxattr` for each `stat` made `du` 46 % slower, so a file with a stored owner gets the shared group of the app and `stat` reads the xattr only then.
- **Rights checks only for fake users, only with `FR_DAC=1`.** Root pays nothing. The app sets it only for a system that kept its modes: an old unpack made files 0600, and a check would lock every fake user out.
- **SysV IPC in files, not in a server.** fastroot has no process of its own. A file that all processes map needs no server, and a futex on a shared mapping works across processes. Was: ENOSYS.
- **Thread `exit` (93) is not hooked.** A musl thread ends in `__unmapself`: `munmap` of its own stack, then `exit`. A hook frame for that `exit` lands on the freed stack and the program dies with SIGSEGV (Codex). Was: 93 and 94 hooked. Is: only 94 (`exit_group`).

## Details

- **`FR_VIA` (tests only).** The app cannot `execve` a file of its data folder, so a new launcher cannot run with no APK. `make fastroot-launch-pie` builds the same launcher as a static-PIE that relocates itself. With `FR_VIA=<it>`, `execve` runs `<launcher of the app> <FR_VIA> --exec …` (or `--static`): the old launcher maps the new one as its "loader".
- **Launcher address.** python and gcc are not PIE and want 0x400000, so the launcher links at 0x1000000000.
- **`accept`.** The app filter answers ENOSYS for `accept` (202); the hook turns it into `accept4`.
- **O_TMPFILE.** `openat` answers EOPNOTSUPP, so Qt (KConfig, QSaveFile) uses a named temp file. Was: a dangling link from `linkat("/proc/self/fd/N")`, and Plasma lost its config.
- **Hard links.** Each name is a relative symlink to a hidden file `/.l2s/.l2s.i<inode>`; the xattr `user.fr.nlink` keeps the count, and the last `unlink` deletes the file. A link that proot made shows the count of its name. The move of a file to the store and its count run under one flock of `/.l2s`; a `linkat` that gets ENOENT asks again under it.
- **`/proc`.** `cmdline`, `maps`, `environ`, `status` and `auxv` of a process are memfds with paths inside the root. `getcwd` in a bound folder shows the phone path.
- **Binds.** A link as the last name of a bind is followed. `sem_open` links in `/dev/shm` and opens with `O_NOFOLLOW` (Python `multiprocessing`).
- **Netlink.** A fake NETLINK_ROUTE socket (a socket pair) answers link and address dumps (`getifaddrs`, node, Go): `lo` and one `wlan0` with the phone address, one route, no notifications. `write()` requests work (Firefox). The table has a lock (`docs/GAPS.md`).
- **`chroot`** gives the process and its children a new root (`FR_ROOT`, `FR_LIBPATH`).
- **Known break.** `clone`, `clone3` and `rt_sigreturn` through a generic wrapper such as `syscall()` break: the stub frame is on the stack.
- **SIGSYS.** `rt_sigaction` and `rt_sigprocmask` keep the ENOSYS handler: a program must not replace or block it. The action of the program goes to `prog_sys`; `fr_sys_chain` (`translate.c`) calls it for a trap of the filter of the program (data not 0). Was: the action of the program was dropped.
- **Tested.** Syncthing, tailscaled with headscale and Tailscale SSH, PostgreSQL 18 on SysV IPC, Termux with proot-distro and Ubuntu 26.04. **Not tested:** the desktop under load, Fedora in Termux.

## Path walk and pass-through folders

`resolve` (translate.c) walks a path part by part. After each part `special_at` asks: is the virtual path now exactly `/proc`, `/dev`, `/sys` or a bind? If so (also after a link or `..`), it folds the rest of the path (`fold`) and maps it with `bind_map` or the pass-through rule, or goes back to the root when `..` leaves the folder. A relative path with `..` whose folder is outside the root starts from the virtual folder (`vcwd`). Was: only the start of an absolute path was tested, so `/proc/../etc` and `cd /dev; ls ..` used the phone tree.
Each thread runs the hook on a stack of its own (`fr_switch`, on by default; off with `FR_ERRS`, except Go and Bun). With no free entry (more than `NSTK` threads) the hook runs on the stack of the caller. Was: Go and Bun only; a signal handler on a small `sigaltstack` died with SIGSEGV. The hook stack of a thread has `NLVL` levels; the stub gives a level back after the call, so a signal handler that makes a hooked call uses the next one.
