# Architecture

How sidepod works: the parts, the main flow and the reasons. For developers who change the hook, the patcher or the launcher. User view: [README.md](../README.md). What differs from Linux: [GAPS.md](GAPS.md).

sidepod is chroot without root: the programs of a Linux system in an app folder see that folder as `/`. The kernel has no part in it: the path work happens inside each program, with the rights of the app. It does the job of proot, with no ptrace and no shared code.

Two words that this document uses:

- **kexec**: the default path. The launcher maps the program and its loader itself, as `execve` in the kernel does.
- **The old path** (`POD_KEXEC=0`): the launcher maps only the loader, and the loader preloads the shim into each program.

## The parts

| File | What it does |
| --- | --- |
| `launch.c` | The launcher, with no libc: `sidepod-launch` (`libsidepod-launch.so` in an app). Maps the program and its loader, builds the stack and the auxv, jumps to the entry. |
| `static.c` | The patcher of the launcher (kexec and static programs): stub areas, the caches in `/var/cache/sidepod`, the patch at each `mmap`. |
| `sweep.c` | The sweep of the hard link store ([below](#the-sweep)): `sidepod-launch --sweep`. |
| `patch.c` | The patcher of the old path: the start of the shim `libsidepod.so`. |
| `scan.h` | Finds the `svc #0` sites and the `mov x8, #nr` before each. `debug/scan.c` prints them for any program. |
| `pathnr.h` | The numbers of the calls that the hook handles (`POD_PATHNR`). |
| `stub.S` | The code that a patched site jumps to. |
| `translate.c` | The hook (`pod_hook`): paths, binds, `execve`, the fake root, `/proc`, hard links, the fake netlink socket. |
| `sysv.c` | The hook for SysV IPC (calls 186 to 197). |
| `sys.h` | The raw system call (`sc`), because the hook cannot call libc. `block` and `restore` keep signals out while a lock of the hook is held. |
| `gdb/sidepod-gdb.py`, `gdbpy.S` | An unwinder for gdb, and the file that puts it into the hook as data. |
| `termux/` | `sidepod-proot` takes the proot options of proot-distro. `install.sh` downloads the release and checks it against its `SHA256SUMS`. |
| `compat.sh`, `bench/`, `debug/` | The test suite ([TESTING.md](../TESTING.md)), the benchmarks ([bench/README.md](../bench/README.md)) and the probes ([debug/README.md](../debug/README.md)). |
| `.github/workflows/build.yml` | Builds on arm64 Linux. A tag `v*` makes the release that `install.sh` downloads. The tests need a phone. |

The launcher and the shim both hold the hook (`translate.c`, `sysv.c`, `stub.S`).

## Main flow

1. The host sets the environment ([variables](#environment-variables)) and runs `sidepod-launch <root>/…/ld-linux-aarch64.so.1 --library-path … --preload <shim> <program>` ([EMBED.md](EMBED.md)). The launcher reads the program out of this line and ignores the two options.
2. The launcher maps the program and its loader, patches both, builds the auxv (`AT_PHDR`, `AT_PHNUM` and `AT_ENTRY` of the program, `AT_BASE` of the loader, `AT_EXECFN` from `POD_FN`) and jumps to the loader.
3. The loader maps the libraries. The hook patches the text of each one at its `mmap`, also for a `dlopen`.
4. A path call jumps to the stub, then to `pod_hook`. The hook makes the real call with the real path. A call that the app filter blocks gets ENOSYS, as with proot.
5. `execve` of a program in the root runs `sidepod-launch --exec <ld.so> <program> <argv0> <args>`. A static program (Go, busybox) runs as `--static <program> <argv0> <args>`: there is no loader, the rest is the same.

`do_execve` makes the tests of the kernel first: a folder or a file with no x bit gives EACCES, a file that is no script and no aarch64 ELF gives ENOEXEC. It reads `#!` lines itself. A set-user-ID or set-group-ID file gives its owner as the effective id in `POD_IDS` (`sudo`).

**The old path.** `execve` runs `sidepod-launch <ld.so> --library-path … --preload <shim> --argv0 … <program>`. At its start the shim patches libc, `ld.so` and the main program; its own `dlopen` patches each library that comes later. The loader runs with no hook, so `execve` translates `LD_LIBRARY_PATH` and `LD_PRELOAD`, and puts the `RUNPATH` folders of the program in front of `--library-path`.

## Environment variables

The host sets the first group. `execve` gives them to each child, also after `env -i`. All paths are paths of the phone, except where the table says "guest".

| Variable | Meaning |
| --- | --- |
| `POD_ROOT`, `POD_SHIM`, `POD_LIBPATH` | The folder of the Linux system, the path of `libsidepod.so`, the library folders. All three must be set, else the hook does nothing. Kexec does not use the last two for more than that. Of a library list over 4095 bytes the hook keeps the folders at the start. |
| `POD_LAUNCH` | The launcher that `execve` starts. With none, the kernel starts the loader file itself (an app may not do that), and static programs get no patch. |
| `POD_EXE` | The program as a guest path, after its links: `/proc/self/exe` and the process name. `execve` sets it for each child. |
| `POD_FN` | The path as the program gave it to `execve`: `AT_EXECFN`. For a script it is the script, for `execveat` and `fexecve` `/dev/fd/N`. `execve` sets it for each child. |
| `POD_BINDS` | `guest=host` pairs, joined with `;`. Limits: [EMBED.md](EMBED.md#3-start-a-program). |
| `POD_DAC=1` | Check the rights of fake users other than root. |
| `POD_LOG=<file>` | One line for each launch that failed and each call that the app filter blocked: `<UTC time> E sidepod: <program> <pid> <text>`. At most 20 lines for each process, and none when the file is over 4 MB. Left out: `set_robust_list`, `rseq` and io_uring, which programs ask for at each start. |
| `POD_GUARD=<guest folders>` | Protect the other folders of the user ([the guard](#the-guard)). |
| `POD_KEXEC=0` | The old path. It counts from the children of the program that has it: `POD_KEXEC=0 sh -c 'cmd'` runs `cmd` on the old path. |

**The old names.** Until 0.2 the engine was fastroot and its variables were `FR_<name>`. The launcher and the shim still read an old name when the new one is not set (`env.h`): for a program of the old engine that starts one after an update in place (Termux), for scripts of users and for other apps. `execve` sets only the new names, and drops the old names of the variables that belong to one process (`FR_IDS`, `FR_TRAP`, ...).

For debugging. A file must be an absolute path of the phone; in a shell of the Linux system, write `$POD_ROOT/tmp/x`. Any other value (`1`) means stderr.

| Variable | Meaning |
| --- | --- |
| `POD_ERRS=<file>` | One line for each call that gets ENOSYS, EPERM or EACCES ([format](GAPS.md#how-to-find-gaps)). |
| `POD_TRACE=<file>` | One line for each hooked call: `<thread>:<number> <path>`, and the result of the common path calls. On the old path also the place of a crash. |
| `POD_DEBUG=1` | Blocked calls, the place of a crash, and sites that got no stub. On the old path also the patch counts. |
| `POD_SWITCH=1` | Keep the hook stacks with `POD_ERRS`, which turns them off. |
| `POD_NOVDSO=1` | Hide the vDSO from the program. |
| `POD_TIME=1`, `POD_NOCACHE=1` | Old path only: print the patch time of each object; do not use the site cache. |
| `POD_ALL=1`, `POD_ADD=a-b`, `POD_ONLY=n`, `POD_NOUNK=1` | Old path only, to find a missing call: patch all sites, also the numbers a to b, of the path calls only n, no site with an unknown number. |

For tests: `POD_CACHE=<folder>` puts the patch cache in another folder (`compat.sh` sets it, so a test build does not touch the cache of the system), `POD_VIA` runs a [test launcher](#test-launcher). The build flag `-DPOD_OLD_KERNEL` acts as a kernel with no `openat2`.

Between sidepod processes only: `POD_COMM` (the process name), `POD_IDS` (6 fake ids, then the groups), `POD_TRAP` (gdb), `POD_GUARD_ROOT` (the root at the start of the guard), `POD_LD_*` (the `LD_*` variables of a program on the old path).

`termux/install.sh` reads `SIDEPOD_URL` (another place for the release files), `termux/sidepod-proot` reads `SIDEPOD_DIR` (another folder for the two binaries).

## The patch

- **Only pages with a site are copied.** Such a page goes into anonymous memory, gets its branches there, and `mremap` puts it over the original. SELinux of an app does not let a changed file page become executable again, and a copy of the whole text of a program such as Bun (337 MB) would cost memory and time.
- **Which sites.** A site gets a stub when its call number is in `POD_PATHNR`, when the scan cannot know the number (a generic wrapper), or when two numbers can reach it. Kexec adds `write`, `mmap` and `mprotect`. At most 16384 sites for each text (`MAXSITES`).
- **Patch at `mmap`** (kexec, `pod_patch_map`). `stub.S` sends to the hook only an `mmap` of a file and an `mprotect` with `PROT_EXEC`. The hook makes the call, then patches the text. A file mapping with no `PROT_EXEC` is noted (a ring of 128), so a later `mprotect` that makes it a text finds the file in `/proc/self/maps`. An `mprotect` of anonymous memory (a JIT) costs nothing more.
- **One patch for a BTI library** (`pod_patched`). glibc maps the text of a library a second time with `PROT_BTI`. When it is the text that was just patched, the hook does an `mprotect` instead.
- **Stub** (`stub.S`): keeps x16, x17 and x30 in a 32-byte frame on the stack. A patched site changes only x0 and no condition flag, as a real svc does (LLVM code keeps values in x16 and x17 across a syscall). A path call gets a 288-byte frame (the condition flags, registers for the hook, and the program's registers, which come back after the call; x29 at +144 for gdb). No FP register is saved (`-mgeneral-regs-only`), and x18 is not either: the hook is built with `-ffixed-x18`, because LLVM code (Zig, Rust) keeps values in it across a syscall.
 `clone` and `clone3` can start the child on a new stack: `pod_common` drops the stub frame before the svc and returns to a second stub tail that uses no stack. A fork (no new stack, no `CLONE_VM`) keeps the frame, and with it x16 and x17. With the return address in x16 and no stack, Claude Code reads no file above 256 KB.
- **Up to 3 stub areas for one text** (kexec, `patch_sites`). A `b` reaches 128 MB. One area goes above the text and one below it; the sites that neither reaches get a third area in a free gap in range of all of them (`area_gap`). The launcher unmaps the gaps between the segments of a program, as the kernel does, so an area can go right after the text (`agy`: 182 MB of text with 117 MB of data above it). The shim has at most 2 areas.
- **Hops for a text over 256 MB** (kexec, `hop_sites`). A site in the middle of such a text has no free place in its reach. Its `b` goes to a hop: a padding `nop` behind another `nop` after a `b`, `br` or `ret`, which no code runs. The hop is a second `b` to the stub area, and one more brings the way back (Codex: 305 MB of text).
- **Stub areas and text copies are mapped R|W|X, then made R|X.** A new R|W mapping can merge with the stack mapping of the thread. SELinux then checks execstack for an `mprotect` to R|X and refuses it, and the text stays unpatched. The removal of W adds no exec right, so SELinux checks nothing.

### The patch cache

The folder is `<root>/var/cache/sidepod`. The first new file also deletes `var/cache/fastroot`, the folder of the versions before 0.3 (`old_cache`). A new file gets its name by a rename, so it appears whole or not at all.

| File | Content |
| --- | --- |
| `t<key>` | **The image** of a text of 64 KB to 8 MB with 6 or more patched pages (libc, `ld.so`, bash): the patched text with its stubs. A start maps the file over the text and the stubs 1 MB below it: two `mmap` calls, no copy, and all processes share the pages. |
| `m<key>` | The list of sites of a text of 128 KB or more. A load checks that each one is still a `svc #0`, else it scans. |
| `z1` | The keys of up to 4096 texts under 128 KB with no site at all: no scan. A new key is one write of 8 bytes into the file, so old and new engines can use it at the same time. When the 16 places of a key are taken, it takes the place of another one: only so do the keys of files that are gone leave. A process reads the file and does not map it: an engine that empties the file would kill the process (SIGBUS), and a map saves only 2 us and 32 KB. |
| `<key>` | The list of sites of a main program over 1 MB, old path. |

- The key of the first three is the file (device, inode, size, times), the mapped range, the table of call numbers and a magic number; for an image also the stub code and the address of `pod_common`. The old path does not know the real file: its key hashes the segments, the build id and 64 words of the text. **A change of `scan.h` needs a new `CACHE_MAGIC` in `static.c` and `patch.c`.**
- An image holds a pointer to `pod_common`, so it needs the fixed address of the launcher. `sidepod-launch-pie` uses images only under `setarch -R`. `img_save` calls `fsync` before the rename: a phone that dies must not leave a libc full of zeros. When the place of the stubs is taken, the normal patch runs. `/proc/<pid>/maps` shows the path of the original (`maps_img`), but the inode of the image.
- Once a day, a start that makes a new file deletes the files with no use for 7 days (`cache_sweep`). About one use in 64 looks at the time of the file and renews it after 2 days. The old path does not sweep.

## The path walk

`resolve` turns a guest path into a phone path: it asks for each part if it is a link (`readlinkat`). The hot calls skip that for a path with no link in it: `open` and `quick` (stat, statx, access) give the whole path to `openat2` with `RESOLVE_NO_SYMLINKS`. `quick` also follows a link at the end of the path, a hard link, and `/bin`, `/lib`, `/lib64` and `/sbin`. `..`, binds, `/proc`, `/dev`, `/sys`, a relative path, a link in the middle, a folder with no x and a fake user with `POD_DAC` go to the walk. `POD_TRACE` turns `quick` off, so the check `stat-fast` compares the two. CPU time of `stat` at 4, 8 and 16 parts: 4.1, 4.5 and 5.4 us (the walk: 7.0, 14.3 and 32.9 us).

## The fake root

Programs see user 0 and stored owners. The kernel sees the user of the app: the fake root gives no right that the app does not have.

- **Stored owners.** `chown` keeps the owner in the xattr `user.fr.owner`, and `stat` shows it. This name, `user.fr.nlink` and `/.l2s` stay as they were in fastroot: they are on the files of old systems and in backups. The file also gets the shared group of the app (`mark`): `stat` reads the xattr only for a file with this group, because a `getxattr` for each `stat` made `du` 46 % slower. An xattr goes with the file (rename, `cp -a`, tar).
- **Links, FIFOs and sockets** can hold no user xattr. Their owner is in the file `/.l2s/own.<inode>`, with the same group mark (`sym_set`). The file of a deleted name stays (a few bytes) and is never read again: a new name has no mark, or gets a new file. A **device** stores nothing: its `chown` gives 0.
- **`st_ctime`.** Each `chown` ends with a `chmod` to the same mode, so the time changes as on Linux (gnulib `configure` tests it).
- **A new name** of a fake user belongs to that user. In a setgid folder it gets the group of the folder (`new_owner`).
- **Ids and capabilities.** The fake ids and the supplementary groups go to the next program in `POD_IDS`. No `POD_IDS` means root with the groups [0], as a root login. The fake capabilities (`cap_setxuid`, `capok`) follow the kernel rules for `setuid`, `capget` and `capset`; a program starts with all of them when its effective uid is 0, else with none.
- **The root override** (`run_root`). The app may not open or change a file when the owner bits say no; the real root may. A call of the fake root that gets EACCES runs again with the bits it needs on the file or its folder, then the mode goes back.
- **Rights of fake users** (`dac`, only with `POD_DAC=1`). The kernel sees the app, which owns every file, so sidepod checks the mode bits as Linux does. The walk (`walk`) checks x on each folder of an absolute path; a relative path needs x only on the folder it starts from and those after it (`rel_from`). `walk_ok` remembers the last folder. Root pays nothing. Set `POD_DAC=1` only for a system whose unpack kept the modes, else fake users can read nothing. mtty marks such a system with the file `/var/lib/fastroot/modes-kept`.
- **`chmod` of a pty slave** gives 0 and changes nothing: SELinux refuses it, and `sshd` would stop.

## Hard links

Android forbids `link` to an app. sidepod emulates it (proot calls this `--link2symlink`).

- The first `ln` of a file moves it to the store as `/.l2s/.l2s.i<inode>`, and each name becomes a relative symbolic link to it. `stat`, `readlink` and `getdents64` show a normal file. `ls /` hides the store.
- **The name always exists.** `l2s_swap` makes the link in the store and swaps it with the file (RENAME_EXCHANGE). A rename into another folder writes the new text to `/.l2s/tmp.<tid>` and renames it over the name (`l2s_moved`). An `open`, `stat` or `access` that gets ENOENT on a file of the store walks again (`hook_again`): another process may have replaced the name.
- **The count** is in the xattr `user.fr.nlink` of the hidden file; the last `unlink` deletes the file. Each change runs under one lock, a `flock` of `/.l2s` with the signals blocked (`l2s_lock`), so parallel `ln` and a handler that links are safe, and a `flock` of the program on its own file does not matter. With no lock the hook never lowers the count. A file with no w bit gets it for a moment (`lend`).
- **A kill between a name and its count.** The count goes up before the new name is made, and down after the old one is gone, so a kill leaves it too high, never too low. Before each change the plan goes into the file `/.l2s/op` (`l2s_note`): the count, the hidden file, the name and its folder. The next process that takes the lock finds the plan and puts the count right (`l2s_settle`). It lowers the count only when the name is gone and its folder did not change later than 50 ms after the plan; in doubt the file stays. Cost: about 13 us of CPU for each change of a hard link.
- **The link text** that ends in `.l2s/.l2s.i<inode>` always means `<root>/.l2s/<name>` (`l2s_store`), so a folder can move to any depth. The text stays relative, so a move of the whole root keeps it right for a reader with no hook. `execve` keeps the name of the link (`POD_EXE`, `$ORIGIN`).
- **A symbolic link with a second name** moves to the store as it is. Its count is in `<hidden>.n`, because it can hold no user xattr. A walk follows its text from the folder of the name.
- A file on a bind cannot move to the store. Its hidden file is next to the first name (`.l2s.<name>.0001`), as with proot. Links that proot made work too, with the count of their name.

### The sweep

A hidden file with no name is dead, but the hook deletes it only with its last name. A delete that the hook does not see (`adb`, the app), a restore of files with no xattrs or an old version leaves it in the store. `sidepod-launch --sweep <root> <top> <mode> [seconds]` finds these files. The hook has no part in it, so it sees the links as they are on disk.

- It reads the text of every symbolic link below `<top>` (the whole data folder of the app) and compares the last part with the names in the store. mtty dev: 41 600 files, 69 500 links and 31 900 folders in 0.5 s for one walk, 9 to 15 s with cold caches.
- **In doubt a file stays.** An error in the walk ends the sweep before it changes anything. So does a store that the walk did not come by: `<root>` must be in `<top>`.
- A folder with no `r` or no `x` lends them to the sweep until the folders in it are read. Beside programs only one that did not change for `[seconds]` does, and a mode that a program set in between stays. `list` changes no mode: such a folder ends it.
- `now` and `counts` need the root for themselves: a program of the root that runs, or a process of the app that they cannot look at, stops them (exit code 3). They hold the lock of the store.
- `due` and `list` run beside programs. A name can then move from a folder that is not read yet to one that is read already, so they walk two times, and a name in one of the walks keeps the file. The second walk runs only when the first one found a file to move or to delete. `due` has the lowest priority for the CPU and the disk. It takes the lock after the walks, only for its changes, with the normal priority. It raises a count that is too low, and gives none to a file without one.
- A name can still move past both walks. When a program uses it, the hook finds no file in the store and brings it back from `/.l2s/old` (`l2s_back`): `open`, `stat`, `access`, `execve` and `link`.
- A file with no name goes to `/.l2s/old`. A later sweep deletes it there when `[seconds]` passed (3 days), or moves it back when a name turned up. A file that changed in the last `[seconds]` stays.
- Counts: `counts` and the first `now` give each file with no count, or with one below its number of names, that number. A higher one stays.
- Modes: `due` (does nothing when the last one was less than 14 days ago, or 3 days while files wait in `old`), `now`, `counts`, and `list`, which prints the files and changes nothing.

## `/proc` and `/dev`

- `cmdline`, `maps`, `environ`, `auxv`, `status` (own process only), `mounts` and `mountinfo` open as memfds: paths of the Linux system, no launcher, no variables of the engine (`own_var`; `POD_NAME` of Kubernetes stays), the fake ids, a small mount table. `/proc/sysvipc/*` and the uname files of `/proc/sys/kernel` are made too.
- `/proc/<pid>/exe` names the program, not the launcher (`POD_EXE` of that process). The launcher sets the process name (`POD_COMM`).
- An app cannot list `/dev`: `ls /dev` shows the folder of the Linux system and the device nodes that work.
- A bind whose folder the root lacks is added to the listing of its parent, and a lookup with a directory fd finds it (`bind_by_name`). sidepod remembers which directory fds need this (`fd_known`). `close` is not hooked, so each call that gives a directory fd writes the bits of its number again.

## SysV IPC

Each object is a file in `/dev/shm/.fr-sysv` that each process maps with `MAP_SHARED`. It needs no server, and a futex on a shared mapping works across processes. One futex in the header is the lock (it holds the pid of the owner; a waiter takes the lock of a dead owner), a second one the wait for a change. A key is a symbolic link to the id. `nattch` comes from the mappings of the file in `/proc/<pid>/maps`, so fork, exec and a kill change it as on Linux; the pids in the header are the fallback.

## Sockets

- **Netlink.** SELinux refuses netlink to an app. A NETLINK_ROUTE socket is a socket pair that answers link and address dumps (`getifaddrs`, node, Go) with `lo` and one `wlan0` with the address that the phone has at that moment, and the route to one IPv4 address. A route dump is empty, and there are no notifications. A process can have 32 of them. Other netlink protocols give EPROTONOSUPPORT, so libaudit (`useradd`, `su`) goes on.
- **Credentials.** The kernel refuses `SCM_CREDENTIALS` with the fake uid 0. On `sendmsg` the hook puts the real ids in, on `recvmsg` and `SO_PEERCRED` it shows the fake ids (`cred_fix`, `fake_owner`). D-Bus needs both.
- **Unix socket paths** over 108 bytes with the root: the hook names the folder by an `O_PATH` fd (`/proc/self/fd/N/name`), and `getsockname` still shows the path of the program (the last 32 such sockets).
- **`accept`** is blocked by the app filter; the hook calls `accept4`.

## The guard

`POD_GUARD=<guest folders, ':' separated>` stops accidents: an agent that deletes or overwrites the wrong folder. It is no security boundary ([ways around it](GAPS.md#the-guard)). A call that makes, writes, renames, links, truncates or removes a protected file, or changes its mode, owner, times or xattrs, fails with EROFS, unless the file is in one of the named folders.

- Protected: each folder directly in `/root` whose name has no leading dot, with all in it; `/sdcard` and `/storage`. A new folder in `/root` counts as one. The rest is free: `/tmp`, the dot folders and plain files of `/root`, everything outside `/root`.
- One check for all calls (`guard`, before the switch of `hook`). `g_where` opens the folder of the name with `O_PATH` and asks the kernel for its path, so a symbolic link, a dirfd, a bind and `/proc/self/cwd` all end in one path. `g_may` decides. A hard link is judged by its name.
- The errors are those of a read-only file system: a missing file gives ENOENT, a new name that exists gives EEXIST, `access(W_OK)` gives EROFS. An fd that is open to write stays usable. A `mkdir -p` through a protected folder works.
- `execve` gives the guard to each child and drops a value that the program set: `env -i`, `unset` and `sudo` change nothing. A program with no guard starts one with the variable in the environment of an `execve`.
- Name real folders (no links in them), with no `:` in the path. The list holds about 2000 bytes; folders after that are not allowed.
- Cost: one test of a global when it is off. When it is on, about 15 us for each call that changes something, nothing for a read.

## Signals and threads

- **SIGSYS.** The seccomp filter of an app kills a blocked call. sidepod answers ENOSYS in a handler, so programs fall back. A program must not replace or block that handler: `rt_sigaction` keeps the action of the program in `prog_sys`, and `pod_sys_chain` calls it for a trap of the filter of the program itself (data not 0: the sandboxes of Chromium and Firefox).
- **SIGCANCEL (32).** The cancel handler of glibc acts only when the pc is inside `__syscall_cancel_arch`; under sidepod a blocked call waits in `pod_common` or in the hook. `rt_sigaction` drops SA_RESTART for this signal: the call ends with EINTR, and glibc then cancels by itself.
- **Thread `exit` (93) is not hooked.** A musl thread ends with `munmap` of its own stack, then `exit`. A hook frame would land on the freed stack. `exit_group` (94) is hooked, for `SEM_UNDO`.
- **Process state.** The ids and the root are globals of the process `pod_owner`. A vfork child shares that memory: it writes to a record with its pid (`idrec`, `rootrec`), and `pod_root` and `pod_libpath` in `translate.c` are macros that look there while a `rootrec` exists. It goes at the next call after the child ran another program or ended (`roots_sweep`). A fork child finds that no other process uses its memory (`shares`) and becomes the owner.
- **Known break.** `rt_sigreturn` through a generic wrapper such as `syscall()`: the stub frame is on the stack, where the kernel looks for the signal frame.

## Other reasons

- **A scan, not a table.** The `mov x8, #nr` before a site gives the call number. One build works for each glibc version.
- **A launcher in the native library folder.** An app cannot `execve` a file of its data folder. It can `execve` a file of its native library folder, and map a data file with `PROT_EXEC`.
- **The launcher maps the loader (kexec).** The loader sees a normal start: its own calls are patched, `RUNPATH`, `LD_LIBRARY_PATH` and `LD_PRELOAD` need no translation, and `dlopen` needs no wrapper. The kernel still has the auxv and the command line of the launcher (`PR_SET_MM_MAP` gives EPERM), so `/proc` fakes them.
- **Launcher address.** python and gcc are not PIE and want 0x400000, so the launcher links at 0x1000000000.
- **Page size.** It comes from the kernel (`pod_pg`), and the libraries are linked with `max-page-size=16384`.
- **O_TMPFILE** gives EOPNOTSUPP, so Qt uses a named temp file. A link from `linkat("/proc/self/fd/N")` would dangle.
- **A bad path pointer** (`bad_path_args`). Before the hook reads a path or a struct, it asks the kernel if the pages are readable (`page_ok`: `rt_sigprocmask` with a bad `how`), and answers EFAULT as the kernel does. Cost: 0.2 us for each path. There is no cache of good pages: `munmap` is not hooked.
- **`chroot`** gives the process and its children a new root (`POD_ROOT`, `POD_LIBPATH`). The binds stay.

## gdb and strace

- **The start.** gdb reads `/proc/<pid>/auxv` and sets its breakpoints at the SIGTRAP after the exec, when only the launcher is mapped. So `do_execve` blocks SIGTRAP and adds `POD_TRAP=1`; the launcher unblocks it after it mapped the program and set `pod_auxv`. On the old path the shim does it at the end of its start.
- **`/proc/<pid>/auxv` of another process** (`peer_auxv`): the hook of both processes is the same file, so `pod_auxv` is at the same distance from its mapping. `/proc/<pid>/mem` reads it (the tracer may; else the kernel auxv).
- **The backtrace of a thread that waits in a system call.** Its pc is in `pod_common` or in the hook, where gdb has no unwind data. gdb looks for `/usr/share/gdb/auto-load/<object>-gdb.py` for each object. When the system has no such file, the open gets a memfd with `gdb/sidepod-gdb.py` (`gdb_script`), an unwinder that knows the frames of `stub.S`. **A change of the frames or of the marked instructions of `stub.S` needs a change there.**
- **A traced exec** (`PTRACE_O_TRACEEXEC`: gdb after the start, `strace -f`). The kernel gives the exec event when only the launcher is mapped. The launcher or the shim marks the point where the program is mapped with a special `getcpu` call (`pod_exec_mark`). The hook of the tracer sees the event in `wait4` (`trace_exec`), runs the tracee to that mark, and only then gives the event to the tracer.

## Test launcher

The app cannot `execve` a file of its data folder, so a new launcher cannot run with no APK. `make sidepod-launch-pie` builds the same launcher as a static-PIE that relocates itself. With `POD_VIA=<it>`, `execve` runs `<launcher of the app> <POD_VIA> --exec …`: the old launcher maps the new one as a program. For that, `POD_VIA` needs `POD_KEXEC=0v`: the launcher of the app reads it as "old path", the new hook as "kexec". `execve` sets it for each child; a test shell sets it itself. The commands are in [TESTING.md](../TESTING.md#test-a-new-build).

## Path walk and pass-through folders

`resolve` (`translate.c`) walks a path part by part, follows each link inside the root and clamps `..` at the root. After each part `special_at` asks: is the virtual path now exactly `/proc`, `/dev`, `/sys` or a bind? If so (also after a link or `..`), it folds the rest of the path (`fold`) and maps it with `bind_map` or the pass-through rule, or goes back to the root when `..` leaves the folder. A relative path with `..` whose folder is outside the root starts from the virtual folder (`vcwd`). A test of only the start of an absolute path would let `/proc/../etc` and `cd /dev; ls ..` reach the phone tree. A last slash stays after the walk, also after a link: `stat link/` of a link to a file gives ENOTDIR, as on Linux.

A root `open` with no `..`, no bind and no O_CREAT skips the walk: one `openat2` with RESOLVE_NO_SYMLINKS, and the walk only when a link is in the way. The way back (`getcwd`, `readlink`, socket names) turns phone paths into guest paths, also inside a bind (`strip_root`). It compares text, so binds need canonical host paths.

## Hook stacks

Each hook stack has a guard area with no access on both sides: without it the stack merges with the next R|W map of the program, SELinux checks `execstack` when the program makes that map executable, and refuses (Java failed 6 starts in 100). Each thread runs the hook on a stack of its own (`pod_switch`, on by default; off with `POD_ERRS`, except Go and Bun). With no free entry (more than `NSTK` threads) the hook runs on the stack of the caller. A signal handler on a small `sigaltstack` dies with SIGSEGV without it. The hook stack of a thread has `NLVL` (8) levels; the stub leaves the hook stack and then gives the level back, so a signal handler that makes a hooked call uses the next one. A `siglongjmp` out of a hooked call never comes back to the stub: each level keeps the `sp` of its caller, and when half of the levels are taken, `drop_dead` gives back those whose caller is gone. With no free level the hook runs on the stack of the caller; it never shares a stack. A vfork child shares `tpidr_el0`, so also the entry, with its parent. Its `execve` never gives its level back: `do_execve` writes the thread id of the child to `xtid`, and the next hooked call of the parent gives the level back. The child does not give it back before the `execve` (a signal handler would run on the stack that `do_execve` still uses), and it does not block the signals (the mask would go into the new program). An entry is found by `tpidr_el0` and keeps the tid of its thread: `take_dead` gives the stacks of an entry with a dead tid to a new thread. A new thread can get the TLS block of a dead one, and a fork child has the entry of its parent, so the thread puts its tid in at its first call, `set_robust_list` (`stk_adopt`). The top 16 bits of the key hold the tid, so a thief that was slow does not take the entry of a new owner. A thread looks for its own entry in the whole probe run before it takes a free one: else a vfork child makes a second one with its own tid.
