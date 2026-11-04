# fastroot

A proot replacement with no ptrace. It runs a program of a root file system (a Linux system in the app) so that the program sees the root as "/".

Status (2026-11-04): spike. In the Dev app (Ubuntu 26.04) it runs bash, coreutils, git, python3, node, gcc, curl (HTTPS) and `apt-get`.
Speed on 75 378 files: `find` 0.16 to 0.37 s (native 0.36 s), `du` 0.44 s (native 0.26 s).

## How it works

- `libfastroot.so` is an `LD_PRELOAD` shim. At load time it patches the `svc #0` sites of libc and ld.so that make a path call (`patch.c`, `stub.S`, `scan.h`).
  The scan reads `mov x8, #nr` before each site. No table for each glibc version is needed.
- The patched site jumps to a stub. The stub calls `fr_hook` (`translate.c`). The hook rewrites the path argument: root prefix, symbolic links resolved inside the root, `..` clamped at the root.
- `execve` runs the loader of the root (`ld.so --library-path ... --preload shim program`). The kernel would look for the loader outside the root. Scripts (`#!`) are handled in the hook.
- The patch goes into an anonymous copy of the text, and `mremap` puts it over libc. SELinux of an app does not allow a modified file page to become executable again.
- Links of `--link2symlink` (`.l2s.NAME`) look like files: no `readlink`, `lstat` follows them.
- `/proc/self/exe` shows the path that the caller gave to `execve`, not the loader.

## Use

Set `FR_ROOT` (the root directory), `FR_SHIM` (the path of `libfastroot.so`) and `FR_LIBPATH` (library directories of the root, as real paths). Then run the loader of the root:

    $FR_ROOT/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 --library-path $FR_LIBPATH --preload $FR_SHIM $FR_ROOT/usr/bin/bash

`FR_DEBUG=1` prints the patch counts. `FR_TRACE=1` prints each path call.

## Build and test

`make` needs `aarch64-linux-gnu-gcc`. `make test` runs a small test with `qemu-aarch64-static`.

## Open

- Netlink: `node -e "os.networkInterfaces()"` fails. Android blocks netlink for apps and proot fakes it. Tailscale and Syncthing need this too.
- Hard links: `ln` works as proot `--link2symlink` does (the file moves to `.l2s.NAME.dddd`, both names are symlinks). The hidden file stays when the last name goes. `st_nlink` is 1.
- Static programs (Go, busybox): with `FR_PROOT` set (a program, see `proot-wrapper.sh`), `execve` of a static ELF runs `<FR_PROOT> <path> <args>`. The program runs under proot and is slow. Its children are not under the shim. Without `FR_PROOT` it sees the Android root.
- `clone`, `clone3` and `rt_sigreturn` called through a generic wrapper such as `syscall()` break: the stub frame is on the stack.
- Fake root: `ls -l` shows the uid of the app. `getuid` is not changed.
- A `bind` list: only `/proc`, `/dev` and `/sys` pass through. `/sdcard` and `/tmp` are not bound.
- AT_EXECFN and `/proc/self/maps` show real paths.
- Not tested: Syncthing, tailscaled, the Go netlink loop, Debian, Fedora, Alpine (musl), threads under load.
