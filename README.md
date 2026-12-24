# fastroot

Lives in [github.com/spizganed/mtty](https://github.com/spizganed/mtty) under `packages/fastroot/`. The standalone repo is a read-only mirror; open issues and PRs at spizganed/mtty.

**A fast proot for Android phones. It needs no root.**

On Android, a Linux system (Ubuntu, Debian, Arch, Fedora) lives in a normal app folder. Its programs look for `/usr`, `/etc` and `/bin`, not for that folder.
proot fixes this: it stops every system call with `ptrace` and changes the paths. That is slow when a program touches many files.
fastroot does the same job with no `ptrace`. It patches the system calls inside each program, so a call costs almost nothing.
On a phone, `find` runs 86 times faster than under proot, `du` 67 times, and git 4 to 8 times ([benchmarks](bench/README.md)).

## Use it in Termux

fastroot works with [proot-distro](https://github.com/termux/proot-distro): your systems and their data stay as they are.

**Install**:

```sh
curl -fsSL https://raw.githubusercontent.com/spizganed/fastroot/main/termux/install.sh | sh
```

Then open a new shell and log in as before:

```sh
proot-distro login ubuntu
```

The script puts `libfastroot.so` and `fastroot-launch` in `$PREFIX/lib/fastroot` and `fastroot-proot` in `$PREFIX/bin`.
It sets `PD_PROOT_BIN` in `.bashrc`, `.zshrc` and fish, so proot-distro runs fastroot in place of proot. proot stays installed.

**Try it once, with no change to your shell:**

```sh
PD_PROOT_BIN=$PREFIX/bin/fastroot-proot proot-distro login ubuntu
```

**Remove it:** `sh install.sh --remove`. proot-distro then uses proot again.

**Limits:**
- An arm64 phone (aarch64) and a glibc system: Ubuntu, Debian, Arch or Fedora.
- Alpine (musl) has no glibc loader: it does not run. Log it in with `PD_PROOT_BIN=$PREFIX/bin/proot`.
- At most 48 binds. proot-distro passes about 30.

## Use it in mtty

The [mtty](https://github.com/spizganed/mtty) app uses fastroot as its only engine for the Linux system.
The app keeps fastroot in `packages/fastroot`.

## How it works

1. **The launcher** (`fastroot-launch`) maps the program and the loader of the Linux system (`ld.so`) into memory, as the kernel
   does, and jumps to the loader. Android does not let an app run a file from its data folder.
2. **The patch**: the launcher finds each system call in the loader and the program, and puts a jump to its own code there.
   Each library that the loader maps later gets the same patch. With `FR_KEXEC=0` (the old path) the launcher starts only the
   loader, and the shim (`libfastroot.so`) loads into each program and patches it.
3. **The hook** (`fr_hook`) changes the paths: `/usr/bin/git` becomes `<folder>/usr/bin/git`. It resolves links inside the folder
   and keeps `..` from leaving it.
4. **`execve`** of a new program goes through the launcher again, so the child is patched too.
5. It also fakes what an app cannot do: the root user, file owners (`chown`), hard links, `/proc` files, a network list, SysV shared memory.

The parts, the main flow and the reasons for each choice are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
What differs from real Linux, and how to find a gap, is in [docs/GAPS.md](docs/GAPS.md).

## Run it by hand

Set `FR_ROOT` (the folder of the system), `FR_SHIM` (the path of `libfastroot.so`) and `FR_LIBPATH` (the library folders of the system,
as real paths). Then run the loader of the system:

```sh
$FR_ROOT/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 --library-path $FR_LIBPATH --preload $FR_SHIM $FR_ROOT/usr/bin/bash
```

Log variable (always cheap, mtty sets it):
- `FR_LOG=<file>`: one line for each call that the app filter blocked (ENOSYS) and each failed launch, at most 20 for each process: `<UTC time> E fastroot: <program> <pid> <text>`.

Debug variables:
- `FR_DEBUG=1`: patch counts and blocked calls.
- `FR_TRACE=<file>`: each hooked call and its result.
- `FR_ERRS=<file>`: each ENOSYS, EPERM and EACCES.
- `FR_TIME=1`: the patch time of each program.

## Build and test

- `make` builds `libfastroot.so` and `fastroot-launch` (on a PC it needs `aarch64-linux-gnu-gcc`; on an arm64 machine run `make CC=gcc`). `make debug` builds the probes in `debug/`. `make install-app` puts the libraries into the mtty app.
- `sh compat.sh` runs the checks inside a system under fastroot: files, links, sockets, git, compilers, agents, sudo.
  Each line says PASS, FAIL or SKIP. Run it after each change of the hook.
- `bench/` compares fastroot with proot ([bench/README.md](bench/README.md)).

## Not a sandbox

fastroot is not a security boundary. A program can make raw system calls that the shim does not see, and it runs as your app user with all its rights.
Use it to run your own tools, not to isolate code that you do not trust.
`FR_GUARD` keeps a program from changing your other folders by accident (`docs/ARCHITECTURE.md`). It is no protection against a program that wants to get out.
Report a security problem privately: see `SECURITY.md`.

## Contributing

Read `CONTRIBUTING.md` and `TESTING.md` first. The rules are strict, because one wrong line can break every program:
each pull request and issue names the AI model that wrote any part of it, and a risky change needs real tests on a real arm64 phone.
AI agents also read `AGENTS.md`.

## License

Apache-2.0 (`LICENSE`). A copy keeps the `NOTICE` file and the credit. A fork has its own name.
