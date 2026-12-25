# fastroot

[![Release](https://img.shields.io/github/v/release/spizganed/fastroot)](https://github.com/spizganed/fastroot/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Android arm64, no root](https://img.shields.io/badge/Android-arm64%2C%20no%20root-3ddc84)

**A fast proot for Android phones. Run Ubuntu, Debian, Arch or Fedora with no root.**

On Android, a Linux system lives in a normal app folder. Its programs look for `/usr`, `/etc` and `/bin`, not for that folder.
proot fixes this: it stops every system call with `ptrace` and changes the paths. That is slow when a program touches many files.
fastroot does the same job with no `ptrace`. It patches the system calls inside each program, so a call costs almost nothing.

| On a Nothing Phone (3a) | proot | fastroot | |
| --- | ---: | ---: | ---: |
| `find` over a big tree | 91.8 s | 1.1 s | **86x** |
| `rg` (search in code) | 3.0 s | 0.21 s | **15x** |
| `git checkout` | 1.5 s | 0.19 s | **8x** |
| `dpkg` (install packages) | 37.5 s | 6.5 s | **6x** |
| `npm ci` | 8.9 s | 3.4 s | **2.6x** |
| Compile C++ or Rust | 173 s, 83 s | 176 s, 79 s | 1x |

File work is where it wins. A compiler spends its time in the CPU, so it gains almost nothing. [All 28 tasks](bench/README.md)

**Three ways to use it:** [in Termux](#use-it-in-termux) with one command, [in your own Android app](docs/EMBED.md), or in [mtty](#use-it-in-mtty).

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

## Use it in your own app

Two files and one command line give your app a full Linux system: a code editor with real compilers, a terminal, a local server, a home for coding agents.
[docs/EMBED.md](docs/EMBED.md) explains each step and the traps, and [`example/`](example) is a small app that runs.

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

## Help and bugs

Development happens in [github.com/spizganed/mtty](https://github.com/spizganed/mtty) under `packages/fastroot/`. The repo `fastroot` is a read-only mirror: open issues and pull requests at [mtty](https://github.com/spizganed/mtty/issues).
Tell me the phone, the Android version, the Linux system and the command, and if it works with proot. More: `CONTRIBUTING.md`.

## Contributing

Read `CONTRIBUTING.md` and `TESTING.md` first. The rules are strict, because one wrong line can break every program:
each pull request and issue names the AI model that wrote any part of it, and a risky change needs real tests on a real arm64 phone.
AI agents also read `AGENTS.md`.

## License

Apache-2.0 (`LICENSE`). A copy keeps the `NOTICE` file and the credit. A fork has its own name.
