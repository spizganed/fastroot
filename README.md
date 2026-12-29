# sidepod

[![Release](https://img.shields.io/github/v/release/spizganed/sidepod)](https://github.com/spizganed/sidepod/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Android arm64, no root](https://img.shields.io/badge/Android-arm64%2C%20no%20root-3ddc84)

**Real Linux inside any Android app. Like chroot, but no root needed. A faster alternative to proot.**

Until version 0.2 its name was fastroot: [what changes for you](docs/EMBED.md#coming-from-fastroot).

Like `chroot`, sidepod makes a folder the `/` of the programs in it: they look for `/usr`, `/etc` and `/bin` and find those of the Linux system.
A real `chroot` needs root, because the kernel does the path work. sidepod does it inside each program, so it needs none.

It is an alternative to [proot](https://github.com/termux/proot): the same job, done in another way, with no shared code.
proot stops the system calls of a program with `ptrace` and changes the paths. That is slow when a program touches many files. sidepod patches the system calls inside the program, so no second process has to stop it.

**It gives no root access to the phone.** The "root" is only what the programs see: user 0 and the file owners that they set. That is enough for `apt` and `sudo` inside the Linux system.
The phone stays unrooted, the programs run with the rights of the app, and the limits of Android still apply. With a real `chroot` the kernel enforces the folder; here nothing stops a program that wants to leave it: sidepod is [no security boundary](SECURITY.md).

| On a Nothing Phone (3a) | proot | sidepod | |
| --- | ---: | ---: | ---: |
| `find` over a big tree | 91.8 s | 1.1 s | **86x** |
| `rg` (search in code) | 3.0 s | 0.21 s | **15x** |
| `git checkout` | 1.5 s | 0.19 s | **8x** |
| `dpkg` (install packages) | 37.5 s | 6.5 s | **6x** |
| `npm ci` | 8.9 s | 3.4 s | **2.6x** |
| Compile C++ or Rust | 173 s, 83 s | 176 s, 79 s | 1x |

File work is where it wins. A compiler spends its time in the CPU, so it gains almost nothing.
Measured on 2026-11-07, before the first release. [All tasks and how to run them](bench/README.md)

**Three ways to use it:** [in Termux](#use-it-in-termux) with one command, [in your own Android app](docs/EMBED.md), or in the [mtty](https://github.com/spizganed/mtty) app, which runs its Linux system on it.

## Use it in Termux

sidepod works with [proot-distro](https://github.com/termux/proot-distro): your systems and their data stay as they are.

**Install:**

```sh
curl -fsSL https://raw.githubusercontent.com/spizganed/sidepod/main/termux/install.sh | sh
```

Then open a new shell and log in as before:

```sh
proot-distro login ubuntu
```

The script puts `libsidepod.so` and `sidepod-launch` in `$PREFIX/lib/sidepod` and `sidepod-proot` in `$PREFIX/bin`.
It sets `PD_PROOT_BIN` for bash, zsh and fish, so proot-distro runs sidepod in place of proot. proot stays installed.
An install of fastroot moves to the new names: run the same command.

**Use proot for one login:**

```sh
PD_PROOT_BIN=$PREFIX/bin/proot proot-distro login ubuntu
```

**Remove it.** proot-distro then uses proot again:

```sh
curl -fsSL https://raw.githubusercontent.com/spizganed/sidepod/main/termux/install.sh | sh -s -- --remove
```

## Use it in your own app

Two files and one command line give your app a full Linux system: a code editor with real compilers, a terminal, a local server, a home for coding agents.
[docs/EMBED.md](docs/EMBED.md) explains each step and the traps, and [`example/`](example) is a small app that runs.

## Limits

- An arm64 phone (aarch64) and a glibc system: Ubuntu, Debian, Arch or Fedora. Alpine (musl) does not run: log it in with proot.
- No Docker, no `systemd`, no real mounts, no ports below 1024: they need real root.
- At most 48 binds. proot-distro passes about 30.
- Not a sandbox: do not use sidepod to isolate code that you do not trust.

What else differs from real Linux is in [docs/GAPS.md](docs/GAPS.md).

## How it works

1. **The launcher** (`sidepod-launch`) maps the program and the loader of the Linux system (`ld.so`) into memory, as the kernel
   does. Android does not let an app start a file from its data folder, but it lets it map one.
2. **The patch.** The launcher finds the system calls in both and puts a jump to its own code there. Each library that the program loads later gets the same patch.
3. **The hook** changes the paths: `/usr/bin/git` becomes `<folder>/usr/bin/git`. It follows links inside the folder and keeps `..` from leaving it.
4. **A new program** goes through the launcher again, so it is patched too.
5. **The fakes.** The hook also answers what Android refuses to an app: user 0, file owners, hard links, some `/proc` files, the network list, SysV shared memory.

The parts and the reasons are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), with all [environment variables](docs/ARCHITECTURE.md#environment-variables).

## Build

`make` builds `libsidepod.so` and `sidepod-launch`. On a PC it needs `aarch64-linux-gnu-gcc`; on an arm64 machine run `make CC=gcc`.
Tests: [TESTING.md](TESTING.md).

## Help, bugs and pull requests

Development happens in [mtty](https://github.com/spizganed/mtty), in the folder `packages/sidepod`. The repo `sidepod` is a read-only mirror: open [issues](https://github.com/spizganed/mtty/issues) and pull requests at mtty.
Read [CONTRIBUTING.md](CONTRIBUTING.md) first: it lists what a report needs. Report a security problem in private: [SECURITY.md](SECURITY.md).

## License

Apache-2.0 ([LICENSE](LICENSE)). A copy keeps the [NOTICE](NOTICE) file and the credit. A fork has its own name.
