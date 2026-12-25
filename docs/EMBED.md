# Use fastroot in your own app

How an Android app ships fastroot and runs a Linux system in its own folder, with no root and no Termux.
[`example/`](../example) is a complete app that does it: three small Java files, no library. It installs Debian on the first start and runs what you type.

## What you need

- An arm64 phone with Android 9 or newer. The example sets `minSdk 28` and `targetSdk 37`.
- A glibc system for arm64: Ubuntu, Debian, Arch or Fedora. Alpine (musl) does not run.
- Two files, built with `make` in this folder: `libfastroot.so` and `fastroot-launch`.

## 1. Put the two files into the APK

Android starts a program only from the native library folder of the app. The files there must be named `lib*.so`, so rename the launcher:

| File | In the app |
| --- | --- |
| `libfastroot.so` | `src/main/jniLibs/arm64-v8a/libfastroot.so` |
| `fastroot-launch` | `src/main/jniLibs/arm64-v8a/libfastroot-launch.so` |

They must be real files on the phone, not entries inside the APK:

```kotlin
android {
    defaultConfig { ndk { abiFilters += "arm64-v8a" } }
    packaging { jniLibs { useLegacyPackaging = true } }
}
```

At run time they are in `context.applicationInfo.nativeLibraryDir`.

## 2. Unpack a Linux system

Unpack a root file system into the files folder of the app, for example `files/linux`. [`Tar.java`](../example/src/main/java/com/example/fastroot/Tar.java) does it with plain file calls. If you write your own:

- **Hard links:** Android forbids them to an app. Write a copy. (Under fastroot, `ln` works.)
- **File times:** keep them. The image can hold package lists. With the time of the unpack, `apt` believes that old lists are new, the server answers "not modified", and `apt update` fails with "Release file is expired".
- **Modes:** keep them, and add read and write for the owner, or the app cannot change and delete the files.
- **Owners and device nodes:** leave them out. The app cannot set them.
- **Half an install:** unpack into a second folder and rename it at the end.

Then write three files:

| File | Content | Why |
| --- | --- | --- |
| `etc/resolv.conf` | `nameserver 1.1.1.1` | The image has no name server. Delete the file first: it can be a symbolic link. |
| `etc/hosts` | `127.0.0.1 localhost` | |
| `etc/apt/apt.conf.d/90sandbox` (Debian, Ubuntu) | `APT::Sandbox::User "root";` | `apt` downloads as the user `_apt`, which cannot read its folders here. |

## 3. Start a program

The command line, with `$LIB` for the native library folder and `$ROOT` for the Linux system:

```
$LIB/libfastroot-launch.so $ROOT/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 \
    --library-path $FR_LIBPATH --preload $LIB/libfastroot.so \
    $ROOT/usr/bin/env -i HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    /bin/sh -c 'umask 022; your command'
```

The environment of that process:

| Variable | Value |
| --- | --- |
| `FR_ROOT` | the folder of the Linux system |
| `FR_SHIM` | the path of `libfastroot.so` |
| `FR_LAUNCH` | the path of `libfastroot-launch.so` |
| `FR_LIBPATH` | the library folders of the system as real paths, joined with `:` |
| `FR_EXE` | the program as the system sees it: `/usr/bin/env` |
| `FR_BINDS` | folders and files from outside, `guest=host` joined with `;`, at most 48 |
| `FR_DAC=1` | optional: check the rights of users other than root, as Linux does |
| `FR_LOG` | optional: a file for blocked calls and failed starts |

Four things go wrong easily:

- **Use canonical paths** (`getCanonicalFile()`). `getFilesDir()` can say `/data/user/0/...`, the kernel says `/data/data/...`, and fastroot compares the text.
- **Remove `LD_PRELOAD` and `LD_LIBRARY_PATH`** from the environment. The Linux programs must not load Android libraries.
- **Set the umask.** An app has 077, so every new file is private to its owner. `umask 022` is the normal value.
- **The loader has another place on other systems:** `usr/lib/ld-linux-aarch64.so.1` or `usr/lib64/ld-linux-aarch64.so.1`.

[`Fastroot.java`](../example/src/main/java/com/example/fastroot/Fastroot.java) has all of it, with the search for the loader and the library folders.

### Useful binds

- `/dev/shm=<a folder of the app>`: shared memory (Python, Chromium, PostgreSQL).
- `/dev/fd=/proc/self/fd`, `/dev/stdin=/proc/self/fd/0`, `/dev/stdout=/proc/self/fd/1`, `/dev/stderr=/proc/self/fd/2`.
- `/proc/stat`, `/proc/loadavg`, `/proc/uptime` and `/proc/version` on files with made-up content. Android does not let an app read the real ones, and some programs break: Node sees no CPU, and `npm` then runs no install scripts.
- `/sdcard=/storage/emulated/0`, only if the user asks for it and the app has the storage permission.

## 4. Keep it running

- **Use a foreground service** while a program runs. Android freezes an app soon after it leaves the screen, and all its Linux programs stop with it until it comes back.
- **Android 12 and newer end child processes** when all apps together have more than 32 of them. A big parallel build can reach that. The user can turn the limit off in the developer options ("Disable child process restrictions", Android 14 and newer).
- **A terminal needs a pty.** `ProcessBuilder` gives pipes. That is enough for commands, not for `vim` or `top`.

## Limits

- fastroot is **not a sandbox**. A Linux program has all rights of your app: its files, its permissions, its network.
- No Docker, no `systemd`, no mounts, no ports below 1024.
- Only arm64 programs run.
- What else differs from Linux: [GAPS.md](GAPS.md).

## License

fastroot is Apache-2.0. Ship its `LICENSE` and `NOTICE` with your app, for example on the licenses page. The Linux system you download has licenses of its own.

## Tested

The example app on a Nothing Phone (3a), Android 17, Debian 13, 2026-12-25: a fresh install, `apt` with gcc, git and Python, a parallel build of Lua, and `compat.sh`.
