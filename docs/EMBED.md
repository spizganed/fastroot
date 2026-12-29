# Use sidepod in your own app

How an Android app ships sidepod and runs a Linux system in its own folder, with no Termux. sidepod is [chroot without root](../README.md): the programs see user 0, the phone stays unrooted.
[`example/`](../example) is a complete app that does it: three small Java files, no library. It installs Debian on the first start and runs what you type.

## What you need

- An arm64 phone. The example sets `minSdk 28` (Android 9) and `targetSdk 37`.
- A glibc system for arm64: Ubuntu, Debian, Arch or Fedora. Alpine (musl) does not run.
- Two files: `libsidepod.so` and `sidepod-launch`. Build them ([README](../README.md#build)) or take them from the [latest release](https://github.com/spizganed/sidepod/releases/latest).

## 1. Put the two files into the APK

Android starts a program only from the native library folder of the app. The files there must be named `lib*.so`, so rename the launcher:

| File | In the app |
| --- | --- |
| `libsidepod.so` | `src/main/jniLibs/arm64-v8a/libsidepod.so` |
| `sidepod-launch` | `src/main/jniLibs/arm64-v8a/libsidepod-launch.so` |

They must be real files on the phone, not entries inside the APK:

```kotlin
android {
    defaultConfig { ndk { abiFilters += "arm64-v8a" } }
    packaging { jniLibs { useLegacyPackaging = true } }
}
```

At run time they are in `context.applicationInfo.nativeLibraryDir`.

## 2. Unpack a Linux system

Unpack a root file system into the files folder of the app, for example `files/linux`. [`Tar.java`](../example/src/main/java/com/example/sidepod/Tar.java) does it with plain file calls. If you write your own:

- **Hard links:** Android forbids them to an app. Write a copy. (Under sidepod, `ln` works.)
- **File times:** keep them. The image can hold package lists. With the time of the unpack, `apt` believes that old lists are new, the server answers "not modified", and `apt update` fails with "Release file is expired".
- **Modes:** keep them, and add read and write for the owner, or the app cannot change and delete the files. `sudo` and `su` need their set-user-ID bit; the example drops it.
- **Owners and device nodes:** leave them out. The app cannot set them. Every file then belongs to root.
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
$LIB/libsidepod-launch.so $ROOT/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 \
    --library-path $POD_LIBPATH --preload $LIB/libsidepod.so \
    $ROOT/usr/bin/env -i HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    /bin/sh -c 'umask 022; your command'
```

The environment of that process:

| Variable | Value |
| --- | --- |
| `POD_ROOT` | the folder of the Linux system, at most 255 bytes |
| `POD_SHIM` | the path of `libsidepod.so` |
| `POD_LAUNCH` | the path of `libsidepod-launch.so`: each new program starts through it |
| `POD_LIBPATH` | the library folders of the system as real paths, joined with `:` |
| `POD_EXE` | the program as the system sees it: `/usr/bin/env` |
| `POD_BINDS` | folders and files from outside, `guest=host` joined with `;` |
| `POD_DAC=1` | optional: check the rights of users other than root, as Linux does. Only when the unpack kept the modes |
| `POD_LOG` | optional: a file for blocked calls and failed starts |

All other variables: [ARCHITECTURE.md](ARCHITECTURE.md#environment-variables).

These things go wrong easily:

- **Set `POD_ROOT`, `POD_SHIM` and `POD_LIBPATH`, all three.** When one is missing, or one of the first two is too long, sidepod changes no path and says nothing.
- **Binds have limits:** 48 binds, 127 bytes for the guest path, 255 for the host path. sidepod leaves out a bind over a limit and says nothing. Keep the whole variable under 8000 bytes, or the binds are gone after `env -i`.
- **Use canonical paths** (`getCanonicalFile()`). `getFilesDir()` can say `/data/user/0/...`, the kernel says `/data/data/...`, and sidepod compares the text.
- **Remove `LD_PRELOAD` and `LD_LIBRARY_PATH`** from the environment. The Linux programs must not load Android libraries.
- **Set the umask.** An app has 077, so every new file is private to its owner. `umask 022` is the normal value.
- **The loader has another place on other systems:** `usr/lib/ld-linux-aarch64.so.1` or `usr/lib64/ld-linux-aarch64.so.1`.

[`Sidepod.java`](../example/src/main/java/com/example/sidepod/Sidepod.java) has all of it, with the search for the loader and the library folders.

### Useful binds

- `/dev/shm=<a folder of the app>`: shared memory (Python, Chromium, PostgreSQL). Empty it when no Linux program runs, as a start of Linux does.
- `/dev/fd=/proc/self/fd`, `/dev/stdin=/proc/self/fd/0`, `/dev/stdout=/proc/self/fd/1`, `/dev/stderr=/proc/self/fd/2`.
- `/proc/stat`, `/proc/loadavg`, `/proc/uptime` and `/proc/version` on files with made-up content. Android does not let an app read the real ones, and some programs break: Node sees no CPU, and `npm` then runs no install scripts.
- `/sdcard=/storage/emulated/0`, only if the user asks for it and the app has the storage permission.

## 4. Keep it running

- **Use a foreground service** while a program runs. Android freezes an app soon after it leaves the screen, and all its Linux programs stop with it until it comes back.
- **Android 12 and newer end child processes** when all apps together have more than 32 of them. A big parallel build can reach that. The user can turn the limit off in the developer options ("Disable child process restrictions", Android 14 and newer).
- **Sweep the hard link store.** Files that your app or `adb` deletes in the Linux system can leave their data in `/.l2s`. Some time after the start of the app, run `libsidepod-launch.so --sweep $ROOT <data folder of the app> due` in the background; Linux can run. After a restore from an archive with no xattrs, run it with `counts` before Linux starts. [How it works](ARCHITECTURE.md#the-sweep).
- **A terminal needs a pty.** `ProcessBuilder` gives pipes. That is enough for commands, not for `vim` or `top`.

## Limits

- sidepod is **not a sandbox**. A Linux program has all rights of your app: its files, its permissions, its network.
- No Docker, no `systemd`, no real mounts, no ports below 1024.
- Only 64-bit arm programs run.
- What else differs from Linux: [GAPS.md](GAPS.md).

## Coming from fastroot

sidepod is fastroot with a new name, from version 0.3. A Linux system of your app needs no change. In the app:

| Before | Now |
| --- | --- |
| `libfastroot.so`, `fastroot-launch` (`libfastroot-launch.so`) | `libsidepod.so`, `sidepod-launch` (`libsidepod-launch.so`). Delete the old files from `jniLibs`. |
| `FR_ROOT`, `FR_SHIM` and all other `FR_` variables | `POD_ROOT`, `POD_SHIM`, ... An old name still counts when the new one is not set. This ends in a later version. |
| A search for running programs by `libfastroot` (`pgrep`, `/proc`) | `libsidepod`, and for some time both: a program of the old version can still run after an update of the app. |
| Lines ` E fastroot: ` in the file of `FR_LOG` | ` E sidepod: ` |
| `fastroot-proot`, `FASTROOT_URL`, `FASTROOT_DIR` (Termux) | `sidepod-proot`, `SIDEPOD_URL`, `SIDEPOD_DIR`. `termux/install.sh` moves an old install. |

- **What a script inside Linux sees:** `$POD_ROOT`, no `$FR_ROOT`.
- **On disk the old names stay:** `/.l2s`, the xattrs `user.fr.nlink` and `user.fr.owner`, and `var/lib/fastroot` of mtty. They are in old systems and in backups. Do not rename them.
- **The patch cache** starts again in `var/cache/sidepod`. sidepod deletes `var/cache/fastroot`.
- **An older version again:** it runs on the same system, but it does not know the `POD_` names.

## License

sidepod is Apache-2.0. Ship its `LICENSE` and `NOTICE` with your app, for example on the licenses page. The Linux system you download has licenses of its own.

## Tested

The example app on a Nothing Phone (3a), Android 17, Debian 13, 2026-12-25: a fresh install, `apt` with gcc, git and Python, a parallel build of Lua, and `compat.sh`.
