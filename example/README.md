# sidepod example

A small Android app that installs Debian and runs the commands you type, on a phone that is not rooted. The guide: [docs/EMBED.md](../docs/EMBED.md).

```sh
make -C ..                                  # on arm64: make CC=gcc -C ..
mkdir -p src/main/jniLibs/arm64-v8a
cp ../libsidepod.so src/main/jniLibs/arm64-v8a/
cp ../sidepod-launch src/main/jniLibs/arm64-v8a/libsidepod-launch.so
gradle installDebug                         # Gradle 9.6 or newer, or open the folder in Android Studio
```

It is an example, not a product: no foreground service (Android freezes it in the background), no pty, no set-user-ID programs (`sudo`), and it does not check the hash of the download.
