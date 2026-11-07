CC = aarch64-linux-gnu-gcc
CFLAGS = -O2 -Wall
all: scan libfastroot.so t
scan: scan.c scan.h
	$(CC) $(CFLAGS) -o $@ scan.c
translate.o: translate.c sys.h
	$(CC) $(CFLAGS) -fPIC -mgeneral-regs-only -mno-outline-atomics -fno-builtin -fno-tree-loop-distribute-patterns -fno-stack-protector -fvisibility=hidden -c -o $@ translate.c
sysv.o: sysv.c sys.h
	$(CC) $(CFLAGS) -fPIC -mgeneral-regs-only -mno-outline-atomics -fno-builtin -fno-tree-loop-distribute-patterns -fno-stack-protector -fvisibility=hidden -c -o $@ sysv.c
libfastroot.so: patch.c stub.S scan.h pathnr.h translate.o sysv.o
	$(CC) $(CFLAGS) -shared -fPIC -mgeneral-regs-only -fvisibility=hidden -Wl,-z,now -o $@ patch.c stub.S translate.o sysv.o
t: t.c
	$(CC) $(CFLAGS) -o $@ t.c
test: all
	QEMU_LD_PREFIX=/usr/aarch64-linux-gnu qemu-aarch64-static ./t
	FR_DEBUG=1 QEMU_SET_ENV=LD_PRELOAD=./libfastroot.so,FR_DEBUG=1 QEMU_LD_PREFIX=/usr/aarch64-linux-gnu qemu-aarch64-static ./t
clean:
	rm -f scan libfastroot.so t translate.o sysv.o

# The app ships the shim as a native library (Android starts and loads files only from there).
# Where install-app puts the libraries: the jniLibs folder of the app that uses this repo as tools/fastroot.
JNI ?= ../../app/src/main/jniLibs/arm64-v8a
install-app: libfastroot.so fastroot-launch
	mkdir -p $(JNI) && cp libfastroot.so $(JNI)/libfastroot.so && cp fastroot-launch $(JNI)/libfastroot-launch.so && chmod 755 $(JNI)/libfastroot*.so

fastroot-launch: launch.c static.c translate.c sysv.c stub.S sys.h scan.h pathnr.h
	$(CC) -O2 -Wall -static -nostdlib -ffreestanding -fno-builtin -fno-tree-loop-distribute-patterns -fno-stack-protector -mgeneral-regs-only -mno-outline-atomics -fvisibility=hidden -Wl,-z,norelro -Wl,-Ttext-segment=0x1000000000 -o $@ launch.c static.c translate.c sysv.c stub.S
