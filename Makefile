# sidepod. Build on an arm64 machine (CC=gcc), or on a PC with the cross compiler (the default).
CC = aarch64-linux-gnu-gcc
CFLAGS = -O3 -flto=auto -Wall
# -ffixed-x28: Go keeps its goroutine in x28, and its signal handler reads it there. A signal can come while the hook runs, so the
# hook must not borrow the register (check svc-x28).
# -ffixed-x18: a real svc keeps x18, and LLVM code holds values in it across a call (Zig: fd numbers; "zig build" died with SIGSEGV or a
# closed stdout). The stub does not save it, so no code of the hook may use it (check svc-regs).
# The hook code runs inside libc calls: no libc, no FP registers, no stack protector, no calls that the compiler adds.
HOOK = -fPIC -fno-plt -mgeneral-regs-only -ffixed-x18 -ffixed-x28 -mno-outline-atomics -fno-builtin -fno-tree-loop-distribute-patterns -fno-stack-protector -fvisibility=hidden

all: libsidepod.so sidepod-launch

translate.o: translate.c sys.h env.h
	$(CC) $(CFLAGS) $(HOOK) -c -o $@ translate.c
sysv.o: sysv.c sys.h
	$(CC) $(CFLAGS) $(HOOK) -c -o $@ sysv.c
libsidepod.so: patch.c stub.S gdbpy.S gdb/sidepod-gdb.py scan.h pathnr.h translate.o sysv.o
	$(CC) $(CFLAGS) $(HOOK) -shared -Wl,-z,now -Wl,-z,max-page-size=16384 -o $@ patch.c stub.S gdbpy.S translate.o sysv.o
	@! readelf -rW $@ | grep -E ' mem(set|cpy|move|cmp)@' || { rm $@; echo 'the hook would call these of glibc, which change FP registers' >&2; exit 1; }

# The launcher has no libc. It is linked high (0x1000000000): python and gcc are not PIE and want 0x400000.
sidepod-launch: launch.c static.c sweep.c translate.c sysv.c stub.S gdbpy.S gdb/sidepod-gdb.py sys.h env.h scan.h pathnr.h
	$(CC) -O3 -flto=auto -Wall -static -nostdlib -ffreestanding -fno-builtin -fno-tree-loop-distribute-patterns -fno-stack-protector -mgeneral-regs-only -ffixed-x18 -ffixed-x28 -mno-outline-atomics -fvisibility=hidden -Wl,-z,norelro -Wl,-z,max-page-size=16384 -Wl,-Ttext-segment=0x1000000000 -o $@ launch.c static.c sweep.c translate.c sysv.c stub.S gdbpy.S

# Tests only: the same launcher as a static-PIE. The launcher of the app maps it as its loader (POD_VIA), so a new launcher runs with no APK.
LAUNCH_FLAGS = -O3 -flto=auto -Wall -nostdlib -ffreestanding -fno-builtin -fno-tree-loop-distribute-patterns -fno-stack-protector -mgeneral-regs-only -ffixed-x18 -ffixed-x28 -mno-outline-atomics -fvisibility=hidden -Wl,-z,norelro -Wl,-z,max-page-size=16384
sidepod-launch-pie: launch.c static.c sweep.c translate.c sysv.c stub.S gdbpy.S gdb/sidepod-gdb.py sys.h env.h scan.h pathnr.h
	$(CC) $(LAUNCH_FLAGS) -fPIE -static-pie -DPOD_PIE -o $@ launch.c static.c sweep.c translate.c sysv.c stub.S gdbpy.S

# Small programs that print what sidepod shows them (debug/README.md). They are not the test suite: that is compat.sh.
PROBES = debug/scan debug/paths debug/links debug/exe debug/exec debug/pty debug/ifaddrs debug/seccomp
debug: $(PROBES) debug/static
debug/scan: debug/scan.c scan.h
	$(CC) $(CFLAGS) -Wno-unused-result -o $@ $<
debug/static: debug/static.c
	$(CC) $(CFLAGS) -static -o $@ $<
debug/%: debug/%.c
	$(CC) $(CFLAGS) -Wno-unused-result -o $@ $<

# The test suite runs inside a Linux system under sidepod (TESTING.md).
test:
	@echo "Run sh compat.sh inside a Linux system under sidepod. See TESTING.md."

clean:
	rm -f libsidepod.so sidepod-launch sidepod-launch-pie translate.o sysv.o $(PROBES) debug/static

# The mtty app ships the shim and the launcher as native libraries (Android runs files only from there).
JNI ?= ../../app/src/main/jniLibs/arm64-v8a
install-app: libsidepod.so sidepod-launch
	rm -f $(JNI)/libfastroot.so $(JNI)/libfastroot-launch.so # the names before 0.3: they must not go into the APK
	mkdir -p $(JNI) && cp libsidepod.so $(JNI)/libsidepod.so && cp sidepod-launch $(JNI)/libsidepod-launch.so && chmod 755 $(JNI)/libsidepod*.so

.PHONY: all debug test clean install-app
