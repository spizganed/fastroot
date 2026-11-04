CC = aarch64-linux-gnu-gcc
CFLAGS = -O2 -Wall
all: scan libfastroot.so t
scan: scan.c scan.h
	$(CC) $(CFLAGS) -o $@ scan.c
translate.o: translate.c sys.h
	$(CC) $(CFLAGS) -fPIC -mgeneral-regs-only -fno-builtin -fno-tree-loop-distribute-patterns -fno-stack-protector -fvisibility=hidden -c -o $@ translate.c
libfastroot.so: patch.c stub.S scan.h translate.o
	$(CC) $(CFLAGS) -shared -fPIC -mgeneral-regs-only -fvisibility=hidden -Wl,-z,now -o $@ patch.c stub.S translate.o
t: t.c
	$(CC) $(CFLAGS) -o $@ t.c
test: all
	QEMU_LD_PREFIX=/usr/aarch64-linux-gnu qemu-aarch64-static ./t
	FR_DEBUG=1 QEMU_SET_ENV=LD_PRELOAD=./libfastroot.so,FR_DEBUG=1 QEMU_LD_PREFIX=/usr/aarch64-linux-gnu qemu-aarch64-static ./t
clean:
	rm -f scan libfastroot.so t
