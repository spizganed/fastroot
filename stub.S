// fastroot: the stub template and the common handler. Licence: Apache-2.0.
//
// One stub for each patched site. The site becomes "b stub". The stub puts x16, x17 and x30 in a frame of 32 bytes on the stack,
// calls fr_common through a veneer (which uses x17), takes the three back and returns to the site + 4 with a direct branch.
// A patched site changes only x0, as a real svc does: compilers (LLVM: Bun) keep values in x16 and x17 across a syscall.
// Without it: the stub kept the return address in x16 and used no stack; Claude Code then read no file above 256 KB.
// clone and clone3 can start the child on a new stack, where the frame is not: fr_common drops the frame before the svc and
// returns to the second tail of the stub, which takes x30 from x16 (x16 and x17 stay changed for these two calls only).
//
// fr_common: x17 = the return address into the stub, the stub frame at [sp].
//  - A syscall that takes no path runs at once, with no stack use (clone, rt_sigreturn and futex are such calls).
//  - mmap and mprotect (fr_tab with FR_KEXEC) go to the hook only when they can make a text: PROT_EXEC, or an mmap of a file.
//  - fcntl goes to the hook only for F_DUPFD and F_DUPFD_CLOEXEC (a new fd: translate.c fd_note_dup).
//  - A path call (fr_tab[x8]) gets a frame of 288 bytes on the stack of the caller: the flags, x17, x0..x15 for the hook, and x0..x15
//    as the program gave them (they come back after the call: a real svc changes only x0). The hook runs on a stack
//    of its own when fr_switch is set (a Go program has stacks of 2 KiB to 16 KiB: the scratch of the hook has 16 KiB) and on
//    the caller stack otherwise. fr_hook(regs, scratch) rewrites the arguments. It returns 1 when the call is done (the
//    result is in regs[0]) and 0 when the real svc has to run with the new arguments.
//  - No FP or SIMD register is saved: fr_hook and what it calls are built with -mgeneral-regs-only.
	.text
	.align 2
	.globl fr_stub_tmpl
	.hidden fr_stub_tmpl
fr_stub_tmpl:
	stp x16, x17, [sp, #-32]!   // a real svc changes only x0: keep x16, x17 and x30 for the program
	str x30, [sp, #16]
	.inst 0x94000000          // [2] bl veneer: the patcher sets the offset
	ldr x30, [sp, #16]
	ldp x16, x17, [sp], #32
	.inst 0x14000000          // [5] b site + 4: the patcher sets the offset
	mov x30, x16              // [6] the tail of clone and clone3 (fr_common): no stack, the child has a new one
	.inst 0x14000000          // [7] b site + 4
	.globl fr_stub_end
	.hidden fr_stub_end
fr_stub_end:

	.equ FR_NLVL, 8             // NLVL of translate.c
	.globl fr_common
	.hidden fr_common
fr_common:
	mov x17, x30                // no compare before the svc: a real svc keeps the condition flags too (Rust asm! preserves_flags)
	lsr x30, x8, #9
	cbnz x30, 8f                // 512 or more
	adrp x30, fr_tab
	add x30, x30, :lo12:fr_tab
	ldrb w30, [x30, x8]
	cbz w30, 8f                 // 0: pass-through
	sub w30, w30, #1
	cbz w30, 11f                // 1: hooked syscall
	sub w30, w30, #1
	cbz w30, 9f                 // 2: clone / clone3
	sub w30, w30, #1
	cbz w30, 10f                // 3: mmap
	sub w30, w30, #1
	cbz w30, 13f                // 4: mprotect
	sub w30, w30, #1
	cbz w30, 14f                // 5: write (fake netlink mask)
	sub w30, w30, #1
	cbnz w30, 16f               // 7: fcntl
	adrp x30, fr_ids_multi      // 6: getuid/geteuid/getgid/getegid (174..177)
	ldrb w30, [x30, :lo12:fr_ids_multi]
	cbnz w30, 11f
	sub x16, x8, #174
	add x16, x16, x16, lsr #1
	adrp x30, fr_gfid
	add x30, x30, :lo12:fr_gfid
	ldr w0, [x30, x16, lsl #2]
	mov x30, x17
	ret
14:	adrp x30, fr_fake_fdmask    // 5: write: pass unless fd bit (or bit 63 for fd >= 63) is set
	ldr x30, [x30, :lo12:fr_fake_fdmask]
	cbz x30, 8f
	lsr x16, x0, #6
	cbnz x16, 15f
	lsr x30, x30, x0
	tbnz x30, #0, 11f
	b 8f
15:	tbnz x30, #63, 11f
8:	mov x30, x17                // no path: run the call here and return into the stub (gdb/fastroot-gdb.py matches MOV_X30_X17; SVC; RET)
	svc #0
	ret
9:	ldr x16, [sp, #16]          // clone and clone3: the x30 of the program; x16 and x17 stay changed for these two calls
	add sp, sp, #32
	add x30, x17, #12           // return to the clone tail of the stub ([6])
	svc #0
	ret
16:	cbz w1, 11f                 // 7: fcntl F_DUPFD
	sub w30, w1, #1030          // F_DUPFD_CLOEXEC
	cbz w30, 11f
	b 8b
13:	tbnz x2, #2, 11f            // 4: mprotect with PROT_EXEC goes to the hook
	b 8b
10:	tbnz x2, #2, 11f            // 3: mmap with PROT_EXEC
	tbz x3, #5, 11f             // or no MAP_ANONYMOUS: a file
	b 8b
11:	sub sp, sp, #288
	mrs x16, nzcv               // the condition flags of the program (its x16 is in the stub frame): the hook changes them
	stp x16, x17, [sp]
	stp x0, x1, [sp, #16]
	stp x2, x3, [sp, #32]
	stp x4, x5, [sp, #48]
	stp x6, x7, [sp, #64]
	stp x8, x9, [sp, #80]
	stp x10, x11, [sp, #96]
	stp x12, x13, [sp, #112]
	stp x14, x15, [sp, #128]
	str x29, [sp, #144]         // for gdb (gdb/fastroot-gdb.py): the hook can change x29 while it runs
	stp x0, x1, [sp, #160]      // the registers as the program gave them: the hook rewrites the copy above (a path in its scratch)
	stp x2, x3, [sp, #176]
	stp x4, x5, [sp, #192]
	stp x6, x7, [sp, #208]
	stp x8, x9, [sp, #224]
	stp x10, x11, [sp, #240]
	stp x12, x13, [sp, #256]
	stp x14, x15, [sp, #272]
	adrp x0, fr_switch
	ldrb w0, [x0, :lo12:fr_switch]
	cbz w0, 3f
	mov x0, sp                  // fr_stack_for keeps it for each level
	bl fr_stack_for             // x0 = the stack for this call, x1 = the depth counter of this thread (stack of its own for each nested call)
	mov x2, sp
	mov sp, x0
	b 4f
3:	mov x2, sp
	mov x1, xzr
4:	sub sp, sp, #4, lsl #12     // the scratch of the hook
	stp x2, x1, [sp, #-16]!     // [sp] = the frame of the caller stack, [sp+8] = the depth counter to give back (0: none)
	add x0, x2, #16
	add x1, sp, #16
	bl fr_hook
	mov x16, x0                 // gdb/fastroot-gdb.py matches MOV_X16_X0 after bl fr_hook
	ldr x17, [sp]
	cbnz x16, 70f               // call is done: only x0 is needed
	ldp x0, x1, [x17, #16]
	ldp x2, x3, [x17, #32]
	ldp x4, x5, [x17, #48]
	ldp x6, x7, [x17, #64]
	ldp x8, x9, [x17, #80]
	ldp x10, x11, [x17, #96]
	ldp x12, x13, [x17, #112]
	ldp x14, x15, [x17, #128]
	.globl fr_svc_hooked
	.hidden fr_svc_hooked
fr_svc_hooked:                  // fr_sys_chain (translate.c): a SIGSYS here gets the arguments of the program back from the frame
	svc #0                      // the scratch of the hook is still on the stack: the arguments point into it
7:	ldr x2, [sp, #8]           // after the call: give the stack level back (gdb/fastroot-gdb.py matches LDR_X2_SP8 after svc #0)
	ldr x17, [sp]
	mov sp, x17                 // leave the hook stack first: a signal handler after the give-back takes the same level and writes over it
	cbz x2, 6f
	ldr w3, [x2]
	sub w3, w3, #1
	sub x4, x2, #(FR_NLVL * 8)  // fr_stk.sp: the level has no caller now
	str w3, [x2]
	str xzr, [x4, x3, lsl #3]
6:
	ldr x1, [sp, #168]          // x0 holds the result; x1..x15 go back to the values of the program, as after a real svc
	ldp x2, x3, [sp, #176]
	ldp x4, x5, [sp, #192]
	ldp x6, x7, [sp, #208]
	ldp x8, x9, [sp, #224]
	ldp x10, x11, [sp, #240]
	ldp x12, x13, [sp, #256]
	ldp x14, x15, [sp, #272]
	ldp x16, x17, [sp]
	msr nzcv, x16
	add sp, sp, #288
	mov x30, x17
	ret
70:	ldr x0, [x17, #16]
	b 7b
	.globl fr_common_end
	.hidden fr_common_end
fr_common_end:
