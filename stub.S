// fastroot: the stub template and the common handler. Licence: AGPL-3.0-or-later.
//
// One stub for each patched site. The site becomes "b stub". The stub keeps the return address in x16 (no stack: a program
// can share its stack with a child, for example vfork through clone, and a frame on it would break), calls fr_common through
// a veneer (which uses x17), puts x30 back and returns to the site + 4 with a direct branch. A patched site clobbers x16
// and x17, like a function call would.
//
// fr_common: x16 = the return address of the site, x17 = the return address into the stub.
//  - A syscall that takes no path runs at once, with no stack use (clone, rt_sigreturn and futex are such calls).
//  - A path call (fr_tab[x8]) gets a frame of 160 bytes on the stack of the caller: x16, x17 and x0..x15. The hook runs on a stack
//    of its own when fr_switch is set (a Go program has stacks of 2 KiB to 16 KiB: the scratch of the hook has 16 KiB) and on
//    the caller stack otherwise. fr_hook(regs, scratch) rewrites the arguments. It returns 1 when the call is done (the
//    result is in regs[0]) and 0 when the real svc has to run with the new arguments.
//  - No FP or SIMD register is saved: fr_hook and what it calls are built with -mgeneral-regs-only.
	.text
	.align 2
	.globl fr_stub_tmpl
	.hidden fr_stub_tmpl
fr_stub_tmpl:
	mov x16, x30
	.inst 0x94000000          // bl veneer: the patcher sets the offset
	mov x30, x16
	.inst 0x14000000          // b site + 4: the patcher sets the offset
	.globl fr_stub_end
	.hidden fr_stub_end
fr_stub_end:

	.globl fr_common
	.hidden fr_common
fr_common:
	mov x17, x30
	cmp x8, #512
	b.hs 8f
	adrp x30, fr_tab
	add x30, x30, :lo12:fr_tab
	ldrb w30, [x30, x8]
	cbnz w30, 2f
8:	mov x30, x17                // no path: run the call here and return into the stub
	svc #0
	ret
2:	sub sp, sp, #160
	stp x16, x17, [sp]
	stp x0, x1, [sp, #16]
	stp x2, x3, [sp, #32]
	stp x4, x5, [sp, #48]
	stp x6, x7, [sp, #64]
	stp x8, x9, [sp, #80]
	stp x10, x11, [sp, #96]
	stp x12, x13, [sp, #112]
	stp x14, x15, [sp, #128]
	adrp x0, fr_switch
	ldrb w0, [x0, :lo12:fr_switch]
	cbz w0, 3f
	mrs x0, tpidr_el0           // the key of this thread: the top of its stack comes back in x0
	bl fr_stack_for
	mov x1, sp
	mov sp, x0
	b 4f
3:	mov x1, sp
4:	sub sp, sp, #4, lsl #12     // the scratch of the hook
	stp x1, xzr, [sp, #-16]!    // [sp] = the frame of the caller stack
	add x0, x1, #16
	add x1, sp, #16
	bl fr_hook
	mov x16, x0
	ldr x17, [sp]
	ldp x0, x1, [x17, #16]
	ldp x2, x3, [x17, #32]
	ldp x4, x5, [x17, #48]
	ldp x6, x7, [x17, #64]
	ldp x8, x9, [x17, #80]
	ldp x10, x11, [x17, #96]
	ldp x12, x13, [x17, #112]
	ldp x14, x15, [x17, #128]
	cbnz x16, 7f
	svc #0                      // the scratch of the hook is still on the stack: the arguments point into it
7:	ldr x17, [sp]
	mov sp, x17
	ldp x16, x17, [sp]
	add sp, sp, #160
	mov x30, x17
	ret
