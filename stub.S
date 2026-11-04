// fastroot: the stub template and the common handler. Licence: AGPL-3.0-or-later.
// One stub for each patched site. The site becomes "b stub"; the stub saves x16, x17 and x30, calls
// fr_common through a veneer, restores them and returns to the site + 4 with a direct branch.
// fr_common saves all caller-saved registers (the compiler keeps values in x9-x15 and v0-v7, v16-v31
// across an asm svc), calls fr_hook(long *regs) with regs = x0..x15, and runs the real svc when the
// hook returns 0. When the hook returns 1, the result is in regs[0].
	.text
	.align 2
	.globl fr_stub_tmpl
	.hidden fr_stub_tmpl
fr_stub_tmpl:
	stp x16, x17, [sp, #-32]!
	str x30, [sp, #16]
	.inst 0x94000000          // bl veneer: the patcher sets the offset
	ldr x30, [sp, #16]
	ldp x16, x17, [sp], #32
	.inst 0x14000000          // b site + 4: the patcher sets the offset
	.globl fr_stub_end
	.hidden fr_stub_end
fr_stub_end:

	.globl fr_common
	.hidden fr_common
fr_common:
	cmp x8, #512                // a syscall that takes no path: run it at once (x16, x17 are free: the stub saved them)
	b.hs 9f
	adrp x16, fr_mask
	add x16, x16, :lo12:fr_mask
	lsr x17, x8, #6
	ldr x16, [x16, x17, lsl #3]
	lsr x16, x16, x8
	tbz x16, #0, 9f
	sub sp, sp, #4, lsl #12
	sub sp, sp, #528
	stp x29, x30, [sp]
	stp x0, x1, [sp, #16]
	stp x2, x3, [sp, #32]
	stp x4, x5, [sp, #48]
	stp x6, x7, [sp, #64]
	stp x8, x9, [sp, #80]
	stp x10, x11, [sp, #96]
	stp x12, x13, [sp, #112]
	stp x14, x15, [sp, #128]
	stp q0, q1, [sp, #144]
	stp q2, q3, [sp, #176]
	stp q4, q5, [sp, #208]
	stp q6, q7, [sp, #240]
	stp q16, q17, [sp, #272]
	stp q18, q19, [sp, #304]
	stp q20, q21, [sp, #336]
	stp q22, q23, [sp, #368]
	stp q24, q25, [sp, #400]
	stp q26, q27, [sp, #432]
	stp q28, q29, [sp, #464]
	stp q30, q31, [sp, #496]
	add x0, sp, #16
	add x1, sp, #528
	bl fr_hook
	mov x16, x0
	ldp q0, q1, [sp, #144]
	ldp q2, q3, [sp, #176]
	ldp q4, q5, [sp, #208]
	ldp q6, q7, [sp, #240]
	ldp q16, q17, [sp, #272]
	ldp q18, q19, [sp, #304]
	ldp q20, q21, [sp, #336]
	ldp q22, q23, [sp, #368]
	ldp q24, q25, [sp, #400]
	ldp q26, q27, [sp, #432]
	ldp q28, q29, [sp, #464]
	ldp q30, q31, [sp, #496]
	ldp x0, x1, [sp, #16]
	ldp x2, x3, [sp, #32]
	ldp x4, x5, [sp, #48]
	ldp x6, x7, [sp, #64]
	ldp x8, x9, [sp, #80]
	ldp x10, x11, [sp, #96]
	ldp x12, x13, [sp, #112]
	ldp x14, x15, [sp, #128]
	ldp x29, x30, [sp]
	cbnz x16, 1f
	svc #0                      // the scratch of the hook is still on the stack: the arguments point into it
1:	add sp, sp, #528
	add sp, sp, #4, lsl #12
	ret
9:	svc #0
	ret
