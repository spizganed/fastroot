// The gdb script of fastroot (gdb/fastroot-gdb.py) as data, with a 0 at the end. The hook gives it to gdb as an auto-load script that
// the system does not have (translate.c, gdb_script). Licence: Apache-2.0.
	.section .rodata
	.globl fr_gdbpy
	.hidden fr_gdbpy
fr_gdbpy:
	.incbin "gdb/fastroot-gdb.py"
	.byte 0
	.section .note.GNU-stack, "", %progbits
