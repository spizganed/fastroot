// The gdb script of sidepod (gdb/sidepod-gdb.py) as data, with a 0 at the end. The hook gives it to gdb as an auto-load script that
// the system does not have (translate.c, gdb_script). Licence: Apache-2.0.
	.section .rodata
	.globl pod_gdbpy
	.hidden pod_gdbpy
pod_gdbpy:
	.incbin "gdb/sidepod-gdb.py"
	.byte 0
	.section .note.GNU-stack, "", %progbits
