# fastroot: an unwinder for gdb. Licence: Apache-2.0.
# fastroot puts a branch to a stub at each svc of a program (stub.S). A thread that waits in a system call, or runs in the hook, has
# its pc in the code of fastroot. gdb has no unwind data for that code: the launcher (kexec) is no object that gdb knows, and fr_common
# has no CFI. This unwinder goes from there back to the svc site of the program, with the registers that the program had there.
# The hook gives this file to gdb as an auto-load script that the system does not have (translate.c, gdb_script). It runs once.
import gdb
from gdb.unwinder import Unwinder, register_unwinder

SVC, RET, MOV_X30_X17, LDR_X2_SP8, MOV_X16_X0 = 0xD4000001, 0xD65F03C0, 0xAA1103FE, 0xF94007E2, 0xAA0003F0
STUB0, STUB1 = 0xA9BE47F0, 0xF9000BFE  # stp x16, x17, [sp, #-32]!; str x30, [sp, #16]


_BAD = (gdb.MemoryError, OverflowError, ValueError)  # an address that is no address: not a frame of fastroot


class _Id:
    def __init__(self, sp, pc):
        self.sp = sp
        self.pc = pc


def _u(inf, a, n=8):
    return int.from_bytes(inf.read_memory(a, n).tobytes(), "little")


def _site(inf, ret):
    """ret: the return address into a stub (stub + 12). The stub starts with STUB0, STUB1; stub[5] is "b site + 4". None: no stub."""
    if ret % 4 or ret < 4096:
        return None
    w = inf.read_memory(ret - 12, 24).tobytes()
    st = [int.from_bytes(w[i:i + 4], "little") for i in range(0, 24, 4)]
    if st[0] != STUB0 or st[1] != STUB1 or st[5] >> 26 != 5:
        return None
    off = st[5] & 0x3FFFFFF
    if off & 0x2000000:
        off -= 0x4000000
    return ret + 8 + off * 4


def _scan(inf, sp):
    """A pc in the hook: the hook frame of 288 bytes is above it. The word over the hook frames points to that frame (stub.S: [sp] after
    the scratch), and the frame holds the return address into a stub at +8. Up to 64 KiB (the hook stack)."""
    buf = b""
    try:
        buf = inf.read_memory(sp, 4096 - sp % 4096).tobytes()
        while len(buf) < 65536:
            buf += inf.read_memory(sp + len(buf), 4096).tobytes()
    except _BAD:
        pass
    for o in range((16 - sp % 16) % 16, len(buf) - 7, 16):
        f = int.from_bytes(buf[o:o + 8], "little")
        if f < 4096 or f % 16:
            continue
        try:
            if _site(inf, _u(inf, f + 8)) is not None:
                return f
        except _BAD:
            continue
    return None


def _known(pc):
    ps = gdb.current_progspace()
    find = getattr(ps, "objfile_for_address", None)
    if find:
        return find(pc) is not None
    return gdb.solib_name(pc) is not None or ps.block_for_pc(pc) is not None


class FastrootStub(Unwinder):
    def __init__(self):
        super().__init__("fastroot")

    def __call__(self, pf):
        pc = int(pf.read_register("pc"))
        inf = gdb.selected_inferior()
        regs = {}
        try:
            w = inf.read_memory(pc - 8, 16).tobytes()
            prev, cur, nxt = (int.from_bytes(w[i:i + 4], "little") for i in (4, 8, 12))
            if cur != SVC and prev == SVC:  # a syscall stop (catch syscall): the pc is after the svc
                prev, cur, nxt = int.from_bytes(w[0:4], "little"), prev, cur
            sp = int(pf.read_register("sp"))
            if cur == SVC and prev == MOV_X30_X17 and nxt == RET:
                s = sp  # a call with no path, in fr_common: the stub frame (x16, x17, x30) is at sp, x17 is the return into the stub
                site = _site(inf, int(pf.read_register("x17")))
            else:
                if (cur == SVC and nxt == LDR_X2_SP8) or (cur == MOV_X16_X0 and prev >> 26 == 0x25):
                    f = _u(inf, sp)  # the svc of a path call, or the return from fr_hook: [sp] points to the hook frame
                elif _known(pc):
                    return None
                else:
                    f = _scan(inf, sp)  # in the hook (kexec: no object): x19..x28 are those of the hook, x29 is kept at +144
                    if f is None:
                        return None
                    regs["x29"] = _u(inf, f + 144)
                p = inf.read_memory(f + 160, 128).tobytes()  # x0..x15 as the program gave them
                for i in range(16):
                    regs["x%d" % i] = int.from_bytes(p[8 * i:8 * i + 8], "little")
                s = f + 288
                site = _site(inf, _u(inf, f + 8))
            if site is None:
                return None
            regs.update(pc=site, sp=s + 32, x30=_u(inf, s + 16), x16=_u(inf, s), x17=_u(inf, s + 8))
        except _BAD:
            return None
        ui = pf.create_unwind_info(_Id(s + 32, pc))
        for r in pf.architecture().registers():  # a register that the unwinder does not name would be "not saved"
            try:
                v = pf.read_register(r)
                ui.add_saved_register(r, gdb.Value(regs[r.name]).cast(v.type) if r.name in regs else v)
            except (ValueError, gdb.error):
                pass
        return ui


if not getattr(gdb, "_fastroot_unwinder", False):
    gdb._fastroot_unwinder = True
    register_unwinder(None, FastrootStub(), replace=True)
