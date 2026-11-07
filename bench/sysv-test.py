#!/usr/bin/env python3
# Tests the SysV IPC of fastroot (sysv.c) with ctypes: shared memory, semaphores and message queues across processes.
# Licence: Apache-2.0. Prints one line for each test: PASS or FAIL, the name.
import ctypes, os, time, struct
l = ctypes.CDLL(None, use_errno=True)
for f, rt in (('shmat', ctypes.c_void_p), ('shmget', ctypes.c_int), ('semget', ctypes.c_int), ('msgget', ctypes.c_int)):
    getattr(l, f).restype = rt
l.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
l.shmdt.argtypes = [ctypes.c_void_p]
IPC_CREAT, IPC_EXCL, IPC_NOWAIT, IPC_RMID, IPC_STAT = 0o1000, 0o2000, 0o4000, 0, 2
GETVAL, SETVAL, GETNCNT = 12, 16, 14
ok = fail = 0
def t(name, cond, info=''):
    global ok, fail
    if cond: ok += 1; print('PASS', name)
    else: fail += 1; print('FAIL', name, info, os.strerror(ctypes.get_errno()))
key = 0x5a000000 + os.getpid() % 0xffff

# shared memory
sid = l.shmget(key, 10000, IPC_CREAT | 0o600)
t('shmget', sid >= 0, sid)
t('shmget-key', l.shmget(key, 0, 0) == sid)
t('shmget-excl', l.shmget(key, 100, IPC_CREAT | IPC_EXCL) == -1 and ctypes.get_errno() == 17)
a = l.shmat(sid, None, 0)
t('shmat', a not in (None, ctypes.c_void_p(-1).value))
pid = os.fork()
if pid == 0:
    b = l.shmat(sid, None, 0); ctypes.memmove(b + 9000, b'from-child', 10); l.shmdt(ctypes.c_void_p(b)); os._exit(0)
os.waitpid(pid, 0)
t('shm-across-fork', ctypes.string_at(a + 9000, 10) == b'from-child')
ds = ctypes.create_string_buffer(112)
t('shm-stat', l.shmctl(sid, IPC_STAT, ds) == 0 and struct.unpack_from('Q', ds, 48)[0] == 10000 and struct.unpack_from('Q', ds, 88)[0] >= 1)
t('shm-rmid', l.shmctl(sid, IPC_RMID, None) == 0)
t('shm-after-rmid', ctypes.string_at(a + 9000, 10) == b'from-child' and l.shmget(key, 0, 0) == -1)
t('shmdt', l.shmdt(ctypes.c_void_p(a)) == 0)
t('shmdt-bad', l.shmdt(ctypes.c_void_p(a)) == -1)

# semaphores
s = l.semget(key, 2, IPC_CREAT | 0o600)
t('semget', s >= 0)
t('semctl-setval', l.semctl(s, 0, SETVAL, ctypes.c_int(0)) == 0 and l.semctl(s, 0, GETVAL) == 0)
class sembuf(ctypes.Structure): _fields_ = [('num', ctypes.c_ushort), ('op', ctypes.c_short), ('flg', ctypes.c_short)]
def op(n, v, f=0): b = sembuf(n, v, f); return l.semop(s, ctypes.byref(b), 1)
t('semop-nowait', op(0, -1, IPC_NOWAIT) == -1 and ctypes.get_errno() == 11)
pid = os.fork()
if pid == 0:
    time.sleep(0.3); op(0, 1); os._exit(0)
t0 = time.time(); r = op(0, -1); dt = time.time() - t0
os.waitpid(pid, 0)
t('semop-blocks-then-wakes', r == 0 and 0.2 < dt < 3, dt)
ts = (ctypes.c_long * 2)(0, 200000000)
b = sembuf(1, -1, 0); t0 = time.time()
t('semtimedop-timeout', l.semtimedop(s, ctypes.byref(b), 1, ts) == -1 and ctypes.get_errno() == 11 and time.time() - t0 >= 0.15)
pid = os.fork()
if pid == 0:
    b = sembuf(1, 3, 0x1000); l.semop(s, ctypes.byref(b), 1); os._exit(0)
os.waitpid(pid, 0)
t('sem-undo', l.semctl(s, 1, GETVAL) == 0)
t('proc-sysvipc', any(str(s) in line.split()[1:2] for line in open('/proc/sysvipc/sem')))
t('sem-rmid', l.semctl(s, 0, IPC_RMID) == 0 and l.semctl(s, 0, GETVAL) == -1)

# message queues
q = l.msgget(key, IPC_CREAT | 0o600)
t('msgget', q >= 0)
def snd(ty, txt, f=0): m = struct.pack('q', ty) + txt; return l.msgsnd(q, m, len(txt), f)
buf = ctypes.create_string_buffer(8 + 100)
def rcv(ty, f=0, n=100): r = l.msgrcv(q, buf, n, ctypes.c_long(ty), f); return (struct.unpack_from('q', buf)[0], buf.raw[8:8 + r]) if r >= 0 else r
t('msgsnd', snd(2, b'two') == 0 and snd(1, b'one') == 0 and snd(3, b'three') == 0)
t('msgrcv-type', rcv(1) == (1, b'one'))
t('msgrcv-any', rcv(0) == (2, b'two'))
t('msgrcv-e2big', rcv(0, 0, 2) == -1 and ctypes.get_errno() == 7)
t('msgrcv-noerror', rcv(0, 0o10000, 2) == (3, b'th'))
t('msgrcv-nomsg', rcv(0, IPC_NOWAIT) == -1 and ctypes.get_errno() == 42)
pid = os.fork()
if pid == 0:
    time.sleep(0.3); snd(7, b'late'); os._exit(0)
t('msgrcv-blocks-then-wakes', rcv(7) == (7, b'late'))
os.waitpid(pid, 0)
t('msg-rmid', l.msgctl(q, IPC_RMID, None) == 0 and l.msgget(key, 0) == -1)
print(f'{ok} passed, {fail} failed')
