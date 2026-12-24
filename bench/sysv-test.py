#!/usr/bin/env python3
# Tests the SysV IPC of fastroot (sysv.c) with ctypes: shared memory, semaphores and message queues across processes.
# Licence: Apache-2.0. Prints one line for each test: PASS or FAIL, the name.
import ctypes, os, time, struct, signal, resource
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
# semop with several operations on one semaphore: in order, all or nothing
s = l.semget(0, 1, 0o600)
def ops(*v, f=IPC_NOWAIT):
    b = (sembuf * len(v))(*[sembuf(0, x, f) for x in v]); return l.semop(s, b, len(v))
def val(n=0): return l.semctl(s, n, GETVAL)
l.semctl(s, 0, SETVAL, 1); r1 = ops(-1, -1) == -1 and ctypes.get_errno() == 11 and val() == 1
r2 = ops(-1, 0) == 0 and val() == 0
r3 = ops(1, -1) == 0 and val() == 0
t('semop-ops-in-order', r1 and r2 and r3, (r1, r2, r3, val()))
l.semctl(s, 0, IPC_RMID)

# a signal ends a wait, also with SA_RESTART
pid = os.fork()
if pid == 0:
    s = l.semget(0, 1, 0o600); q = l.msgget(0, 0o600)
    signal.signal(signal.SIGALRM, lambda *a: None); signal.siginterrupt(signal.SIGALRM, False)
    def ends(f):
        signal.setitimer(signal.ITIMER_REAL, 0.2); return f() == -1 and ctypes.get_errno() == 4
    big = ctypes.create_string_buffer(struct.pack('q', 1), 8 + 8192)
    r = ends(lambda: op(0, -1)) and ends(lambda: l.msgrcv(q, buf, 100, ctypes.c_long(0), 0))
    l.msgsnd(q, big, 8192, 0); l.msgsnd(q, big, 8192, 0)
    r = r and ends(lambda: l.msgsnd(q, big, 8192, 0))
    l.semctl(s, 0, IPC_RMID); l.msgctl(q, IPC_RMID, None); os._exit(0 if r else 1)
st = None
for i in range(60):
    p, x = os.waitpid(pid, os.WNOHANG)
    if p: st = x; break
    time.sleep(0.05)
if st is None: os.kill(pid, 9); os.waitpid(pid, 0)
t('signal-ends-wait', st == 0, st)

# SEM_UNDO: not on a new set with the same id, and SETVAL and SETALL drop it
def child(f):
    pid = os.fork()
    if pid == 0: f(); os._exit(0)
    os.waitpid(pid, 0)
def sop(i, n, v, f=0): b = sembuf(n, v, f); return l.semop(i, ctypes.byref(b), 1)
r, w = os.pipe()
def reuse():
    i = l.semget(0, 1, 0o600); sop(i, 0, 5, 0x1000); l.semctl(i, 0, IPC_RMID)
    j = l.semget(0, 1, 0o600); sop(j, 0, 7); os.write(w, struct.pack('ii', i, j))
child(reuse); i, j = struct.unpack('ii', os.read(r, 8))
r1 = l.semctl(j, 0, GETVAL); l.semctl(j, 0, IPC_RMID)
s = l.semget(0, 2, 0o600)
def setval():
    sop(s, 0, 4, 0x1000); sop(s, 1, 4, 0x1000); l.semctl(s, 0, SETVAL, 9)
child(setval); r2 = (val(0), val(1))
def setall():
    sop(s, 0, 2, 0x1000); sop(s, 1, 2, 0x1000); l.semctl(s, 0, 17, (ctypes.c_ushort * 2)(6, 6))
child(setall); r3 = (val(0), val(1))
# SETVAL by another process
l.semctl(s, 0, SETVAL, 0); r4, w4 = os.pipe(); r5, w5 = os.pipe()
pid = os.fork()
if pid == 0:
    sop(s, 0, 3, 0x1000); os.write(w4, b'x'); os.read(r5, 1); os._exit(0)
os.read(r4, 1); l.semctl(s, 0, SETVAL, 8); os.write(w5, b'x'); os.waitpid(pid, 0)
t('sem-undo-stale', i == j and r1 == 7 and r2 == (9, 0) and r3 == (6, 6) and val() == 8, (i, j, r1, r2, r3, val()))
l.semctl(s, 0, IPC_RMID)

# at the fd limit: an error, and the key stays with its object
keys = [(l.shmget, key + 1, 100), (l.semget, key + 1, 1), (l.msgget, key + 1, None)]
def get(f, k, n, flg): return f(k, flg) if n is None else f(k, n, flg)
r, w = os.pipe()
child(lambda: os.write(w, struct.pack('iii', *[get(f, k, n, IPC_CREAT | 0o600) for f, k, n in keys])))  # this process has no mapping of them
ids = struct.unpack('iii', os.read(r, 12))
lim = resource.getrlimit(resource.RLIMIT_NOFILE); resource.setrlimit(resource.RLIMIT_NOFILE, (0, lim[1]))
errs = [(get(f, k, n, 0), ctypes.get_errno()) for f, k, n in keys]
resource.setrlimit(resource.RLIMIT_NOFILE, lim)
after = tuple(get(f, k, n, 0) for f, k, n in keys)
t('get-at-fd-limit', errs == [(-1, 24)] * 3 and after == ids, (errs, ids, after))
l.shmctl(ids[0], IPC_RMID, None); l.semctl(ids[1], 0, IPC_RMID); l.msgctl(ids[2], IPC_RMID, None)

# a removed segment whose last user was killed goes when a new object is made; one with a live user stays
live = l.shmget(0, 100, 0o600); a = l.shmat(live, None, 0); l.shmctl(live, IPC_RMID, None)
r, w = os.pipe()
def killed():
    i = l.shmget(0, 100, 0o600); l.shmat(i, None, 0); l.shmctl(i, IPC_RMID, None); os.write(w, struct.pack('i', i)); os.kill(os.getpid(), 9)
child(killed); i = struct.unpack('i', os.read(r, 4))[0]
path = '/dev/shm/.fr-sysv/shm.%d'
before = os.path.exists(path % i)
new = l.semget(0, 1, 0o600)
t('shm-removed-swept', before and not os.path.exists(path % i) and os.path.exists(path % live), (before, i, live))
l.semctl(new, 0, IPC_RMID); l.shmdt(ctypes.c_void_p(a))
# shmat at the fd limit says so, not that the segment is gone
i = l.shmget(0, 100, 0o600); a = l.shmat(i, None, 0); l.shmdt(ctypes.c_void_p(a))  # the header is mapped now
resource.setrlimit(resource.RLIMIT_NOFILE, (0, lim[1])); r = l.shmat(i, None, 0); e = ctypes.get_errno()
resource.setrlimit(resource.RLIMIT_NOFILE, lim)
t('shmat-at-fd-limit', r == ctypes.c_void_p(-1).value and e == 24, e); l.shmctl(i, IPC_RMID, None)

# a handler that ends the program while its thread is in a SysV call: the exit must not wait for the lock of its own thread
l.signal.argtypes = [ctypes.c_int, ctypes.c_void_p]; l.signal.restype = ctypes.c_void_p
s = l.semget(0, 1, 0o600); hung = 0
for k in range(100):
    pid = os.fork()
    if pid == 0:
        up = (sembuf * 1)(sembuf(0, 1, 0x1000)); down = (sembuf * 1)(sembuf(0, -1, 0x1000))
        l.signal(signal.SIGALRM, ctypes.cast(l._exit, ctypes.c_void_p))  # the handler is _exit itself
        for n in range(50): l.semop(s, up, 1); l.semop(s, down, 1)  # warm up: the signal is to hit the loop
        signal.setitimer(signal.ITIMER_REAL, 0.0002 + k * 0.000037)
        while True: l.semop(s, up, 1); l.semop(s, down, 1)
    for n in range(100):
        if os.waitpid(pid, os.WNOHANG)[0]: break
        time.sleep(0.01)
    else:
        hung += 1; os.kill(pid, 9); os.waitpid(pid, 0)
    if hung: break
t('exit-from-handler-in-semop', hung == 0, (hung, k))
l.semctl(s, 0, IPC_RMID)
print(f'{ok} passed, {fail} failed')
