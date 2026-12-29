#!/usr/bin/env python3
# The known suspects of the gap hunt: calls where sidepod and proot can give different answers. Licence: Apache-2.0.
# Run it under proot and under sidepod, then compare the two outputs (bench/run-in.sh runs one command under either):
#   python3 suspects.py    one line for each probe: "name: answer". An answer that differs is a gap or a fix.
import ctypes, errno, os, socket, struct, subprocess, sys, tempfile

libc = ctypes.CDLL(None, use_errno=True)
W = tempfile.mkdtemp(prefix='sus.', dir='/tmp')
os.chdir(W)


def probe(name, fn):
    try:
        v = fn()
    except OSError as e:
        v = 'OSError ' + errno.errorcode.get(e.errno, str(e.errno))
    except Exception as e:
        v = type(e).__name__ + ' ' + str(e)[:80]
    print(f'{name}: {v}', flush=True)


def sh(cmd):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30)
    return (r.stdout + r.stderr).strip().replace('\n', ' | ')[:120] + f' (rc {r.returncode})'


def raw(nr, *a):
    libc.syscall.restype = ctypes.c_long
    r = libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(x) if isinstance(x, int) else x for x in a])
    return r if r >= 0 else 'errno ' + errno.errorcode.get(ctypes.get_errno(), '?')


open('f', 'w').write('a')

# Unix sockets: the kernel limit is 108 bytes for the real path, and getsockname shows the path that the program bound.
def unix_long():
    p = W + '/' + 'u' * (100 - len(W))
    s = socket.socket(socket.AF_UNIX); s.bind(p); s.listen(1)
    c = socket.socket(socket.AF_UNIX); c.connect(p); a, _ = s.accept(); c.send(b'k')
    return f'len {len(p)} ' + a.recv(1).decode()
probe('unix-path-100', unix_long)
def unix_name():
    s = socket.socket(socket.AF_UNIX); s.bind(W + '/s1'); return s.getsockname().replace(W, 'W')
probe('unix-getsockname', unix_name)
def unix_peer():
    s = socket.socket(socket.AF_UNIX); s.bind(W + '/s2'); s.listen(1)
    c = socket.socket(socket.AF_UNIX); c.connect(W + '/s2'); return c.getpeername().replace(W, 'W')
probe('unix-getpeername', unix_peer)
probe('unix-abstract', lambda: (lambda s: (s.bind('\0sus-abs'), s.getsockname())[1])(socket.socket(socket.AF_UNIX)))

# The fake root user
def chown_keep():
    os.chown('f', 1000, 1000); st = os.stat('f'); return f'{st.st_uid}:{st.st_gid}'
probe('chown-then-stat', chown_keep)
probe('setuid-getuid', lambda: sh('python3 -c "import os; os.setgid(1000); os.setuid(1000); print(os.getuid(), os.geteuid(), os.getgid())"'))
probe('proc-status-uid', lambda: [l for l in open('/proc/self/status') if l.startswith('Uid:')][0].split()[1:3])
probe('mknod-char', lambda: (os.mknod('nd', 0o600 | 0o020000, os.makedev(1, 3)), 'ok')[1])
probe('mknod-fifo', lambda: (os.mknod('fi', 0o600 | 0o010000), oct(os.stat('fi').st_mode))[1])
probe('chroot', lambda: sh(f'python3 -c "import os; os.chroot(\'{W}\'); print(os.listdir(\'/\')[:3])"'))  # in a child: a chroot here sent every later probe into W (ENOENT)
probe('whoami', lambda: sh('whoami; id'))
probe('chmod-setuid-bit', lambda: (os.chmod('f', 0o4755), oct(os.stat('f').st_mode))[1])

# /proc
probe('proc-self-cwd', lambda: os.readlink('/proc/self/cwd').replace(W, 'W'))
probe('proc-self-fd', lambda: os.readlink(f'/proc/self/fd/{os.open("f", os.O_RDONLY)}').replace(W, 'W'))
probe('proc-self-exe-python', lambda: os.readlink('/proc/self/exe'))
probe('proc-maps-libc', lambda: [l.split()[-1] for l in open('/proc/self/maps') if 'libc.so' in l][0])
probe('proc-self-root', lambda: os.readlink('/proc/self/root'))
probe('proc-mounts-root', lambda: [l.split()[1] for l in open('/proc/self/mounts')][:3])
probe('proc-mountinfo', lambda: len(open('/proc/self/mountinfo').read()) > 0)
probe('proc-cmdline-python', lambda: open('/proc/self/cmdline').read().split('\0')[:2])
probe('proc-environ-pod', lambda: [x.split('=')[0] for x in open('/proc/self/environ').read().split('\0') if x.startswith(('POD_', 'FR_', 'LD_', 'PROOT'))])
probe('ps', lambda: sh('ps -o pid,comm | head -3'))
probe('df-root', lambda: sh('df -h / | tail -1 | awk "{print \\$6}"'))

# Links and names
def hard():
    os.link('f', 'h'); n = os.stat('f').st_nlink; os.unlink('f'); r = open('h').read(); open('f', 'w').write('a'); return f'nlink {n} after-rm {r}'
probe('hardlink', hard)
probe('symlink-abs', lambda: (os.symlink('/etc/hostname', 'sl'), os.path.exists('sl'), os.readlink('sl'))[1:])
probe('symlink-loop', lambda: (os.symlink('lp', 'lp'), open('lp'))[1])
probe('realpath-dotdot', lambda: os.path.realpath('/../../etc/../etc/hostname'))
probe('getcwd-symlink', lambda: (os.symlink(W, '/tmp/sus-cwd-link') if not os.path.lexists('/tmp/sus-cwd-link') else 0, sh('cd /tmp/sus-cwd-link && pwd -P && /bin/pwd'))[1].replace(W, 'W'))
probe('rename-dir', lambda: (os.makedirs('d1/x'), os.rename('d1', 'd2'), os.listdir('d2'))[2])
probe('rename-noreplace', lambda: raw(276, -100, b'f', -100, b'h', 1))
probe('path-4000', lambda: (lambda p: (os.makedirs(p), len(os.path.abspath(p)))[1])('/'.join(['d' * 200] * 19)))
probe('utime-symlink', lambda: sh('touch -h -d 2020-01-01 sl && stat -c %y sl | cut -c1-4'))
probe('statx', lambda: sh('stat -c "%n %s %F" f'))

# xattrs
probe('xattr-user', lambda: (os.setxattr('f', 'user.k', b'v'), os.getxattr('f', 'user.k'))[1])
probe('xattr-list', lambda: os.listxattr('f'))
probe('xattr-security', lambda: os.getxattr('f', 'security.selinux'))

# New calls and other ways in
def openat2():
    how = struct.pack('QQQ', 0, 0, 0)
    fd = raw(437, -100, b'/etc/hostname', how, 24)
    return fd if isinstance(fd, str) else os.readlink(f'/proc/self/fd/{fd}')
probe('openat2', openat2)
probe('openat2-in-root', lambda: (lambda fd: fd if isinstance(fd, str) else os.readlink(f'/proc/self/fd/{fd}'))(raw(437, os.open('/', os.O_RDONLY), b'etc/hostname', struct.pack('QQQ', 0, 0, 0x08), 24)))
probe('faccessat2', lambda: raw(439, -100, b'/usr/bin/env', 1, 0))
probe('fexecve', lambda: sh('python3 -c "import os; fd=os.open(\'/usr/bin/true\', os.O_RDONLY); os.execve(fd, [\'true\'], {})"'))
probe('execveat-path', lambda: sh('python3 -c "import ctypes; l=ctypes.CDLL(None, use_errno=True); a=(ctypes.c_char_p*2)(b\'true\', None); e=(ctypes.c_char_p*1)(None); print(l.syscall(281, -100, b\'/usr/bin/true\', a, e, 0), ctypes.get_errno())"'))
probe('ldd', lambda: sh('ldd /usr/bin/true | head -2'))
probe('ld-so-direct', lambda: sh('/lib/ld-linux-aarch64.so.1 /usr/bin/echo ok'))
probe('memfd-exec', lambda: sh('python3 -c "import os; fd=os.memfd_create(\'x\'); os.write(fd, open(\'/usr/bin/true\',\'rb\').read()); os.execv(f\'/proc/self/fd/{fd}\', [\'t\'])"'))
probe('dev-fd-subst', lambda: sh('bash -c "cat <(echo subst-ok)"'))
probe('dev-tty', lambda: sh(': </dev/tty'))

# Watches and IPC
def inotify():
    fd = libc.inotify_init1(0o4000)
    wd = libc.inotify_add_watch(fd, W.encode(), 0x100)
    open('new', 'w').close()
    try:
        d = os.read(fd, 4096); return f'event len {len(d)}'
    except BlockingIOError:
        return 'no event'
probe('inotify', inotify)
probe('sysv-shm', lambda: (lambda i: (raw(195, i, 0, 0) if isinstance(i, int) else 0, 'ok' if isinstance(i, int) else i)[1])(raw(194, 0, 4096, 0o1600)))
probe('sysv-sem', lambda: (lambda i: (raw(191, i, 0, 0) if isinstance(i, int) else 0, 'ok' if isinstance(i, int) else i)[1])(raw(190, 0, 1, 0o1600)))
probe('sysv-msg', lambda: (lambda i: (raw(187, i, 0, 0) if isinstance(i, int) else 0, 'ok' if isinstance(i, int) else i)[1])(raw(186, 0, 0o1600)))
probe('posix-shm', lambda: (lambda f: (os.write(f, b'x'), 'ok')[1])(os.open('/dev/shm/sus', os.O_CREAT | os.O_RDWR)))
probe('eventfd', lambda: raw(19, 0, 0))
probe('io_uring', lambda: raw(425, 4, ctypes.create_string_buffer(120)))
probe('userfaultfd', lambda: raw(282, 0))
probe('perf', lambda: raw(241, ctypes.create_string_buffer(128), 0, -1, -1, 0))
probe('bpf', lambda: raw(280, 0, 0, 0))
probe('unshare-user', lambda: raw(97, 0x10000000))
probe('ptrace-traceme', lambda: sh('python3 -c "import ctypes; print(ctypes.CDLL(None).ptrace(0,0,0,0))"'))
probe('setpriority', lambda: (os.setpriority(os.PRIO_PROCESS, 0, 5), 'ok')[1])
probe('sched-setaffinity', lambda: (os.sched_setaffinity(0, {0}), 'ok')[1])
probe('ioprio', lambda: raw(30, 1, 0, (2 << 13) | 4))
probe('mlock', lambda: raw(228, ctypes.addressof(ctypes.create_string_buffer(4096)), 4096))
probe('socket-raw', lambda: socket.socket(socket.AF_INET, socket.SOCK_RAW, 1) and 'ok')
probe('socket-ping', lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM, 1) and 'ok')
probe('socket-netlink-audit', lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9) and 'ok')
probe('socket-packet', lambda: socket.socket(17, socket.SOCK_RAW, 0) and 'ok')
probe('bind-port-80', lambda: (socket.socket().bind(('127.0.0.1', 80)), 'ok')[1])
probe('tty-ioctl-pipe', lambda: sh('stty -a </dev/null'))
probe('ficlone', lambda: sh('cp --reflink=always f fc'))
probe('fallocate', lambda: (os.posix_fallocate(os.open('fa', os.O_CREAT | os.O_RDWR), 0, 4096), os.stat('fa').st_size)[1])
probe('flock-shared', lambda: sh('flock -s f true && echo ok'))
probe('getrlimit-nofile', lambda: __import__('resource').getrlimit(7))

subprocess.run(['rm', '-rf', W, '/tmp/sus-cwd-link', '/dev/shm/sus'])
