#!/usr/bin/env python3
"""The guard (POD_GUARD, docs/ARCHITECTURE.md): what a guarded program may change. compat.sh runs it: guard-test.py <part>.

It works only in folders that it makes itself: ~/pod-guard-test-<pid> and /sdcard/pod-guard-test-<pid>. It starts itself again with POD_GUARD
set to <folder>/ok, compares <folder>/no before and after, and removes both folders. Output: "ok <checks>", or the checks that failed."""
import ctypes, errno, os, shutil, socket, subprocess, sys

libc = ctypes.CDLL(None, use_errno=True)
AT = -100
bad, done = [], 0


def want(name, call, err=errno.EROFS):
    """[call] must fail with [err], or work when err is 0."""
    global done
    done += 1
    got = 0
    try:
        call()
    except OSError as e:
        got = e.errno
    if got != err:
        bad.append(f"{name}: {errno.errorcode.get(got, got)}, not {errno.errorcode.get(err, err)}")


def sc(nr, *a):
    a = [x.encode() if isinstance(x, str) else x for x in a]
    a = [ctypes.c_long(x) if isinstance(x, int) else x for x in a]
    r = libc.syscall(ctypes.c_long(nr), *a)
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return r


def write(p, text="x", flags=os.O_WRONLY | os.O_CREAT):
    fd = os.open(p, flags, 0o644)
    os.write(fd, text.encode())
    os.close(fd)


def openat2(p, flags, resolve, dfd=AT):
    how = (ctypes.c_uint64 * 3)(flags, 0o600 if flags & os.O_CREAT else 0, resolve)
    os.close(sc(437, dfd, p, how, 24))


def sock(p):
    s = socket.socket(socket.AF_UNIX)
    try:
        s.bind(p)
    finally:
        s.close()


def blocked(top, sd):
    no, ok = f"{top}/no", f"{top}/ok"
    f = f"{no}/f"
    want("write", lambda: write(f))
    want("append", lambda: write(f, flags=os.O_WRONLY | os.O_APPEND))
    want("rdwr", lambda: os.open(f, os.O_RDWR))
    want("trunc-read", lambda: os.open(f, os.O_RDONLY | os.O_TRUNC))
    want("create", lambda: write(f"{no}/new"))
    want("create-read", lambda: os.open(f"{no}/new", os.O_RDONLY | os.O_CREAT))
    want("mkdir", lambda: os.mkdir(f"{no}/new"))
    want("mkfifo", lambda: os.mkfifo(f"{no}/new"))
    want("symlink", lambda: os.symlink("f", f"{no}/new"))
    want("socket", lambda: sock(f"{no}/new"))
    want("link-to", lambda: os.link(f"{ok}/f", f"{no}/new"))
    want("link-from", lambda: os.link(f, f"{ok}/new"))
    want("unlink", lambda: os.unlink(f))
    want("rmdir", lambda: os.rmdir(f"{no}/empty"))
    want("rename-in", lambda: os.rename(f"{ok}/f", f"{no}/new"))
    want("rename-over", lambda: os.rename(f"{ok}/f", f))
    want("rename-out", lambda: os.rename(f, f"{ok}/new"))
    want("rename-inside", lambda: os.rename(f, f"{no}/new"))
    want("exchange", lambda: sc(276, AT, f"{ok}/f", AT, f, 2))
    want("exchange-back", lambda: sc(276, AT, f, AT, f"{ok}/f", 2))
    want("truncate", lambda: os.truncate(f, 0))
    want("chmod", lambda: os.chmod(f, 0o600))
    want("chmod-dir", lambda: os.chmod(no, 0o700))
    want("chown", lambda: os.chown(f, 1, 1))
    want("lchown", lambda: os.lchown(f"{no}/link", 1, 1))
    want("utime", lambda: os.utime(f, (1, 1)))
    want("setxattr", lambda: os.setxattr(f, "user.t", b"1"))
    want("lsetxattr", lambda: os.setxattr(f, "user.t", b"1", follow_symlinks=False))
    want("removexattr", lambda: os.removexattr(f, "user.keep"))
    want("access-w", lambda: sc(48, AT, f, 2))
    # The ways to the file.
    want("symlink-file", lambda: write(f"{ok}/to-f"))
    want("symlink-dir", lambda: os.unlink(f"{ok}/to-no/f"))
    want("dangling", lambda: write(f"{ok}/to-new"))
    want("hard-link", lambda: write(f"{no}/hard"))
    want("dotdot", lambda: os.unlink(f"{ok}/../no/f"))
    want("double-slash", lambda: os.unlink(f"{top}//no/./f"))
    want("self-root", lambda: os.unlink(f"/proc/self/root{no}/f"))
    os.chdir(no)
    want("relative", lambda: os.unlink("f"))
    want("relative-dot", lambda: os.unlink("./f"))
    want("cwd-link", lambda: os.unlink("/proc/self/cwd/f"))
    want("chmod-cwd", lambda: os.chmod(".", 0o700))
    os.chdir(ok)
    want("relative-up", lambda: os.unlink("../no/f"))
    d = os.open(no, os.O_RDONLY)
    want("dirfd", lambda: os.unlink("f", dir_fd=d))
    want("dirfd-open", lambda: os.open("f", os.O_WRONLY, dir_fd=d))
    want("dirfd-32bit", lambda: sc(35, 0xffffff9c, f, 0))
    want("fd-dir", lambda: os.unlink(f"/proc/self/fd/{d}/f"))
    want("fchmod", lambda: os.fchmod(d, 0o700))
    want("fchmod-empty-path", lambda: sc(54, d, "", 1, 1, 0x1000))
    r = os.open(f"{no}/one-name", os.O_RDONLY)  # a hard-linked file shows no name here: docs/GAPS.md
    want("fd-reopen", lambda: os.open(f"/proc/self/fd/{r}", os.O_WRONLY))
    want("dev-fd-reopen", lambda: os.open(f"/dev/fd/{r}", os.O_WRONLY))
    want("fsetxattr", lambda: os.setxattr(r, "user.t", b"1"))
    want("futimens", lambda: os.utime(r, (1, 1)))
    want("openat2", lambda: openat2(f, os.O_WRONLY, 0))
    want("openat2-nosymlinks", lambda: openat2(f, os.O_WRONLY, 4))
    want("openat2-beneath", lambda: openat2("f", os.O_WRONLY, 8, d))
    want("openat2-beneath-new", lambda: openat2("new", os.O_WRONLY | os.O_CREAT, 8, d))
    want("openat2-in-root", lambda: openat2("/f", os.O_WRONLY, 16, d))
    # The top folders of the home, and the phone.
    want("mkdir-home", lambda: os.mkdir(f"{top}-new"))
    want("rename-home", lambda: os.rename(top, f"{top}-new"))
    want("rename-to-home", lambda: os.rename(f"{ok}/dir", f"{top}-new"))
    want("rename-root", lambda: os.rename("/root", "/root2"))
    if sd:
        want("sdcard", lambda: write(f"{sd}/new"))
        want("sdcard-unlink", lambda: os.unlink(f"{sd}/f"))
        want("sdcard-link", lambda: write(f"{ok}/to-sd/new"))
        want("sdcard-storage", lambda: write(f"/storage/emulated/0/{os.path.basename(sd)}/new"))
        want("sdcard-rename", lambda: os.rename(f"{ok}/f", f"{sd}/new"))
        sdfd = os.open(sd, os.O_RDONLY)
        want("sdcard-dirfd", lambda: os.unlink("f", dir_fd=sdfd))


def allowed(top, inherited):
    no, ok = f"{top}/no", f"{top}/ok"
    # Reading, and the errors that a program expects.
    want("read", lambda: open(f"{no}/f").read(), 0)
    want("list", lambda: os.listdir(no), 0)
    want("stat", lambda: os.stat(f"{no}/f"), 0)
    want("chdir", lambda: os.chdir(no), 0)
    want("mkdir-exists", lambda: os.mkdir(no), errno.EEXIST)
    want("excl-exists", lambda: os.open(f"{no}/f", os.O_WRONLY | os.O_CREAT | os.O_EXCL), errno.EEXIST)
    want("unlink-missing", lambda: os.unlink(f"{no}/none"), errno.ENOENT)
    want("open-missing", lambda: os.open(f"{no}/none", os.O_WRONLY), errno.ENOENT)
    want("rename-missing", lambda: os.rename(f"{no}/none", f"{no}/n2"), errno.ENOENT)
    want("lock-file", lambda: os.close(os.open(f"{no}/f", os.O_RDONLY | os.O_CREAT, 0o600)), 0)
    want("open-fd", lambda: os.write(inherited, b"+"), 0)
    # The project.
    os.chdir(ok)
    want("write", lambda: write("a"), 0)
    want("write-abs", lambda: write(f"{ok}/b"), 0)
    want("mkdir", lambda: os.mkdir("d"), 0)
    want("rename", lambda: os.rename("a", "d/a"), 0)
    want("link", lambda: os.link("b", "c"), 0)
    want("chmod", lambda: os.chmod("b", 0o600), 0)
    want("truncate", lambda: os.truncate("b", 0), 0)
    want("unlink", lambda: os.unlink("c"), 0)
    want("up-and-back", lambda: write(f"{no}/../ok/e"), 0)
    want("unlink-link", lambda: os.unlink("to-no"), 0)
    want("rmtree", lambda: shutil.rmtree("d"), 0)
    # The rest of the system: a file of its own in each folder.
    n = f"pod-guard-test-{os.getpid()}"
    for d in ("/usr/lib", "/var/lib", "/etc", "/tmp", "/dev/shm", "/root/.cache"):
        os.makedirs(d, exist_ok=True)
        want(d, lambda: (write(f"{d}/{n}"), os.rename(f"{d}/{n}", f"{d}/{n}.2"), os.unlink(f"{d}/{n}.2")), 0)
    want("dot-folder", lambda: (os.mkdir(f"/root/.{n}"), write(f"/root/.{n}/f"), shutil.rmtree(f"/root/.{n}")), 0)
    want("home-file", lambda: (write(f"/root/{n}"), os.unlink(f"/root/{n}")), 0)
    want("dev-null", lambda: write("/dev/null"), 0)


def tree(d):
    out = {}
    for base, dirs, files in os.walk(d):
        for x in [base] + [os.path.join(base, y) for y in dirs + files]:
            s = os.lstat(x)
            text = os.readlink(x) if os.path.islink(x) else open(x, "rb").read() if os.path.isfile(x) else b""
            out[x] = (s.st_mode, s.st_uid, s.st_gid, s.st_nlink, s.st_mtime_ns, sorted(os.listxattr(x, follow_symlinks=False)), text)
    return out


def main():
    part = sys.argv[1]
    if len(sys.argv) > 2:  # the guarded run
        top, sd, fd = sys.argv[2], sys.argv[3], int(sys.argv[4])
        blocked(top, sd) if part == "blocked" else allowed(top, fd)
        print("; ".join(bad) if bad else f"ok {done}")
        return
    top = f"/root/pod-guard-test-{os.getpid()}"
    sd = f"/sdcard/pod-guard-test-{os.getpid()}"
    os.makedirs(f"{top}/no/empty")
    os.makedirs(f"{top}/ok/dir")
    try:
        try:
            os.mkdir(sd)
            write(f"{sd}/f")
        except OSError:
            sd = ""
        for d in ("no", "ok"):
            write(f"{top}/{d}/f", d)
        os.link(f"{top}/no/f", f"{top}/no/hard")
        os.symlink("f", f"{top}/no/link")
        os.setxattr(f"{top}/no/f", "user.keep", b"1")
        for a, b in (("to-f", f"{top}/no/f"), ("to-no", "../no"), ("to-new", f"{top}/no/new"), ("to-sd", sd or "none")):
            os.symlink(b, f"{top}/ok/{a}")
        write(f"{top}/no/log", "")
        write(f"{top}/no/one-name")
        env = dict(os.environ, POD_GUARD=f"/nowhere:{top}/ok/")
        before = tree(f"{top}/no")
        if part in ("blocked", "allowed"):
            log = os.open(f"{top}/no/log", os.O_WRONLY | os.O_APPEND)
            subprocess.run([sys.executable, __file__, part, top, sd, str(log)], env=env, pass_fds=[log])
            if part == "allowed":
                before = None if open(f"{top}/no/log").read() == "+" else {}
        else:  # a shell command: $G is the folder
            r = subprocess.run(["sh", "-c", sys.argv[1]], env=dict(env, G=top), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            print(" ".join(r.stdout.split()))
        if before is not None and tree(f"{top}/no") != before:
            print("the protected folder changed")
        if os.path.lexists(f"{top}-new"):
            print("a new folder in the home")
    finally:
        shutil.rmtree(top)
        if sd:
            shutil.rmtree(sd)


main()
