package com.example.fastroot;

import android.content.Context;
import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Runs programs of a Linux system in the app folder under fastroot. */
final class Fastroot {
    /** The Linux system, unpacked. */
    final File root;
    private final File shm;
    private final String libs;

    Fastroot(Context c) throws IOException {
        // Canonical paths only: the kernel shows /data/data/..., not /data/user/0/..., and fastroot compares strings.
        File files = c.getFilesDir().getCanonicalFile();
        root = new File(files, "linux");
        shm = new File(files, "shm");
        libs = c.getApplicationInfo().nativeLibraryDir;
    }

    /** Runs [cmd] with a clean environment. stderr goes to stdout. */
    Process start(String... cmd) throws IOException {
        shm.mkdirs();
        String shim = libs + "/libfastroot.so", launch = libs + "/libfastroot-launch.so", path = libraryPath();
        List<String> args = new ArrayList<>(Arrays.asList(
            launch, loader().getPath(), "--library-path", path, "--preload", shim,
            root + "/usr/bin/env", "-i", "HOME=/root", "TERM=xterm-256color", "LANG=C.UTF-8",
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"));
        args.addAll(Arrays.asList(cmd));
        ProcessBuilder b = new ProcessBuilder(args).directory(new File(root, "root")).redirectErrorStream(true);
        b.environment().remove("LD_PRELOAD");
        b.environment().remove("LD_LIBRARY_PATH");
        b.environment().put("FR_ROOT", root.getPath());
        b.environment().put("FR_SHIM", shim);
        b.environment().put("FR_LAUNCH", launch);
        b.environment().put("FR_LIBPATH", path);
        b.environment().put("FR_EXE", "/usr/bin/env");
        b.environment().put("FR_BINDS", "/dev/shm=" + shm + ";/dev/fd=/proc/self/fd"
            + ";/dev/stdin=/proc/self/fd/0;/dev/stdout=/proc/self/fd/1;/dev/stderr=/proc/self/fd/2");
        return b.start();
    }

    /** The glibc loader. Alpine (musl) has none and does not run. */
    private File loader() throws IOException {
        for (String l : new String[] {"usr/lib/aarch64-linux-gnu", "usr/lib", "usr/lib64"}) {
            File f = new File(root, l + "/ld-linux-aarch64.so.1");
            if (f.exists()) return f;
        }
        throw new IOException("no glibc loader in " + root);
    }

    /** The library folders, then each folder below the first one that holds libraries of its own. */
    private String libraryPath() {
        List<String> all = new ArrayList<>();
        for (String l : new String[] {"usr/lib/aarch64-linux-gnu", "usr/lib64", "usr/lib"})
            if (new File(root, l).isDirectory()) all.add(root + "/" + l);
        File[] subs = new File(all.get(0)).listFiles(File::isDirectory);
        if (subs != null) {
            Arrays.sort(subs);
            for (File s : subs) {
                String[] so = s.list((d, n) -> n.startsWith("lib") && n.contains(".so"));
                if (so != null && so.length > 0) all.add(s.getPath());
            }
        }
        return String.join(":", all);
    }
}
