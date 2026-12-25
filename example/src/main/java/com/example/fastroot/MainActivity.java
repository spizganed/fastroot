package com.example.fastroot;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.view.inputmethod.EditorInfo;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.URL;
import java.nio.file.Files;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.zip.GZIPInputStream;

/** Installs Debian on the first start, then runs each line you type in it. */
public class MainActivity extends Activity {
    /** The Debian image that Docker uses, as a plain tar.gz. Pin a version and check its SHA-256 in a real app. */
    private static final String DEBIAN =
        "https://github.com/debuerreotype/docker-debian-artifacts/raw/dist-arm64v8/trixie/oci/blobs/rootfs.tar.gz";

    /** One command at a time. */
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private TextView out;
    private Fastroot linux;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        out = new TextView(this);
        out.setTextIsSelectable(true);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(out);
        EditText in = new EditText(this);
        in.setSingleLine();
        in.setHint("command");
        in.setImeOptions(EditorInfo.IME_ACTION_GO);
        in.setOnEditorActionListener((v, action, e) -> {
            // Enter of a keyboard comes twice, down and up. The second one finds an empty field.
            if (v.length() > 0) run(v.getText().toString());
            v.setText("");
            return true;
        });
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setFitsSystemWindows(true);
        page.addView(in);
        page.addView(scroll);
        setContentView(page);
        worker.execute(() -> {
            try {
                linux = new Fastroot(this);
                if (!linux.root.exists()) install();
            } catch (Exception e) { print("install failed: " + e); }
        });
        run("cat /etc/os-release && id && uname -m");
    }

    /** Unpacks into a second folder and renames it, so a stopped install leaves no half system. */
    private void install() throws Exception {
        print("Downloading Debian (48 MB)...");
        File part = new File(linux.root.getPath() + ".part");
        if (part.exists()) new ProcessBuilder("/system/bin/rm", "-rf", part.getPath()).start().waitFor();
        try (InputStream in = new GZIPInputStream(new BufferedInputStream(new URL(DEBIAN).openStream()), 1 << 16)) {
            Tar.extract(in, part);
        }
        write(part, "etc/resolv.conf", "nameserver 1.1.1.1\nnameserver 8.8.8.8\n");
        write(part, "etc/hosts", "127.0.0.1 localhost\n::1 localhost\n");
        // apt downloads as the user _apt, which cannot read its folders here.
        write(part, "etc/apt/apt.conf.d/90sandbox", "APT::Sandbox::User \"root\";\n");
        if (!part.renameTo(linux.root)) throw new java.io.IOException("rename failed");
        print("Installed.");
    }

    private static void write(File root, String name, String text) throws Exception {
        File f = new File(root, name);
        Files.deleteIfExists(f.toPath()); // it can be a symbolic link
        Files.write(f.toPath(), text.getBytes());
        android.system.Os.chmod(f.getPath(), 0644);
    }

    private void run(String command) {
        worker.execute(() -> {
            if (linux == null || !linux.root.exists()) return;
            print("$ " + command);
            try {
                // An app has the umask 077: every new file would be private to its owner.
                Process p = linux.start("/bin/sh", "-c", "umask 022; " + command);
                p.getOutputStream().close();
                try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                    for (String line; (line = r.readLine()) != null; ) print(line);
                }
                print("[exit " + p.waitFor() + "]");
            } catch (Exception e) { print("" + e); }
        });
    }

    private void print(String line) {
        Log.i("fastroot-example", line);
        runOnUiThread(() -> out.append(line + "\n"));
    }

    @Override protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }
}
