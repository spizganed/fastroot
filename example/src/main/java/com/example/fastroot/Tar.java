package com.example.fastroot;

import android.system.ErrnoException;
import android.system.Os;
import java.io.EOFException;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;

/**
 * Unpacks a trusted tar (ustar, pax, GNU long names) into a new, empty folder. Android forbids hard links to an app, so a hard link
 * becomes a copy. Owners and device nodes are left out: the app cannot set them.
 */
final class Tar {
    static void extract(InputStream in, File root) throws IOException, ErrnoException {
        byte[] h = new byte[512];
        String longName = null, longLink = null;
        while (true) {
            read(in, h, 512);
            if (h[0] == 0) return;
            String name = text(h, 0, 100), link = text(h, 157, 100);
            if (text(h, 257, 5).equals("ustar") && h[345] != 0) name = text(h, 345, 155) + "/" + name;
            long size = Long.parseLong(text(h, 124, 12).trim(), 8);
            long time = Long.parseLong(text(h, 136, 12).trim(), 8);
            int mode = Integer.parseInt(text(h, 100, 8).trim(), 8) & 0777;
            char type = (char) h[156];
            if (type == 'L' || type == 'K' || type == 'x' || type == 'g') {
                byte[] b = new byte[(int) size];
                read(in, b, b.length);
                skip(in, size);
                if (type == 'L') longName = text(b, 0, b.length);
                if (type == 'K') longLink = text(b, 0, b.length);
                if (type == 'x') {
                    String n = pax(b, "path"), l = pax(b, "linkpath");
                    if (n != null) longName = n;
                    if (l != null) longLink = l;
                }
                continue;
            }
            if (longName != null) name = longName;
            if (longLink != null) link = longLink;
            longName = longLink = null;
            if (Arrays.asList(name.split("/")).contains("..")) throw new IOException("bad name: " + name);
            File f = new File(root, name);
            if (type == '5') {
                f.mkdirs();
                Os.chmod(f.getPath(), mode | 0700);
            } else if (type == '2') {
                f.getParentFile().mkdirs();
                Os.symlink(link, f.getPath());
            } else if (type == '1') {
                Files.copy(new File(root, link).toPath(), f.toPath());
                Os.chmod(f.getPath(), Os.stat(new File(root, link).getPath()).st_mode & 0777);
            } else if (type == '0' || type == 0) {
                f.getParentFile().mkdirs();
                byte[] buf = new byte[1 << 16];
                try (FileOutputStream out = new FileOutputStream(f)) {
                    for (long left = size; left > 0; ) {
                        int n = in.read(buf, 0, (int) Math.min(left, buf.length));
                        if (n < 0) throw new EOFException(name);
                        out.write(buf, 0, n);
                        left -= n;
                    }
                }
                skip(in, size);
                // The app must be able to change and delete the file.
                Os.chmod(f.getPath(), mode | 0600);
                // apt asks the server for lists newer than its files: with the time of the unpack it keeps the old, expired ones.
                f.setLastModified(time * 1000);
            }
        }
    }

    /** The padding after [size] bytes of data. */
    private static void skip(InputStream in, long size) throws IOException {
        int pad = (int) ((512 - size % 512) % 512);
        read(in, new byte[512], pad);
    }

    private static void read(InputStream in, byte[] b, int len) throws IOException {
        for (int n = 0; n < len; ) {
            int r = in.read(b, n, len - n);
            if (r < 0) throw new EOFException();
            n += r;
        }
    }

    private static String text(byte[] b, int from, int len) {
        int end = from;
        while (end < from + len && b[end] != 0) end++;
        return new String(b, from, end - from, StandardCharsets.UTF_8);
    }

    /** A pax record is "<length> <key>=<value>\n". */
    private static String pax(byte[] b, String key) {
        for (int p = 0; p < b.length; ) {
            int sp = p;
            while (b[sp] != ' ') sp++;
            int len = Integer.parseInt(new String(b, p, sp - p, StandardCharsets.UTF_8));
            String rec = new String(b, sp + 1, p + len - sp - 2, StandardCharsets.UTF_8);
            if (rec.startsWith(key + "=")) return rec.substring(key.length() + 1);
            p += len;
        }
        return null;
    }
}
