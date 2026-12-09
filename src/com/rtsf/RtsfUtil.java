package com.rtsf;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * SHA-256 hashing, hex encoding/decoding, and file/name validation helpers.
 */
public final class RtsfUtil {
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private RtsfUtil() {}

    /**
     * Incremental SHA-256 hasher that supports non-destructive intermediate digests
     * (matching OpenSSL EVP_MD_CTX_copy_ex in hash_digest).
     */
    public static final class HashStream {
        private final MessageDigest md;

        public HashStream() {
            try {
                this.md = MessageDigest.getInstance("SHA-256");
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 unavailable", e);
            }
        }

        public void update(byte[] data, int off, int len) {
            md.update(data, off, len);
        }

        public void update(byte[] data) {
            md.update(data);
        }

        public byte[] digestCopy() {
            try {
                MessageDigest copy = (MessageDigest) md.clone();
                return copy.digest();
            } catch (CloneNotSupportedException e) {
                throw new IllegalStateException("SHA-256 clone unsupported", e);
            }
        }
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static byte[] sha256(String s) {
        return sha256(s.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] hashFilePrefix(Path path, long len) throws IOException {
        HashStream hs = new HashStream();
        byte[] buf = new byte[64 * 1024];
        ByteBuffer bb = ByteBuffer.wrap(buf);
        try (FileChannel ch = FileChannel.open(path, StandardOpenOption.READ)) {
            long off = 0;
            while (off < len) {
                int want = (int) Math.min(buf.length, len - off);
                bb.clear().limit(want);
                int n = ch.read(bb, off);
                if (n < 0) {
                    throw new IOException("Unexpected EOF while hashing " + path);
                }
                if (n > 0) {
                    hs.update(buf, 0, n);
                    off += n;
                }
            }
        }
        return hs.digestCopy();
    }

    public static String toHex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = HEX[v >>> 4];
            out[i * 2 + 1] = HEX[v & 0x0F];
        }
        return new String(out);
    }

    public static byte[] fromHex(String hex, int expectedBytes) {
        if (hex == null || hex.length() != expectedBytes * 2) {
            throw new IllegalArgumentException("Invalid hex length");
        }
        byte[] out = new byte[expectedBytes];
        for (int i = 0; i < expectedBytes; i++) {
            int hi = hexVal(hex.charAt(i * 2));
            int lo = hexVal(hex.charAt(i * 2 + 1));
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex character");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    public static String decodeHexString(String hex) {
        if (hex == null || (hex.length() & 1) != 0) {
            throw new IllegalArgumentException("Invalid hex string length");
        }
        byte[] raw = fromHex(hex, hex.length() / 2);
        for (byte b : raw) {
            if (b == 0) {
                throw new IllegalArgumentException("NUL byte in hex string");
            }
        }
        return new String(raw, StandardCharsets.UTF_8);
    }

    private static int hexVal(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    }

    public static boolean hashEqual(byte[] a, byte[] b) {
        return a != null && b != null && Arrays.equals(a, b);
    }

    public static boolean isValidTransferName(String name) {
        if (name == null) return false;
        byte[] utf8 = name.getBytes(StandardCharsets.UTF_8);
        if (utf8.length == 0 || utf8.length > RtsfConstants.MAX_NAME) return false;
        if (".".equals(name) || "..".equals(name)) return false;
        for (byte b : utf8) {
            int c = b & 0xFF;
            if (c < 0x20 || c > 0x7E) return false;
            if (c == '/' || c == '\\') return false;
        }
        return true;
    }

    public static void readExactAt(FileChannel ch, byte[] dst, int off, int len, long fileOff) throws IOException {
        ByteBuffer bb = ByteBuffer.wrap(dst, off, len);
        long pos = fileOff;
        while (bb.hasRemaining()) {
            int n = ch.read(bb, pos);
            if (n < 0) {
                throw new IOException("Unexpected EOF at offset " + pos);
            }
            pos += n;
        }
    }

    public static void writeExactAt(FileChannel ch, byte[] src, int off, int len, long fileOff) throws IOException {
        ByteBuffer bb = ByteBuffer.wrap(src, off, len);
        long pos = fileOff;
        while (bb.hasRemaining()) {
            int n = ch.write(bb, pos);
            pos += n;
        }
    }

    public static Path safeChild(Path root, String name) throws IOException {
        if (!isValidTransferName(name)) {
            throw new IOException("Invalid transfer name: " + name);
        }
        Path resolved = root.resolve(name).normalize();
        if (!resolved.startsWith(root.normalize())) {
            throw new IOException("Path escapes root: " + name);
        }
        return resolved;
    }

    public static void ensureDir(Path dir) throws IOException {
        if (!Files.exists(dir)) {
            Files.createDirectories(dir);
        } else if (!Files.isDirectory(dir)) {
            throw new IOException("Not a directory: " + dir);
        }
    }
}
