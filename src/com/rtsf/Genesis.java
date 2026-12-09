package com.rtsf;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Genesis record binding a transfer to its name, size, and chunk geometry.
 */
public final class Genesis {
    private static final Pattern LINE_PATTERN = Pattern.compile(
            "^GENESIS\\|id=([0-9a-f]{64})\\|name=([0-9a-f]+)\\|size=([0-9]+)\\|chunk=([0-9]+)\\|batch=([0-9]+)$"
    );

    public final String name;
    public final long size;
    public final int chunkSize;
    public final int batchChunks;
    public final byte[] id;

    public Genesis(String name, long size, int chunkSize, int batchChunks) {
        if (name == null || name.isEmpty() || chunkSize <= 0 || batchChunks <= 0 || size < 0) {
            throw new IllegalArgumentException("Invalid genesis parameters");
        }
        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
        if (nameBytes.length > RtsfConstants.MAX_NAME) {
            throw new IllegalArgumentException("Transfer name exceeds max length");
        }
        this.name = name;
        this.size = size;
        this.chunkSize = chunkSize;
        this.batchChunks = batchChunks;
        String nameHex = RtsfUtil.toHex(nameBytes);
        String canon = String.format("%s|%s|%d|%d|%d",
                RtsfConstants.GENESIS_VERSION, nameHex, size, chunkSize, batchChunks);
        this.id = RtsfUtil.sha256(canon);
    }

    public Genesis(String name, long size, int chunkSize, int batchChunks, byte[] id) {
        this.name = name;
        this.size = size;
        this.chunkSize = chunkSize;
        this.batchChunks = batchChunks;
        this.id = id.clone();
    }

    public String toLine() {
        String idHex = RtsfUtil.toHex(id);
        String nameHex = RtsfUtil.toHex(name.getBytes(StandardCharsets.UTF_8));
        return String.format("GENESIS|id=%s|name=%s|size=%d|chunk=%d|batch=%d",
                idHex, nameHex, size, chunkSize, batchChunks);
    }

    public static Genesis fromLine(String line) {
        Matcher m = LINE_PATTERN.matcher(line);
        if (!m.matches()) {
            throw new IllegalArgumentException("Malformed genesis line");
        }
        byte[] parsedId = RtsfUtil.fromHex(m.group(1), RtsfConstants.HASH_BYTES);
        String decodedName = RtsfUtil.decodeHexString(m.group(2));
        long size = Long.parseUnsignedLong(m.group(3));
        int chunk = Integer.parseInt(m.group(4));
        int batch = Integer.parseInt(m.group(5));
        Genesis g = new Genesis(decodedName, size, chunk, batch);
        if (!Arrays.equals(g.id, parsedId)) {
            throw new IllegalArgumentException("Genesis id mismatch");
        }
        return g;
    }

    public long batchCount() {
        long perBatch = (long) chunkSize * batchChunks;
        if (perBatch <= 0) return 0;
        return size / perBatch + (size % perBatch != 0 ? 1L : 0L);
    }

    public long expectedEnd(int seq) {
        long perBatch = (long) chunkSize * batchChunks;
        long end = ((long) Integer.toUnsignedLong(seq) + 1L) * perBatch;
        return Math.min(end, size);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof Genesis other)) return false;
        return size == other.size
                && chunkSize == other.chunkSize
                && batchChunks == other.batchChunks
                && name.equals(other.name)
                && Arrays.equals(id, other.id);
    }

    @Override
    public int hashCode() {
        int result = name.hashCode();
        result = 31 * result + Long.hashCode(size);
        result = 31 * result + chunkSize;
        result = 31 * result + batchChunks;
        result = 31 * result + Arrays.hashCode(id);
        return result;
    }
}
