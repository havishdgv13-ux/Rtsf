package com.rtsf;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

/**
 * Persistence and validation for client receipt logs (.rtsf) and server delivery chains (.chain).
 */
public final class RtsfLog {
    private RtsfLog() {}

    public static final class ReceiptsData {
        public final Genesis genesis;
        public final List<Receipt> receipts;

        public ReceiptsData(Genesis genesis, List<Receipt> receipts) {
            this.genesis = genesis;
            this.receipts = receipts;
        }
    }

    public static final class ChainData {
        public final Genesis genesis;
        public final List<ServerRecord> records;

        public ChainData(Genesis genesis, List<ServerRecord> records) {
            this.genesis = genesis;
            this.records = records;
        }
    }

    public static void receiptsCreate(Path path, Genesis g) throws IOException {
        writeNewLog(path, "RTSF client receipt chain v1", g);
    }

    public static void chainCreate(Path path, Genesis g) throws IOException {
        writeNewLog(path, "RTSF server delivery chain v1", g);
    }

    private static void writeNewLog(Path path, String comment, Genesis g) throws IOException {
        if (path.getParent() != null) {
            RtsfUtil.ensureDir(path.getParent());
        }
        String content = "# " + comment + "\n" + g.toLine() + "\n";
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        try (FileChannel ch = FileChannel.open(path,
                StandardOpenOption.WRITE,
                StandardOpenOption.CREATE_NEW)) {
            ByteBuffer bb = ByteBuffer.wrap(bytes);
            while (bb.hasRemaining()) {
                ch.write(bb);
            }
            ch.force(true);
        }
    }

    public static void receiptsAppend(Path path, Receipt r) throws IOException {
        appendLine(path, r.toLine());
    }

    public static void chainAppend(Path path, ServerRecord r) throws IOException {
        appendLine(path, r.toLine());
    }

    private static void appendLine(Path path, String line) throws IOException {
        byte[] bytes = (line + "\n").getBytes(StandardCharsets.UTF_8);
        try (FileChannel ch = FileChannel.open(path,
                StandardOpenOption.WRITE,
                StandardOpenOption.APPEND)) {
            ByteBuffer bb = ByteBuffer.wrap(bytes);
            while (bb.hasRemaining()) {
                ch.write(bb);
            }
            ch.force(false);
        }
    }

    public static void chainSave(Path path, Genesis g, List<ServerRecord> recs) throws IOException {
        Path tmp = path.resolveSibling(path.getFileName() + ".tmp." + ProcessHandle.current().pid());
        StringBuilder sb = new StringBuilder();
        sb.append("# RTSF server delivery chain v1\n");
        sb.append(g.toLine()).append('\n');
        for (ServerRecord r : recs) {
            sb.append(r.toLine()).append('\n');
        }
        byte[] bytes = sb.toString().getBytes(StandardCharsets.UTF_8);
        try (FileChannel ch = FileChannel.open(tmp,
                StandardOpenOption.WRITE,
                StandardOpenOption.CREATE,
                StandardOpenOption.TRUNCATE_EXISTING)) {
            ByteBuffer bb = ByteBuffer.wrap(bytes);
            while (bb.hasRemaining()) {
                ch.write(bb);
            }
            ch.force(true);
        }
        Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }

    public static ReceiptsData receiptsLoad(Path path) throws IOException {
        if (!Files.exists(path)) {
            return null;
        }
        Genesis g = null;
        List<Receipt> list = new ArrayList<>();
        try (BufferedReader br = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line;
            int lineNo = 0;
            while ((line = br.readLine()) != null) {
                lineNo++;
                if (line.length() > 4096) {
                    throw new IOException(path + ":" + lineNo + ": line too long");
                }
                line = stripEol(line);
                if (line.isEmpty() || line.charAt(0) == '#') {
                    continue;
                }
                if (g == null) {
                    try {
                        g = Genesis.fromLine(line);
                    } catch (IllegalArgumentException e) {
                        throw new IOException(path + ":" + lineNo + ": malformed genesis line", e);
                    }
                    continue;
                }
                try {
                    list.add(Receipt.parseLine(line));
                } catch (IllegalArgumentException e) {
                    throw new IOException(path + ":" + lineNo + ": malformed receipt", e);
                }
            }
        }
        if (g == null) {
            throw new IOException(path + ": missing genesis line");
        }
        receiptsValidate(g, list, false);
        return new ReceiptsData(g, list);
    }

    public static ChainData chainLoad(Path path) throws IOException {
        if (!Files.exists(path)) {
            return null;
        }
        Genesis g = null;
        List<ServerRecord> list = new ArrayList<>();
        try (BufferedReader br = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line;
            int lineNo = 0;
            while ((line = br.readLine()) != null) {
                lineNo++;
                if (line.length() > 4096) {
                    throw new IOException(path + ":" + lineNo + ": line too long");
                }
                line = stripEol(line);
                if (line.isEmpty() || line.charAt(0) == '#') {
                    continue;
                }
                if (g == null) {
                    try {
                        g = Genesis.fromLine(line);
                    } catch (IllegalArgumentException e) {
                        throw new IOException(path + ":" + lineNo + ": malformed genesis line", e);
                    }
                    continue;
                }
                try {
                    list.add(ServerRecord.parseLine(line));
                } catch (IllegalArgumentException e) {
                    throw new IOException(path + ":" + lineNo + ": malformed server record", e);
                }
            }
        }
        if (g == null) {
            throw new IOException(path + ": missing genesis line");
        }
        chainValidate(g, list, false);
        return new ChainData(g, list);
    }

    private static String stripEol(String s) {
        int end = s.length();
        while (end > 0 && (s.charAt(end - 1) == '\n' || s.charAt(end - 1) == '\r')) {
            end--;
        }
        return end == s.length() ? s : s.substring(0, end);
    }

    public static void receiptsValidate(Genesis g, List<Receipt> recs, boolean requireComplete) throws IOException {
        long expectedCount = g.batchCount();
        if (recs.size() > expectedCount) {
            throw new IOException("receipt chain has " + recs.size() + " receipts, expected at most " + expectedCount);
        }
        for (int i = 0; i < recs.size(); i++) {
            Receipt r = recs.get(i);
            byte[] expectedPrev = (i == 0) ? g.id : recs.get(i - 1).sig;
            if (r.seq != i) {
                throw new IOException("receipt " + i + " has sequence " + Integer.toUnsignedString(r.seq));
            }
            long expectedEnd = g.expectedEnd(r.seq);
            if (r.end != expectedEnd) {
                throw new IOException("receipt " + i + " has end=" + r.end + ", expected " + expectedEnd);
            }
            if (!RtsfUtil.hashEqual(r.prev, expectedPrev)) {
                throw new IOException("receipt " + i + " is not linked to its predecessor");
            }
            byte[] computed = r.computeSig(g);
            if (!RtsfUtil.hashEqual(computed, r.sig)) {
                throw new IOException("receipt " + i + " checksum mismatch");
            }
        }
        if (requireComplete && recs.size() != expectedCount) {
            throw new IOException("receipt chain truncated: " + recs.size() + " of " + expectedCount + " batches");
        }
    }

    public static void chainValidate(Genesis g, List<ServerRecord> recs, boolean requireComplete) throws IOException {
        long expectedCount = g.batchCount();
        if (recs.size() > expectedCount) {
            throw new IOException("server chain has " + recs.size() + " records, expected at most " + expectedCount);
        }
        for (int i = 0; i < recs.size(); i++) {
            ServerRecord r = recs.get(i);
            byte[] expectedPrev = (i == 0) ? g.id : recs.get(i - 1).sig;
            if (r.seq != i) {
                throw new IOException("server record " + i + " has sequence " + Integer.toUnsignedString(r.seq));
            }
            long expectedEnd = g.expectedEnd(r.seq);
            if (r.end != expectedEnd) {
                throw new IOException("server record " + i + " has end=" + r.end + ", expected " + expectedEnd);
            }
            if (!RtsfUtil.hashEqual(r.prev, expectedPrev)) {
                throw new IOException("server record " + i + " is not linked to its predecessor");
            }
            byte[] computed = r.computeSig(g);
            if (!RtsfUtil.hashEqual(computed, r.sig)) {
                throw new IOException("server record " + i + " checksum mismatch");
            }
        }
        if (requireComplete && recs.size() != expectedCount) {
            throw new IOException("server chain truncated: " + recs.size() + " of " + expectedCount + " batches");
        }
    }
}
