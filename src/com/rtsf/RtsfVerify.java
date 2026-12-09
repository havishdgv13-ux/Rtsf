package com.rtsf;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.List;

/**
 * Offline chain and file verifier (Java port of src/verify.c).
 */
public final class RtsfVerify {
    private RtsfVerify() {}

    public static final class VerifyResult {
        public boolean ok;
        public String error;
        public Genesis genesis;
        public int receiptCount;
        public int recordCount;
        public String finalHash;
        public boolean fileChecked;
    }

    public static VerifyResult verify(Path receiptsPath, Path chainPath, Path filePath) {
        VerifyResult res = new VerifyResult();
        res.fileChecked = (filePath != null);

        RtsfLog.ReceiptsData rd;
        try {
            rd = RtsfLog.receiptsLoad(receiptsPath);
            if (rd == null) {
                res.error = "receipt chain not found: " + receiptsPath;
                return res;
            }
        } catch (IOException e) {
            res.error = "cannot read receipt chain: " + e.getMessage();
            return res;
        }

        RtsfLog.ChainData cd;
        try {
            cd = RtsfLog.chainLoad(chainPath);
            if (cd == null) {
                res.error = "server chain not found: " + chainPath;
                return res;
            }
        } catch (IOException e) {
            res.error = "cannot read server chain: " + e.getMessage();
            return res;
        }

        res.genesis = rd.genesis;
        res.receiptCount = rd.receipts.size();
        res.recordCount = cd.records.size();

        if (!rd.genesis.equals(cd.genesis)) {
            res.error = "client and server genesis records differ";
            return res;
        }

        try {
            RtsfLog.receiptsValidate(rd.genesis, rd.receipts, true);
        } catch (IOException e) {
            res.error = "client receipt chain is invalid or truncated: " + e.getMessage();
            return res;
        }

        try {
            RtsfLog.chainValidate(rd.genesis, cd.records, true);
        } catch (IOException e) {
            res.error = "server chain is invalid or truncated: " + e.getMessage();
            return res;
        }

        List<Receipt> recs = rd.receipts;
        List<ServerRecord> crecs = cd.records;
        if (recs.size() != crecs.size()) {
            if (recs.size() < crecs.size()) {
                res.error = String.format("receipt chain is truncated (%d receipts vs %d server records)",
                        recs.size(), crecs.size());
            } else {
                res.error = String.format("server chain is truncated (%d records vs %d receipts)",
                        crecs.size(), recs.size());
            }
            return res;
        }

        for (int i = 0; i < recs.size(); i++) {
            Receipt r = recs.get(i);
            ServerRecord s = crecs.get(i);
            if (r.seq != s.seq || r.end != s.end || !RtsfUtil.hashEqual(r.rh, s.rh)) {
                res.error = String.format("receipt %d and server record %d disagree", i, i);
                return res;
            }
            if (!RtsfUtil.hashEqual(s.cr, r.sig)) {
                res.error = String.format("server record %d does not cover receipt %d", i, i);
                return res;
            }
            if (!RtsfUtil.hashEqual(r.srv, s.sig)) {
                res.error = String.format("receipt %d does not name server record %d", i, i);
                return res;
            }
        }

        if (filePath != null) {
            try {
                verifyDataFile(filePath, rd.genesis, recs);
            } catch (IOException e) {
                res.error = e.getMessage();
                return res;
            }
        }

        byte[] finalRh = recs.isEmpty()
                ? RtsfUtil.sha256(new byte[0])
                : recs.get(recs.size() - 1).rh;
        res.finalHash = RtsfUtil.toHex(finalRh);
        res.ok = true;
        return res;
    }

    private static void verifyDataFile(Path path, Genesis g, List<Receipt> recs) throws IOException {
        if (!Files.exists(path) || !Files.isRegularFile(path)) {
            throw new IOException("cannot stat data file " + path);
        }
        long fileSize = Files.size(path);
        if (fileSize != g.size) {
            throw new IOException(String.format("data file size is %d, chain says %d", fileSize, g.size));
        }

        RtsfUtil.HashStream hs = new RtsfUtil.HashStream();
        byte[] buf = new byte[64 * 1024];
        ByteBuffer bb = ByteBuffer.wrap(buf);
        long off = 0;
        try (FileChannel ch = FileChannel.open(path, StandardOpenOption.READ)) {
            for (int i = 0; i < recs.size(); i++) {
                long target = recs.get(i).end;
                if (target <= off && i + 1 < recs.size()) {
                    throw new IOException("receipt " + i + " has an invalid range");
                }
                while (off < target) {
                    int want = (int) Math.min(buf.length, target - off);
                    bb.clear().limit(want);
                    int nr = ch.read(bb, off);
                    if (nr < 0) {
                        throw new IOException("unexpected EOF in data file");
                    }
                    if (nr > 0) {
                        hs.update(buf, 0, nr);
                        off += nr;
                    }
                }
                byte[] got = hs.digestCopy();
                if (!RtsfUtil.hashEqual(got, recs.get(i).rh)) {
                    throw new IOException("data file does not match receipt " + i);
                }
            }
        }
        if (off != g.size) {
            throw new IOException("data file was not fully covered by receipts");
        }
    }

    private static void printUsage() {
        System.out.println(
                "Usage: RtsfVerify --receipts PATH --chain PATH [--file PATH]\n"
                + "  -r, --receipts PATH   client receipt chain\n"
                + "  -c, --chain PATH      server delivery chain\n"
                + "  -f, --file PATH       downloaded data file (optional)\n"
                + "  -q, --quiet           only print the final result\n"
                + "  -h, --help            show this help"
        );
    }

    public static void main(String[] args) {
        Path receipts = null;
        Path chain = null;
        Path file = null;
        boolean quiet = false;

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "-r", "--receipts" -> receipts = Paths.get(args[++i]);
                case "-c", "--chain" -> chain = Paths.get(args[++i]);
                case "-f", "--file" -> file = Paths.get(args[++i]);
                case "-q", "--quiet" -> quiet = true;
                case "-h", "--help" -> {
                    printUsage();
                    return;
                }
                default -> {
                    System.err.println("Unknown option: " + args[i]);
                    printUsage();
                    System.exit(2);
                }
            }
        }
        if (receipts == null || chain == null) {
            printUsage();
            System.exit(2);
        }

        VerifyResult res = verify(receipts, chain, file);
        if (res.ok) {
            if (!quiet) {
                System.out.println("RTSF chain verification");
                System.out.println("  transfer:       " + res.genesis.name);
                System.out.println("  declared size:  " + res.genesis.size + " bytes");
                System.out.println("  chunking:       " + res.genesis.chunkSize + " bytes x " + res.genesis.batchChunks + " per batch");
                System.out.println("  batches:        " + res.receiptCount);
                System.out.println("  receipts:       " + res.receiptCount);
                System.out.println("  server records: " + res.recordCount);
                System.out.println("  final hash:     " + res.finalHash);
                System.out.println("  data file:      " + (res.fileChecked ? "verified" : "not checked (no --file)"));
                System.out.println("RESULT: OK");
            } else {
                System.out.println("OK");
            }
        } else {
            System.err.println("rtsf-verify: " + res.error);
            System.err.println("RESULT: FAILED");
            System.exit(1);
        }
    }
}
