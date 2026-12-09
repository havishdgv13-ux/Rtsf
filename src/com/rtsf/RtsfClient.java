package com.rtsf;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.function.Consumer;

/**
 * RTSF resumable downloading client with fault injection (Java port of src/client.c).
 */
public final class RtsfClient {
    public static final class Config {
        public String host = "127.0.0.1";
        public int port = RtsfConstants.DEFAULT_PORT;
        public String file;
        public Path out;
        public boolean unsignedMode = false;
        public int dropAfter = 0;
        public int drops = 1;
        public int maxRetries = 20;
        public boolean fresh = false;
        public boolean quiet = false;
    }

    public static final class Stats {
        public String mode;
        public long fileBytes;
        public long wireTx;
        public long wireRx;
        public double seconds;
        public int retries;
        public int receipts;
        public int drops;
        public String genesisIdHex;
        public boolean success;
        public String error;

        public String toStatsLine() {
            return String.format(java.util.Locale.US,
                    "RTSF_STATS mode=%s file_bytes=%d wire_tx=%d wire_rx=%d seconds=%.3f retries=%d receipts=%d drops=%d",
                    mode, fileBytes, wireTx, wireRx, seconds, retries, receipts, drops);
        }
    }

    public interface ProgressListener {
        void onProgress(long ackedBytes, long totalBytes, int receiptsCount, String event);
    }

    private static final class SavedState {
        Genesis gen;
        boolean haveGen;
        Receipt token;
        boolean haveToken;
    }

    private final Config cfg;
    private final Consumer<String> logger;
    private final ProgressListener progress;
    private final Stats stats = new Stats();

    public RtsfClient(Config cfg, Consumer<String> logger, ProgressListener progress) {
        this.cfg = cfg;
        this.logger = logger != null ? logger : msg -> {
            if (!cfg.quiet) {
                System.err.println("[client] " + msg);
            }
        };
        this.progress = progress != null ? progress : (a, t, r, e) -> {};
    }

    private void log(String msg) {
        if (!cfg.quiet) {
            logger.accept(msg);
        }
    }

    public Stats run() throws IOException {
        if (cfg.file == null || !RtsfUtil.isValidTransferName(cfg.file)) {
            throw new IllegalArgumentException("Invalid transfer name: " + cfg.file);
        }
        if (cfg.out == null) {
            throw new IllegalArgumentException("Missing --out path");
        }
        if (cfg.unsignedMode && cfg.dropAfter > 0) {
            throw new IllegalArgumentException("--drop-after requires a signed transfer");
        }
        if (cfg.dropAfter > 0 && cfg.drops <= 0) {
            throw new IllegalArgumentException("--drops must be positive");
        }

        Path recPath = Paths.get(cfg.out.toString() + ".rtsf");
        Path partPath = Paths.get(cfg.out.toString() + ".part");
        if (cfg.out.getParent() != null) {
            RtsfUtil.ensureDir(cfg.out.getParent());
        }

        long startedNs = System.nanoTime();
        stats.mode = cfg.unsignedMode ? "unsigned" : "signed";
        SavedState state = new SavedState();

        if (cfg.unsignedMode) {
            if (cfg.fresh) {
                Files.deleteIfExists(recPath);
                Files.deleteIfExists(partPath);
            }
        } else {
            boolean alreadyComplete = setupSavedState(state, recPath, partPath);
            if (alreadyComplete) {
                stats.fileBytes = state.gen.size;
                stats.genesisIdHex = RtsfUtil.toHex(state.gen.id);
                stats.seconds = (System.nanoTime() - startedNs) / 1e9;
                stats.success = true;
                progress.onProgress(state.gen.size, state.gen.size, stats.receipts, "already complete");
                return stats;
            }
        }

        try (FileChannel partCh = FileChannel.open(partPath,
                StandardOpenOption.CREATE,
                StandardOpenOption.READ,
                StandardOpenOption.WRITE)) {

            long ackedEnd = 0;
            RtsfUtil.HashStream run = new RtsfUtil.HashStream();
            if (!cfg.unsignedMode) {
                ackedEnd = state.haveToken ? state.token.end : 0;
                run = preparePart(partCh, ackedEnd, state.haveToken ? state.token : null);
            } else {
                partCh.truncate(0);
            }

            int dropsDone = 0;
            long transferSize = 0;
            boolean complete = false;

            while (true) {
                Socket sock = null;
                try {
                    sock = new Socket();
                    sock.connect(new InetSocketAddress(cfg.host, cfg.port), 5000);
                    sock.setTcpNoDelay(true);
                } catch (IOException e) {
                    if (sock != null) {
                        try { sock.close(); } catch (IOException ignored) {}
                    }
                    if (!retryOrGiveup()) {
                        throw new IOException("Reconnect limit reached (" + cfg.maxRetries + ")", e);
                    }
                    sleepQuiet(100);
                    continue;
                }

                try (Socket s = sock) {
                    InputStream in = s.getInputStream();
                    OutputStream out = s.getOutputStream();

                    byte helloFlags = 0;
                    if (!cfg.unsignedMode && state.haveToken) helloFlags |= RtsfConstants.HELLO_HAS_TOKEN;
                    if (cfg.unsignedMode) helloFlags |= RtsfConstants.HELLO_UNSIGNED;

                    RtsfProto.HelloOkMessage helloOk;
                    try {
                        helloOk = doHello(in, out, helloFlags, state.haveToken ? state.token : null);
                    } catch (FatalProtocolException e) {
                        throw new IOException(e.getMessage(), e);
                    } catch (IOException e) {
                        if (!retryOrGiveup()) {
                            throw new IOException("Handshake failed and retry limit reached", e);
                        }
                        if (!cfg.unsignedMode) {
                            run = preparePart(partCh, ackedEnd, state.haveToken ? state.token : null);
                        } else {
                            partCh.truncate(0);
                        }
                        sleepQuiet(100);
                        continue;
                    }

                    boolean respUnsigned = (helloOk.flags & RtsfConstants.HELLO_OK_UNSIGNED) != 0;
                    if ((helloOk.flags & ~RtsfConstants.HELLO_OK_UNSIGNED) != 0 || respUnsigned != cfg.unsignedMode) {
                        throw new IOException("Server selected the wrong transfer mode");
                    }
                    Genesis hg = helloOk.genesis;
                    if (hg.chunkSize != RtsfConstants.CHUNK_SIZE || hg.batchChunks != RtsfConstants.BATCH_CHUNKS) {
                        throw new IOException("Unsupported server chunking");
                    }
                    Genesis expectedGen = new Genesis(cfg.file, hg.size, hg.chunkSize, hg.batchChunks);
                    if (!RtsfUtil.hashEqual(expectedGen.id, hg.id)) {
                        throw new IOException("Server transfer metadata is inconsistent");
                    }

                    if (cfg.unsignedMode) {
                        transferSize = hg.size;
                        int rc = unsignedSession(in, out, partCh, hg.size);
                        if (rc == 0) {
                            complete = true;
                            break;
                        }
                        if (!retryOrGiveup()) {
                            throw new IOException("Unsigned transfer interrupted and retry limit reached");
                        }
                        partCh.truncate(0);
                        sleepQuiet(100);
                        continue;
                    }

                    if (!state.haveGen) {
                        state.gen = expectedGen;
                        state.haveGen = true;
                        RtsfLog.receiptsCreate(recPath, state.gen);
                        log("new transfer " + cfg.file + ", " + state.gen.size + " bytes");
                    } else if (!state.gen.equals(expectedGen)) {
                        throw new IOException("Server file no longer matches the local receipt chain");
                    }

                    if (state.haveToken && state.token.end != state.gen.expectedEnd(state.token.seq)) {
                        throw new IOException("Broken local resume point");
                    }

                    transferSize = state.gen.size;
                    if (ackedEnd == state.gen.size) {
                        complete = true;
                        break;
                    }

                    SessionOutcome outcome = signedSession(in, out, partCh, recPath, run, state, ackedEnd, dropsDone);
                    ackedEnd = outcome.ackedEnd;
                    dropsDone = outcome.dropsDone;
                    if (outcome.complete) {
                        complete = true;
                        break;
                    }
                    if (!retryOrGiveup()) {
                        throw new IOException("Reconnect limit reached (" + cfg.maxRetries + "); partial state kept");
                    }
                    run = preparePart(partCh, ackedEnd, state.haveToken ? state.token : null);
                    sleepQuiet(100);
                }
            }

            if (!complete) {
                throw new IOException("Transfer did not complete");
            }
            if (!cfg.unsignedMode) {
                long expectedReceipts = state.gen.batchCount();
                if (stats.receipts != expectedReceipts) {
                    throw new IOException("Receipt count mismatch (" + stats.receipts + " of " + expectedReceipts + ")");
                }
            }

            partCh.force(true);
            partCh.close();
            Files.move(partPath, cfg.out, StandardCopyOption.REPLACE_EXISTING);

            stats.fileBytes = transferSize;
            stats.seconds = (System.nanoTime() - startedNs) / 1e9;
            stats.success = true;
            if (!cfg.unsignedMode && state.haveGen) {
                stats.genesisIdHex = RtsfUtil.toHex(state.gen.id);
            }
            log(String.format("complete: %s (%d bytes, %s, %d receipts, %d retries)",
                    cfg.out, transferSize, stats.mode, stats.receipts, stats.retries));
            if (stats.genesisIdHex != null) {
                log("genesis id: " + stats.genesisIdHex);
            }
            progress.onProgress(transferSize, transferSize, stats.receipts, "complete");
            return stats;
        }
    }

    private boolean setupSavedState(SavedState state, Path recPath, Path partPath) throws IOException {
        if (cfg.fresh) {
            Files.deleteIfExists(recPath);
            Files.deleteIfExists(partPath);
        }
        RtsfLog.ReceiptsData loaded = RtsfLog.receiptsLoad(recPath);
        if (loaded == null) {
            if (Files.exists(partPath)) {
                if (!Files.isRegularFile(partPath) || Files.size(partPath) != 0) {
                    throw new IOException(partPath + " exists without a receipt log; use --fresh or remove it");
                }
            }
            return false;
        }

        state.gen = loaded.genesis;
        state.haveGen = true;
        List<Receipt> recs = loaded.receipts;
        stats.receipts = recs.size();
        boolean complete = false;
        if (!recs.isEmpty()) {
            state.token = recs.get(recs.size() - 1).copy();
            state.haveToken = true;
            complete = (state.token.end == state.gen.size);
        }
        if (complete) {
            RtsfLog.receiptsValidate(state.gen, recs, true);
            finishCompleteFile(state, partPath);
            log("receipt chain covers all " + state.gen.size + " bytes");
            return true;
        }
        return false;
    }

    private void finishCompleteFile(SavedState state, Path partPath) throws IOException {
        if (Files.exists(partPath)) {
            if (!Files.isRegularFile(partPath) || Files.size(partPath) < state.token.end) {
                throw new IOException("Receipts say transfer is complete, but partial file is unusable");
            }
            if (Files.size(partPath) != state.token.end) {
                try (FileChannel ch = FileChannel.open(partPath, StandardOpenOption.WRITE)) {
                    ch.truncate(state.token.end);
                }
            }
            byte[] got = RtsfUtil.hashFilePrefix(partPath, state.token.end);
            if (!RtsfUtil.hashEqual(got, state.token.rh)) {
                throw new IOException("Complete partial file does not match receipt");
            }
            Files.move(partPath, cfg.out, StandardCopyOption.REPLACE_EXISTING);
        } else {
            if (!Files.exists(cfg.out) || !Files.isRegularFile(cfg.out) || Files.size(cfg.out) != state.token.end) {
                throw new IOException("Receipts say transfer is complete, but " + cfg.out + " is missing");
            }
            byte[] got = RtsfUtil.hashFilePrefix(cfg.out, state.token.end);
            if (!RtsfUtil.hashEqual(got, state.token.rh)) {
                throw new IOException("Existing output does not match receipt");
            }
        }
        log("transfer is already complete: " + cfg.out);
    }

    private RtsfUtil.HashStream preparePart(FileChannel partCh, long end, Receipt token) throws IOException {
        long size = partCh.size();
        if (size < end) {
            throw new IOException("Partial file is shorter than resume point (" + size + " < " + end + ")");
        }
        partCh.truncate(end);
        RtsfUtil.HashStream hs = new RtsfUtil.HashStream();
        byte[] buf = new byte[64 * 1024];
        ByteBuffer bb = ByteBuffer.wrap(buf);
        long off = 0;
        while (off < end) {
            int want = (int) Math.min(buf.length, end - off);
            bb.clear().limit(want);
            int n = partCh.read(bb, off);
            if (n <= 0) {
                throw new IOException("Unexpected EOF in partial file");
            }
            hs.update(buf, 0, n);
            off += n;
        }
        if (token != null) {
            byte[] got = hs.digestCopy();
            if (!RtsfUtil.hashEqual(got, token.rh)) {
                throw new IOException("Partial data does not match the last receipt");
            }
        }
        return hs;
    }

    private static final class FatalProtocolException extends IOException {
        FatalProtocolException(String msg) { super(msg); }
    }

    private RtsfProto.HelloOkMessage doHello(InputStream in, OutputStream out, byte flags, Receipt token) throws IOException {
        RtsfProto.WireCounter wc = new RtsfProto.WireCounter();
        byte[] payload = RtsfProto.helloEncode(flags, cfg.file, token);
        RtsfProto.sendMsg(out, RtsfConstants.MSG_HELLO, payload, wc);
        stats.wireTx += wc.tx;

        wc.rx = 0;
        RtsfProto.Frame resp = RtsfProto.recvMsg(in, wc);
        stats.wireRx += wc.rx;
        if (resp == null) {
            throw new IOException("Connection closed during hello");
        }
        if (resp.type == RtsfConstants.MSG_ERROR) {
            throw new FatalProtocolException("Server error: " + RtsfProto.parseError(resp.payload));
        }
        if (resp.type != RtsfConstants.MSG_HELLO_OK) {
            throw new FatalProtocolException("Expected HELLO_OK");
        }
        try {
            return RtsfProto.helloOkDecode(resp.payload, cfg.file);
        } catch (IOException e) {
            throw new FatalProtocolException("Malformed HELLO_OK");
        }
    }

    private static final class SessionOutcome {
        boolean complete;
        long ackedEnd;
        int dropsDone;
    }

    private SessionOutcome signedSession(InputStream in, OutputStream out, FileChannel partCh,
                                         Path recPath, RtsfUtil.HashStream run, SavedState state,
                                         long ackedEnd, int dropsDone) throws IOException {
        SessionOutcome outcome = new SessionOutcome();
        outcome.ackedEnd = ackedEnd;
        outcome.dropsDone = dropsDone;

        long start = ackedEnd;
        int expectedSeq = state.haveToken ? state.token.seq + 1 : 0;
        long sessionChunks = 0;

        while (true) {
            RtsfProto.WireCounter wc = new RtsfProto.WireCounter();
            RtsfProto.Frame frame;
            try {
                frame = RtsfProto.recvMsg(in, wc);
                stats.wireRx += wc.rx;
            } catch (IOException e) {
                log("connection lost while waiting for batch " + Integer.toUnsignedString(expectedSeq));
                return outcome;
            }
            if (frame == null) {
                log("connection lost while waiting for batch " + Integer.toUnsignedString(expectedSeq));
                return outcome;
            }
            if (frame.type == RtsfConstants.MSG_ERROR) {
                throw new IOException("Server error: " + RtsfProto.parseError(frame.payload));
            }
            if (frame.type != RtsfConstants.MSG_BATCH) {
                throw new IOException("Expected a data batch");
            }
            RtsfProto.BatchMessage batch = RtsfProto.batchDecode(frame.payload);
            long expectedEnd = Math.min(start + RtsfConstants.BATCH_BYTES, state.gen.size);
            if (batch.seq != expectedSeq || batch.end != expectedEnd || batch.end <= start) {
                throw new IOException("Invalid batch " + Integer.toUnsignedString(batch.seq));
            }
            long total = batch.end - start;
            int expectedChunks = (int) ((total + state.gen.chunkSize - 1) / state.gen.chunkSize);
            if (batch.nchunks != expectedChunks || batch.dataLength != total) {
                throw new IOException("Malformed batch " + Integer.toUnsignedString(batch.seq));
            }

            long chunkOff = start;
            int pOff = batch.dataOffset;
            for (int i = 0; i < batch.nchunks; i++) {
                int chunkLen = (int) Math.min(state.gen.chunkSize, batch.end - chunkOff);
                RtsfUtil.writeExactAt(partCh, batch.data, pOff, chunkLen, chunkOff);
                run.update(batch.data, pOff, chunkLen);
                pOff += chunkLen;
                chunkOff += chunkLen;
                sessionChunks++;

                if (cfg.dropAfter > 0 && outcome.dropsDone < cfg.drops && sessionChunks == cfg.dropAfter) {
                    outcome.dropsDone++;
                    stats.drops++;
                    log("injected disconnect after " + sessionChunks + " chunks in this session");
                    progress.onProgress(outcome.ackedEnd, state.gen.size, stats.receipts,
                            "injected drop #" + outcome.dropsDone);
                    return outcome;
                }
            }

            byte[] rh = run.digestCopy();
            Receipt receipt = new Receipt();
            receipt.seq = expectedSeq;
            receipt.end = batch.end;
            receipt.rh = rh;
            receipt.prev = state.haveToken ? state.token.sig : state.gen.id;
            receipt.sig = receipt.computeSig(state.gen);

            wc.tx = 0;
            try {
                RtsfProto.sendMsg(out, RtsfConstants.MSG_RECEIPT, RtsfProto.receiptEncode(receipt), wc);
                stats.wireTx += wc.tx;
            } catch (IOException e) {
                stats.wireTx += wc.tx;
                log("connection lost while sending receipt " + Integer.toUnsignedString(expectedSeq));
                return outcome;
            }

            wc.rx = 0;
            RtsfProto.Frame recFrame;
            try {
                recFrame = RtsfProto.recvMsg(in, wc);
                stats.wireRx += wc.rx;
            } catch (IOException e) {
                stats.wireRx += wc.rx;
                log("connection lost before server record " + Integer.toUnsignedString(expectedSeq));
                return outcome;
            }
            if (recFrame == null) {
                log("connection lost before server record " + Integer.toUnsignedString(expectedSeq));
                return outcome;
            }
            if (recFrame.type == RtsfConstants.MSG_ERROR) {
                throw new IOException("Server error: " + RtsfProto.parseError(recFrame.payload));
            }
            if (recFrame.type != RtsfConstants.MSG_RECORD) {
                throw new IOException("Expected a server record");
            }
            ServerRecord rec = RtsfProto.recordDecode(recFrame.payload);
            byte[] expectedPrev = state.haveToken ? state.token.srv : state.gen.id;
            if (rec.seq != expectedSeq
                    || rec.end != batch.end
                    || !RtsfUtil.hashEqual(rec.rh, rh)
                    || !RtsfUtil.hashEqual(rec.cr, receipt.sig)
                    || !RtsfUtil.hashEqual(rec.prev, expectedPrev)) {
                throw new IOException("Server record " + Integer.toUnsignedString(expectedSeq) + " does not match receipt");
            }
            if (!RtsfUtil.hashEqual(rec.computeSig(state.gen), rec.sig)) {
                throw new IOException("Server record checksum mismatch");
            }

            receipt.srv = rec.sig;
            RtsfLog.receiptsAppend(recPath, receipt);
            state.token = receipt;
            state.haveToken = true;
            outcome.ackedEnd = batch.end;
            stats.receipts++;
            progress.onProgress(batch.end, state.gen.size, stats.receipts,
                    "batch " + expectedSeq + " committed");

            if (batch.end == state.gen.size) {
                outcome.complete = true;
                return outcome;
            }
            start = batch.end;
            expectedSeq++;
        }
    }

    private int unsignedSession(InputStream in, OutputStream out, FileChannel partCh, long size) throws IOException {
        long off = 0;
        int expectedSeq = 0;
        while (true) {
            RtsfProto.WireCounter wc = new RtsfProto.WireCounter();
            RtsfProto.Frame frame;
            try {
                frame = RtsfProto.recvMsg(in, wc);
                stats.wireRx += wc.rx;
            } catch (IOException e) {
                log("connection lost during unsigned transfer at " + off);
                return 1;
            }
            if (frame == null) {
                log("connection lost during unsigned transfer at " + off);
                return 1;
            }
            if (frame.type == RtsfConstants.MSG_ERROR) {
                throw new IOException("Server error: " + RtsfProto.parseError(frame.payload));
            }
            if (frame.type == RtsfConstants.MSG_DONE) {
                long end = RtsfProto.doneDecode(frame.payload);
                if (end != size || off != size) {
                    throw new IOException("Invalid end of unsigned transfer");
                }
                return 0;
            }
            if (frame.type != RtsfConstants.MSG_BATCH) {
                throw new IOException("Unexpected message in unsigned transfer");
            }
            RtsfProto.BatchMessage batch = RtsfProto.batchDecode(frame.payload);
            long expectedEnd = Math.min(off + RtsfConstants.BATCH_BYTES, size);
            if (batch.seq != expectedSeq || batch.end != expectedEnd || batch.end <= off) {
                throw new IOException("Invalid unsigned batch");
            }
            long total = batch.end - off;
            int expectedChunks = (int) ((total + RtsfConstants.CHUNK_SIZE - 1) / RtsfConstants.CHUNK_SIZE);
            if (batch.nchunks != expectedChunks || batch.dataLength != total) {
                throw new IOException("Malformed unsigned batch");
            }
            RtsfUtil.writeExactAt(partCh, batch.data, batch.dataOffset, batch.dataLength, off);
            off = batch.end;
            expectedSeq++;
            progress.onProgress(off, size, 0, "unsigned batch " + batch.seq);
        }
    }

    private boolean retryOrGiveup() {
        if (stats.retries >= cfg.maxRetries) {
            return false;
        }
        stats.retries++;
        log("reconnecting (" + stats.retries + "/" + cfg.maxRetries + ")");
        return true;
    }

    private static void sleepQuiet(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void printUsage() {
        System.out.println(
                "Usage: RtsfClient --file NAME --out PATH [options]\n"
                + "  -H, --host ADDR        server address (default 127.0.0.1)\n"
                + "  -p, --port PORT        server TCP port (default " + RtsfConstants.DEFAULT_PORT + ")\n"
                + "  -f, --file NAME        transfer name requested from the server\n"
                + "  -o, --out PATH         output file (receipts stored at PATH.rtsf)\n"
                + "  -u, --unsigned         baseline transfer without receipts\n"
                + "  -d, --drop-after N     inject a disconnect after N chunks per session\n"
                + "  -k, --drops K          number of sessions that inject a disconnect (default 1)\n"
                + "  -m, --max-retries N    reconnect budget (default 20)\n"
                + "  -F, --fresh            discard local receipts and partial data first\n"
                + "  -q, --quiet            suppress progress logging\n"
                + "  -h, --help             show this help"
        );
    }

    public static void main(String[] args) {
        Config cfg = new Config();
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            switch (a) {
                case "-H", "--host" -> cfg.host = args[++i];
                case "-p", "--port" -> cfg.port = Integer.parseInt(args[++i]);
                case "-f", "--file" -> cfg.file = args[++i];
                case "-o", "--out" -> cfg.out = Paths.get(args[++i]);
                case "-u", "--unsigned" -> cfg.unsignedMode = true;
                case "-d", "--drop-after" -> cfg.dropAfter = Integer.parseInt(args[++i]);
                case "-k", "--drops" -> cfg.drops = Integer.parseInt(args[++i]);
                case "-m", "--max-retries" -> cfg.maxRetries = Integer.parseInt(args[++i]);
                case "-F", "--fresh" -> cfg.fresh = true;
                case "-q", "--quiet" -> cfg.quiet = true;
                case "-h", "--help" -> {
                    printUsage();
                    return;
                }
                default -> {
                    System.err.println("Unknown option: " + a);
                    printUsage();
                    System.exit(2);
                }
            }
        }
        if (cfg.file == null || cfg.out == null) {
            printUsage();
            System.exit(2);
        }
        try {
            Stats s = new RtsfClient(cfg, null, null).run();
            System.out.println(s.toStatsLine());
        } catch (Exception e) {
            System.err.println("rtsf-client: " + e.getMessage());
            System.exit(1);
        }
    }
}
