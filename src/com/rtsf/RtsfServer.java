package com.rtsf;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * RTSF TCP file server (Java port of src/server.c).
 */
public final class RtsfServer {
    public static final class Config {
        public String bindAddr = "127.0.0.1";
        public int port = RtsfConstants.DEFAULT_PORT;
        public Path root = Paths.get("served");
        public Path state = Paths.get("state");
        public boolean quiet = false;
    }

    private final Config config;
    private final Consumer<String> logger;
    private volatile ServerSocket serverSocket;
    private volatile boolean running;
    private Thread acceptThread;

    public RtsfServer(Config config, Consumer<String> logger) {
        this.config = config;
        this.logger = logger != null ? logger : msg -> {
            if (!config.quiet) {
                System.err.println("[server] " + msg);
            }
        };
    }

    private void log(String msg) {
        if (!config.quiet) {
            logger.accept(msg);
        }
    }

    public synchronized void start() throws IOException {
        if (running) {
            throw new IllegalStateException("Server already running");
        }
        RtsfUtil.ensureDir(config.root);
        RtsfUtil.ensureDir(config.state);
        InetAddress addr = InetAddress.getByName(config.bindAddr);
        serverSocket = new ServerSocket();
        serverSocket.setReuseAddress(true);
        serverSocket.bind(new java.net.InetSocketAddress(addr, config.port), 16);
        running = true;
        log("listening on " + config.bindAddr + ":" + config.port
                + " root=" + config.root + " state=" + config.state);

        acceptThread = new Thread(this::acceptLoop, "rtsf-server-accept");
        acceptThread.setDaemon(false);
        acceptThread.start();
    }

    public synchronized void stop() {
        running = false;
        if (serverSocket != null) {
            try {
                serverSocket.close();
            } catch (IOException ignored) {
            }
            serverSocket = null;
        }
        if (acceptThread != null) {
            try {
                acceptThread.join(2000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            acceptThread = null;
        }
        log("stopped");
    }

    public boolean isRunning() {
        return running;
    }

    public int getPort() {
        return serverSocket != null ? serverSocket.getLocalPort() : config.port;
    }

    private void acceptLoop() {
        while (running) {
            try {
                Socket client = serverSocket.accept();
                client.setTcpNoDelay(true);
                try (Socket s = client) {
                    handleClient(s);
                } catch (Exception e) {
                    log("client session error: " + e.getMessage());
                }
            } catch (SocketException e) {
                if (running) {
                    log("accept error: " + e.getMessage());
                }
            } catch (IOException e) {
                if (running) {
                    log("accept I/O error: " + e.getMessage());
                }
            }
        }
    }

    private void sendError(OutputStream out, int code, String msg) {
        log("error: " + msg);
        try {
            RtsfProto.sendError(out, code, msg);
        } catch (IOException ignored) {
        }
    }

    private void handleClient(Socket sock) throws IOException {
        InputStream in = sock.getInputStream();
        OutputStream out = sock.getOutputStream();

        RtsfProto.Frame frame;
        try {
            frame = RtsfProto.recvMsg(in, null);
        } catch (IOException e) {
            log("bad frame during hello: " + e.getMessage());
            return;
        }
        if (frame == null) {
            log("connection closed before hello");
            return;
        }
        if (frame.type != RtsfConstants.MSG_HELLO) {
            sendError(out, RtsfConstants.ERR_PROTOCOL, "expected a hello");
            return;
        }
        RtsfProto.HelloMessage hello;
        try {
            hello = RtsfProto.helloDecode(frame.payload);
        } catch (IOException e) {
            sendError(out, RtsfConstants.ERR_PROTOCOL, "expected a hello");
            return;
        }

        int allowed = RtsfConstants.HELLO_HAS_TOKEN | RtsfConstants.HELLO_UNSIGNED;
        if ((hello.flags & ~allowed) != 0 || !RtsfUtil.isValidTransferName(hello.name)) {
            sendError(out, RtsfConstants.ERR_PROTOCOL, "invalid hello");
            return;
        }

        Path filePath = RtsfUtil.safeChild(config.root, hello.name);
        if (!Files.exists(filePath) || !Files.isRegularFile(filePath)) {
            sendError(out, RtsfConstants.ERR_NOT_FOUND, "cannot open " + hello.name);
            return;
        }
        long size = Files.size(filePath);
        boolean isUnsigned = (hello.flags & RtsfConstants.HELLO_UNSIGNED) != 0;
        boolean hasToken = (hello.flags & RtsfConstants.HELLO_HAS_TOKEN) != 0;

        log(String.format("hello %s: size=%d mode=%s%s",
                hello.name, size, isUnsigned ? "unsigned" : "signed",
                hasToken ? " resume" : ""));

        try (FileChannel fileCh = FileChannel.open(filePath, StandardOpenOption.READ)) {
            if (isUnsigned) {
                if (hasToken) {
                    sendError(out, RtsfConstants.ERR_PROTOCOL, "unsigned transfers cannot resume");
                } else {
                    serveUnsigned(in, out, fileCh, hello.name, size);
                }
            } else {
                serveSigned(in, out, fileCh, hello.name, size, hasToken, hello.token);
            }
        }
    }

    private void serveUnsigned(InputStream in, OutputStream out, FileChannel fileCh,
                               String name, long size) {
        Genesis gen = new Genesis(name, size, RtsfConstants.CHUNK_SIZE, RtsfConstants.BATCH_CHUNKS);
        RtsfProto.WireCounter wire = new RtsfProto.WireCounter();
        try {
            RtsfProto.sendMsg(out, RtsfConstants.MSG_HELLO_OK,
                    RtsfProto.helloOkEncode(RtsfConstants.HELLO_OK_UNSIGNED, gen), wire);
        } catch (IOException e) {
            log("disconnected during handshake");
            return;
        }

        long off = 0;
        int seq = 0;
        while (off < size) {
            int total = (int) Math.min(size - off, RtsfConstants.BATCH_BYTES);
            int nchunks = (total + RtsfConstants.CHUNK_SIZE - 1) / RtsfConstants.CHUNK_SIZE;
            byte[] payload = RtsfProto.batchEncodeHeader(seq, nchunks, off + total, total);
            try {
                RtsfUtil.readExactAt(fileCh, payload, RtsfConstants.BATCH_FIXED, total, off);
            } catch (IOException e) {
                sendError(out, RtsfConstants.ERR_IO, "cannot read source file");
                return;
            }
            try {
                RtsfProto.sendMsg(out, RtsfConstants.MSG_BATCH, payload, wire);
            } catch (IOException e) {
                log("disconnected while sending unsigned batch " + Integer.toUnsignedString(seq));
                return;
            }
            off += total;
            seq++;
        }

        try {
            RtsfProto.sendMsg(out, RtsfConstants.MSG_DONE, RtsfProto.doneEncode(size), wire);
        } catch (IOException e) {
            log("disconnected before final unsigned message");
            return;
        }
        log(String.format("unsigned transfer complete: %s (%d bytes)", name, size));
    }

    private void serveSigned(InputStream in, OutputStream out, FileChannel fileCh,
                             String name, long size, boolean hasToken, Receipt token) {
        Genesis gen = new Genesis(name, size, RtsfConstants.CHUNK_SIZE, RtsfConstants.BATCH_CHUNKS);
        Path chainPath = config.state.resolve(name + ".chain");

        Genesis chainGen;
        List<ServerRecord> recs;
        try {
            RtsfLog.ChainData loaded = RtsfLog.chainLoad(chainPath);
            if (loaded == null) {
                if (hasToken) {
                    sendError(out, RtsfConstants.ERR_STATE, "server has no receipt chain for " + name);
                    return;
                }
                RtsfLog.chainCreate(chainPath, gen);
                chainGen = gen;
                recs = new ArrayList<>();
            } else {
                chainGen = loaded.genesis;
                recs = new ArrayList<>(loaded.records);
                if (!chainGen.equals(gen)) {
                    sendError(out, RtsfConstants.ERR_STATE, "source file no longer matches the stored chain");
                    return;
                }
            }
        } catch (IOException e) {
            sendError(out, RtsfConstants.ERR_STATE, "cannot load server chain: " + e.getMessage());
            return;
        }

        long off;
        int nextSeq;
        byte[] clientPrev;
        byte[] serverPrev;

        if (hasToken) {
            int seqIdx = token.seq;
            if (seqIdx < 0 || seqIdx >= recs.size()) {
                sendError(out, RtsfConstants.ERR_STATE, "resume receipt is not in the server chain");
                return;
            }
            ServerRecord rec = recs.get(seqIdx);
            if (rec.end != token.end
                    || !RtsfUtil.hashEqual(rec.rh, token.rh)
                    || !RtsfUtil.hashEqual(rec.cr, token.sig)) {
                sendError(out, RtsfConstants.ERR_STATE, "resume receipt does not match the server chain");
                return;
            }
            if (token.end != gen.expectedEnd(token.seq)) {
                sendError(out, RtsfConstants.ERR_STATE, "resume offset is invalid");
                return;
            }
            off = token.end;
            nextSeq = token.seq + 1;
            clientPrev = rec.cr;
            serverPrev = rec.sig;
        } else {
            if (!recs.isEmpty()) {
                sendError(out, RtsfConstants.ERR_STATE, "server already has a chain; client must resume");
                return;
            }
            off = 0;
            nextSeq = 0;
            clientPrev = gen.id;
            serverPrev = gen.id;
        }

        RtsfUtil.HashStream run = new RtsfUtil.HashStream();
        if (off > 0) {
            try {
                byte[] buf = new byte[64 * 1024];
                long p = 0;
                while (p < off) {
                    int want = (int) Math.min(buf.length, off - p);
                    RtsfUtil.readExactAt(fileCh, buf, 0, want, p);
                    run.update(buf, 0, want);
                    p += want;
                }
                byte[] prefixRh = run.digestCopy();
                if (!RtsfUtil.hashEqual(prefixRh, token.rh)) {
                    sendError(out, RtsfConstants.ERR_STATE, "source file changed since the resume point");
                    return;
                }
            } catch (IOException e) {
                sendError(out, RtsfConstants.ERR_IO, "cannot hash source file prefix");
                return;
            }
        }

        if (hasToken && recs.size() > token.seq + 1) {
            int keep = token.seq + 1;
            log("rolling back " + (recs.size() - keep) + " unacknowledged record(s) to resume point");
            List<ServerRecord> trimmed = new ArrayList<>(recs.subList(0, keep));
            try {
                RtsfLog.chainSave(chainPath, gen, trimmed);
            } catch (IOException e) {
                sendError(out, RtsfConstants.ERR_IO, "cannot roll back server chain");
                return;
            }
            recs = trimmed;
        }

        RtsfProto.WireCounter wire = new RtsfProto.WireCounter();
        try {
            RtsfProto.sendMsg(out, RtsfConstants.MSG_HELLO_OK, RtsfProto.helloOkEncode((byte) 0, gen), wire);
        } catch (IOException e) {
            log("disconnected during handshake");
            return;
        }
        log(String.format("hello %s: size=%d signed resume=%d batch=%d",
                name, size, off, nextSeq));

        while (off < size) {
            int total = (int) Math.min(size - off, RtsfConstants.BATCH_BYTES);
            int nchunks = (total + RtsfConstants.CHUNK_SIZE - 1) / RtsfConstants.CHUNK_SIZE;
            byte[] payload = RtsfProto.batchEncodeHeader(nextSeq, nchunks, off + total, total);
            try {
                RtsfUtil.readExactAt(fileCh, payload, RtsfConstants.BATCH_FIXED, total, off);
            } catch (IOException e) {
                sendError(out, RtsfConstants.ERR_IO, "cannot read source file");
                return;
            }
            run.update(payload, RtsfConstants.BATCH_FIXED, total);
            byte[] rh = run.digestCopy();

            try {
                RtsfProto.sendMsg(out, RtsfConstants.MSG_BATCH, payload, wire);
            } catch (IOException e) {
                log("disconnected while sending batch " + Integer.toUnsignedString(nextSeq));
                return;
            }

            RtsfProto.Frame resp;
            try {
                resp = RtsfProto.recvMsg(in, wire);
            } catch (IOException e) {
                log("connection error while waiting for receipt");
                return;
            }
            if (resp == null) {
                log("client disconnected before receipt for batch " + Integer.toUnsignedString(nextSeq));
                return;
            }
            if (resp.type == RtsfConstants.MSG_ERROR) {
                log("client error: " + RtsfProto.parseError(resp.payload));
                return;
            }
            if (resp.type != RtsfConstants.MSG_RECEIPT) {
                sendError(out, RtsfConstants.ERR_PROTOCOL, "expected a receipt");
                return;
            }

            Receipt receipt;
            try {
                receipt = RtsfProto.receiptDecode(resp.payload);
            } catch (IOException e) {
                sendError(out, RtsfConstants.ERR_PROTOCOL, "expected a receipt");
                return;
            }

            if (receipt.seq != nextSeq
                    || receipt.end != off + total
                    || !RtsfUtil.hashEqual(receipt.rh, rh)
                    || !RtsfUtil.hashEqual(receipt.prev, clientPrev)) {
                sendError(out, RtsfConstants.ERR_STATE, "invalid receipt for batch " + Integer.toUnsignedString(nextSeq));
                return;
            }
            byte[] expectedSig = receipt.computeSig(gen);
            if (!RtsfUtil.hashEqual(expectedSig, receipt.sig)) {
                sendError(out, RtsfConstants.ERR_STATE, "receipt checksum mismatch for batch " + Integer.toUnsignedString(nextSeq));
                return;
            }

            ServerRecord rec = new ServerRecord();
            rec.seq = nextSeq;
            rec.end = off + total;
            rec.rh = rh;
            rec.cr = receipt.sig;
            rec.prev = serverPrev;
            rec.sig = rec.computeSig(gen);

            try {
                RtsfLog.chainAppend(chainPath, rec);
            } catch (IOException e) {
                sendError(out, RtsfConstants.ERR_IO, "cannot append to server chain");
                return;
            }
            recs.add(rec);

            try {
                RtsfProto.sendMsg(out, RtsfConstants.MSG_RECORD, RtsfProto.recordEncode(rec), wire);
            } catch (IOException e) {
                log("disconnected before delivering record for batch " + Integer.toUnsignedString(nextSeq));
                return;
            }

            log("committed batch " + Integer.toUnsignedString(rec.seq) + " end=" + rec.end);
            clientPrev = receipt.sig;
            serverPrev = rec.sig;
            off = rec.end;
            nextSeq++;
        }

        log(String.format("signed transfer complete: %s (%d bytes, %d records)", name, size, recs.size()));
    }

    private static void printUsage() {
        System.out.println(
                "Usage: RtsfServer [options]\n"
                + "  -b, --bind ADDR    listen address (default 127.0.0.1)\n"
                + "  -p, --port PORT    TCP port (default " + RtsfConstants.DEFAULT_PORT + ")\n"
                + "  -r, --root DIR     directory containing served files (default ./served)\n"
                + "  -s, --state DIR    directory for server receipt chains (default ./state)\n"
                + "  -q, --quiet        suppress progress logging\n"
                + "  -h, --help         show this help"
        );
    }

    public static void main(String[] args) {
        Config cfg = new Config();
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            switch (a) {
                case "-b", "--bind" -> cfg.bindAddr = args[++i];
                case "-p", "--port" -> {
                    int p = Integer.parseInt(args[++i]);
                    if (p < 1 || p > 65535) {
                        System.err.println("rtsf-server: invalid port");
                        System.exit(2);
                    }
                    cfg.port = p;
                }
                case "-r", "--root" -> cfg.root = Paths.get(args[++i]);
                case "-s", "--state" -> cfg.state = Paths.get(args[++i]);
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
        RtsfServer server = new RtsfServer(cfg, null);
        try {
            server.start();
        } catch (IOException e) {
            System.err.println("rtsf-server: " + e.getMessage());
            System.exit(1);
        }
    }
}
