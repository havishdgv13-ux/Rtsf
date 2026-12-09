package com.rtsf;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Localhost Web UI and REST API for RTSF.
 */
public final class RtsfWebUi {
    private final Path workDir;
    private final Path servedDir;
    private final Path stateDir;
    private final Path downloadsDir;
    private final Path tamperDir;
    private final int uiPort;
    private int tcpPort = RtsfConstants.DEFAULT_PORT;

    private RtsfServer rtsfServer;
    private final Deque<String> logs = new ArrayDeque<>();
    private long logTotal = 0;
    private final AtomicBoolean transferRunning = new AtomicBoolean(false);
    private volatile long progressAcked = 0;
    private volatile long progressTotal = 0;
    private volatile int progressReceipts = 0;
    private volatile String progressEvent = "idle";
    private volatile RtsfClient.Stats lastStats = null;

    public RtsfWebUi(Path workDir, int uiPort, int tcpPort) {
        this.workDir = workDir;
        this.servedDir = workDir.resolve("served");
        this.stateDir = workDir.resolve("state");
        this.downloadsDir = workDir.resolve("downloads");
        this.tamperDir = workDir.resolve("tamper");
        this.uiPort = uiPort;
        this.tcpPort = tcpPort;
    }

    private synchronized void addLog(String line) {
        logs.addLast(line);
        logTotal++;
        while (logs.size() > 200) {
            logs.removeFirst();
        }
    }

    public void start() throws IOException {
        RtsfUtil.ensureDir(servedDir);
        RtsfUtil.ensureDir(stateDir);
        RtsfUtil.ensureDir(downloadsDir);
        RtsfUtil.ensureDir(tamperDir);

        startRtsfServer(tcpPort);

        HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", uiPort), 0);
        http.setExecutor(Executors.newCachedThreadPool());

        http.createContext("/", ex -> {
            if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
                sendText(ex, 405, "Method Not Allowed");
                return;
            }
            sendHtml(ex, 200, INDEX_HTML);
        });

        http.createContext("/api/status", this::handleStatus);
        http.createContext("/api/server/start", this::handleServerStart);
        http.createContext("/api/server/stop", this::handleServerStop);
        http.createContext("/api/files/generate", this::handleGenerateFile);
        http.createContext("/api/files/upload", this::handleUploadFile);
        http.createContext("/api/files/delete", this::handleDeleteFile);
        http.createContext("/api/files/clear", this::handleClearFiles);
        http.createContext("/api/transfer/start", this::handleTransferStart);
        http.createContext("/api/transfer/reset", this::handleTransferReset);
        http.createContext("/api/verify", this::handleVerify);
        http.createContext("/api/chain", this::handleChainInspect);
        http.createContext("/api/tamper", this::handleTamper);

        http.start();
        System.out.println("RTSF Localhost UI running at http://127.0.0.1:" + uiPort + "/");
    }

    private synchronized void startRtsfServer(int port) throws IOException {
        if (rtsfServer != null && rtsfServer.isRunning()) {
            return;
        }
        this.tcpPort = port;
        RtsfServer.Config cfg = new RtsfServer.Config();
        cfg.bindAddr = "127.0.0.1";
        cfg.port = port;
        cfg.root = servedDir;
        cfg.state = stateDir;
        rtsfServer = new RtsfServer(cfg, msg -> addLog("[server] " + msg));
        rtsfServer.start();
    }

    private synchronized void stopRtsfServer() {
        if (rtsfServer != null && rtsfServer.isRunning()) {
            rtsfServer.stop();
        }
    }

    private void handleStatus(HttpExchange ex) throws IOException {
        List<String> fileJsons = new ArrayList<>();
        if (Files.isDirectory(servedDir)) {
            try (var stream = Files.list(servedDir)) {
                stream.filter(Files::isRegularFile)
                        .sorted()
                        .forEach(p -> {
                            try {
                                String name = p.getFileName().toString();
                                long sz = Files.size(p);
                                boolean hasChain = Files.exists(stateDir.resolve(name + ".chain"));
                                boolean hasDl = Files.exists(downloadsDir.resolve(name));
                                boolean hasRtsf = Files.exists(downloadsDir.resolve(name + ".rtsf"));
                                boolean hasPart = Files.exists(downloadsDir.resolve(name + ".part"));
                                fileJsons.add(String.format(
                                        "{\"name\":%s,\"size\":%d,\"hasChain\":%b,\"hasDownload\":%b,\"hasReceipts\":%b,\"hasPart\":%b}",
                                        jsonStr(name), sz, hasChain, hasDl, hasRtsf, hasPart));
                            } catch (IOException ignored) {
                            }
                        });
            }
        }

        List<String> logCopy;
        long totalSnap;
        synchronized (this) {
            logCopy = new ArrayList<>(logs);
            totalSnap = logTotal;
        }
        StringBuilder logsJson = new StringBuilder("[");
        for (int i = 0; i < logCopy.size(); i++) {
            if (i > 0) logsJson.append(',');
            logsJson.append(jsonStr(logCopy.get(i)));
        }
        logsJson.append(']');

        String statsJson = "null";
        RtsfClient.Stats st = lastStats;
        if (st != null) {
            statsJson = String.format(java.util.Locale.US,
                    "{\"mode\":%s,\"fileBytes\":%d,\"wireTx\":%d,\"wireRx\":%d,\"seconds\":%.3f,\"retries\":%d,\"receipts\":%d,\"drops\":%d,\"success\":%b,\"error\":%s,\"genesisId\":%s}",
                    jsonStr(st.mode), st.fileBytes, st.wireTx, st.wireRx, st.seconds,
                    st.retries, st.receipts, st.drops, st.success,
                    jsonStr(st.error), jsonStr(st.genesisIdHex));
        }

        boolean srvRunning = rtsfServer != null && rtsfServer.isRunning();
        String json = String.format(
                "{\"serverRunning\":%b,\"tcpPort\":%d,\"transferRunning\":%b,"
                + "\"progress\":{\"acked\":%d,\"total\":%d,\"receipts\":%d,\"event\":%s},"
                + "\"lastStats\":%s,\"files\":[%s],\"logs\":%s,\"logTotal\":%d}",
                srvRunning, tcpPort, transferRunning.get(),
                progressAcked, progressTotal, progressReceipts, jsonStr(progressEvent),
                statsJson, String.join(",", fileJsons), logsJson, totalSnap);
        sendJson(ex, 200, json);
    }

    private void handleServerStart(HttpExchange ex) throws IOException {
        Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
        int port = parseIntOrDefault(q.get("port"), tcpPort);
        try {
            startRtsfServer(port);
            sendJson(ex, 200, "{\"ok\":true}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"ok\":false,\"error\":" + jsonStr(e.getMessage()) + "}");
        }
    }

    private void handleServerStop(HttpExchange ex) throws IOException {
        stopRtsfServer();
        sendJson(ex, 200, "{\"ok\":true}");
    }

    private void handleGenerateFile(HttpExchange ex) throws IOException {
        Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
        String name = q.getOrDefault("name", "sample.bin");
        int sizeMib = Math.max(1, Math.min(256, parseIntOrDefault(q.get("mib"), 16)));
        if (!RtsfUtil.isValidTransferName(name)) {
            sendJson(ex, 400, "{\"ok\":false,\"error\":\"Invalid file name\"}");
            return;
        }
        Path target = RtsfUtil.safeChild(servedDir, name);
        byte[] buf = new byte[1024 * 1024];
        SecureRandom rng = new SecureRandom();
        try (OutputStream os = Files.newOutputStream(target)) {
            for (int i = 0; i < sizeMib; i++) {
                rng.nextBytes(buf);
                os.write(buf);
            }
        }
        addLog("[ui] generated " + name + " (" + sizeMib + " MiB)");
        sendJson(ex, 200, "{\"ok\":true}");
    }

    private void handleUploadFile(HttpExchange ex) throws IOException {
        Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
        String name = q.get("name");
        if (!RtsfUtil.isValidTransferName(name)) {
            sendJson(ex, 400, "{\"ok\":false,\"error\":\"Invalid file name\"}");
            return;
        }
        Path target = RtsfUtil.safeChild(servedDir, name);
        try (InputStream is = ex.getRequestBody()) {
            Files.copy(is, target, StandardCopyOption.REPLACE_EXISTING);
        }
        addLog("[ui] uploaded " + name + " (" + Files.size(target) + " bytes)");
        sendJson(ex, 200, "{\"ok\":true}");
    }

    private void handleTransferStart(HttpExchange ex) throws IOException {
        if (!transferRunning.compareAndSet(false, true)) {
            sendJson(ex, 409, "{\"ok\":false,\"error\":\"A transfer is already running\"}");
            return;
        }
        Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
        String file = q.get("file");
        if (!RtsfUtil.isValidTransferName(file)) {
            transferRunning.set(false);
            sendJson(ex, 400, "{\"ok\":false,\"error\":\"Invalid file name\"}");
            return;
        }

        RtsfClient.Config cfg = new RtsfClient.Config();
        cfg.host = "127.0.0.1";
        cfg.port = tcpPort;
        cfg.file = file;
        cfg.out = downloadsDir.resolve(file);
        cfg.unsignedMode = "true".equalsIgnoreCase(q.get("unsigned"));
        cfg.dropAfter = parseIntOrDefault(q.get("dropAfter"), 0);
        cfg.drops = parseIntOrDefault(q.get("drops"), 1);
        cfg.maxRetries = parseIntOrDefault(q.get("maxRetries"), 20);
        cfg.fresh = "true".equalsIgnoreCase(q.get("fresh"));

        progressAcked = 0;
        progressTotal = Files.exists(servedDir.resolve(file)) ? Files.size(servedDir.resolve(file)) : 0;
        progressReceipts = 0;
        progressEvent = "starting";

        Thread t = new Thread(() -> {
            try {
                RtsfClient client = new RtsfClient(cfg,
                        msg -> addLog("[client] " + msg),
                        (acked, total, recs, ev) -> {
                            progressAcked = acked;
                            progressTotal = total;
                            progressReceipts = recs;
                            progressEvent = ev;
                        });
                RtsfClient.Stats st = client.run();
                lastStats = st;
            } catch (Exception e) {
                RtsfClient.Stats errStats = new RtsfClient.Stats();
                errStats.mode = cfg.unsignedMode ? "unsigned" : "signed";
                errStats.success = false;
                errStats.error = e.getMessage();
                lastStats = errStats;
                progressEvent = "failed: " + e.getMessage();
                addLog("[client] ERROR: " + e.getMessage());
            } finally {
                transferRunning.set(false);
            }
        }, "rtsf-ui-client");
        t.start();

        sendJson(ex, 200, "{\"ok\":true}");
    }

    private void handleTransferReset(HttpExchange ex) throws IOException {
        Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
        String file = q.get("file");
        if (!RtsfUtil.isValidTransferName(file)) {
            sendJson(ex, 400, "{\"ok\":false,\"error\":\"Invalid file name\"}");
            return;
        }
        Files.deleteIfExists(downloadsDir.resolve(file));
        Files.deleteIfExists(downloadsDir.resolve(file + ".part"));
        Files.deleteIfExists(downloadsDir.resolve(file + ".rtsf"));
        Files.deleteIfExists(stateDir.resolve(file + ".chain"));
        addLog("[ui] reset client + server state for " + file);
        sendJson(ex, 200, "{\"ok\":true}");
    }

    private void handleDeleteFile(HttpExchange ex) throws IOException {
        if (transferRunning.get()) {
            sendJson(ex, 409, "{\"ok\":false,\"error\":\"Cannot delete files while a transfer is running\"}");
            return;
        }
        Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
        String file = q.get("file");
        if (!RtsfUtil.isValidTransferName(file)) {
            sendJson(ex, 400, "{\"ok\":false,\"error\":\"Invalid file name\"}");
            return;
        }
        Files.deleteIfExists(RtsfUtil.safeChild(servedDir, file));
        Files.deleteIfExists(downloadsDir.resolve(file));
        Files.deleteIfExists(downloadsDir.resolve(file + ".part"));
        Files.deleteIfExists(downloadsDir.resolve(file + ".rtsf"));
        Files.deleteIfExists(stateDir.resolve(file + ".chain"));
        Files.deleteIfExists(tamperDir.resolve(file));
        Files.deleteIfExists(tamperDir.resolve(file + ".rtsf"));
        Files.deleteIfExists(tamperDir.resolve(file + ".chain"));
        addLog("[ui] deleted " + file + " and all associated state");
        sendJson(ex, 200, "{\"ok\":true}");
    }

    private void handleClearFiles(HttpExchange ex) throws IOException {
        if (transferRunning.get()) {
            sendJson(ex, 409, "{\"ok\":false,\"error\":\"Cannot clear files while a transfer is running\"}");
            return;
        }
        clearDirectory(servedDir);
        clearDirectory(downloadsDir);
        clearDirectory(stateDir);
        clearDirectory(tamperDir);
        lastStats = null;
        progressAcked = 0;
        progressTotal = 0;
        progressReceipts = 0;
        progressEvent = "idle";
        addLog("[ui] cleared all served, downloaded, state, and tamper files");
        sendJson(ex, 200, "{\"ok\":true}");
    }

    private static void clearDirectory(Path dir) throws IOException {
        if (!Files.isDirectory(dir)) return;
        try (var stream = Files.list(dir)) {
            for (Path p : stream.toList()) {
                if (Files.isRegularFile(p)) {
                    Files.deleteIfExists(p);
                }
            }
        }
    }

    private void handleVerify(HttpExchange ex) throws IOException {
        Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
        String file = q.get("file");
        boolean checkFile = !"false".equalsIgnoreCase(q.get("checkFile"));
        if (!RtsfUtil.isValidTransferName(file)) {
            sendJson(ex, 400, "{\"ok\":false,\"error\":\"Invalid file name\"}");
            return;
        }
        Path rec = downloadsDir.resolve(file + ".rtsf");
        Path chain = stateDir.resolve(file + ".chain");
        Path dl = checkFile ? downloadsDir.resolve(file) : null;
        RtsfVerify.VerifyResult res = RtsfVerify.verify(rec, chain, dl);
        String json = String.format(
                "{\"ok\":%b,\"error\":%s,\"receiptCount\":%d,\"recordCount\":%d,\"finalHash\":%s,\"fileChecked\":%b}",
                res.ok, jsonStr(res.error), res.receiptCount, res.recordCount,
                jsonStr(res.finalHash), res.fileChecked);
        sendJson(ex, 200, json);
    }

    private void handleChainInspect(HttpExchange ex) throws IOException {
        Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
        String file = q.get("file");
        if (!RtsfUtil.isValidTransferName(file)) {
            sendJson(ex, 400, "{\"ok\":false,\"error\":\"Invalid file name\"}");
            return;
        }
        RtsfLog.ReceiptsData rd = null;
        RtsfLog.ChainData cd = null;
        String err = null;
        try {
            rd = RtsfLog.receiptsLoad(downloadsDir.resolve(file + ".rtsf"));
        } catch (IOException e) {
            err = e.getMessage();
        }
        try {
            cd = RtsfLog.chainLoad(stateDir.resolve(file + ".chain"));
        } catch (IOException e) {
            err = (err == null ? "" : err + "; ") + e.getMessage();
        }

        String genJson = "null";
        Genesis g = rd != null ? rd.genesis : (cd != null ? cd.genesis : null);
        if (g != null) {
            genJson = String.format("{\"name\":%s,\"size\":%d,\"chunkSize\":%d,\"batchChunks\":%d,\"id\":%s}",
                    jsonStr(g.name), g.size, g.chunkSize, g.batchChunks, jsonStr(RtsfUtil.toHex(g.id)));
        }

        StringBuilder recJson = new StringBuilder("[");
        if (rd != null) {
            for (int i = 0; i < rd.receipts.size(); i++) {
                Receipt r = rd.receipts.get(i);
                if (i > 0) recJson.append(',');
                recJson.append(String.format(
                        "{\"seq\":%d,\"end\":%d,\"rh\":%s,\"prev\":%s,\"sig\":%s,\"srv\":%s}",
                        r.seq, r.end, jsonStr(RtsfUtil.toHex(r.rh)), jsonStr(RtsfUtil.toHex(r.prev)),
                        jsonStr(RtsfUtil.toHex(r.sig)), jsonStr(RtsfUtil.toHex(r.srv))));
            }
        }
        recJson.append(']');

        StringBuilder srvJson = new StringBuilder("[");
        if (cd != null) {
            for (int i = 0; i < cd.records.size(); i++) {
                ServerRecord s = cd.records.get(i);
                if (i > 0) srvJson.append(',');
                srvJson.append(String.format(
                        "{\"seq\":%d,\"end\":%d,\"rh\":%s,\"cr\":%s,\"prev\":%s,\"sig\":%s}",
                        s.seq, s.end, jsonStr(RtsfUtil.toHex(s.rh)), jsonStr(RtsfUtil.toHex(s.cr)),
                        jsonStr(RtsfUtil.toHex(s.prev)), jsonStr(RtsfUtil.toHex(s.sig))));
            }
        }
        srvJson.append(']');

        String json = String.format("{\"error\":%s,\"genesis\":%s,\"receipts\":%s,\"records\":%s}",
                jsonStr(err), genJson, recJson, srvJson);
        sendJson(ex, 200, json);
    }

    private void handleTamper(HttpExchange ex) throws IOException {
        Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
        String file = q.get("file");
        String kind = q.get("kind");
        if (!RtsfUtil.isValidTransferName(file)) {
            sendJson(ex, 400, "{\"ok\":false,\"error\":\"Invalid file name\"}");
            return;
        }
        Path recSrc = downloadsDir.resolve(file + ".rtsf");
        Path chainSrc = stateDir.resolve(file + ".chain");
        Path dataSrc = downloadsDir.resolve(file);
        if (!Files.exists(recSrc) || !Files.exists(chainSrc) || !Files.exists(dataSrc)) {
            sendJson(ex, 400, "{\"ok\":false,\"error\":\"Run a signed transfer for this file first\"}");
            return;
        }

        Path recTest = tamperDir.resolve(file + ".rtsf");
        Path chainTest = tamperDir.resolve(file + ".chain");
        Path dataTest = tamperDir.resolve(file);
        Files.copy(recSrc, recTest, StandardCopyOption.REPLACE_EXISTING);
        Files.copy(chainSrc, chainTest, StandardCopyOption.REPLACE_EXISTING);
        Files.copy(dataSrc, dataTest, StandardCopyOption.REPLACE_EXISTING);

        switch (kind == null ? "" : kind) {
            case "receipt_rh" -> flipFirstHashDigit(recTest, "rh=");
            case "receipt_srv" -> flipFirstHashDigit(recTest, "srv=");
            case "receipt_trunc" -> dropLastLine(recTest);
            case "chain_trunc" -> dropLastLine(chainTest);
            case "data_byte" -> {
                byte[] bytes = Files.readAllBytes(dataTest);
                if (bytes.length > 100) {
                    bytes[100] = (byte) (bytes[100] ^ 0x01);
                    Files.write(dataTest, bytes);
                }
            }
            default -> {
                sendJson(ex, 400, "{\"ok\":false,\"error\":\"Unknown tamper kind\"}");
                return;
            }
        }

        RtsfVerify.VerifyResult res = RtsfVerify.verify(recTest, chainTest, dataTest);
        addLog("[tamper] test=" + kind + " file=" + file + " -> ok=" + res.ok + " (" + res.error + ")");
        String json = String.format("{\"ok\":%b,\"error\":%s,\"kind\":%s}",
                res.ok, jsonStr(res.error), jsonStr(kind));
        sendJson(ex, 200, json);
    }

    private static void flipFirstHashDigit(Path path, String key) throws IOException {
        List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
        for (int i = 0; i < lines.size(); i++) {
            String l = lines.get(i);
            int idx = l.indexOf(key);
            if (idx >= 0 && idx + key.length() < l.length()) {
                int pos = idx + key.length();
                char c = l.charAt(pos);
                char nc = (c == 'a') ? 'b' : 'a';
                lines.set(i, l.substring(0, pos) + nc + l.substring(pos + 1));
                break;
            }
        }
        Files.write(path, lines, StandardCharsets.UTF_8);
    }

    private static void dropLastLine(Path path) throws IOException {
        List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
        if (lines.size() > 1) {
            lines.remove(lines.size() - 1);
        }
        Files.write(path, lines, StandardCharsets.UTF_8);
    }

    private static Map<String, String> parseQuery(String raw) {
        Map<String, String> map = new HashMap<>();
        if (raw == null || raw.isEmpty()) return map;
        for (String pair : raw.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                String k = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8);
                String v = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
                map.put(k, v);
            }
        }
        return map;
    }

    private static int parseIntOrDefault(String s, int def) {
        if (s == null || s.isEmpty()) return def;
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return def;
        }
    }

    private static String jsonStr(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static void sendHtml(HttpExchange ex, int code, String html) throws IOException {
        byte[] b = html.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        ex.sendResponseHeaders(code, b.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(b); }
    }

    private static void sendText(HttpExchange ex, int code, String text) throws IOException {
        byte[] b = text.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
        ex.sendResponseHeaders(code, b.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(b); }
    }

    private static void sendJson(HttpExchange ex, int code, String json) throws IOException {
        byte[] b = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(code, b.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(b); }
    }

    public static void main(String[] args) throws IOException {
        Path work = Paths.get(".");
        int uiPort = RtsfConstants.DEFAULT_UI_PORT;
        int tcpPort = RtsfConstants.DEFAULT_PORT;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--work" -> work = Paths.get(args[++i]);
                case "--ui-port" -> uiPort = Integer.parseInt(args[++i]);
                case "--port" -> tcpPort = Integer.parseInt(args[++i]);
                case "-h", "--help" -> {
                    System.out.println("Usage: RtsfWebUi [--work DIR] [--ui-port 8080] [--port 9000]");
                    return;
                }
            }
        }
        new RtsfWebUi(work, uiPort, tcpPort).start();
    }

    private static final String INDEX_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>RTSF — Resumable Transfer &amp; Chained Receipts</title>
  <style>
    :root {
      --bg: #f4f7fb;
      --bg-grad: radial-gradient(circle at 12% 0%, rgba(14,165,233,0.10), transparent 45%),
                 radial-gradient(circle at 88% 8%, rgba(99,102,241,0.08), transparent 40%);
      --card: rgba(255, 255, 255, 0.94);
      --card-solid: #ffffff;
      --surface: #f1f5f9;
      --border: rgba(15, 23, 42, 0.10);
      --border-strong: rgba(15, 23, 42, 0.18);
      --text: #0f172a;
      --muted: #475569;
      --accent: #0284c7;
      --accent-2: #4f46e5;
      --ok: #16a34a;
      --err: #dc2626;
      --warn: #d97706;
      --shadow: 0 8px 24px rgba(15, 23, 42, 0.06);
      --chip-bg: #e2e8f0;
      --chip-text: #1e293b;
      --sec-bg: #f1f5f9;
      --sec-hover: #e2e8f0;
      --log-bg: #0f172a;
    }
    [data-theme="dark"] {
      --bg: #070b14;
      --bg-grad: radial-gradient(circle at 15% 0%, rgba(56,189,248,0.12), transparent 45%),
                 radial-gradient(circle at 85% 10%, rgba(99,102,241,0.10), transparent 40%);
      --card: rgba(17, 24, 39, 0.88);
      --card-solid: #111827;
      --surface: #0b1120;
      --border: rgba(148, 163, 184, 0.16);
      --border-strong: rgba(148, 163, 184, 0.28);
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent-2: #818cf8;
      --ok: #22c55e;
      --err: #ef4444;
      --warn: #f59e0b;
      --shadow: 0 8px 24px rgba(0, 0, 0, 0.25);
      --chip-bg: rgba(148,163,184,0.1);
      --chip-text: #cbd5e1;
      --sec-bg: #1e293b;
      --sec-hover: #273549;
      --log-bg: #060911;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: 'Inter', system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      background-image: var(--bg-grad);
      color: var(--text);
      padding: 20px 24px 40px;
      min-height: 100vh;
    }
    .container { max-width: 1360px; margin: 0 auto; }

    header {
      display: flex; flex-wrap: wrap; gap: 16px; align-items: center;
      justify-content: space-between; margin-bottom: 18px;
      padding: 16px 20px; border-radius: 14px;
      background: var(--card); border: 1px solid var(--border);
      backdrop-filter: blur(10px);
      box-shadow: 0 10px 30px rgba(0,0,0,0.35);
    }
    .brand { display: flex; align-items: center; gap: 14px; }
    .logo {
      width: 40px; height: 40px; border-radius: 10px;
      background: linear-gradient(135deg, var(--accent), var(--accent-2));
      display: grid; place-items: center; font-weight: 800; color: #070b14;
      font-size: 1rem; letter-spacing: -0.5px;
      box-shadow: 0 4px 16px rgba(56,189,248,0.35);
    }
    h1 { font-size: 1.18rem; margin: 0; font-weight: 700; letter-spacing: -0.01em; }
    .subtitle { font-size: 0.8rem; color: var(--muted); margin-top: 3px; display: flex; gap: 8px; flex-wrap: wrap; }
    .chip {
      background: var(--chip-bg); border: 1px solid var(--border);
      padding: 1px 8px; border-radius: 999px; font-size: 0.72rem; color: var(--chip-text);
    }

    .badge {
      display: inline-flex; align-items: center; gap: 7px;
      padding: 5px 12px; border-radius: 999px; font-size: 0.78rem; font-weight: 600;
      background: rgba(148,163,184,0.14); color: var(--text);
      border: 1px solid var(--border);
    }
    .badge.ok { background: rgba(34,197,94,0.14); color: #4ade80; border-color: rgba(34,197,94,0.35); }
    .badge.err { background: rgba(239,68,68,0.14); color: #f87171; border-color: rgba(239,68,68,0.35); }
    .badge.info { background: rgba(56,189,248,0.14); color: #7dd3fc; border-color: rgba(56,189,248,0.35); }
    .dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; }
    .dot.pulse { animation: pulse 1.8s infinite; }
    @keyframes pulse {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.45; transform: scale(0.85); }
    }

    .kpi-grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 12px; margin-bottom: 16px;
    }
    .kpi {
      background: var(--card); border: 1px solid var(--border);
      border-radius: 12px; padding: 12px 16px;
    }
    .kpi-label { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
    .kpi-val { font-size: 1.15rem; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }
    .kpi-sub { font-size: 0.75rem; color: var(--muted); margin-top: 2px; }

    .grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
      gap: 16px; margin-bottom: 16px;
    }
    .card {
      background: var(--card); border: 1px solid var(--border);
      border-radius: 14px; padding: 18px;
      box-shadow: var(--shadow);
    }
    .card-head {
      display: flex; align-items: center; justify-content: space-between;
      margin-bottom: 14px; gap: 10px;
    }
    .card h2 {
      font-size: 0.96rem; margin: 0; color: var(--text); font-weight: 650;
      display: flex; align-items: center; gap: 8px;
    }
    .step-num {
      width: 22px; height: 22px; border-radius: 6px;
      background: rgba(56,189,248,0.16); color: var(--accent);
      display: inline-grid; place-items: center; font-size: 0.76rem; font-weight: 700;
    }

    label { display: block; font-size: 0.76rem; color: var(--muted); margin-bottom: 5px; font-weight: 500; }
    input, select {
      width: 100%; padding: 9px 11px; border-radius: 8px;
      border: 1px solid var(--border-strong); background: var(--surface); color: var(--text);
      margin-bottom: 10px; font-size: 0.86rem; outline: none; transition: border-color 0.15s;
    }
    input:focus, select:focus { border-color: var(--accent); }
    .row { display: flex; gap: 10px; align-items: center; }
    .row > * { flex: 1; }

    button {
      background: linear-gradient(135deg, #38bdf8, #0ea5e9);
      color: #070b14; border: none; border-radius: 8px;
      padding: 9px 14px; font-weight: 650; cursor: pointer; font-size: 0.84rem;
      transition: transform 0.1s, opacity 0.15s, box-shadow 0.15s;
      white-space: nowrap;
    }
    button:hover:not(:disabled) { opacity: 0.95; transform: translateY(-1px); box-shadow: 0 4px 14px rgba(56,189,248,0.25); }
    button:active:not(:disabled) { transform: translateY(0); }
    button.secondary { background: var(--sec-bg); color: var(--text); border: 1px solid var(--border-strong); }
    button.secondary:hover:not(:disabled) { background: var(--sec-hover); box-shadow: none; }
    button.danger { background: rgba(239,68,68,0.12); color: var(--err); border: 1px solid rgba(239,68,68,0.35); }
    button.danger:hover:not(:disabled) { background: var(--err); color: #fff; box-shadow: none; }
    button.preset {
      padding: 5px 10px; font-size: 0.75rem; border-radius: 999px;
      background: var(--chip-bg); color: var(--chip-text); border: 1px solid var(--border);
    }
    button.preset:hover { background: rgba(56,189,248,0.18); color: var(--accent); border-color: rgba(56,189,248,0.4); box-shadow: none; }
    button:disabled { opacity: 0.45; cursor: not-allowed; }

    .progress-wrap { margin: 12px 0 6px; }
    .progress-bar {
      height: 10px; background: var(--surface); border-radius: 999px; overflow: hidden;
      border: 1px solid var(--border);
    }
    .progress-fill {
      height: 100%; width: 0%; transition: width 0.25s ease;
      background: linear-gradient(90deg, var(--accent), var(--accent-2));
    }

    table { width: 100%; border-collapse: collapse; font-size: 0.8rem; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.04em; }
    tbody tr:hover { background: rgba(148,163,184,0.05); }
    code, .mono { font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.77rem; }

    .log-box {
      background: var(--log-bg); padding: 12px; border-radius: 10px;
      border: 1px solid var(--border); height: 245px; overflow: auto;
      font-family: 'JetBrains Mono', ui-monospace, Consolas, monospace;
      font-size: 0.76rem; line-height: 1.5;
    }
    .log-line { white-space: pre-wrap; word-break: break-word; }
    .log-srv { color: #7dd3fc; }
    .log-cli { color: #86efac; }
    .log-tamper { color: #fcd34d; }
    .log-err { color: #fca5a5; }
    .log-ui { color: #cbd5e1; }

    .tamper-grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 8px;
    }
    .genesis-banner {
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 8px; padding: 10px 12px; margin-bottom: 12px;
      color: var(--text); word-break: break-all;
    }
    .toast {
      position: fixed; bottom: 20px; right: 20px; z-index: 99;
      background: var(--card-solid); border: 1px solid var(--accent); color: var(--text);
      padding: 10px 16px; border-radius: 10px; font-size: 0.84rem;
      box-shadow: 0 10px 30px rgba(0,0,0,0.45);
      opacity: 0; transform: translateY(10px); pointer-events: none;
      transition: opacity 0.2s, transform 0.2s;
    }
    .toast.show { opacity: 1; transform: translateY(0); }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <div class="logo">RT</div>
        <div>
          <h1>RTSF — Resumable Transfer with Chained Delivery Receipts</h1>
          <div class="subtitle">
            <span class="chip">Java 21 TCP Sockets</span>
            <span class="chip">1 MiB Chunks · 4 MiB Batches</span>
            <span class="chip">SHA-256 Mutual Receipts</span>
          </div>
        </div>
      </div>
      <div class="row" style="flex:0 0 auto; gap:10px;">
        <button id="themeBtn" class="secondary" onclick="toggleTheme()">🌙 Dark</button>
        <span id="srvBadge" class="badge"><span class="dot"></span>checking...</span>
        <button id="srvToggleBtn" class="secondary" onclick="toggleServer()">Stop Server</button>
      </div>
    </header>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Served Files</div>
        <div class="kpi-val" id="kpiFiles">0</div>
        <div class="kpi-sub">in <code>work/served/</code></div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Last Transfer</div>
        <div class="kpi-val" id="kpiSpeed">—</div>
        <div class="kpi-sub" id="kpiMode">No transfer yet</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Protocol Overhead</div>
        <div class="kpi-val" id="kpiOverhead">—</div>
        <div class="kpi-sub" id="kpiReceipts">0 receipts · 0 retries</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Last Verification</div>
        <div class="kpi-val" id="kpiVerify">Pending</div>
        <div class="kpi-sub" id="kpiVerifySub">Run verifier below</div>
      </div>
    </div>

    <div class="grid">
      <div class="card">
        <div class="card-head">
          <h2><span class="step-num">1</span> Served Files (<code>served/</code>)</h2>
          <button class="danger" style="padding:5px 10px;font-size:0.75rem;" onclick="clearAllFiles()">Clear All</button>
        </div>
        <div class="row">
          <div>
            <label>Random test file name</label>
            <input id="genName" value="test-16m.bin" />
          </div>
          <div style="max-width:110px;">
            <label>Size (MiB)</label>
            <input id="genMib" type="number" min="1" max="256" value="16" />
          </div>
        </div>
        <div class="row" style="margin-bottom:14px;">
          <button onclick="generateFile()">Generate Random File</button>
          <input id="uploadInput" type="file" style="margin:0;padding:6px;" onchange="uploadFile()" />
        </div>
        <div style="max-height:210px;overflow:auto;">
          <table>
            <thead><tr><th>File</th><th>Size</th><th>State</th><th></th></tr></thead>
            <tbody id="filesBody"></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <h2><span class="step-num">2</span> Run Transfer (Client)</h2>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <button class="preset" onclick="applyPreset('signed')">Clean Signed</button>
            <button class="preset" onclick="applyPreset('drops')">3-Drop Resume</button>
            <button class="preset" onclick="applyPreset('unsigned')">Unsigned</button>
          </div>
        </div>
        <div class="row">
          <div>
            <label>File to download</label>
            <select id="txFile" onchange="loadChain()"></select>
          </div>
          <div>
            <label>Mode</label>
            <select id="txMode">
              <option value="signed">Signed (Chained Receipts)</option>
              <option value="unsigned">Unsigned Baseline</option>
            </select>
          </div>
        </div>
        <div class="row">
          <div>
            <label>Drop after N chunks (0 = none)</label>
            <input id="txDropAfter" type="number" min="0" value="0" />
          </div>
          <div>
            <label>Injected drops</label>
            <input id="txDrops" type="number" min="1" value="1" />
          </div>
          <div>
            <label>Max retries</label>
            <input id="txRetries" type="number" min="0" value="20" />
          </div>
        </div>
        <label style="display:flex;align-items:center;gap:8px;margin-bottom:12px;cursor:pointer;">
          <input id="txFresh" type="checkbox" style="width:auto;margin:0;" />
          <span>Fresh start (clear local <code>.rtsf</code> and <code>.part</code>)</span>
        </label>
        <div class="row">
          <button id="txBtn" onclick="startTransfer()">Start Transfer</button>
          <button class="secondary" onclick="resetState()">Reset Both Sides</button>
        </div>
        <div class="progress-wrap">
          <div class="progress-bar"><div id="progFill" class="progress-fill"></div></div>
          <div id="progText" style="font-size:0.8rem;color:var(--muted);margin-top:6px;">Idle</div>
        </div>
        <div id="statsBox" style="margin-top:8px;"></div>
      </div>
    </div>

    <div class="grid">
      <div class="card">
        <div class="card-head">
          <h2><span class="step-num">3</span> Offline Verifier &amp; Tamper Lab</h2>
        </div>
        <div class="row" style="margin-bottom:12px;">
          <button onclick="runVerify(true)">Verify Chain + File</button>
          <button class="secondary" onclick="runVerify(false)">Verify Chains Only</button>
          <button class="secondary" onclick="loadChain()">Inspect Chain</button>
        </div>
        <div id="verifyResult" style="margin-bottom:14px;"></div>
        <label style="margin-bottom:8px;">Tamper Detection Lab (mutates isolated copies in <code>tamper/</code>)</label>
        <div class="tamper-grid">
          <button class="danger" onclick="runTamper('receipt_rh')" title="Alters rh in .rtsf">Flip Receipt Hash</button>
          <button class="danger" onclick="runTamper('receipt_srv')" title="Breaks srv cross-link">Flip Server Link</button>
          <button class="danger" onclick="runTamper('receipt_trunc')" title="Deletes last receipt">Truncate Receipts</button>
          <button class="danger" onclick="runTamper('chain_trunc')" title="Deletes last server record">Truncate Chain</button>
          <button class="danger" onclick="runTamper('data_byte')" title="Flips 1 bit at offset 100">Corrupt Data Byte</button>
        </div>
        <div id="tamperResult" style="margin-top:12px;"></div>
      </div>

      <div class="card">
        <div class="card-head">
          <h2><span class="step-num">4</span> Live Server &amp; Client Logs</h2>
          <div style="display:flex;align-items:center;gap:10px;">
            <label style="display:flex;align-items:center;gap:5px;margin:0;cursor:pointer;font-size:0.75rem;">
              <input id="autoScrollChk" type="checkbox" checked style="width:auto;margin:0;" />
              <span>Auto-scroll</span>
            </label>
            <button class="preset" onclick="clearLogs()">Clear View</button>
          </div>
        </div>
        <div id="logsPre" class="log-box"></div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <h2><span class="step-num">5</span> Receipt &amp; Server Chain Inspector</h2>
        <span class="mono" style="color:var(--muted);" id="chainSummary">0 batches</span>
      </div>
      <div id="genesisBox" class="genesis-banner mono">Run a signed transfer or click "Inspect Chain" to view GENESIS &amp; batch cross-links.</div>
      <div style="overflow:auto;">
        <table>
          <thead>
            <tr>
              <th>Seq</th>
              <th>End Offset</th>
              <th>Running SHA-256 (<code>rh</code>)</th>
              <th>Client Receipt (<code>R.sig</code>)</th>
              <th>Server Record (<code>S.sig</code>)</th>
              <th>Mutual Cross-Link</th>
            </tr>
          </thead>
          <tbody id="chainBody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <div id="toast" class="toast"></div>

  <script>
    let currentServerRunning = false;
    let wasTransferRunning = false;
    let latestLogTotal = 0;
    let clearedAtTotal = 0;
    let lastRenderedTotal = -1;
    let lastFilesSig = '';

    function showToast(msg) {
      const t = document.getElementById('toast');
      t.textContent = msg;
      t.classList.add('show');
      setTimeout(() => t.classList.remove('show'), 2400);
    }

    async function api(url, opts) {
      const r = await fetch(url, opts);
      return await r.json();
    }

    function fmtBytes(n) {
      if (n < 1024) return n + ' B';
      if (n < 1048576) return (n / 1024).toFixed(1) + ' KiB';
      return (n / 1048576).toFixed(2) + ' MiB';
    }

    function shortHex(h) { return h ? h.slice(0, 14) + '…' : '—'; }

    function esc(s) {
      return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
    }

    function applyPreset(kind) {
      if (kind === 'signed') {
        document.getElementById('txMode').value = 'signed';
        document.getElementById('txDropAfter').value = 0;
        document.getElementById('txDrops').value = 1;
        showToast('Preset: Clean Signed Transfer');
      } else if (kind === 'drops') {
        document.getElementById('txMode').value = 'signed';
        document.getElementById('txDropAfter').value = 5;
        document.getElementById('txDrops').value = 3;
        showToast('Preset: 3 Injected Disconnects (Resume Test)');
      } else {
        document.getElementById('txMode').value = 'unsigned';
        document.getElementById('txDropAfter').value = 0;
        showToast('Preset: Unsigned Baseline');
      }
    }

    function clearLogs() {
      clearedAtTotal = latestLogTotal;
      lastRenderedTotal = -1;
      document.getElementById('logsPre').innerHTML = '';
    }

    function renderLogs(logs, logTotal) {
      latestLogTotal = logTotal;
      const box = document.getElementById('logsPre');
      if (logTotal === lastRenderedTotal) return;
      const autoScroll = document.getElementById('autoScrollChk')?.checked ?? true;
      const wasAtBottom = (box.scrollHeight - box.scrollTop - box.clientHeight) <= 36;
      const prevScrollTop = box.scrollTop;

      const keepCount = Math.max(0, Math.min(logs.length, logTotal - clearedAtTotal));
      const visible = logs.slice(logs.length - keepCount);
      box.innerHTML = visible.map(line => {
        let cls = 'log-ui';
        if (line.includes('ERROR') || line.includes('FAILED')) cls = 'log-err';
        else if (line.startsWith('[server]')) cls = 'log-srv';
        else if (line.startsWith('[client]')) cls = 'log-cli';
        else if (line.startsWith('[tamper]')) cls = 'log-tamper';
        return `<div class="log-line ${cls}">${esc(line)}</div>`;
      }).join('');

      if (autoScroll && (wasAtBottom || lastRenderedTotal === -1)) {
        box.scrollTop = box.scrollHeight;
      } else {
        box.scrollTop = prevScrollTop;
      }
      lastRenderedTotal = logTotal;
    }

    async function refreshStatus() {
      const s = await api('/api/status');
      currentServerRunning = s.serverRunning;

      const badge = document.getElementById('srvBadge');
      const btn = document.getElementById('srvToggleBtn');
      badge.innerHTML = s.serverRunning
        ? `<span class="dot pulse"></span>Listening :${s.tcpPort}`
        : `<span class="dot"></span>Stopped`;
      badge.className = 'badge ' + (s.serverRunning ? 'ok' : 'err');
      btn.textContent = s.serverRunning ? 'Stop Server' : 'Start Server';

      document.getElementById('kpiFiles').textContent = s.files.length;

      const filesSig = JSON.stringify(s.files);
      if (filesSig !== lastFilesSig) {
        lastFilesSig = filesSig;
        const tbody = document.getElementById('filesBody');
        const sel = document.getElementById('txFile');
        const prevSel = sel.value;
        tbody.innerHTML = '';
        sel.innerHTML = '';
        for (const f of s.files) {
          const tags = [];
          if (f.hasChain) tags.push('<span class="badge info">chain</span>');
          if (f.hasReceipts) tags.push('<span class="badge info">receipts</span>');
          if (f.hasDownload) tags.push('<span class="badge ok">complete</span>');
          if (f.hasPart) tags.push('<span class="badge err">.part</span>');
          tbody.innerHTML += `<tr>
            <td class="mono">${esc(f.name)}</td>
            <td>${fmtBytes(f.size)}</td>
            <td>${tags.length ? tags.join(' ') : '<span class="badge">new</span>'}</td>
            <td style="text-align:right;"><button class="danger" style="padding:4px 9px;font-size:0.74rem;" onclick="deleteFile('${esc(f.name)}')">Delete</button></td>
          </tr>`;
          const opt = document.createElement('option');
          opt.value = f.name; opt.textContent = f.name;
          sel.appendChild(opt);
        }
        if (prevSel && [...sel.options].some(o => o.value === prevSel)) sel.value = prevSel;
      }

      document.getElementById('txBtn').disabled = s.transferRunning || s.files.length === 0;
      const pct = s.progress.total > 0 ? Math.min(100, (s.progress.acked * 100 / s.progress.total)).toFixed(1) : 0;
      document.getElementById('progFill').style.width = pct + '%';
      document.getElementById('progText').textContent = s.transferRunning
        ? `${pct}% (${fmtBytes(s.progress.acked)} / ${fmtBytes(s.progress.total)}) · receipts=${s.progress.receipts} · ${s.progress.event}`
        : `Status: ${s.progress.event}`;

      if (s.lastStats) {
        const st = s.lastStats;
        const wireTotal = st.wireTx + st.wireRx;
        const overhead = st.fileBytes > 0 ? (((wireTotal - st.fileBytes) * 100) / st.fileBytes).toFixed(4) : '0';
        const mbps = (st.seconds > 0 && st.fileBytes > 0) ? ((st.fileBytes / 1048576) / st.seconds).toFixed(1) : '0';
        document.getElementById('kpiSpeed').textContent = st.success ? `${mbps} MiB/s` : 'Failed';
        document.getElementById('kpiMode').textContent = `${st.mode} · ${st.seconds.toFixed(3)}s`;
        document.getElementById('kpiOverhead').textContent = `+${overhead}%`;
        document.getElementById('kpiReceipts').textContent = `${st.receipts} receipts · ${st.retries} retries · ${st.drops} drops`;
        document.getElementById('statsBox').innerHTML = st.success
          ? `<span class="badge ok">COMPLETE</span> <span class="mono">wire=${fmtBytes(wireTotal)} (+${overhead}%) · ${st.seconds.toFixed(3)}s · ${st.receipts} receipts</span>`
          : `<span class="badge err">FAILED</span> <span class="mono">${esc(st.error)}</span>`;
      }

      if (wasTransferRunning && !s.transferRunning) {
        loadChain();
      }
      wasTransferRunning = s.transferRunning;

      renderLogs(s.logs, s.logTotal ?? s.logs.length);
    }

    async function toggleServer() {
      const wasRunning = currentServerRunning;
      const res = await api(wasRunning ? '/api/server/stop' : '/api/server/start');
      if (res.ok === false) {
        showToast('Server error: ' + (res.error || 'failed'));
      } else {
        showToast(wasRunning ? 'TCP server stopped' : 'TCP server started');
      }
      refreshStatus();
    }

    async function generateFile() {
      const name = document.getElementById('genName').value.trim();
      const mib = document.getElementById('genMib').value;
      const res = await api(`/api/files/generate?name=${encodeURIComponent(name)}&mib=${mib}`);
      showToast(res.ok ? `Generated ${name} (${mib} MiB)` : res.error);
      refreshStatus();
    }

    async function uploadFile() {
      const inp = document.getElementById('uploadInput');
      if (!inp.files.length) return;
      const f = inp.files[0];
      await fetch('/api/files/upload?name=' + encodeURIComponent(f.name), { method: 'POST', body: f });
      inp.value = '';
      showToast(`Uploaded ${f.name}`);
      refreshStatus();
    }

    async function startTransfer() {
      const file = document.getElementById('txFile').value;
      const unsigned = document.getElementById('txMode').value === 'unsigned';
      const dropAfter = document.getElementById('txDropAfter').value;
      const drops = document.getElementById('txDrops').value;
      const maxRetries = document.getElementById('txRetries').value;
      const fresh = document.getElementById('txFresh').checked;
      const res = await api(`/api/transfer/start?file=${encodeURIComponent(file)}&unsigned=${unsigned}&dropAfter=${dropAfter}&drops=${drops}&maxRetries=${maxRetries}&fresh=${fresh}`);
      if (!res.ok) showToast(res.error);
      refreshStatus();
    }

    async function resetState() {
      const file = document.getElementById('txFile').value;
      if (!file) return;
      await api(`/api/transfer/reset?file=${encodeURIComponent(file)}`);
      showToast(`Reset state for ${file}`);
      refreshStatus();
      loadChain();
    }

    async function runVerify(checkFile) {
      const file = document.getElementById('txFile').value;
      const res = await api(`/api/verify?file=${encodeURIComponent(file)}&checkFile=${checkFile}`);
      document.getElementById('verifyResult').innerHTML = res.ok
        ? `<span class="badge ok">RESULT: OK</span> <span class="mono">${res.receiptCount} receipts, ${res.recordCount} records, final=${shortHex(res.finalHash)}</span>`
        : `<span class="badge err">RESULT: FAILED</span> <span class="mono">${esc(res.error)}</span>`;
      document.getElementById('kpiVerify').textContent = res.ok ? 'OK' : 'FAILED';
      document.getElementById('kpiVerify').style.color = res.ok ? '#4ade80' : '#f87171';
      document.getElementById('kpiVerifySub').textContent = res.ok
        ? `${res.receiptCount} batches verified`
        : res.error;
    }

    async function runTamper(kind) {
      const file = document.getElementById('txFile').value;
      const res = await api(`/api/tamper?file=${encodeURIComponent(file)}&kind=${kind}`);
      document.getElementById('tamperResult').innerHTML = !res.ok
        ? `<span class="badge ok">REJECTED AS EXPECTED</span> <span class="mono">[${kind}] ${esc(res.error)}</span>`
        : `<span class="badge err">UNEXPECTEDLY ACCEPTED</span>`;
    }

    async function loadChain() {
      const file = document.getElementById('txFile').value;
      if (!file) return;
      const data = await api(`/api/chain?file=${encodeURIComponent(file)}`);
      const gbox = document.getElementById('genesisBox');
      const tbody = document.getElementById('chainBody');
      const sum = document.getElementById('chainSummary');
      tbody.innerHTML = '';
      if (!data.genesis) {
        gbox.textContent = data.error || `No chain data yet for "${file}". Run a signed transfer first.`;
        sum.textContent = '0 batches';
        return;
      }
      gbox.textContent = `GENESIS  id=${data.genesis.id}  name=${data.genesis.name}  size=${data.genesis.size}  chunk=${data.genesis.chunkSize}  batch=${data.genesis.batchChunks}`;
      const n = Math.max(data.receipts.length, data.records.length);
      sum.textContent = `${n} batch(es)`;
      for (let i = 0; i < n; i++) {
        const r = data.receipts[i];
        const s = data.records[i];
        const match = r && s && r.srv === s.sig && s.cr === r.sig;
        const rh = r ? r.rh : s.rh;
        tbody.innerHTML += `<tr class="mono">
          <td>#${i}</td>
          <td>${r ? fmtBytes(r.end) : fmtBytes(s.end)}</td>
          <td title="${rh}">${shortHex(rh)}</td>
          <td title="${r ? r.sig : ''}">${r ? shortHex(r.sig) : '—'}</td>
          <td title="${s ? s.sig : ''}">${s ? shortHex(s.sig) : '—'}</td>
          <td>${match ? '<span class="badge ok">R.srv ↔ S.sig</span>' : '<span class="badge err">mismatch</span>'}</td>
        </tr>`;
      }
    }

    function applySavedTheme() {
      const saved = localStorage.getItem('rtsf-theme') || 'light';
      document.documentElement.setAttribute('data-theme', saved);
      const btn = document.getElementById('themeBtn');
      if (btn) btn.textContent = saved === 'dark' ? ' Light' : ' Dark';
    }

    function toggleTheme() {
      const cur = document.documentElement.getAttribute('data-theme') || 'light';
      const next = cur === 'dark' ? 'light' : 'dark';
      localStorage.setItem('rtsf-theme', next);
      applySavedTheme();
    }

    async function deleteFile(name) {
      const res = await api(`/api/files/delete?file=${encodeURIComponent(name)}`);
      showToast(res.ok ? `Deleted ${name}` : res.error);
      refreshStatus();
      loadChain();
    }

    async function clearAllFiles() {
      const res = await api('/api/files/clear');
      showToast(res.ok ? 'Cleared all files and state' : res.error);
      document.getElementById('verifyResult').innerHTML = '';
      document.getElementById('tamperResult').innerHTML = '';
      document.getElementById('statsBox').innerHTML = '';
      refreshStatus();
      loadChain();
    }

    applySavedTheme();
    refreshStatus();
    setInterval(refreshStatus, 800);
  </script>
</body>
</html>
""";
}
