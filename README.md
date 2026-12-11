# RTSF (Java) — Resumable Transfer with Chained Delivery Receipts

A pure **Java 21** (zero external dependencies) conversion of the C/POSIX **RTSF** project, plus a built-in **Localhost Web UI** (`http://127.0.0.1:8080/`).

The server (`RtsfServer`) streams files in **1 MiB chunks** (four chunks = **4 MiB per batch**) over TCP. After each batch, the client (`RtsfClient`) computes a running **SHA-256** digest over the bytes received so far and sends a chained receipt. The server verifies the receipt, appends a cross-linked delivery record to its `.chain` log, and sends the record back. Only then does the client persist its receipt to `.rtsf`. On a broken connection or restart, both sides resume from the last mutually acknowledged batch, rolling back any unacknowledged server records if needed. An offline verifier (`RtsfVerify`) checks both chains, their cross-links, and optionally the downloaded file to detect partial edits or truncation.

---

## Project Structure

| File | Purpose |
| --- | --- |
| `src/com/rtsf/RtsfConstants.java` | Chunk/batch geometry (`1 MiB × 4`), wire magic, message types, flags, error codes |
| `src/com/rtsf/RtsfUtil.java` | Incremental `HashStream` (`SHA-256`), hex encoding/decoding, `FileChannel` positional I/O |
| `src/com/rtsf/Genesis.java` | `RTSF-G1` genesis record binding transfer name, size, and chunk geometry |
| `src/com/rtsf/Receipt.java` | `RTSF-R1` client receipt model, canonical checksum, and `.rtsf` line parser |
| `src/com/rtsf/ServerRecord.java` | `RTSF-S1` server record model, canonical checksum, and `.chain` line parser |
| `src/com/rtsf/RtsfLog.java` | `.rtsf` and `.chain` persistence, atomic rollback (`chainSave`), and validation |
| `src/com/rtsf/RtsfProto.java` | 12-byte big-endian framed binary wire protocol (`sendMsg`, `recvMsg`, encoders/decoders) |
| `src/com/rtsf/RtsfServer.java` | TCP file server (`ServerSocket`, `accept()`, signed/unsigned modes, rollback) |
| `src/com/rtsf/RtsfClient.java` | Resumable TCP client (`Socket`, `connect()`, fault injection `--drop-after`, `--drops`) |
| `src/com/rtsf/RtsfVerify.java` | Offline chain, cross-link, and data file verifier |
| `src/com/rtsf/RtsfWebUi.java` | Embedded `HttpServer` localhost dashboard on port `8080` |
| `build.bat` | Compiles all Java sources into `out/` (auto-detects Microsoft OpenJDK 21) |
| `run-ui.bat` | Builds (if needed) and launches `RtsfWebUi` at `http://127.0.0.1:8080/` |

---

## Requirements

* **Java 21+** (JDK 21, e.g., Microsoft Build of OpenJDK 21)
* No external libraries or build tools required (uses standard `java.net`, `java.nio`, `java.security`, and `com.sun.net.httpserver`).

---

## Quick Start

### 1. Build
```bat
.\build.bat
```

### 2. Launch the Localhost Web UI
```bat
.\run-ui.bat
```
Open **`http://127.0.0.1:8080/`** in your browser.

The dashboard provides:
* **Server Control:** Start/stop `RtsfServer` on port `9000` (with `SO_REUSEADDR` enabled).
* **Served Files (`work/served/`):** Generate random test files, upload files, delete individual files, or clear all files and state.
* **Transfer Runner:** 1-click presets (**Clean Signed**, **3-Drop Resume**, **Unsigned**) with live progress bar, wire overhead `%`, and `RTSF_STATS`.
* **Offline Verifier & Tamper Lab:** Verify chains + file (`RtsfVerify`) and test tamper detection on isolated copies (`Flip Receipt Hash`, `Flip Server Link`, `Truncate Receipts`, `Truncate Chain`, `Corrupt Data Byte`).
* **Live Logs & Chain Inspector:** Color-coded logs with `Auto-scroll` toggle and a batch-by-batch `GENESIS` / `R.sig` ↔ `S.sig` cross-link table.
* **Light / Dark Theme:** Defaults to Light theme with a header toggle saved in `localStorage`.

---

## CLI Usage

### Server
```powershell
java -cp out com.rtsf.RtsfServer [--bind 127.0.0.1] [--port 9000] [--root work\served] [--state work\state] [--quiet]
```

### Client
```powershell
java -cp out com.rtsf.RtsfClient --file NAME --out PATH [options]
```
Options:
* `--host ADDR` — server address (default `127.0.0.1`)
* `--port PORT` — server TCP port (default `9000`)
* `--unsigned` — baseline transfer without receipts or hashing
* `--drop-after N` — inject a disconnect after `N` chunks per session (signed mode only)
* `--drops K` — number of sessions that inject a disconnect (default `1`)
* `--max-retries N` — reconnect budget (default `20`; `0` stops after the first drop)
* `--fresh` — delete local `.rtsf` and `.part` files before starting
* `--quiet` — suppress progress logging

### Verifier
```powershell
java -cp out com.rtsf.RtsfVerify --receipts PATH.rtsf --chain PATH.chain [--file PATH] [--quiet]
```
Exits `0` (`RESULT: OK`) on valid chains/files and `1` (`RESULT: FAILED`) on tampering or truncation.

---

## Protocol & Chaining Summary

* **Frame Header (12 bytes, big-endian):** `magic "RTSF" (4) | type (1) | flags (1) | reserved (2) | payload length (4)`
* **Message Types:** `HELLO (1)`, `HELLO_OK (2)`, `BATCH (3)`, `RECEIPT (4)`, `RECORD (5)`, `DONE (6)`, `ERROR (7)`
* **Genesis (`RTSF-G1`):** `id = SHA-256("RTSF-G1|<name_hex>|<size>|<chunk>|<batch>")`
* **Client Receipt (`RTSF-R1`):** `sig = SHA-256("RTSF-R1|<genesis_id>|<i>|<end>|<rh>|<prev>")` (stores `srv = S.sig`)
* **Server Record (`RTSF-S1`):** `sig = SHA-256("RTSF-S1|<genesis_id>|<i>|<end>|<rh>|<cr>|<prev>")` (stores `cr = R.sig`)
