package com.rtsf;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

/**
 * Framed binary wire protocol matching src/proto.c.
 */
public final class RtsfProto {
    private RtsfProto() {}

    public static final class WireCounter {
        public long tx;
        public long rx;
    }

    public static final class Frame {
        public final byte type;
        public final byte[] payload;

        public Frame(byte type, byte[] payload) {
            this.type = type;
            this.payload = payload;
        }
    }

    public static final class HelloMessage {
        public byte flags;
        public String name;
        public Receipt token;
    }

    public static final class HelloOkMessage {
        public byte flags;
        public Genesis genesis;
    }

    public static final class BatchMessage {
        public int seq;
        public int nchunks;
        public long end;
        public byte[] data;
        public int dataOffset;
        public int dataLength;
    }

    public static void sendMsg(OutputStream out, byte type, byte[] payload, WireCounter counter) throws IOException {
        int len = payload == null ? 0 : payload.length;
        if (len > RtsfConstants.MAX_FRAME) {
            throw new IOException("Frame too large: " + len);
        }
        ByteBuffer hdr = ByteBuffer.allocate(RtsfConstants.FRAME_HDR_SIZE).order(ByteOrder.BIG_ENDIAN);
        hdr.putInt(RtsfConstants.FRAME_MAGIC);
        hdr.put(type);
        hdr.put((byte) 0);
        hdr.putShort((short) 0);
        hdr.putInt(len);
        out.write(hdr.array());
        if (counter != null) counter.tx += RtsfConstants.FRAME_HDR_SIZE;
        if (len > 0) {
            out.write(payload);
            if (counter != null) counter.tx += len;
        }
        out.flush();
    }

    public static Frame recvMsg(InputStream in, WireCounter counter) throws IOException {
        byte[] hdr = readExactOrEof(in, RtsfConstants.FRAME_HDR_SIZE, counter);
        if (hdr == null) {
            return null; // clean EOF
        }
        ByteBuffer bb = ByteBuffer.wrap(hdr).order(ByteOrder.BIG_ENDIAN);
        int magic = bb.getInt();
        if (magic != RtsfConstants.FRAME_MAGIC) {
            throw new IOException("Bad frame magic");
        }
        byte type = bb.get();
        bb.get(); // flags
        bb.getShort(); // reserved
        int plen = bb.getInt();
        if (plen < 0 || plen > RtsfConstants.MAX_FRAME) {
            throw new IOException("Invalid payload length: " + plen);
        }
        byte[] payload = new byte[plen];
        if (plen > 0) {
            readExact(in, payload, plen, counter);
        }
        return new Frame(type, payload);
    }

    private static byte[] readExactOrEof(InputStream in, int len, WireCounter counter) throws IOException {
        byte[] buf = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n < 0) {
                if (off == 0) return null;
                throw new EOFException("Truncated frame header");
            }
            off += n;
            if (counter != null) counter.rx += n;
        }
        return buf;
    }

    private static void readExact(InputStream in, byte[] dst, int len, WireCounter counter) throws IOException {
        int off = 0;
        while (off < len) {
            int n = in.read(dst, off, len - off);
            if (n < 0) {
                throw new EOFException("Unexpected EOF in frame payload");
            }
            off += n;
            if (counter != null) counter.rx += n;
        }
    }

    public static void sendError(OutputStream out, int code, String msg) throws IOException {
        byte[] msgBytes = msg == null ? new byte[0] : msg.getBytes(StandardCharsets.UTF_8);
        int n = Math.min(msgBytes.length, 511);
        ByteBuffer bb = ByteBuffer.allocate(RtsfConstants.ERROR_FIXED + n).order(ByteOrder.BIG_ENDIAN);
        bb.putInt(code);
        bb.putShort((short) n);
        bb.putShort((short) 0);
        bb.put(msgBytes, 0, n);
        sendMsg(out, RtsfConstants.MSG_ERROR, bb.array(), null);
    }

    public static String parseError(byte[] payload) {
        if (payload == null || payload.length < RtsfConstants.ERROR_FIXED) {
            return "unknown error";
        }
        ByteBuffer bb = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN);
        bb.getInt(); // code
        int n = bb.getShort() & 0xFFFF;
        if (n > payload.length - RtsfConstants.ERROR_FIXED) {
            return "malformed error";
        }
        return new String(payload, RtsfConstants.ERROR_FIXED, n, StandardCharsets.UTF_8);
    }

    public static byte[] helloEncode(byte flags, String name, Receipt token) {
        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
        if (nameBytes.length > RtsfConstants.MAX_NAME) {
            throw new IllegalArgumentException("Name too long");
        }
        ByteBuffer bb = ByteBuffer.allocate(RtsfConstants.HELLO_FIXED + nameBytes.length).order(ByteOrder.BIG_ENDIAN);
        bb.put(flags);
        bb.put((byte) nameBytes.length);
        bb.putShort((short) 0);
        if (token != null) {
            bb.putInt(token.seq);
            bb.putLong(token.end);
            bb.put(token.rh, 0, RtsfConstants.HASH_BYTES);
            bb.put(token.sig, 0, RtsfConstants.HASH_BYTES);
        } else {
            bb.position(RtsfConstants.HELLO_FIXED);
        }
        bb.put(nameBytes);
        return bb.array();
    }

    public static HelloMessage helloDecode(byte[] payload) throws IOException {
        if (payload == null || payload.length < RtsfConstants.HELLO_FIXED) {
            throw new IOException("Malformed HELLO");
        }
        int nameLen = payload[1] & 0xFF;
        if (payload.length != RtsfConstants.HELLO_FIXED + nameLen || nameLen > RtsfConstants.MAX_NAME) {
            throw new IOException("Malformed HELLO length");
        }
        for (int i = RtsfConstants.HELLO_FIXED; i < payload.length; i++) {
            if (payload[i] == 0) {
                throw new IOException("NUL byte in HELLO name");
            }
        }
        ByteBuffer bb = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN);
        HelloMessage msg = new HelloMessage();
        msg.flags = bb.get();
        bb.get(); // nameLen
        bb.getShort();
        Receipt token = new Receipt();
        token.seq = bb.getInt();
        token.end = bb.getLong();
        bb.get(token.rh);
        bb.get(token.sig);
        msg.token = token;
        msg.name = new String(payload, RtsfConstants.HELLO_FIXED, nameLen, StandardCharsets.UTF_8);
        return msg;
    }

    public static byte[] helloOkEncode(byte flags, Genesis g) {
        ByteBuffer bb = ByteBuffer.allocate(RtsfConstants.HELLO_OK_SIZE).order(ByteOrder.BIG_ENDIAN);
        bb.put(flags);
        bb.put((byte) 0);
        bb.putShort((short) 0);
        bb.putLong(g.size);
        bb.putInt(g.chunkSize);
        bb.putInt(g.batchChunks);
        bb.put(g.id, 0, RtsfConstants.HASH_BYTES);
        return bb.array();
    }

    public static HelloOkMessage helloOkDecode(byte[] payload, String name) throws IOException {
        if (payload == null || payload.length != RtsfConstants.HELLO_OK_SIZE) {
            throw new IOException("Malformed HELLO_OK");
        }
        ByteBuffer bb = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN);
        HelloOkMessage msg = new HelloOkMessage();
        msg.flags = bb.get();
        bb.get();
        bb.getShort();
        long size = bb.getLong();
        int chunkSize = bb.getInt();
        int batchChunks = bb.getInt();
        byte[] id = new byte[RtsfConstants.HASH_BYTES];
        bb.get(id);
        msg.genesis = new Genesis(name, size, chunkSize, batchChunks, id);
        return msg;
    }

    public static byte[] batchEncodeHeader(int seq, int nchunks, long end, int dataLen) {
        byte[] dst = new byte[RtsfConstants.BATCH_FIXED + dataLen];
        ByteBuffer bb = ByteBuffer.wrap(dst).order(ByteOrder.BIG_ENDIAN);
        bb.putInt(seq);
        bb.putInt(nchunks);
        bb.putLong(end);
        return dst;
    }

    public static BatchMessage batchDecode(byte[] payload) throws IOException {
        if (payload == null || payload.length < RtsfConstants.BATCH_FIXED) {
            throw new IOException("Malformed BATCH");
        }
        ByteBuffer bb = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN);
        BatchMessage msg = new BatchMessage();
        msg.seq = bb.getInt();
        msg.nchunks = bb.getInt();
        msg.end = bb.getLong();
        msg.data = payload;
        msg.dataOffset = RtsfConstants.BATCH_FIXED;
        msg.dataLength = payload.length - RtsfConstants.BATCH_FIXED;
        return msg;
    }

    public static byte[] receiptEncode(Receipt r) {
        ByteBuffer bb = ByteBuffer.allocate(RtsfConstants.RECEIPT_SIZE).order(ByteOrder.BIG_ENDIAN);
        bb.putInt(r.seq);
        bb.putInt(0);
        bb.putLong(r.end);
        bb.put(r.rh, 0, RtsfConstants.HASH_BYTES);
        bb.put(r.prev, 0, RtsfConstants.HASH_BYTES);
        bb.put(r.sig, 0, RtsfConstants.HASH_BYTES);
        return bb.array();
    }

    public static Receipt receiptDecode(byte[] payload) throws IOException {
        if (payload == null || payload.length != RtsfConstants.RECEIPT_SIZE) {
            throw new IOException("Malformed RECEIPT");
        }
        ByteBuffer bb = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN);
        Receipt r = new Receipt();
        r.seq = bb.getInt();
        bb.getInt();
        r.end = bb.getLong();
        bb.get(r.rh);
        bb.get(r.prev);
        bb.get(r.sig);
        return r;
    }

    public static byte[] recordEncode(ServerRecord r) {
        ByteBuffer bb = ByteBuffer.allocate(RtsfConstants.RECORD_SIZE).order(ByteOrder.BIG_ENDIAN);
        bb.putInt(r.seq);
        bb.putInt(0);
        bb.putLong(r.end);
        bb.put(r.rh, 0, RtsfConstants.HASH_BYTES);
        bb.put(r.cr, 0, RtsfConstants.HASH_BYTES);
        bb.put(r.prev, 0, RtsfConstants.HASH_BYTES);
        bb.put(r.sig, 0, RtsfConstants.HASH_BYTES);
        return bb.array();
    }

    public static ServerRecord recordDecode(byte[] payload) throws IOException {
        if (payload == null || payload.length != RtsfConstants.RECORD_SIZE) {
            throw new IOException("Malformed RECORD");
        }
        ByteBuffer bb = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN);
        ServerRecord r = new ServerRecord();
        r.seq = bb.getInt();
        bb.getInt();
        r.end = bb.getLong();
        bb.get(r.rh);
        bb.get(r.cr);
        bb.get(r.prev);
        bb.get(r.sig);
        return r;
    }

    public static byte[] doneEncode(long end) {
        ByteBuffer bb = ByteBuffer.allocate(RtsfConstants.DONE_SIZE).order(ByteOrder.BIG_ENDIAN);
        bb.putLong(end);
        return bb.array();
    }

    public static long doneDecode(byte[] payload) throws IOException {
        if (payload == null || payload.length != RtsfConstants.DONE_SIZE) {
            throw new IOException("Malformed DONE");
        }
        return ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN).getLong();
    }
}
