package com.rtsf;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Server-side delivery record for a single batch.
 */
public final class ServerRecord {
    private static final Pattern LINE_PATTERN = Pattern.compile(
            "^S\\|i=([0-9]+)\\|end=([0-9]+)\\|rh=([0-9a-f]{64})\\|cr=([0-9a-f]{64})\\|prev=([0-9a-f]{64})\\|sig=([0-9a-f]{64})$"
    );

    public int seq;
    public long end;
    public byte[] rh;
    public byte[] cr;
    public byte[] prev;
    public byte[] sig;

    public ServerRecord() {
        this.rh = new byte[RtsfConstants.HASH_BYTES];
        this.cr = new byte[RtsfConstants.HASH_BYTES];
        this.prev = new byte[RtsfConstants.HASH_BYTES];
        this.sig = new byte[RtsfConstants.HASH_BYTES];
    }

    public ServerRecord copy() {
        ServerRecord r = new ServerRecord();
        r.seq = this.seq;
        r.end = this.end;
        r.rh = this.rh.clone();
        r.cr = this.cr.clone();
        r.prev = this.prev.clone();
        r.sig = this.sig.clone();
        return r;
    }

    public byte[] computeSig(Genesis g) {
        String canon = String.format("%s|%s|%s|%d|%s|%s|%s",
                RtsfConstants.RECORD_VERSION,
                RtsfUtil.toHex(g.id),
                Integer.toUnsignedString(seq),
                end,
                RtsfUtil.toHex(rh),
                RtsfUtil.toHex(cr),
                RtsfUtil.toHex(prev));
        return RtsfUtil.sha256(canon);
    }

    public String toLine() {
        return String.format("S|i=%s|end=%d|rh=%s|cr=%s|prev=%s|sig=%s",
                Integer.toUnsignedString(seq),
                end,
                RtsfUtil.toHex(rh),
                RtsfUtil.toHex(cr),
                RtsfUtil.toHex(prev),
                RtsfUtil.toHex(sig));
    }

    public static ServerRecord parseLine(String line) {
        Matcher m = LINE_PATTERN.matcher(line);
        if (!m.matches()) {
            throw new IllegalArgumentException("Malformed server record line");
        }
        ServerRecord r = new ServerRecord();
        r.seq = Integer.parseUnsignedInt(m.group(1));
        r.end = Long.parseUnsignedLong(m.group(2));
        r.rh = RtsfUtil.fromHex(m.group(3), RtsfConstants.HASH_BYTES);
        r.cr = RtsfUtil.fromHex(m.group(4), RtsfConstants.HASH_BYTES);
        r.prev = RtsfUtil.fromHex(m.group(5), RtsfConstants.HASH_BYTES);
        r.sig = RtsfUtil.fromHex(m.group(6), RtsfConstants.HASH_BYTES);
        return r;
    }
}
