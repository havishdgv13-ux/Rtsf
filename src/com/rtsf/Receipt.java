package com.rtsf;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Client-side receipt for a single batch.
 */
public final class Receipt {
    private static final Pattern LINE_PATTERN = Pattern.compile(
            "^R\\|i=([0-9]+)\\|end=([0-9]+)\\|rh=([0-9a-f]{64})\\|prev=([0-9a-f]{64})\\|sig=([0-9a-f]{64})\\|srv=([0-9a-f]{64})$"
    );

    public int seq;
    public long end;
    public byte[] rh;
    public byte[] prev;
    public byte[] sig;
    public byte[] srv;

    public Receipt() {
        this.rh = new byte[RtsfConstants.HASH_BYTES];
        this.prev = new byte[RtsfConstants.HASH_BYTES];
        this.sig = new byte[RtsfConstants.HASH_BYTES];
        this.srv = new byte[RtsfConstants.HASH_BYTES];
    }

    public Receipt copy() {
        Receipt r = new Receipt();
        r.seq = this.seq;
        r.end = this.end;
        r.rh = this.rh.clone();
        r.prev = this.prev.clone();
        r.sig = this.sig.clone();
        r.srv = this.srv.clone();
        return r;
    }

    public byte[] computeSig(Genesis g) {
        String canon = String.format("%s|%s|%s|%d|%s|%s",
                RtsfConstants.RECEIPT_VERSION,
                RtsfUtil.toHex(g.id),
                Integer.toUnsignedString(seq),
                end,
                RtsfUtil.toHex(rh),
                RtsfUtil.toHex(prev));
        return RtsfUtil.sha256(canon);
    }

    public String toLine() {
        return String.format("R|i=%s|end=%d|rh=%s|prev=%s|sig=%s|srv=%s",
                Integer.toUnsignedString(seq),
                end,
                RtsfUtil.toHex(rh),
                RtsfUtil.toHex(prev),
                RtsfUtil.toHex(sig),
                RtsfUtil.toHex(srv));
    }

    public static Receipt parseLine(String line) {
        Matcher m = LINE_PATTERN.matcher(line);
        if (!m.matches()) {
            throw new IllegalArgumentException("Malformed receipt line");
        }
        Receipt r = new Receipt();
        r.seq = Integer.parseUnsignedInt(m.group(1));
        r.end = Long.parseUnsignedLong(m.group(2));
        r.rh = RtsfUtil.fromHex(m.group(3), RtsfConstants.HASH_BYTES);
        r.prev = RtsfUtil.fromHex(m.group(4), RtsfConstants.HASH_BYTES);
        r.sig = RtsfUtil.fromHex(m.group(5), RtsfConstants.HASH_BYTES);
        r.srv = RtsfUtil.fromHex(m.group(6), RtsfConstants.HASH_BYTES);
        return r;
    }
}
