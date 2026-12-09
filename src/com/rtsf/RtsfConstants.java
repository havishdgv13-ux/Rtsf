package com.rtsf;

/**
 * Project-wide constants matching src/rtsf.h.
 */
public final class RtsfConstants {
    private RtsfConstants() {}

    public static final int CHUNK_SIZE = 1024 * 1024; // 1 MiB
    public static final int BATCH_CHUNKS = 4;
    public static final long BATCH_BYTES = (long) CHUNK_SIZE * BATCH_CHUNKS; // 4 MiB
    public static final int MAX_NAME = 255;
    public static final int HASH_BYTES = 32;
    public static final int HEX_CHARS = HASH_BYTES * 2;
    public static final int DEFAULT_PORT = 9000;
    public static final int DEFAULT_UI_PORT = 8080;
    public static final int MAX_FRAME = 16 * 1024 * 1024;

    public static final String RECEIPT_VERSION = "RTSF-R1";
    public static final String RECORD_VERSION = "RTSF-S1";
    public static final String GENESIS_VERSION = "RTSF-G1";

    // Wire frame constants
    public static final int FRAME_MAGIC = 0x52545346; // "RTSF"
    public static final int FRAME_HDR_SIZE = 12;

    // Message types
    public static final byte MSG_HELLO = 1;
    public static final byte MSG_HELLO_OK = 2;
    public static final byte MSG_BATCH = 3;
    public static final byte MSG_RECEIPT = 4;
    public static final byte MSG_RECORD = 5;
    public static final byte MSG_DONE = 6;
    public static final byte MSG_ERROR = 7;

    // Payload sizes
    public static final int HELLO_FIXED = 80;
    public static final int HELLO_OK_SIZE = 52;
    public static final int BATCH_FIXED = 16;
    public static final int RECEIPT_SIZE = 112;
    public static final int RECORD_SIZE = 144;
    public static final int DONE_SIZE = 8;
    public static final int ERROR_FIXED = 8;

    // Hello flags
    public static final byte HELLO_HAS_TOKEN = 0x01;
    public static final byte HELLO_UNSIGNED = 0x02;
    public static final byte HELLO_OK_UNSIGNED = 0x01;

    // Error codes
    public static final int ERR_PROTOCOL = 1;
    public static final int ERR_NOT_FOUND = 2;
    public static final int ERR_STATE = 3;
    public static final int ERR_IO = 4;
    public static final int ERR_REFUSED = 5;
}
