package dev.modorid.helper;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Objects;

/**
 * Canonical 5-byte big-endian stream envelope defined in {@code protocol-spec/FRAMING.md}.
 *
 * <pre>
 * [0]    channel_id  (u8: 0x01=VIDEO, 0x02=INPUT, 0x03=CONTROL)
 * [1..5] payload_len (u32 big-endian, unprefixed FlatBuffers buffer length)
 * [5..]  payload     (payload_len bytes)
 * </pre>
 *
 * <p>Diagnostic messages intentionally omit raw payload bytes ({@code T-08}).
 */
public final class WireFraming {
    public static final int HEADER_LEN = 5;

    public static final byte CHANNEL_VIDEO = 0x01;
    public static final byte CHANNEL_INPUT = 0x02;
    public static final byte CHANNEL_CONTROL = 0x03;

    public static final int MAX_VIDEO_PAYLOAD = 4 * 1024 * 1024;
    public static final int MAX_INPUT_PAYLOAD = 63;
    public static final int MAX_CONTROL_PAYLOAD = 4096;

    public static final int PROTOCOL_VERSION = 1;

    private WireFraming() {
    }

    /** Immutable framed message carrying a channel ID and defensive copy of payload bytes. */
    public static final class Frame {
        private final byte channel;
        private final byte[] payload;

        public Frame(byte channel, byte[] payload) {
            Objects.requireNonNull(payload, "payload");
            int max = maxPayloadFor(channel);
            validatePayloadLength(channel, payload.length, max);
            this.channel = channel;
            this.payload = payload.clone();
        }

        private Frame(byte channel, byte[] ownedPayload, boolean owned) {
            this.channel = channel;
            this.payload = owned ? ownedPayload : ownedPayload.clone();
        }

        public byte channel() {
            return channel;
        }

        public int payloadLength() {
            return payload.length;
        }

        public byte[] payload() {
            return payload.clone();
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof Frame other)) {
                return false;
            }
            return channel == other.channel && Arrays.equals(payload, other.payload);
        }

        @Override
        public int hashCode() {
            return 31 * Byte.hashCode(channel) + Arrays.hashCode(payload);
        }

        @Override
        public String toString() {
            return "Frame{channel=" + formatChannel(channel) + ", length=" + payload.length + "}";
        }
    }

    /**
     * Returns the hard maximum payload length in bytes for {@code channel}.
     *
     * @throws IllegalArgumentException if {@code channel} is not in {@code {0x01, 0x02, 0x03}}
     */
    public static int maxPayloadFor(byte channel) {
        return switch (channel) {
            case CHANNEL_VIDEO -> MAX_VIDEO_PAYLOAD;
            case CHANNEL_INPUT -> MAX_INPUT_PAYLOAD;
            case CHANNEL_CONTROL -> MAX_CONTROL_PAYLOAD;
            default -> throw new IllegalArgumentException(
                    "unknown channel id: " + formatChannel(channel));
        };
    }

    /**
     * Validates channel and payload bounds, writes the 5-byte big-endian header and payload, and
     * flushes {@code out}.
     */
    public static void writeFrame(OutputStream out, byte channel, byte[] payload)
            throws IOException {
        Objects.requireNonNull(out, "out");
        Objects.requireNonNull(payload, "payload");
        int max = maxPayloadFor(channel);
        validatePayloadLength(channel, payload.length, max);

        int len = payload.length;
        byte[] header = new byte[HEADER_LEN];
        header[0] = channel;
        header[1] = (byte) ((len >>> 24) & 0xFF);
        header[2] = (byte) ((len >>> 16) & 0xFF);
        header[3] = (byte) ((len >>> 8) & 0xFF);
        header[4] = (byte) (len & 0xFF);

        out.write(header);
        out.write(payload);
        out.flush();
    }

    /**
     * Reads one framed message from {@code in}.
     *
     * <p>Returns {@code null} on clean EOF before header byte 0. Throws {@link EOFException} on
     * mid-header or mid-payload truncation, and throws {@link IOException} on unknown channels,
     * zero-length payloads, or oversized lengths strictly <em>before</em> allocating the payload
     * buffer.
     */
    public static Frame readFrame(InputStream in) throws IOException {
        Objects.requireNonNull(in, "in");
        int first = in.read();
        if (first == -1) {
            return null;
        }

        byte[] header = new byte[HEADER_LEN];
        header[0] = (byte) first;
        readFully(in, header, 1, HEADER_LEN - 1, "truncated frame header");

        byte channel = header[0];
        final int max;
        try {
            max = maxPayloadFor(channel);
        } catch (IllegalArgumentException e) {
            throw new IOException(e.getMessage(), e);
        }

        // Java int is signed; unsigned lengths >= 0x8000_0000 become negative and are rejected.
        int payloadLen = ((header[1] & 0xFF) << 24)
                | ((header[2] & 0xFF) << 16)
                | ((header[3] & 0xFF) << 8)
                | (header[4] & 0xFF);

        if (payloadLen == 0) {
            throw new IOException(
                    "zero-length payload rejected for channel " + formatChannel(channel));
        }
        if (payloadLen < 0) {
            throw new IOException(
                    "oversized payload length (u32 >= 2 GiB) rejected for channel "
                            + formatChannel(channel));
        }
        if (payloadLen > max) {
            throw new IOException(
                    "payload length " + payloadLen + " exceeds max " + max
                            + " for channel " + formatChannel(channel));
        }

        byte[] payload = new byte[payloadLen];
        readFully(in, payload, 0, payloadLen,
                "truncated frame payload for channel " + formatChannel(channel)
                        + " (expected " + payloadLen + " bytes)");
        return new Frame(channel, payload, true);
    }

    private static void validatePayloadLength(byte channel, int length, int max) {
        if (length <= 0) {
            throw new IllegalArgumentException(
                    "payload length must be positive for channel " + formatChannel(channel));
        }
        if (length > max) {
            throw new IllegalArgumentException(
                    "payload length " + length + " exceeds max " + max
                            + " for channel " + formatChannel(channel));
        }
    }

    private static void readFully(
            InputStream in, byte[] buffer, int offset, int length, String eofMessage)
            throws IOException {
        int remaining = length;
        int pos = offset;
        while (remaining > 0) {
            int n = in.read(buffer, pos, remaining);
            if (n == -1) {
                throw new EOFException(eofMessage);
            }
            pos += n;
            remaining -= n;
        }
    }

    private static String formatChannel(byte channel) {
        return String.format("0x%02x", channel & 0xFF);
    }
}
