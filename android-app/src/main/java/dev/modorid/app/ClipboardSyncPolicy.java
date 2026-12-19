package dev.modorid.app;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Pure-Java opt-in, text-only clipboard synchronization policy ({@code REQ-13}, {@code T-08}).
 *
 * <p>Disabled by default. Accepts strictly bounded UTF-8 {@code text/plain} payloads up to
 * {@value #MAX_CLIPBOARD_BYTES} bytes, rejects rich media/binary/NUL/oversized data, strips unsafe
 * ASCII control characters on outgoing text, and never exposes clipboard content in
 * {@link #toString()} or drop reason codes.
 */
public final class ClipboardSyncPolicy {
    public static final int MAX_CLIPBOARD_BYTES = 65_536;
    public static final String MIME_TEXT_PLAIN = "text/plain";

    public static final String DROP_DISABLED = "DISABLED";
    public static final String DROP_NON_TEXT_MIME = "NON_TEXT_MIME";
    public static final String DROP_EMPTY = "EMPTY";
    public static final String DROP_INVALID_UTF8 = "INVALID_UTF8";
    public static final String DROP_BINARY_REJECTED = "BINARY_REJECTED";
    public static final String DROP_EMPTY_AFTER_STRIP = "EMPTY_AFTER_STRIP";
    public static final String DROP_EXCEEDS_MAX_BYTES = "EXCEEDS_MAX_BYTES";

    private final AtomicBoolean enabled = new AtomicBoolean(false);

    /** Immutable validation outcome that never leaks clipboard plaintext in {@link #toString()}. */
    public static final class SanitizedClipboardResult {
        private final boolean accepted;
        private final String dropReason;
        private final byte[] utf8Bytes;
        private final int byteLength;

        private SanitizedClipboardResult(boolean accepted, String dropReason, byte[] utf8Bytes) {
            this.accepted = accepted;
            this.dropReason = dropReason;
            if (accepted && utf8Bytes != null) {
                this.utf8Bytes = utf8Bytes.clone();
                this.byteLength = utf8Bytes.length;
            } else {
                this.utf8Bytes = null;
                this.byteLength = 0;
            }
        }

        static SanitizedClipboardResult accept(byte[] utf8Bytes) {
            return new SanitizedClipboardResult(true, null, utf8Bytes);
        }

        static SanitizedClipboardResult drop(String reasonCode) {
            return new SanitizedClipboardResult(false, reasonCode, null);
        }

        public boolean isAccepted() {
            return accepted;
        }

        public String getDropReason() {
            return dropReason;
        }

        /** Returns a defensive copy of sanitized UTF-8 bytes, or {@code null} if dropped. */
        public byte[] getUtf8Bytes() {
            return utf8Bytes == null ? null : utf8Bytes.clone();
        }

        public int getByteLength() {
            return byteLength;
        }

        /** Overwrites the retained byte buffer inside this result instance. */
        public void wipe() {
            if (utf8Bytes != null) {
                Arrays.fill(utf8Bytes, (byte) 0);
            }
        }

        @Override
        public String toString() {
            return "SanitizedClipboardResult{accepted=" + accepted
                    + ", dropReason=" + dropReason
                    + ", byteLength=" + byteLength + "}";
        }
    }

    public boolean isEnabled() {
        return enabled.get();
    }

    public void setEnabled(boolean enabled) {
        this.enabled.set(enabled);
    }

    /** Validates and strips outgoing plain text prior to encrypted transport transmission. */
    public SanitizedClipboardResult prepareOutgoingText(String mimeType, String rawText) {
        if (!enabled.get()) {
            return SanitizedClipboardResult.drop(DROP_DISABLED);
        }
        if (mimeType == null || !MIME_TEXT_PLAIN.equalsIgnoreCase(mimeType.trim())) {
            return SanitizedClipboardResult.drop(DROP_NON_TEXT_MIME);
        }
        if (rawText == null || rawText.isEmpty()) {
            return SanitizedClipboardResult.drop(DROP_EMPTY);
        }

        StringBuilder cleaned = new StringBuilder(Math.min(rawText.length(), MAX_CLIPBOARD_BYTES));
        int utf8ByteCount = 0;
        for (int i = 0; i < rawText.length(); i++) {
            char c = rawText.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= rawText.length() || !Character.isLowSurrogate(rawText.charAt(i + 1))) {
                    return SanitizedClipboardResult.drop(DROP_INVALID_UTF8);
                }
                char low = rawText.charAt(++i);
                utf8ByteCount += 4;
                if (utf8ByteCount > MAX_CLIPBOARD_BYTES) {
                    return SanitizedClipboardResult.drop(DROP_EXCEEDS_MAX_BYTES);
                }
                cleaned.append(c).append(low);
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                return SanitizedClipboardResult.drop(DROP_INVALID_UTF8);
            }
            if (isUnsafeControlChar(c)) {
                continue;
            }
            utf8ByteCount += utf8LengthOfBmpChar(c);
            if (utf8ByteCount > MAX_CLIPBOARD_BYTES) {
                return SanitizedClipboardResult.drop(DROP_EXCEEDS_MAX_BYTES);
            }
            cleaned.append(c);
        }

        if (cleaned.length() == 0) {
            return SanitizedClipboardResult.drop(DROP_EMPTY_AFTER_STRIP);
        }
        byte[] utf8 = cleaned.toString().getBytes(StandardCharsets.UTF_8);
        if (utf8.length > MAX_CLIPBOARD_BYTES) {
            Arrays.fill(utf8, (byte) 0);
            return SanitizedClipboardResult.drop(DROP_EXCEEDS_MAX_BYTES);
        }
        try {
            return SanitizedClipboardResult.accept(utf8);
        } finally {
            Arrays.fill(utf8, (byte) 0);
        }
    }

    /** Validates incoming UTF-8 plain text bytes from an authenticated peer. */
    public SanitizedClipboardResult prepareIncomingBytes(byte[] payload) {
        if (!enabled.get()) {
            return SanitizedClipboardResult.drop(DROP_DISABLED);
        }
        if (payload == null || payload.length == 0) {
            return SanitizedClipboardResult.drop(DROP_EMPTY);
        }
        if (payload.length > MAX_CLIPBOARD_BYTES) {
            return SanitizedClipboardResult.drop(DROP_EXCEEDS_MAX_BYTES);
        }
        for (byte b : payload) {
            if (b == 0x00) {
                return SanitizedClipboardResult.drop(DROP_BINARY_REJECTED);
            }
        }

        CharsetDecoder decoder = StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        CharBuffer decoded;
        try {
            decoded = decoder.decode(ByteBuffer.wrap(payload));
        } catch (CharacterCodingException invalid) {
            return SanitizedClipboardResult.drop(DROP_INVALID_UTF8);
        }

        for (int i = 0; i < decoded.length(); i++) {
            char c = decoded.charAt(i);
            if (isUnsafeControlChar(c)) {
                return SanitizedClipboardResult.drop(DROP_BINARY_REJECTED);
            }
        }
        return SanitizedClipboardResult.accept(payload);
    }

    @Override
    public String toString() {
        return "ClipboardSyncPolicy{enabled=" + enabled.get()
                + ", maxBytes=" + MAX_CLIPBOARD_BYTES + "}";
    }

    private static boolean isUnsafeControlChar(char c) {
        return (c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0x7F;
    }

    private static int utf8LengthOfBmpChar(char c) {
        if (c <= 0x7F) {
            return 1;
        }
        if (c <= 0x7FF) {
            return 2;
        }
        return 3;
    }
}
