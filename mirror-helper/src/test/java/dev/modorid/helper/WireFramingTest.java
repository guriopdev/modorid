package dev.modorid.helper;

import Modorid.Protocol.CapabilityFlags;
import Modorid.Protocol.CodecId;
import Modorid.Protocol.ControlMessage;
import Modorid.Protocol.ControlPayload;
import Modorid.Protocol.DisconnectReason;
import Modorid.Protocol.InputEventType;
import Modorid.Protocol.InputModifier;
import Modorid.Protocol.InputPacket;
import Modorid.Protocol.ScreenState;
import Modorid.Protocol.VideoFlags;
import Modorid.Protocol.VideoFrame;
import com.google.flatbuffers.FlatBufferBuilder;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * Zero-dependency verification runner for {@link WireFraming} and {@link ProtocolCodec}.
 *
 * <p>Accepts an optional CLI argument pointing to a temporary {@code flatc --binary}-generated
 * {@code InputPacket} file for cross-compiler wire interoperability verification.
 */
public final class WireFramingTest {
    private static int passed = 0;

    private WireFramingTest() {
    }

    public static void main(String[] args) throws Exception {
        testExactBigEndianHeaderLayout();
        testCleanEofAndTruncations();
        testTrickleRead();
        testPreAllocationBoundsRejection();
        testWriteFrameValidation();
        testInputPacketRoundTripsAllTypes();
        testVideoFrameEncoding();
        testControlMessageRoundTripsAllKinds();
        testRejectWrongIdentifiersAndSizePrefix();
        testRejectControlPayloadNone();
        testRejectCorruptedStructuralOffsets();
        testDefensiveCopiesAndSafeToString();
        if (args.length > 0) {
            testFlatcBinaryInterop(Path.of(args[0]));
        } else {
            System.out.println("NOTE: no flatc --binary vector path provided; skipping interop step");
        }
        System.out.println("PASS: WireFramingTest (" + passed + " checks passed)");
    }

    private static void testExactBigEndianHeaderLayout() throws IOException {
        byte[] packet = ProtocolCodec.encodeInputPacket(
                InputEventType.KEY, 0, InputModifier.SHIFT, 0.0f, 0.0f, 66L, 123456789L);
        assertEquals(48, packet.length, "standard InputPacket serialized length");
        assertTrue(packet.length < 64, "InputPacket must be strictly < 64 bytes");

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        WireFraming.writeFrame(out, WireFraming.CHANNEL_INPUT, packet);
        byte[] wire = out.toByteArray();

        assertEquals(WireFraming.HEADER_LEN + 48, wire.length, "total framed byte length");
        byte[] expectedHeader = new byte[] {0x02, 0x00, 0x00, 0x00, 0x30};
        assertArrayEquals(
                expectedHeader,
                Arrays.copyOfRange(wire, 0, WireFraming.HEADER_LEN),
                "5-byte big-endian header");
        assertArrayEquals(
                packet,
                Arrays.copyOfRange(wire, WireFraming.HEADER_LEN, wire.length),
                "unprefixed payload bytes follow header");

        WireFraming.Frame read = WireFraming.readFrame(new ByteArrayInputStream(wire));
        assertTrue(read != null, "frame decoded from stream");
        assertEquals(WireFraming.CHANNEL_INPUT, read.channel(), "decoded channel");
        assertArrayEquals(packet, read.payload(), "decoded payload");
        passed++;
    }

    private static void testCleanEofAndTruncations() throws IOException {
        assertTrue(
                WireFraming.readFrame(new ByteArrayInputStream(new byte[0])) == null,
                "clean EOF returns null");

        expectThrows(
                EOFException.class,
                () -> WireFraming.readFrame(new ByteArrayInputStream(new byte[] {0x02, 0x00, 0x00})),
                "truncated 3-byte header throws EOFException");

        byte[] truncatedPayload = new byte[] {0x02, 0x00, 0x00, 0x00, 0x30, 1, 2, 3};
        expectThrows(
                EOFException.class,
                () -> WireFraming.readFrame(new ByteArrayInputStream(truncatedPayload)),
                "truncated payload throws EOFException");
        passed++;
    }

    private static void testTrickleRead() throws IOException {
        byte[] hb = ProtocolCodec.encodeHeartbeat(7L, 999_000L, 84, true, ScreenState.DARK_MIRROR);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        WireFraming.writeFrame(out, WireFraming.CHANNEL_CONTROL, hb);
        byte[] wire = out.toByteArray();

        InputStream oneByteAtATime = new InputStream() {
            private int idx = 0;

            @Override
            public int read() {
                return idx < wire.length ? wire[idx++] & 0xFF : -1;
            }

            @Override
            public int read(byte[] b, int off, int len) {
                if (idx >= wire.length) {
                    return -1;
                }
                b[off] = wire[idx++];
                return 1;
            }
        };

        WireFraming.Frame frame = WireFraming.readFrame(oneByteAtATime);
        assertTrue(frame != null, "trickle frame decoded");
        assertEquals(WireFraming.CHANNEL_CONTROL, frame.channel(), "trickle channel");
        assertArrayEquals(hb, frame.payload(), "trickle payload");
        passed++;
    }

    private static void testPreAllocationBoundsRejection() {
        byte[][] badHeaders = new byte[][] {
                header(0x00, 16),
                header(0x04, 16),
                header(0x99, 16),
                header(WireFraming.CHANNEL_INPUT, 0),
                header(WireFraming.CHANNEL_CONTROL, 0),
                header(WireFraming.CHANNEL_VIDEO, 0),
                header(WireFraming.CHANNEL_INPUT, 64),
                header(WireFraming.CHANNEL_CONTROL, 4097),
                header(WireFraming.CHANNEL_VIDEO, WireFraming.MAX_VIDEO_PAYLOAD + 1),
                header(WireFraming.CHANNEL_VIDEO, 0x8000_0000),
                header(WireFraming.CHANNEL_INPUT, 0xFFFF_FFFF),
        };
        for (byte[] hdr : badHeaders) {
            expectThrows(
                    IOException.class,
                    () -> WireFraming.readFrame(new ByteArrayInputStream(hdr)),
                    "rejected bad header channel=0x" + String.format("%02x", hdr[0] & 0xFF));
        }

        expectThrows(
                IllegalArgumentException.class,
                () -> WireFraming.maxPayloadFor((byte) 0x99),
                "maxPayloadFor rejects unknown channel");
        passed++;
    }

    private static void testWriteFrameValidation() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        expectThrows(
                IllegalArgumentException.class,
                () -> WireFraming.writeFrame(out, (byte) 0x99, new byte[] {1}),
                "writeFrame rejects unknown channel");
        expectThrows(
                IllegalArgumentException.class,
                () -> WireFraming.writeFrame(out, WireFraming.CHANNEL_INPUT, new byte[0]),
                "writeFrame rejects empty payload");
        expectThrows(
                IllegalArgumentException.class,
                () -> WireFraming.writeFrame(out, WireFraming.CHANNEL_INPUT, new byte[64]),
                "writeFrame rejects INPUT >= 64 B");
        expectThrows(
                IllegalArgumentException.class,
                () -> WireFraming.writeFrame(out, WireFraming.CHANNEL_CONTROL, new byte[4097]),
                "writeFrame rejects CONTROL > 4096 B");
        expectThrows(
                IllegalArgumentException.class,
                () -> WireFraming.writeFrame(
                        out, WireFraming.CHANNEL_VIDEO, new byte[WireFraming.MAX_VIDEO_PAYLOAD + 1]),
                "writeFrame rejects VIDEO > 4 MiB");
        assertEquals(0, out.size(), "no bytes written on rejected writeFrame calls");
        passed++;
    }

    private static void testInputPacketRoundTripsAllTypes() throws IOException {
        int[] types = {
                InputEventType.TOUCH_DOWN,
                InputEventType.TOUCH_MOVE,
                InputEventType.TOUCH_UP,
                InputEventType.SCROLL,
                InputEventType.KEY,
        };
        for (int i = 0; i < types.length; i++) {
            int type = types[i];
            int pointerId = type == InputEventType.KEY ? 0 : i;
            int mods = InputModifier.SHIFT | InputModifier.CTRL;
            float x = type == InputEventType.KEY ? 0.0f : 0.25f * (i + 1);
            float y = type == InputEventType.KEY ? 0.0f : -0.5f + 0.1f * i;
            long keycode = type == InputEventType.KEY ? 66L : 0L;
            long ts = 1_000_000L + i;

            byte[] encoded = ProtocolCodec.encodeInputPacket(type, pointerId, mods, x, y, keycode, ts);
            assertEquals(48, encoded.length, "InputPacket size for type " + InputEventType.name(type));
            assertEquals(
                    "MINP",
                    new String(encoded, 4, 4, StandardCharsets.US_ASCII),
                    "MINP identifier");

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            WireFraming.writeFrame(out, WireFraming.CHANNEL_INPUT, encoded);
            WireFraming.Frame frame =
                    WireFraming.readFrame(new ByteArrayInputStream(out.toByteArray()));
            ProtocolCodec.DecodedInput decoded = ProtocolCodec.decodeInputPacket(frame.payload());

            assertEquals(type, decoded.type(), "type round-trip");
            assertEquals(pointerId, decoded.pointerId(), "pointerId round-trip");
            assertEquals(mods, decoded.modifiers(), "modifiers round-trip");
            assertEquals(Float.floatToRawIntBits(x), Float.floatToRawIntBits(decoded.x()), "x round-trip");
            assertEquals(Float.floatToRawIntBits(y), Float.floatToRawIntBits(decoded.y()), "y round-trip");
            assertEquals(keycode, decoded.keycode(), "keycode round-trip");
            assertEquals(ts, decoded.timestampUs(), "timestampUs round-trip");
        }
        passed++;
    }

    private static void testVideoFrameEncoding() throws IOException {
        byte[] nal = new byte[] {0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1F};
        byte[] encoded = ProtocolCodec.encodeVideoFrame(
                42L,
                555_555L,
                true,
                (byte) CodecId.H264,
                (byte) VideoFlags.CONFIG,
                1920,
                1080,
                0,
                1,
                nal);
        assertEquals(
                "MVID",
                new String(encoded, 4, 4, StandardCharsets.US_ASCII),
                "MVID file identifier");

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        WireFraming.writeFrame(out, WireFraming.CHANNEL_VIDEO, encoded);
        WireFraming.Frame frame =
                WireFraming.readFrame(new ByteArrayInputStream(out.toByteArray()));
        ByteBuffer bb = ByteBuffer.wrap(frame.payload()).order(ByteOrder.LITTLE_ENDIAN);
        assertTrue(VideoFrame.VideoFrameBufferHasIdentifier(bb), "VideoFrame identifier verified");
        VideoFrame vf = VideoFrame.getRootAsVideoFrame(bb);
        assertEquals(42L, vf.frameId(), "frameId");
        assertEquals(555_555L, vf.timestampUs(), "timestampUs");
        assertTrue(vf.isKeyframe(), "isKeyframe");
        assertEquals(CodecId.H264, vf.codecId(), "codecId");
        assertEquals(VideoFlags.CONFIG, vf.flags(), "flags");
        assertEquals(1920, vf.width(), "width");
        assertEquals(1080, vf.height(), "height");
        assertEquals(0, vf.fragmentIndex(), "fragmentIndex");
        assertEquals(1, vf.fragmentCount(), "fragmentCount");
        assertEquals(nal.length, vf.payloadLength(), "payloadLength");
        for (int i = 0; i < nal.length; i++) {
            assertEquals(nal[i] & 0xFF, vf.payload(i), "nal byte " + i);
        }
        passed++;
    }

    private static void testControlMessageRoundTripsAllKinds() throws IOException {
        byte[] hash = new byte[] {1, 2, 3, 4, 5, 6, 7, 8};
        byte[] ephKey = new byte[] {9, 10, 11, 12, 13, 14, 15, 16};
        byte[] fp = new byte[] {21, 22, 23, 24};
        byte[] nonce = new byte[] {31, 32, 33, 34, 35, 36};
        ProtocolCodec.Capabilities caps = new ProtocolCodec.Capabilities(
                1920, 1080, 60, CapabilityFlags.H264 | CapabilityFlags.DARK_SCREEN);

        // Full Handshake
        byte[] hsBytes = ProtocolCodec.encodeHandshake(
                WireFraming.PROTOCOL_VERSION, hash, ephKey, fp, caps, nonce);
        ProtocolCodec.DecodedControl hsDecoded = roundTripControl(hsBytes);
        assertEquals(ProtocolCodec.ControlKind.HANDSHAKE, hsDecoded.kind(), "handshake kind");
        ProtocolCodec.HandshakeData hs = hsDecoded.handshake();
        assertEquals(WireFraming.PROTOCOL_VERSION, hs.protocolVersion(), "protocolVersion");
        assertArrayEquals(hash, hs.rotatingBleHash(), "rotatingBleHash");
        assertArrayEquals(ephKey, hs.ephemeralPublicKey(), "ephemeralPublicKey");
        assertArrayEquals(fp, hs.keyIdFingerprint(), "keyIdFingerprint");
        assertEquals(caps, hs.capabilities(), "capabilities");
        assertArrayEquals(nonce, hs.nonce(), "nonce");

        // Minimal Handshake (optional fields null)
        byte[] hsMinBytes = ProtocolCodec.encodeHandshake(
                WireFraming.PROTOCOL_VERSION, hash, ephKey, null, null, null);
        ProtocolCodec.DecodedControl hsMinDecoded = roundTripControl(hsMinBytes);
        assertTrue(hsMinDecoded.handshake().keyIdFingerprint() == null, "null fingerprint");
        assertTrue(hsMinDecoded.handshake().capabilities() == null, "null capabilities");
        assertTrue(hsMinDecoded.handshake().nonce() == null, "null nonce");

        // Heartbeat (including default battery=255)
        byte[] hbBytes = ProtocolCodec.encodeHeartbeat(9L, 42_000L, 255, false, ScreenState.ON);
        ProtocolCodec.DecodedControl hbDecoded = roundTripControl(hbBytes);
        assertEquals(ProtocolCodec.ControlKind.HEARTBEAT, hbDecoded.kind(), "heartbeat kind");
        ProtocolCodec.HeartbeatData hb = hbDecoded.heartbeat();
        assertEquals(9L, hb.sequence(), "hb sequence");
        assertEquals(42_000L, hb.timestampUs(), "hb timestampUs");
        assertEquals(255, hb.batteryPercent(), "hb battery unknown default");
        assertTrue(!hb.isCharging(), "hb isCharging");
        assertEquals(ScreenState.ON, hb.screenState(), "hb screenState");

        // KeyframeRequest
        byte[] krBytes = ProtocolCodec.encodeKeyframeRequest(1001L, 888_000L);
        ProtocolCodec.DecodedControl krDecoded = roundTripControl(krBytes);
        assertEquals(
                ProtocolCodec.ControlKind.KEYFRAME_REQUEST, krDecoded.kind(), "keyframe kind");
        assertEquals(1001L, krDecoded.keyframeRequest().lastReceivedFrameId(), "kr frameId");
        assertEquals(888_000L, krDecoded.keyframeRequest().timestampUs(), "kr timestampUs");

        // DisconnectNotice
        byte[] dnBytes = ProtocolCodec.encodeDisconnectNotice((byte) DisconnectReason.USER_CLOSED);
        ProtocolCodec.DecodedControl dnDecoded = roundTripControl(dnBytes);
        assertEquals(
                ProtocolCodec.ControlKind.DISCONNECT_NOTICE, dnDecoded.kind(), "disconnect kind");
        assertEquals(
                DisconnectReason.USER_CLOSED, dnDecoded.disconnectReason(), "disconnect reason");
        passed++;
    }

    private static void testRejectWrongIdentifiersAndSizePrefix() {
        byte[] videoBuf = ProtocolCodec.encodeVideoFrame(
                1L, 1L, false, (byte) CodecId.H264, (byte) 0, 1280, 720, 0, 1, new byte[] {1, 2});
        expectThrows(
                IllegalArgumentException.class,
                () -> ProtocolCodec.decodeInputPacket(videoBuf),
                "MVID rejected by decodeInputPacket");
        expectThrows(
                IllegalArgumentException.class,
                () -> ProtocolCodec.decodeControlMessage(videoBuf),
                "MVID rejected by decodeControlMessage");

        byte[] inputBuf = ProtocolCodec.encodeInputPacket(
                InputEventType.TOUCH_DOWN, 0, 0, 0.5f, 0.5f, 0L, 100L);
        expectThrows(
                IllegalArgumentException.class,
                () -> ProtocolCodec.decodeControlMessage(inputBuf),
                "MINP rejected by decodeControlMessage");

        byte[] ctrlBuf = ProtocolCodec.encodeDisconnectNotice((byte) DisconnectReason.NETWORK_ERROR);
        expectThrows(
                IllegalArgumentException.class,
                () -> ProtocolCodec.decodeInputPacket(ctrlBuf),
                "MCTL rejected by decodeInputPacket");

        // Size-prefixed InputPacket (4B length prefix + 48B buffer = 52B < 64B, still fails MINP)
        byte[] sizePrefixed = new byte[4 + inputBuf.length];
        ByteBuffer.wrap(sizePrefixed).order(ByteOrder.LITTLE_ENDIAN).putInt(inputBuf.length);
        System.arraycopy(inputBuf, 0, sizePrefixed, 4, inputBuf.length);
        expectThrows(
                IllegalArgumentException.class,
                () -> ProtocolCodec.decodeInputPacket(sizePrefixed),
                "size-prefixed InputPacket rejected");

        // Oversized InputPacket (>= 64 B) rejected even with MINP identifier
        byte[] oversizedInput = new byte[64];
        System.arraycopy(inputBuf, 0, oversizedInput, 0, inputBuf.length);
        expectThrows(
                IllegalArgumentException.class,
                () -> ProtocolCodec.decodeInputPacket(oversizedInput),
                "64-byte InputPacket rejected");
        passed++;
    }

    private static void testRejectControlPayloadNone() {
        FlatBufferBuilder builder = new FlatBufferBuilder(32);
        ControlMessage.startControlMessage(builder);
        ControlMessage.addPayloadType(builder, ControlPayload.NONE);
        int root = builder.endTable();
        ControlMessage.finishControlMessageBuffer(builder, root);
        byte[] noneBuf = builder.sizedByteArray();
        expectThrows(
                IllegalArgumentException.class,
                () -> ProtocolCodec.decodeControlMessage(noneBuf),
                "ControlPayload.NONE rejected");
        passed++;
    }

    private static void testRejectCorruptedStructuralOffsets() {
        byte[] badRoot = new byte[] {0x7F, 0x00, 0x00, 0x00, 'M', 'I', 'N', 'P', 0, 0, 0, 0};
        expectThrows(
                IllegalArgumentException.class,
                () -> ProtocolCodec.decodeInputPacket(badRoot),
                "corrupted root offset rejected");

        byte[] badVtable = new byte[] {
                0x0C, 0x00, 0x00, 0x00, 'M', 'I', 'N', 'P', 0, 0, 0, 0, 0x7F, 0x00, 0x00, 0x00
        };
        expectThrows(
                IllegalArgumentException.class,
                () -> ProtocolCodec.decodeInputPacket(badVtable),
                "corrupted vtable offset rejected");

        // Valid InputPacket size-prefixed check with truncated buffer (< 8 bytes)
        expectThrows(
                IllegalArgumentException.class,
                () -> ProtocolCodec.decodeInputPacket(new byte[] {1, 2, 3, 4, 'M', 'I', 'N'}),
                "7-byte buffer rejected");
        passed++;
    }

    private static void testDefensiveCopiesAndSafeToString() {
        byte[] raw = ProtocolCodec.encodeInputPacket(
                InputEventType.KEY, 0, InputModifier.CTRL, 0.37f, 0.89f, 424242L, 555L);
        WireFraming.Frame frame = new WireFraming.Frame(WireFraming.CHANNEL_INPUT, raw);
        raw[10] ^= (byte) 0xFF;
        byte[] got = frame.payload();
        got[10] ^= (byte) 0xFF;
        assertTrue(frame.payload()[10] != got[10], "Frame defensively copies payload");

        ProtocolCodec.DecodedInput decoded = ProtocolCodec.decodeInputPacket(
                ProtocolCodec.encodeInputPacket(
                        InputEventType.KEY, 0, InputModifier.ALT, 0.37f, 0.89f, 424242L, 555L));
        String inputStr = decoded.toString();
        assertTrue(!inputStr.contains("424242"), "DecodedInput.toString omits keycode (T-08)");
        assertTrue(!inputStr.contains("0.37"), "DecodedInput.toString omits x coord (T-08)");
        assertTrue(!inputStr.contains("0.89"), "DecodedInput.toString omits y coord (T-08)");

        byte[] hash = new byte[] {0x01, 0x02, 0x03, 0x04};
        byte[] eph = new byte[] {0x05, 0x06, 0x07, 0x08};
        ProtocolCodec.HandshakeData hs = new ProtocolCodec.HandshakeData(1, hash, eph, null, null, null);
        hash[0] = 0x7F;
        assertEquals(0x01, hs.rotatingBleHash()[0] & 0xFF, "HandshakeData defensively copies hash");
        passed++;
    }

    private static void testFlatcBinaryInterop(Path binPath) throws IOException {
        byte[] raw = Files.readAllBytes(binPath);
        assertTrue(raw.length > 0 && raw.length < 64, "flatc --binary InputPacket < 64 B");
        assertEquals(48, raw.length, "flatc --binary InputPacket exact 48 B size");
        assertTrue(
                InputPacket.InputPacketBufferHasIdentifier(
                        ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)),
                "flatc --binary InputPacket carries MINP identifier");

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        WireFraming.writeFrame(out, WireFraming.CHANNEL_INPUT, raw);
        WireFraming.Frame frame = WireFraming.readFrame(new ByteArrayInputStream(out.toByteArray()));
        ProtocolCodec.DecodedInput decoded = ProtocolCodec.decodeInputPacket(frame.payload());

        assertEquals(InputEventType.KEY, decoded.type(), "interop type");
        assertEquals(0, decoded.pointerId(), "interop pointerId");
        assertEquals(InputModifier.SHIFT, decoded.modifiers(), "interop modifiers");
        assertEquals(0.0f, decoded.x(), "interop x");
        assertEquals(0.0f, decoded.y(), "interop y");
        assertEquals(66L, decoded.keycode(), "interop keycode");
        assertEquals(123456789L, decoded.timestampUs(), "interop timestampUs");

        byte[] reencoded = ProtocolCodec.encodeInputPacket(
                InputEventType.KEY, 0, InputModifier.SHIFT, 0.0f, 0.0f, 66L, 123456789L);
        assertArrayEquals(raw, reencoded, "Java-encoded InputPacket matches flatc --binary byte-for-byte");
        passed++;
    }

    private static ProtocolCodec.DecodedControl roundTripControl(byte[] encoded) throws IOException {
        assertEquals(
                "MCTL",
                new String(encoded, 4, 4, StandardCharsets.US_ASCII),
                "MCTL file identifier");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        WireFraming.writeFrame(out, WireFraming.CHANNEL_CONTROL, encoded);
        WireFraming.Frame frame = WireFraming.readFrame(new ByteArrayInputStream(out.toByteArray()));
        assertEquals(WireFraming.CHANNEL_CONTROL, frame.channel(), "control channel");
        return ProtocolCodec.decodeControlMessage(frame.payload());
    }

    private static byte[] header(int channel, int len) {
        return new byte[] {
                (byte) channel,
                (byte) ((len >>> 24) & 0xFF),
                (byte) ((len >>> 16) & 0xFF),
                (byte) ((len >>> 8) & 0xFF),
                (byte) (len & 0xFF),
        };
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void expectThrows(
            Class<? extends Throwable> expected, ThrowingRunnable action, String label) {
        try {
            action.run();
        } catch (Throwable t) {
            if (expected.isInstance(t)) {
                return;
            }
            throw new AssertionError(
                    label + ": expected " + expected.getSimpleName()
                            + " but got " + t.getClass().getSimpleName() + ": " + t.getMessage(),
                    t);
        }
        throw new AssertionError(label + ": expected " + expected.getSimpleName() + " to be thrown");
    }

    private static void assertTrue(boolean condition, String label) {
        if (!condition) {
            throw new AssertionError("assertion failed: " + label);
        }
    }

    private static void assertEquals(int expected, int actual, String label) {
        if (expected != actual) {
            throw new AssertionError(label + ": expected " + expected + " but got " + actual);
        }
    }

    private static void assertEquals(long expected, long actual, String label) {
        if (expected != actual) {
            throw new AssertionError(label + ": expected " + expected + " but got " + actual);
        }
    }

    private static void assertEquals(float expected, float actual, String label) {
        if (Float.compare(expected, actual) != 0) {
            throw new AssertionError(label + ": expected " + expected + " but got " + actual);
        }
    }

    private static void assertEquals(Object expected, Object actual, String label) {
        if (!expected.equals(actual)) {
            throw new AssertionError(label + ": expected " + expected + " but got " + actual);
        }
    }

    private static void assertArrayEquals(byte[] expected, byte[] actual, String label) {
        if (!Arrays.equals(expected, actual)) {
            throw new AssertionError(
                    label + ": byte arrays differ (expected len " + expected.length
                            + ", actual len " + actual.length + ")");
        }
    }
}
