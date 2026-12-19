package dev.modorid.helper;

import Modorid.Protocol.CapabilityFlags;
import Modorid.Protocol.CodecId;
import Modorid.Protocol.DisconnectReason;
import Modorid.Protocol.InputEventType;
import Modorid.Protocol.InputModifier;
import Modorid.Protocol.VideoFlags;
import Modorid.Protocol.VideoFrame;
import java.io.IOException;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Zero-dependency JVM test runner covering {@link MirrorSession} lifecycle, framing, video/input/
 * control exchange, teardown idempotency, {@link AdbShellMain} loopback enforcement ({@code CON-04}),
 * and {@link ShizukuUserService} caller UID authorization ({@code T-09}).
 */
public final class MirrorSessionTest {
    private static int checksPassed = 0;

    private MirrorSessionTest() {
    }

    public static void main(String[] args) throws Exception {
        testSessionFullRoundTripAndDisconnectNotice();
        testProtocolVersionMismatchStopsSession();
        testEofTeardownClosesVideoSourceOnce();
        testAdbShellMainLoopbackEnforcement();
        testShizukuCallerUidAuthorization();
        testEncodedPacketDefensiveCopyAndRedactedToString();
        System.out.println("PASS: MirrorSessionTest (" + checksPassed + " checks passed)");
    }

    private static void testSessionFullRoundTripAndDisconnectNotice() throws Exception {
        EncoderConfig config = new EncoderConfig(1280, 720, 60, 8_000_000, 1, 0, true, true);
        FakeVideoSource videoSource = new FakeVideoSource();
        FakeInputInjector injector = new FakeInputInjector(2);
        FakeDisplayController display = new FakeDisplayController();

        byte[] testHash = new byte[] {1, 2, 3, 4, 5, 6, 7, 8};
        byte[] testEph = new byte[32];
        Arrays.fill(testEph, (byte) 0x5A);
        byte[] testNonce = new byte[16];
        Arrays.fill(testNonce, (byte) 0x33);

        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(5_000);
            int port = server.getLocalPort();

            AtomicReference<MirrorSession> sessionRef = new AtomicReference<>();
            AtomicReference<Throwable> sessionError = new AtomicReference<>();
            CountDownLatch sessionDone = new CountDownLatch(1);

            Thread serverThread = new Thread(() -> {
                try (Socket accepted = server.accept()) {
                    accepted.setTcpNoDelay(true);
                    MirrorSession session = new MirrorSession(
                            accepted.getInputStream(),
                            accepted.getOutputStream(),
                            config,
                            videoSource,
                            injector,
                            display,
                            testHash,
                            testEph,
                            null,
                            testNonce);
                    sessionRef.set(session);
                    session.run();
                } catch (Throwable t) {
                    sessionError.set(t);
                } finally {
                    sessionDone.countDown();
                }
            }, "test-mirror-session");
            serverThread.setDaemon(true);
            serverThread.start();

            try (Socket client = new Socket("127.0.0.1", port)) {
                client.setSoTimeout(5_000);
                client.setTcpNoDelay(true);

                // 1. Handshake sent on connect.
                WireFraming.Frame hsFrame = WireFraming.readFrame(client.getInputStream());
                assertTrue(hsFrame != null, "expected Handshake frame");
                assertEq(WireFraming.CHANNEL_CONTROL, hsFrame.channel(), "handshake channel");
                ProtocolCodec.DecodedControl hsCtrl =
                        ProtocolCodec.decodeControlMessage(hsFrame.payload());
                assertEq(ProtocolCodec.ControlKind.HANDSHAKE, hsCtrl.kind(), "handshake kind");
                assertEq(
                        WireFraming.PROTOCOL_VERSION,
                        hsCtrl.handshake().protocolVersion(),
                        "handshake protocol_version");
                ProtocolCodec.Capabilities caps = hsCtrl.handshake().capabilities();
                assertTrue(caps != null, "handshake capabilities present");
                assertEq(1280, caps.maxWidth(), "caps maxWidth");
                assertEq(720, caps.maxHeight(), "caps maxHeight");
                assertEq(60, caps.maxFps(), "caps maxFps");
                assertTrue(
                        (caps.capabilityFlags() & CapabilityFlags.H264) != 0,
                        "H264 capability flag set");
                assertTrue(
                        Arrays.equals(testHash, hsCtrl.handshake().rotatingBleHash()),
                        "handshake hash echoed");
                passed();

                // 2. Synthetic video config + IDR packets framed on CHANNEL_VIDEO.
                assertTrue(
                        videoSource.started.await(5, TimeUnit.SECONDS),
                        "videoSource.start should be called");
                byte[] spsPps = new byte[] {0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E};
                byte[] idr = new byte[] {0x00, 0x00, 0x00, 0x01, 0x65, (byte) 0x88, 0x40, 0x01};
                videoSource.sink.get().onPacket(
                        new HelperContracts.EncodedPacket(spsPps, 1_000L, false, true, false));
                videoSource.sink.get().onPacket(
                        new HelperContracts.EncodedPacket(idr, 16_667L, true, false, false));

                WireFraming.Frame cfgFrame = WireFraming.readFrame(client.getInputStream());
                assertVideoFrame(cfgFrame, 0L, 1_000L, false, VideoFlags.CONFIG, spsPps);
                WireFraming.Frame idrFrame = WireFraming.readFrame(client.getInputStream());
                assertVideoFrame(idrFrame, 1L, 16_667L, true, 0, idr);
                passed();

                // 3. InputPacket (TOUCH_DOWN + KEY) sent on CHANNEL_INPUT.
                byte[] touchDown = ProtocolCodec.encodeInputPacket(
                        InputEventType.TOUCH_DOWN, 1, InputModifier.SHIFT, 0.25f, 0.75f, 0L, 5_000L);
                byte[] keyPress = ProtocolCodec.encodeInputPacket(
                        InputEventType.KEY, 0, InputModifier.CTRL, 0.0f, 0.0f, 66L, 6_000L);
                WireFraming.writeFrame(client.getOutputStream(), WireFraming.CHANNEL_INPUT, touchDown);
                WireFraming.writeFrame(client.getOutputStream(), WireFraming.CHANNEL_INPUT, keyPress);

                assertTrue(
                        injector.receivedLatch.await(5, TimeUnit.SECONDS),
                        "expected 2 injected input events");
                ProtocolCodec.DecodedInput first = injector.events.get(0);
                assertEq(InputEventType.TOUCH_DOWN, first.type(), "touch event type");
                assertEq(1, first.pointerId(), "touch pointerId");
                assertEq(InputModifier.SHIFT, first.modifiers(), "touch modifiers");
                assertEq(0.25f, first.x(), "touch x");
                assertEq(0.75f, first.y(), "touch y");
                assertEq(5_000L, first.timestampUs(), "touch timestamp");

                ProtocolCodec.DecodedInput second = injector.events.get(1);
                assertEq(InputEventType.KEY, second.type(), "key event type");
                assertEq(InputModifier.CTRL, second.modifiers(), "key modifiers");
                assertEq(66L, second.keycode(), "key keycode");
                assertEq(6_000L, second.timestampUs(), "key timestamp");
                passed();

                // 4. KeyframeRequest sent on CHANNEL_CONTROL.
                byte[] kfReq = ProtocolCodec.encodeKeyframeRequest(1L, 7_000L);
                WireFraming.writeFrame(client.getOutputStream(), WireFraming.CHANNEL_CONTROL, kfReq);
                assertTrue(
                        videoSource.keyframeLatch.await(5, TimeUnit.SECONDS),
                        "expected videoSource.requestKeyframe()");
                assertEq(1, videoSource.keyframeRequests.get(), "keyframeRequests count");
                passed();

                // 5. DisconnectNotice(USER_CLOSED) triggers clean, idempotent teardown.
                byte[] disconnect =
                        ProtocolCodec.encodeDisconnectNotice((byte) DisconnectReason.USER_CLOSED);
                WireFraming.writeFrame(
                        client.getOutputStream(), WireFraming.CHANNEL_CONTROL, disconnect);

                assertTrue(
                        sessionDone.await(5, TimeUnit.SECONDS),
                        "session thread should exit after DisconnectNotice");
                assertTrue(
                        sessionError.get() == null,
                        "unexpected session error: " + sessionError.get());

                MirrorSession session = sessionRef.get();
                assertEq(SessionState.Phase.STOPPED, session.phase(), "session stopped phase");
                assertEq(
                        "PEER_DISCONNECT_USER_CLOSED",
                        session.stopReason(),
                        "session stopReason");
                assertEq(1, videoSource.closeCount.get(), "videoSource closed exactly once");
                assertTrue(display.restoreCount.get() >= 1, "display restore hook invoked");

                // Calling requestStop again must be idempotent.
                session.requestStop("DUPLICATE_STOP");
                assertEq(1, videoSource.closeCount.get(), "videoSource close idempotent");
                assertEq(
                        "PEER_DISCONNECT_USER_CLOSED",
                        session.stopReason(),
                        "initial stopReason preserved");
                passed();
            }
        }
    }

    private static void testProtocolVersionMismatchStopsSession() throws Exception {
        EncoderConfig config = new EncoderConfig(640, 360, 30, 2_000_000, 1, 0, true, true);
        FakeVideoSource videoSource = new FakeVideoSource();
        FakeInputInjector injector = new FakeInputInjector(0);

        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int port = server.getLocalPort();
            AtomicReference<MirrorSession> sessionRef = new AtomicReference<>();
            AtomicReference<Throwable> sessionError = new AtomicReference<>();
            CountDownLatch done = new CountDownLatch(1);

            Thread t = new Thread(() -> {
                try (Socket accepted = server.accept()) {
                    MirrorSession session = new MirrorSession(
                            accepted.getInputStream(),
                            accepted.getOutputStream(),
                            config,
                            videoSource,
                            injector);
                    sessionRef.set(session);
                    session.run();
                } catch (Throwable err) {
                    sessionError.set(err);
                } finally {
                    done.countDown();
                }
            }, "test-version-mismatch");
            t.setDaemon(true);
            t.start();

            try (Socket client = new Socket("127.0.0.1", port)) {
                client.setSoTimeout(5_000);
                // Consume initial helper Handshake.
                assertTrue(WireFraming.readFrame(client.getInputStream()) != null, "initial hs");
                byte[] badHandshake = ProtocolCodec.encodeHandshake(
                        99, new byte[] {1, 2}, new byte[] {3, 4}, null, null, null);
                WireFraming.writeFrame(
                        client.getOutputStream(), WireFraming.CHANNEL_CONTROL, badHandshake);

                WireFraming.Frame reply = WireFraming.readFrame(client.getInputStream());
                assertTrue(reply != null, "expected DisconnectNotice on version mismatch");
                ProtocolCodec.DecodedControl decoded =
                        ProtocolCodec.decodeControlMessage(reply.payload());
                assertEq(
                        ProtocolCodec.ControlKind.DISCONNECT_NOTICE,
                        decoded.kind(),
                        "mismatch reply kind");
                assertEq(
                        DisconnectReason.PROTOCOL_MISMATCH,
                        decoded.disconnectReason(),
                        "mismatch reason");
            }

            assertTrue(done.await(5, TimeUnit.SECONDS), "mismatch session finished");
            assertTrue(sessionError.get() == null, "mismatch session returned cleanly");
            assertEq(SessionState.Phase.STOPPED, sessionRef.get().phase(), "mismatch stopped");
            assertEq("PROTOCOL_MISMATCH", sessionRef.get().stopReason(), "mismatch stopReason");
            assertEq(1, videoSource.closeCount.get(), "videoSource closed once on mismatch");
            passed();
        }
    }

    private static void testEofTeardownClosesVideoSourceOnce() throws Exception {
        EncoderConfig config = new EncoderConfig(640, 360, 30, 2_000_000, 1, 0, true, true);
        FakeVideoSource videoSource = new FakeVideoSource();
        FakeInputInjector injector = new FakeInputInjector(0);

        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int port = server.getLocalPort();
            AtomicReference<MirrorSession> sessionRef = new AtomicReference<>();
            AtomicReference<Throwable> sessionError = new AtomicReference<>();
            CountDownLatch done = new CountDownLatch(1);

            Thread t = new Thread(() -> {
                try (Socket accepted = server.accept()) {
                    MirrorSession session = new MirrorSession(
                            accepted.getInputStream(),
                            accepted.getOutputStream(),
                            config,
                            videoSource,
                            injector);
                    sessionRef.set(session);
                    session.run();
                } catch (Throwable err) {
                    sessionError.set(err);
                } finally {
                    done.countDown();
                }
            }, "test-eof");
            t.setDaemon(true);
            t.start();

            try (Socket client = new Socket("127.0.0.1", port)) {
                client.setSoTimeout(5_000);
                assertTrue(WireFraming.readFrame(client.getInputStream()) != null, "eof initial hs");
                client.shutdownOutput();
            }

            assertTrue(done.await(5, TimeUnit.SECONDS), "eof session exited");
            assertTrue(sessionError.get() == null, "eof session clean");
            assertEq(SessionState.Phase.STOPPED, sessionRef.get().phase(), "eof stopped");
            assertEq("EOF", sessionRef.get().stopReason(), "eof stopReason");
            assertEq(1, videoSource.closeCount.get(), "videoSource closed once on EOF");
            passed();
        }
    }

    private static void testAdbShellMainLoopbackEnforcement() {
        AdbShellMain.CliOptions defaults = AdbShellMain.parseArgs(new String[0]);
        assertEq("127.0.0.1", defaults.host(), "default host");
        assertEq(27183, defaults.port(), "default port");
        assertEq(1280, defaults.width(), "default width");
        assertEq(720, defaults.height(), "default height");
        assertEq(60, defaults.fps(), "default fps");
        assertEq(8_000_000, defaults.bitrateBps(), "default bitrate");
        assertTrue(!defaults.insecureLanDevOnly(), "default insecure flag false");

        assertTrue(AdbShellMain.isLoopbackHost("127.0.0.1"), "127.0.0.1 loopback");
        assertTrue(AdbShellMain.isLoopbackHost("::1"), "::1 loopback");
        assertTrue(AdbShellMain.isLoopbackHost("[::1]"), "[::1] loopback");
        assertTrue(AdbShellMain.isLoopbackHost("localhost"), "localhost loopback");
        assertTrue(AdbShellMain.isLoopbackHost("LOCALHOST"), "LOCALHOST loopback");
        assertTrue(!AdbShellMain.isLoopbackHost("192.168.1.50"), "LAN not loopback");
        assertTrue(!AdbShellMain.isLoopbackHost("0.0.0.0"), "0.0.0.0 not loopback");
        passed();

        // Loopback hosts accepted without flag.
        assertEq("::1", AdbShellMain.parseArgs(new String[] {"--host", "::1"}).host(), "ipv6 ok");
        assertEq(
                "localhost",
                AdbShellMain.parseArgs(new String[] {"--host", "localhost"}).host(),
                "localhost ok");

        // Non-loopback hosts refused without --insecure-lan-dev-only (CON-04).
        expectThrows(
                IllegalArgumentException.class,
                () -> AdbShellMain.parseArgs(new String[] {"--host", "192.168.1.50"}),
                "LAN host rejected without flag");
        expectThrows(
                IllegalArgumentException.class,
                () -> AdbShellMain.parseArgs(new String[] {"--host", "0.0.0.0"}),
                "0.0.0.0 rejected without flag");

        // Accepted when --insecure-lan-dev-only is explicitly passed (either order).
        AdbShellMain.CliOptions lanAfter = AdbShellMain.parseArgs(
                new String[] {"--host", "192.168.1.50", "--insecure-lan-dev-only"});
        assertEq("192.168.1.50", lanAfter.host(), "LAN accepted with flag after");
        assertTrue(lanAfter.insecureLanDevOnly(), "insecure flag set");

        AdbShellMain.CliOptions lanBefore = AdbShellMain.parseArgs(
                new String[] {"--insecure-lan-dev-only", "--host", "192.168.1.50", "--port", "28000"});
        assertEq("192.168.1.50", lanBefore.host(), "LAN accepted with flag before");
        assertEq(28000, lanBefore.port(), "custom port parsed");

        // Invalid flags and bounds fail closed.
        expectThrows(
                IllegalArgumentException.class,
                () -> AdbShellMain.parseArgs(new String[] {"--unknown"}),
                "unknown flag rejected");
        expectThrows(
                IllegalArgumentException.class,
                () -> AdbShellMain.parseArgs(new String[] {"--port", "0"}),
                "port 0 rejected");
        expectThrows(
                IllegalArgumentException.class,
                () -> AdbShellMain.parseArgs(new String[] {"--port", "70000"}),
                "port > 65535 rejected");
        expectThrows(
                IllegalArgumentException.class,
                () -> AdbShellMain.parseArgs(new String[] {"--host"}),
                "missing value rejected");
        passed();
    }

    private static void testShizukuCallerUidAuthorization() {
        ShizukuUserService.enforceCallerAuthorized(10234, 10234);
        expectThrows(
                SecurityException.class,
                () -> ShizukuUserService.enforceCallerAuthorized(10234, 10235),
                "mismatched UID rejected");
        expectThrows(
                SecurityException.class,
                () -> ShizukuUserService.enforceCallerAuthorized(10234, -1),
                "negative calling UID rejected");
        expectThrows(
                SecurityException.class,
                () -> ShizukuUserService.enforceCallerAuthorized(-1, -1),
                "negative allowed UID rejected");

        // Verify zero arbitrary shell execution methods exist on ShizukuUserService (T-09).
        for (Method method : ShizukuUserService.class.getDeclaredMethods()) {
            String lower = method.getName().toLowerCase(java.util.Locale.ROOT);
            assertTrue(
                    !lower.contains("exec")
                            && !lower.contains("shell")
                            && !lower.contains("command"),
                    "forbidden method found on ShizukuUserService: " + method.getName());
        }
        passed();
    }

    private static void testEncodedPacketDefensiveCopyAndRedactedToString() {
        byte[] raw = new byte[] {0x00, 0x00, 0x00, 0x01, 0x65};
        HelperContracts.EncodedPacket packet =
                new HelperContracts.EncodedPacket(raw, 42L, true, false, false);
        raw[4] = 0x7F;
        byte[] extracted = packet.data();
        assertEq((byte) 0x65, extracted[4], "constructor defensive copy");
        extracted[4] = 0x00;
        assertEq((byte) 0x65, packet.data()[4], "getter defensive copy");
        String text = packet.toString();
        assertTrue(!text.contains("65") && !text.contains("101"), "toString omits payload bytes");
        assertTrue(text.contains("length=5") && text.contains("keyframe=true"), "toString metadata");
        passed();
    }

    private static void assertVideoFrame(
            WireFraming.Frame frame,
            long expectedFrameId,
            long expectedTimestampUs,
            boolean expectedKeyframe,
            int expectedFlags,
            byte[] expectedPayload) {
        assertTrue(frame != null, "expected VIDEO frame");
        assertEq(WireFraming.CHANNEL_VIDEO, frame.channel(), "video frame channel");
        ByteBuffer bb = ByteBuffer.wrap(frame.payload()).order(ByteOrder.LITTLE_ENDIAN);
        assertTrue(VideoFrame.VideoFrameBufferHasIdentifier(bb), "MVID identifier");
        VideoFrame vf = VideoFrame.getRootAsVideoFrame(bb);
        assertEq(expectedFrameId, vf.frameId(), "video frameId");
        assertEq(expectedTimestampUs, vf.timestampUs(), "video timestampUs");
        assertEq(expectedKeyframe, vf.isKeyframe(), "video isKeyframe");
        assertEq(CodecId.H264, vf.codecId(), "video codecId");
        assertEq(expectedFlags, vf.flags(), "video flags");
        assertEq(1280, vf.width(), "video width");
        assertEq(720, vf.height(), "video height");
        assertEq(0, vf.fragmentIndex(), "video fragmentIndex");
        assertEq(1, vf.fragmentCount(), "video fragmentCount");
        byte[] actualPayload = new byte[vf.payloadLength()];
        vf.payloadAsByteBuffer().get(actualPayload);
        assertTrue(Arrays.equals(expectedPayload, actualPayload), "video payload bytes match");
    }

    private static void passed() {
        checksPassed++;
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("Assertion failed: " + message);
        }
    }

    private static void assertEq(Object expected, Object actual, String message) {
        if (!java.util.Objects.equals(expected, actual)) {
            throw new AssertionError(
                    "Assertion failed (" + message + "): expected=" + expected + ", actual=" + actual);
        }
    }

    private static void expectThrows(
            Class<? extends Throwable> expectedType, Runnable action, String message) {
        try {
            action.run();
        } catch (Throwable t) {
            if (expectedType.isInstance(t)) {
                return;
            }
            throw new AssertionError(
                    "Wrong exception (" + message + "): expected=" + expectedType.getSimpleName()
                            + ", actual=" + t.getClass().getSimpleName(),
                    t);
        }
        throw new AssertionError(
                "Expected exception " + expectedType.getSimpleName() + " (" + message + ")");
    }

    private static final class FakeVideoSource implements HelperContracts.VideoSource {
        final CountDownLatch started = new CountDownLatch(1);
        final CountDownLatch keyframeLatch = new CountDownLatch(1);
        final AtomicReference<HelperContracts.PacketSink> sink = new AtomicReference<>();
        final AtomicInteger keyframeRequests = new AtomicInteger(0);
        final AtomicInteger closeCount = new AtomicInteger(0);

        @Override
        public void start(EncoderConfig config, HelperContracts.PacketSink packetSink) {
            this.sink.set(packetSink);
            this.started.countDown();
        }

        @Override
        public void requestKeyframe() {
            keyframeRequests.incrementAndGet();
            keyframeLatch.countDown();
        }

        @Override
        public void close() {
            closeCount.incrementAndGet();
        }
    }

    private static final class FakeInputInjector implements HelperContracts.InputInjector {
        final List<ProtocolCodec.DecodedInput> events =
                Collections.synchronizedList(new ArrayList<>());
        final CountDownLatch receivedLatch;

        FakeInputInjector(int expectedCount) {
            this.receivedLatch = new CountDownLatch(expectedCount);
        }

        @Override
        public void inject(ProtocolCodec.DecodedInput input) {
            events.add(input);
            receivedLatch.countDown();
        }
    }

    private static final class FakeDisplayController implements HelperContracts.DisplayController {
        final AtomicInteger restoreCount = new AtomicInteger(0);

        @Override
        public void setScreenPowerMode(boolean on) {
            if (on) {
                restoreCount.incrementAndGet();
            }
        }
    }
}
