package dev.modorid.helper;

import Modorid.Protocol.DisconnectReason;
import Modorid.Protocol.ScreenState;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Zero-dependency JVM test runner covering Phase 4 Dark Screen Mode ({@code REQ-12}, {@code T-01},
 * {@code T-07}), {@link DarkScreenController} idempotent fail-safe restore,
 * {@link PhysicalUnlockGuard} once-per-session abort semantics,
 * {@link SurfaceControlDisplayController} power-mode constants, and {@link MirrorSession}
 * integration.
 */
public final class DarkScreenAndUnlockTest {
    private static int checksPassed = 0;

    private DarkScreenAndUnlockTest() {
    }

    public static void main(String[] args) throws Exception {
        testDarkScreenDefaultOffToggleAndIdempotentRestore();
        testDarkScreenPowerButtonLocksOutReactivation();
        testDarkScreenCloseGuaranteesRestore();
        testDarkScreenTransientRestoreFailureAndRetry();
        testDarkScreenActivationFailureAttemptsRecovery();
        testPhysicalUnlockGuardUnitSemantics();
        testMirrorSessionRestoreOnAllExitPathsAndHeartbeatState();
        testMirrorSessionPhysicalUnlockAbortDefaultAndDisabled();
        testMirrorSessionPowerButtonWhileStreaming();
        testSurfaceControlDisplayControllerPowerModes();
        testRedactedToStrings();
        System.out.println("PASS: DarkScreenAndUnlockTest (" + checksPassed + " checks passed)");
    }

    private static void testDarkScreenDefaultOffToggleAndIdempotentRestore() {
        RecordingDisplay delegate = new RecordingDisplay();
        DarkScreenController controller = new DarkScreenController(delegate, false);
        assertTrue(!controller.isDarkModeEnabled(), "dark mode disabled initially");
        assertTrue(!controller.activateForStreaming(), "activate returns false when disabled");
        assertEq(0, delegate.offCalls.get(), "panel not turned off when disabled");
        assertEq(DarkScreenController.ScreenMode.NORMAL, controller.mode(), "remains NORMAL");
        assertEq((byte) ScreenState.ON, controller.screenStateByte(), "screen state ON");

        controller.setDarkModeEnabled(true);
        assertTrue(controller.activateForStreaming(), "activate succeeds after toggle ON");
        assertTrue(controller.isPanelOff(), "panelOff true while dark");
        assertEq(DarkScreenController.ScreenMode.DARK_ACTIVE, controller.mode(), "DARK_ACTIVE");
        assertEq((byte) ScreenState.DARK_MIRROR, controller.screenStateByte(), "DARK_MIRROR byte");
        assertEq(1, delegate.offCalls.get(), "single off call");
        assertTrue(!controller.activateForStreaming(), "second activate is idempotent no-op");
        assertEq(1, delegate.offCalls.get(), "no duplicate off call");

        // Disabling while DARK_ACTIVE restores immediately.
        controller.setDarkModeEnabled(false);
        assertTrue(!controller.isPanelOff(), "panel restored on disable");
        assertEq(DarkScreenController.ScreenMode.NORMAL, controller.mode(), "back to NORMAL");
        assertEq("USER_DISABLED", controller.lastRestoreReason(), "first restore reason recorded");
        assertEq(1, delegate.onCalls.get(), "panel turned on once");
        assertTrue(!controller.restore("SECOND_REASON"), "repeat restore is idempotent no-op");
        assertEq(1, delegate.onCalls.get(), "no display flapping on repeat restore");
        assertEq("USER_DISABLED", controller.lastRestoreReason(), "first restore reason preserved");
        passed();
    }

    private static void testDarkScreenPowerButtonLocksOutReactivation() {
        RecordingDisplay delegate = new RecordingDisplay();
        DarkScreenController controller = new DarkScreenController(delegate, true);
        assertTrue(controller.activateForStreaming(), "activated dark mode");
        assertTrue(controller.isPanelOff(), "panel off");

        controller.onPowerButtonPressed();
        assertTrue(!controller.isPanelOff(), "panel restored on power button");
        assertEq(
                DarkScreenController.ScreenMode.RESTORED_LOCKED,
                controller.mode(),
                "mode locked after power button");
        assertEq("POWER_BUTTON", controller.lastRestoreReason(), "power button reason recorded");
        assertEq(1, delegate.onCalls.get(), "on called once");

        assertTrue(
                !controller.activateForStreaming(),
                "activate refuses to re-arm after power button");
        controller.setDarkModeEnabled(true);
        assertTrue(
                !controller.activateForStreaming(),
                "toggling enabled does not override RESTORED_LOCKED");
        assertEq(1, delegate.offCalls.get(), "panel never turned off again");
        passed();
    }

    private static void testDarkScreenCloseGuaranteesRestore() {
        RecordingDisplay delegate = new RecordingDisplay();
        DarkScreenController captured;
        try (DarkScreenController controller = new DarkScreenController(delegate, true)) {
            captured = controller;
            assertTrue(controller.activateForStreaming(), "activated inside try-with-resources");
            assertTrue(controller.isPanelOff(), "panel off before close");
        }
        assertTrue(!captured.isPanelOff(), "panel restored by close()");
        assertEq(DarkScreenController.ScreenMode.CLOSED, captured.mode(), "terminal CLOSED mode");
        assertEq("CLOSE", captured.lastRestoreReason(), "CLOSE reason recorded");
        assertEq(1, delegate.onCalls.get(), "on called once on close");

        captured.close();
        assertEq(1, delegate.onCalls.get(), "second close is idempotent");
        expectThrows(
                IllegalStateException.class,
                () -> captured.setDarkModeEnabled(true),
                "re-enabling closed controller throws");
        passed();
    }

    private static void testDarkScreenTransientRestoreFailureAndRetry() {
        RecordingDisplay delegate = new RecordingDisplay();
        DarkScreenController controller = new DarkScreenController(delegate, true);
        assertTrue(controller.activateForStreaming(), "dark mode active");

        delegate.failNextOn = new RuntimeException("transient-binder-dead-secret-token");
        assertTrue(!controller.restoreSafely("DISCONNECT"), "restoreSafely absorbs exception");
        assertTrue(controller.isRestorePending(), "restorePending stays true after failure");
        assertTrue(controller.isPanelOff(), "panelOff stays true until restore succeeds");
        assertEq(1, controller.restoreFailureCount(), "failure count incremented");
        assertEq("RuntimeException", controller.lastRestoreErrorClass(), "only class name stored");
        assertEq("DISCONNECT", controller.lastRestoreReason(), "first restore reason kept");

        // Retry succeeds cleanly.
        assertTrue(controller.restoreSafely("RETRY"), "retry restore succeeds");
        assertTrue(!controller.isRestorePending(), "restorePending cleared after retry");
        assertTrue(!controller.isPanelOff(), "panelOff cleared after retry");
        assertEq(1, controller.restoreSuccessCount(), "success count incremented");
        assertTrue(controller.lastRestoreErrorClass() == null, "error class cleared on success");
        assertEq(2, controller.restoreAttempts(), "two total restore attempts");
        assertEq(2, delegate.onCalls.get(), "delegate called twice");
        assertTrue(!controller.restoreSafely("NO_OP"), "third call is idempotent no-op");
        assertEq(2, delegate.onCalls.get(), "no extra call after clean retry");
        passed();
    }

    private static void testDarkScreenActivationFailureAttemptsRecovery() {
        // Case 1: setScreenPowerMode(false) throws, recovery setScreenPowerMode(true) succeeds.
        RecordingDisplay delegate = new RecordingDisplay();
        delegate.failNextOff = new RuntimeException("unsupported-power-mode");
        DarkScreenController controller = new DarkScreenController(delegate, true);
        expectThrows(
                IllegalStateException.class,
                controller::activateForStreaming,
                "activation failure throws IllegalStateException");
        assertTrue(!controller.isPanelOff(), "panelOff remains false");
        assertTrue(!controller.isRestorePending(), "recovery succeeded so restorePending false");
        assertEq(1, delegate.onCalls.get(), "recovery restore invoked immediately");
        assertEq(1, controller.restoreSuccessCount(), "recovery restore counted");

        // Case 2: both off and recovery throw; restorePending remains true for later retry.
        RecordingDisplay failingBoth = new RecordingDisplay();
        failingBoth.failNextOff = new RuntimeException("off-boom");
        failingBoth.failNextOn = new RuntimeException("on-boom");
        DarkScreenController retryController = new DarkScreenController(failingBoth, true);
        expectThrows(
                IllegalStateException.class,
                retryController::activateForStreaming,
                "double failure throws IllegalStateException");
        assertTrue(!retryController.isPanelOff(), "panelOff stays false on activation failure");
        assertTrue(retryController.isRestorePending(), "restorePending stays true for retry");
        assertEq(1, retryController.restoreFailureCount(), "recovery failure counted");
        assertTrue(retryController.restoreSafely("LATER_RETRY"), "later retry succeeds");
        assertTrue(!retryController.isRestorePending(), "restorePending cleared");
        passed();
    }

    private static void testPhysicalUnlockGuardUnitSemantics() {
        AtomicInteger aborts = new AtomicInteger(0);
        PhysicalUnlockGuard guard = new PhysicalUnlockGuard(true, aborts::incrementAndGet);
        assertTrue(guard.isAbortOnPhysicalUnlock(), "enabled by default in test");
        assertTrue(!guard.onPhysicalUnlockDetected(), "inactive session ignores unlock");
        assertEq(0, aborts.get(), "no abort when inactive");
        assertEq(1, guard.ignoredUnlockCount(), "ignored unlock counted");

        guard.markSessionActive();
        assertTrue(guard.onPhysicalUnlockDetected(), "active unlock triggers abort");
        assertTrue(guard.wasAbortTriggered(), "abort latch set");
        assertEq(1, guard.abortCount(), "abort count 1");
        assertEq(1, aborts.get(), "callback fired once");

        // Locking does not re-arm a fired abort within the same active session.
        guard.markDeviceLocked();
        assertTrue(!guard.onPhysicalUnlockDetected(), "duplicate unlock blocked");
        assertEq(1, aborts.get(), "callback still fired once");
        assertEq(2, guard.ignoredUnlockCount(), "duplicate unlock counted as ignored");

        // Next session resets the abort latch.
        guard.markSessionInactive();
        guard.markSessionActive();
        assertTrue(!guard.wasAbortTriggered(), "new session resets latch");
        guard.setAbortOnPhysicalUnlock(false);
        assertTrue(!guard.onPhysicalUnlockDetected(), "disabled guard ignores unlock");
        assertEq(1, aborts.get(), "no abort when disabled");
        passed();
    }

    private static void testMirrorSessionRestoreOnAllExitPathsAndHeartbeatState() throws Exception {
        // 1. DisconnectNotice(USER_CLOSED) + Heartbeat reports DARK_MIRROR while active.
        runSessionExitTest(
                "disconnect",
                true,
                true,
                (client, session) -> {
                    ProtocolCodec.DecodedControl hb = readControl(client);
                    assertEq(ProtocolCodec.ControlKind.HEARTBEAT, hb.kind(), "heartbeat received");
                    assertEq(
                            ScreenState.DARK_MIRROR,
                            hb.heartbeat().screenState(),
                            "heartbeat reports DARK_MIRROR");
                    assertTrue(session.isDarkScreenActive(), "isDarkScreenActive true");
                    byte[] disc = ProtocolCodec.encodeDisconnectNotice(
                            (byte) DisconnectReason.USER_CLOSED);
                    WireFraming.writeFrame(
                            client.getOutputStream(), WireFraming.CHANNEL_CONTROL, disc);
                },
                "PEER_DISCONNECT_USER_CLOSED",
                "TEARDOWN_USER_CLOSED",
                false);

        // 2. EOF
        runSessionExitTest(
                "eof",
                false,
                false,
                (client, session) -> client.shutdownOutput(),
                "EOF",
                "TEARDOWN_USER_CLOSED",
                false);

        // 3. IO error (unexpected inbound VIDEO frame triggers IOException in session).
        runSessionExitTest(
                "io-error",
                false,
                false,
                (client, session) -> WireFraming.writeFrame(
                        client.getOutputStream(), WireFraming.CHANNEL_VIDEO, new byte[] {1, 2, 3}),
                "IO_ERROR",
                "TEARDOWN_NETWORK_ERROR",
                true);

        // 4. PROTOCOL_MISMATCH
        runSessionExitTest(
                "protocol-mismatch",
                false,
                false,
                (client, session) -> {
                    byte[] badHs = ProtocolCodec.encodeHandshake(
                            99, new byte[] {1, 2}, new byte[] {3, 4}, null, null, null);
                    WireFraming.writeFrame(
                            client.getOutputStream(), WireFraming.CHANNEL_CONTROL, badHs);
                },
                "PROTOCOL_MISMATCH",
                "TEARDOWN_PROTOCOL_MISMATCH",
                false);
        passed();
    }

    private static void testMirrorSessionPhysicalUnlockAbortDefaultAndDisabled() throws Exception {
        // Default abortOnPhysicalUnlock == true: aborts with PHYSICAL_UNLOCK, wipes keys, restores
        // dark screen, and ignores duplicate unlock broadcasts.
        EncoderConfig config = new EncoderConfig(640, 360, 30, 2_000_000, 1, 0, true, true);
        FakeVideoSource videoSource = new FakeVideoSource();
        RecordingDisplay display = new RecordingDisplay();
        DarkScreenController dark = new DarkScreenController(display, true);
        EphemeralKeyMaterial keys = new EphemeralKeyMaterial(
                filled(32, (byte) 0xA1), filled(32, (byte) 0xB2), filled(16, (byte) 0xC3));

        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int port = server.getLocalPort();
            AtomicReference<MirrorSession> sessionRef = new AtomicReference<>();
            AtomicReference<Throwable> errorRef = new AtomicReference<>();
            CountDownLatch ready = new CountDownLatch(1);
            CountDownLatch done = new CountDownLatch(1);

            Thread t = new Thread(() -> {
                try (Socket accepted = server.accept()) {
                    accepted.setTcpNoDelay(true);
                    MirrorSession session = new MirrorSession(
                            accepted.getInputStream(),
                            accepted.getOutputStream(),
                            config,
                            videoSource,
                            input -> {},
                            display,
                            filled(8, (byte) 0x01),
                            filled(32, (byte) 0x02),
                            null,
                            filled(16, (byte) 0x03),
                            null,
                            keys,
                            dark,
                            true);
                    sessionRef.set(session);
                    ready.countDown();
                    session.run();
                } catch (Throwable err) {
                    errorRef.set(err);
                } finally {
                    done.countDown();
                }
            }, "test-unlock-abort");
            t.setDaemon(true);
            t.start();

            try (Socket client = new Socket("127.0.0.1", port)) {
                client.setSoTimeout(5_000);
                assertEq(ProtocolCodec.ControlKind.HANDSHAKE, readControl(client).kind(), "hs");
                assertTrue(ready.await(5, TimeUnit.SECONDS), "session ready");
                MirrorSession session = sessionRef.get();
                awaitCondition(session::isDarkScreenActive, "dark screen active");

                assertTrue(session.onPhysicalUnlockDetected(), "first unlock aborts session");
                assertTrue(!session.onPhysicalUnlockDetected(), "duplicate unlock ignored");

                ProtocolCodec.DecodedControl disc = readControl(client);
                assertEq(
                        ProtocolCodec.ControlKind.DISCONNECT_NOTICE,
                        disc.kind(),
                        "received DisconnectNotice");
                assertEq(
                        DisconnectReason.PHYSICAL_UNLOCK,
                        disc.disconnectReason(),
                        "reason PHYSICAL_UNLOCK");
            }

            assertTrue(done.await(5, TimeUnit.SECONDS), "session stopped after unlock");
            assertTrue(errorRef.get() == null, "clean exit: " + errorRef.get());
            assertEq("PHYSICAL_UNLOCK", sessionRef.get().stopReason(), "PHYSICAL_UNLOCK stop");
            assertTrue(keys.isWiped(), "ephemeral keys wiped on unlock");
            assertTrue(!dark.isPanelOff(), "dark screen restored on unlock");
            assertEq(1, display.onCalls.get(), "single restore call despite duplicate unlock");
            assertEq(1, videoSource.closeCount.get(), "videoSource closed once");
        }

        // abortOnPhysicalUnlock == false: session keeps streaming on physical unlock.
        FakeVideoSource keepVideo = new FakeVideoSource();
        RecordingDisplay keepDisplay = new RecordingDisplay();
        DarkScreenController keepDark = new DarkScreenController(keepDisplay, true);
        EphemeralKeyMaterial keepKeys = new EphemeralKeyMaterial(
                filled(32, (byte) 0xD4), filled(32, (byte) 0xE5), filled(16, (byte) 0xF6));

        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int port = server.getLocalPort();
            AtomicReference<MirrorSession> sessionRef = new AtomicReference<>();
            CountDownLatch ready = new CountDownLatch(1);
            CountDownLatch done = new CountDownLatch(1);

            Thread t = new Thread(() -> {
                try (Socket accepted = server.accept()) {
                    accepted.setTcpNoDelay(true);
                    MirrorSession session = new MirrorSession(
                            accepted.getInputStream(),
                            accepted.getOutputStream(),
                            config,
                            keepVideo,
                            input -> {},
                            keepDisplay,
                            filled(8, (byte) 0x04),
                            filled(32, (byte) 0x05),
                            null,
                            filled(16, (byte) 0x06),
                            null,
                            keepKeys,
                            keepDark,
                            false);
                    sessionRef.set(session);
                    ready.countDown();
                    session.run();
                } catch (IOException ignored) {
                } finally {
                    done.countDown();
                }
            }, "test-unlock-disabled");
            t.setDaemon(true);
            t.start();

            try (Socket client = new Socket("127.0.0.1", port)) {
                client.setSoTimeout(5_000);
                assertEq(ProtocolCodec.ControlKind.HANDSHAKE, readControl(client).kind(), "hs2");
                assertTrue(ready.await(5, TimeUnit.SECONDS), "session2 ready");
                MirrorSession session = sessionRef.get();
                awaitCondition(session::isDarkScreenActive, "dark screen active 2");

                assertTrue(!session.onPhysicalUnlockDetected(), "unlock ignored when disabled");
                assertEq(
                        SessionState.Phase.STREAMING,
                        session.phase(),
                        "session remains STREAMING");
                assertTrue(session.isDarkScreenActive(), "dark screen remains active");
                assertTrue(!keepKeys.isWiped(), "keys remain live while streaming");

                byte[] disc = ProtocolCodec.encodeDisconnectNotice(
                        (byte) DisconnectReason.USER_CLOSED);
                WireFraming.writeFrame(
                        client.getOutputStream(), WireFraming.CHANNEL_CONTROL, disc);
            }

            assertTrue(done.await(5, TimeUnit.SECONDS), "session2 stopped cleanly");
            assertTrue(keepKeys.isWiped(), "keys wiped on final disconnect");
            assertTrue(!keepDark.isPanelOff(), "panel restored on final disconnect");
            passed();
        }
    }

    private static void testMirrorSessionPowerButtonWhileStreaming() throws Exception {
        EncoderConfig config = new EncoderConfig(640, 360, 30, 2_000_000, 1, 0, true, true);
        FakeVideoSource videoSource = new FakeVideoSource();
        RecordingDisplay display = new RecordingDisplay();
        DarkScreenController dark = new DarkScreenController(display, true);

        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int port = server.getLocalPort();
            AtomicReference<MirrorSession> sessionRef = new AtomicReference<>();
            CountDownLatch ready = new CountDownLatch(1);
            CountDownLatch done = new CountDownLatch(1);

            Thread t = new Thread(() -> {
                try (Socket accepted = server.accept()) {
                    MirrorSession session = new MirrorSession(
                            accepted.getInputStream(),
                            accepted.getOutputStream(),
                            config,
                            videoSource,
                            input -> {},
                            display,
                            filled(8, (byte) 0x07),
                            filled(32, (byte) 0x08),
                            null,
                            filled(16, (byte) 0x09),
                            null,
                            null,
                            dark,
                            true);
                    sessionRef.set(session);
                    ready.countDown();
                    session.run();
                } catch (IOException ignored) {
                } finally {
                    done.countDown();
                }
            }, "test-power-button");
            t.setDaemon(true);
            t.start();

            try (Socket client = new Socket("127.0.0.1", port)) {
                client.setSoTimeout(5_000);
                readControl(client);
                assertTrue(ready.await(5, TimeUnit.SECONDS), "power-button session ready");
                MirrorSession session = sessionRef.get();
                awaitCondition(session::isDarkScreenActive, "dark active before power button");

                session.onPowerButtonPressed();
                assertTrue(!session.isDarkScreenActive(), "panel restored by power button");
                assertEq(
                        DarkScreenController.ScreenMode.RESTORED_LOCKED,
                        dark.mode(),
                        "locked out after power button");
                assertEq("POWER_BUTTON", dark.lastRestoreReason(), "POWER_BUTTON reason");
                client.shutdownOutput();
            }

            assertTrue(done.await(5, TimeUnit.SECONDS), "power-button session stopped");
            assertEq(1, display.onCalls.get(), "teardown did not flap restored panel");
            passed();
        }
    }

    private static void testSurfaceControlDisplayControllerPowerModes() {
        List<Integer> modes = new ArrayList<>();
        SurfaceControlDisplayController controller =
                new SurfaceControlDisplayController(modes::add);
        assertEq(0, SurfaceControlDisplayController.POWER_MODE_OFF, "POWER_MODE_OFF == 0");
        assertEq(2, SurfaceControlDisplayController.POWER_MODE_NORMAL, "POWER_MODE_NORMAL == 2");
        assertTrue(controller.lastRequestedOn() == null, "initial lastRequestedOn null");

        controller.setScreenPowerMode(false);
        assertEq(Boolean.FALSE, controller.lastRequestedOn(), "lastRequestedOn false");
        controller.setScreenPowerMode(true);
        assertEq(Boolean.TRUE, controller.lastRequestedOn(), "lastRequestedOn true");
        assertEq(
                List.of(
                        Integer.valueOf(SurfaceControlDisplayController.POWER_MODE_OFF),
                        Integer.valueOf(SurfaceControlDisplayController.POWER_MODE_NORMAL)),
                modes,
                "invoker received POWER_MODE_OFF then POWER_MODE_NORMAL");

        expectThrows(
                NullPointerException.class,
                () -> new SurfaceControlDisplayController(null),
                "null invoker rejected");
        passed();
    }

    private static void testRedactedToStrings() {
        String sentinel = "super-secret-oauth-token-xyz";
        RecordingDisplay delegate = new RecordingDisplay();
        DarkScreenController dark = new DarkScreenController(delegate, true);
        PhysicalUnlockGuard guard = new PhysicalUnlockGuard(true, () -> {});
        SurfaceControlDisplayController sc = new SurfaceControlDisplayController(mode -> {});

        String darkText = dark.toString();
        String guardText = guard.toString();
        String scText = sc.toString();

        assertTrue(
                darkText.startsWith("DarkScreenController{") && !darkText.contains(sentinel),
                "DarkScreenController.toString redacted");
        assertTrue(
                guardText.startsWith("PhysicalUnlockGuard{") && !guardText.contains(sentinel),
                "PhysicalUnlockGuard.toString redacted");
        assertTrue(
                scText.startsWith("SurfaceControlDisplayController{") && !scText.contains(sentinel),
                "SurfaceControlDisplayController.toString redacted");

        delegate.failNextOn = new RuntimeException(sentinel);
        dark.restoreSafely("REASON_OK");
        assertTrue(!dark.toString().contains(sentinel), "error message never leaked in toString");
        assertEq(
                "RuntimeException",
                dark.lastRestoreErrorClass(),
                "error class omits exception message");
        passed();
    }

    private static void runSessionExitTest(
            String label,
            boolean withHeartbeat,
            boolean expectDarkHeartbeat,
            SessionTrigger trigger,
            String expectedStopReason,
            String expectedRestoreReason,
            boolean expectIoException)
            throws Exception {
        EncoderConfig config = new EncoderConfig(640, 360, 30, 2_000_000, 1, 0, true, true);
        FakeVideoSource videoSource = new FakeVideoSource();
        RecordingDisplay display = new RecordingDisplay();
        DarkScreenController dark = new DarkScreenController(display, true);

        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int port = server.getLocalPort();
            AtomicReference<MirrorSession> sessionRef = new AtomicReference<>();
            AtomicReference<Throwable> errorRef = new AtomicReference<>();
            CountDownLatch ready = new CountDownLatch(1);
            CountDownLatch done = new CountDownLatch(1);

            Thread t = new Thread(() -> {
                try (Socket accepted = server.accept()) {
                    accepted.setTcpNoDelay(true);
                    HeartbeatWatchdog wd = withHeartbeat
                            ? HeartbeatWatchdog.withDefaultTimers(HeartbeatWatchdog.monotonicNowMs())
                            : null;
                    MirrorSession session = new MirrorSession(
                            accepted.getInputStream(),
                            accepted.getOutputStream(),
                            config,
                            videoSource,
                            input -> {},
                            display,
                            filled(8, (byte) 0x10),
                            filled(32, (byte) 0x20),
                            null,
                            filled(16, (byte) 0x30),
                            wd,
                            null,
                            dark,
                            true);
                    sessionRef.set(session);
                    ready.countDown();
                    session.run();
                } catch (Throwable err) {
                    errorRef.set(err);
                } finally {
                    done.countDown();
                }
            }, "test-exit-" + label);
            t.setDaemon(true);
            t.start();

            try (Socket client = new Socket("127.0.0.1", port)) {
                client.setSoTimeout(5_000);
                assertEq(ProtocolCodec.ControlKind.HANDSHAKE, readControl(client).kind(), label + " hs");
                assertTrue(ready.await(5, TimeUnit.SECONDS), label + " ready");
                MirrorSession session = sessionRef.get();
                awaitCondition(session::isDarkScreenActive, label + " dark active");
                trigger.run(client, session);
                assertTrue(done.await(5, TimeUnit.SECONDS), label + " finished");
            }

            if (expectIoException) {
                assertTrue(errorRef.get() instanceof IOException, label + " threw IOException");
            } else {
                assertTrue(errorRef.get() == null, label + " clean exit: " + errorRef.get());
            }
            MirrorSession session = sessionRef.get();
            assertEq(SessionState.Phase.STOPPED, session.phase(), label + " STOPPED");
            assertEq(expectedStopReason, session.stopReason(), label + " stopReason");
            assertTrue(!dark.isPanelOff(), label + " panel restored");
            assertEq(expectedRestoreReason, dark.lastRestoreReason(), label + " restoreReason");
            assertEq(1, display.onCalls.get(), label + " single restore call");
            if (expectDarkHeartbeat) {
                assertEq(1, display.offCalls.get(), label + " off called once");
            }
        }
    }

    private static void awaitCondition(BooleanSupplier condition, String label)
            throws InterruptedException {
        long deadlineNs = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
        while (System.nanoTime() < deadlineNs) {
            if (condition.getAsBoolean()) {
                return;
            }
            Thread.sleep(10L);
        }
        throw new AssertionError("Timed out waiting for: " + label);
    }

    private static ProtocolCodec.DecodedControl readControl(Socket client) throws IOException {
        WireFraming.Frame frame = WireFraming.readFrame(client.getInputStream());
        assertTrue(frame != null, "expected control frame");
        assertEq(WireFraming.CHANNEL_CONTROL, frame.channel(), "expected CHANNEL_CONTROL");
        return ProtocolCodec.decodeControlMessage(frame.payload());
    }

    private static byte[] filled(int length, byte value) {
        byte[] out = new byte[length];
        Arrays.fill(out, value);
        return out;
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
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError(
                    "Assertion failed (" + message + "): expected=" + expected
                            + ", actual=" + actual);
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
                    "Wrong exception (" + message + "): expected="
                            + expectedType.getSimpleName()
                            + ", actual=" + t.getClass().getSimpleName(),
                    t);
        }
        throw new AssertionError(
                "Expected exception " + expectedType.getSimpleName() + " (" + message + ")");
    }

    @FunctionalInterface
    private interface BooleanSupplier {
        boolean getAsBoolean();
    }

    @FunctionalInterface
    private interface SessionTrigger {
        void run(Socket client, MirrorSession session) throws IOException;
    }

    private static final class RecordingDisplay implements HelperContracts.DisplayController {
        final AtomicInteger offCalls = new AtomicInteger(0);
        final AtomicInteger onCalls = new AtomicInteger(0);
        volatile RuntimeException failNextOff;
        volatile RuntimeException failNextOn;

        @Override
        public void setScreenPowerMode(boolean on) {
            if (on) {
                onCalls.incrementAndGet();
                RuntimeException err = failNextOn;
                failNextOn = null;
                if (err != null) {
                    throw err;
                }
            } else {
                offCalls.incrementAndGet();
                RuntimeException err = failNextOff;
                failNextOff = null;
                if (err != null) {
                    throw err;
                }
            }
        }
    }

    private static final class FakeVideoSource implements HelperContracts.VideoSource {
        final AtomicInteger closeCount = new AtomicInteger(0);

        @Override
        public void start(EncoderConfig config, HelperContracts.PacketSink sink) {
        }

        @Override
        public void requestKeyframe() {
        }

        @Override
        public void close() {
            closeCount.incrementAndGet();
        }
    }
}
