package dev.modorid.helper;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

/**
 * ADB shell development entrypoint launched via:
 * {@code CLASSPATH=/data/local/tmp/mirror-helper.jar app_process / dev.modorid.helper.AdbShellMain ...}
 *
 * <p>Binds strictly to loopback ({@code 127.0.0.1}) by default and refuses any non-loopback LAN
 * address unless {@code --insecure-lan-dev-only} is passed ({@code CON-04}).
 */
public final class AdbShellMain {
    public static final String DEFAULT_HOST = "127.0.0.1";
    public static final int DEFAULT_PORT = 27183;
    public static final int DEFAULT_WIDTH = 1280;
    public static final int DEFAULT_HEIGHT = 720;
    public static final int DEFAULT_FPS = 60;
    public static final int DEFAULT_BITRATE_BPS = 8_000_000;

    private AdbShellMain() {
    }

    /** Immutable parsed CLI options for {@link AdbShellMain}. */
    public static final class CliOptions {
        private final String host;
        private final int port;
        private final int width;
        private final int height;
        private final int fps;
        private final int bitrateBps;
        private final boolean insecureLanDevOnly;

        public CliOptions(
                String host,
                int port,
                int width,
                int height,
                int fps,
                int bitrateBps,
                boolean insecureLanDevOnly) {
            this.host = Objects.requireNonNull(host, "host");
            this.port = port;
            this.width = width;
            this.height = height;
            this.fps = fps;
            this.bitrateBps = bitrateBps;
            this.insecureLanDevOnly = insecureLanDevOnly;
        }

        public String host() {
            return host;
        }

        public int port() {
            return port;
        }

        public int width() {
            return width;
        }

        public int height() {
            return height;
        }

        public int fps() {
            return fps;
        }

        public int bitrateBps() {
            return bitrateBps;
        }

        public boolean insecureLanDevOnly() {
            return insecureLanDevOnly;
        }

        public EncoderConfig toEncoderConfig() {
            return new EncoderConfig(
                    EncoderConfig.alignEven(width),
                    EncoderConfig.alignEven(height),
                    fps,
                    bitrateBps,
                    EncoderConfig.DEFAULT_IFRAME_INTERVAL_SEC,
                    0,
                    true,
                    true);
        }

        @Override
        public String toString() {
            return "CliOptions{host='" + host + '\''
                    + ", port=" + port
                    + ", width=" + width
                    + ", height=" + height
                    + ", fps=" + fps
                    + ", bitrateBps=" + bitrateBps
                    + ", insecureLanDevOnly=" + insecureLanDevOnly + '}';
        }
    }

    /**
     * Returns {@code true} only for explicit loopback host literals ({@code 127.0.0.1},
     * {@code ::1}, {@code [::1]}, or {@code localhost}).
     */
    public static boolean isLoopbackHost(String host) {
        if (host == null) {
            return false;
        }
        String trimmed = host.trim();
        return "127.0.0.1".equals(trimmed)
                || "::1".equals(trimmed)
                || "[::1]".equals(trimmed)
                || "localhost".equalsIgnoreCase(trimmed);
    }

    /**
     * Pure-Java CLI parser enforcing loopback-only binding unless {@code --insecure-lan-dev-only}
     * is supplied ({@code CON-04}).
     */
    public static CliOptions parseArgs(String[] args) {
        Objects.requireNonNull(args, "args");
        String host = DEFAULT_HOST;
        int port = DEFAULT_PORT;
        int width = DEFAULT_WIDTH;
        int height = DEFAULT_HEIGHT;
        int fps = DEFAULT_FPS;
        int bitrateBps = DEFAULT_BITRATE_BPS;
        boolean insecureLanDevOnly = false;

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if (arg == null) {
                throw new IllegalArgumentException("CLI argument must not be null");
            }
            switch (arg) {
                case "--host" -> host = requireValue(args, ++i, "--host");
                case "--port" -> port = parseIntArg(requireValue(args, ++i, "--port"), "--port");
                case "--width" -> width = parseIntArg(requireValue(args, ++i, "--width"), "--width");
                case "--height" ->
                        height = parseIntArg(requireValue(args, ++i, "--height"), "--height");
                case "--fps" -> fps = parseIntArg(requireValue(args, ++i, "--fps"), "--fps");
                case "--bitrate" ->
                        bitrateBps = parseIntArg(requireValue(args, ++i, "--bitrate"), "--bitrate");
                case "--insecure-lan-dev-only" -> insecureLanDevOnly = true;
                default -> throw new IllegalArgumentException("Unknown argument: " + arg);
            }
        }

        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port must be in [1, 65535]: " + port);
        }
        if (width <= 0 || height <= 0) {
            throw new IllegalArgumentException("Dimensions must be positive");
        }
        if (!isLoopbackHost(host) && !insecureLanDevOnly) {
            throw new IllegalArgumentException(
                    "Refusing non-loopback host '" + host
                            + "' without --insecure-lan-dev-only (CON-04: Level 1 plaintext TCP "
                            + "must stay on loopback until Level 2 QUIC/TLS 1.3)");
        }

        CliOptions options = new CliOptions(
                host.trim(), port, width, height, fps, bitrateBps, insecureLanDevOnly);
        // Fail fast on invalid encoder dimensions/fps/bitrate before opening a socket.
        options.toEncoderConfig();
        return options;
    }

    public static void main(String[] args) {
        final CliOptions options;
        try {
            options = parseArgs(args);
        } catch (IllegalArgumentException e) {
            System.err.println("AdbShellMain argument error: " + e.getMessage());
            System.exit(2);
            return;
        }

        if (!isLoopbackHost(options.host())) {
            System.err.println(
                    "WARNING [CON-04]: --insecure-lan-dev-only enabled on non-loopback host "
                            + options.host()
                            + ". Traffic is UNENCRYPTED Level 1 dev TCP; NEVER use on untrusted "
                            + "networks. Level 2 replaces this carrier with pinned-key QUIC/TLS 1.3.");
        }

        AtomicReference<MirrorSession> activeSession = new AtomicReference<>();
        AtomicReference<ServerSocket> activeServerSocket = new AtomicReference<>();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            MirrorSession session = activeSession.get();
            if (session != null) {
                session.requestStop("SHUTDOWN_HOOK");
            }
            ServerSocket ss = activeServerSocket.get();
            if (ss != null) {
                try {
                    ss.close();
                } catch (IOException ignored) {
                    // Best-effort close on JVM shutdown.
                }
            }
        }, "modorid-shutdown"));

        EncoderConfig encoderConfig = options.toEncoderConfig();
        try {
            InetAddress bindAddress = InetAddress.getByName(options.host());
            try (ServerSocket serverSocket = new ServerSocket(options.port(), 1, bindAddress)) {
                serverSocket.setReuseAddress(true);
                activeServerSocket.set(serverSocket);
                System.out.println(
                        "AdbShellMain listening on " + options.host() + ":" + options.port());

                try (Socket client = serverSocket.accept()) {
                    client.setTcpNoDelay(true);
                    MediaCodecVideoEncoder encoder = new MediaCodecVideoEncoder();
                    InputManagerInjector injector = new InputManagerInjector(
                            new InputCoordinateMapper(encoderConfig.width(), encoderConfig.height()));
                    MirrorSession session = new MirrorSession(
                            client.getInputStream(),
                            client.getOutputStream(),
                            encoderConfig,
                            encoder,
                            injector);
                    activeSession.set(session);
                    session.run();
                } finally {
                    activeSession.set(null);
                    activeServerSocket.set(null);
                }
            }
        } catch (IOException | RuntimeException e) {
            System.err.println("AdbShellMain failed: " + e.getClass().getSimpleName());
            System.exit(1);
        }
    }

    private static String requireValue(String[] args, int index, String flag) {
        if (index >= args.length || args[index] == null) {
            throw new IllegalArgumentException("Missing value for " + flag);
        }
        return args[index];
    }

    private static int parseIntArg(String raw, String flag) {
        try {
            return Integer.parseInt(raw);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid integer for " + flag + ": " + raw, e);
        }
    }
}
