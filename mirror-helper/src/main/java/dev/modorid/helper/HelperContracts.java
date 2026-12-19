package dev.modorid.helper;

import java.io.IOException;
import java.util.Arrays;
import java.util.Objects;

/**
 * Pure-Java interfaces and value types decoupling {@link MirrorSession} from Android framework
 * classes so session lifecycle, framing, input dispatch, and teardown can be tested on a desktop
 * JVM with fakes.
 */
public final class HelperContracts {
    private HelperContracts() {
    }

    /** Immutable encoded video unit emitted by a {@link VideoSource}. */
    public static final class EncodedPacket {
        private final byte[] data;
        private final long timestampUs;
        private final boolean isKeyframe;
        private final boolean isConfig;
        private final boolean isEndOfStream;

        public EncodedPacket(
                byte[] data,
                long timestampUs,
                boolean isKeyframe,
                boolean isConfig,
                boolean isEndOfStream) {
            Objects.requireNonNull(data, "data");
            this.data = data.clone();
            this.timestampUs = timestampUs;
            this.isKeyframe = isKeyframe;
            this.isConfig = isConfig;
            this.isEndOfStream = isEndOfStream;
        }

        public byte[] data() {
            return data.clone();
        }

        public long timestampUs() {
            return timestampUs;
        }

        public boolean isKeyframe() {
            return isKeyframe;
        }

        public boolean isConfig() {
            return isConfig;
        }

        public boolean isEndOfStream() {
            return isEndOfStream;
        }

        @Override
        public boolean equals(Object obj) {
            if (this == obj) {
                return true;
            }
            if (!(obj instanceof EncodedPacket other)) {
                return false;
            }
            return timestampUs == other.timestampUs
                    && isKeyframe == other.isKeyframe
                    && isConfig == other.isConfig
                    && isEndOfStream == other.isEndOfStream
                    && Arrays.equals(data, other.data);
        }

        @Override
        public int hashCode() {
            int result = Objects.hash(timestampUs, isKeyframe, isConfig, isEndOfStream);
            result = 31 * result + Arrays.hashCode(data);
            return result;
        }

        @Override
        public String toString() {
            // Omit raw encoded frame bytes per T-08.
            return "EncodedPacket{length=" + data.length
                    + ", timestampUs=" + timestampUs
                    + ", keyframe=" + isKeyframe
                    + ", config=" + isConfig
                    + ", eos=" + isEndOfStream + "}";
        }
    }

    /** Callback receiving encoded video packets from a {@link VideoSource}. */
    @FunctionalInterface
    public interface PacketSink {
        void onPacket(EncodedPacket packet) throws IOException;
    }

    /** Produces encoded video packets (e.g., {@code MediaCodecVideoEncoder} on Android). */
    public interface VideoSource extends AutoCloseable {
        void start(EncoderConfig config, PacketSink sink) throws IOException;

        void requestKeyframe();

        @Override
        void close();
    }

    /** Injects decoded desktop input events into the target Android display. */
    @FunctionalInterface
    public interface InputInjector {
        void inject(ProtocolCodec.DecodedInput input);
    }

    /**
     * Hook for toggling physical screen power mode during Dark Screen Mode (Phase 4).
     *
     * <p>Defaults to a no-op when unsupported on a device or inside JVM tests.
     */
    public interface DisplayController {
        default void setScreenPowerMode(boolean on) {
            // Default no-op when dark-screen control is unsupported.
        }
    }

    /** Authorization predicate verifying privileged helper IPC caller identity ({@code T-09}). */
    @FunctionalInterface
    public interface CallerAuthorizer {
        boolean isCallerAllowed(int callingUid);
    }
}
