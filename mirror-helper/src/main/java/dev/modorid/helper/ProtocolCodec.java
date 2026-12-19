package dev.modorid.helper;

import Modorid.Protocol.CapabilityFlags;
import Modorid.Protocol.CodecId;
import Modorid.Protocol.ControlMessage;
import Modorid.Protocol.ControlPayload;
import Modorid.Protocol.DeviceCapabilities;
import Modorid.Protocol.DisconnectNotice;
import Modorid.Protocol.DisconnectReason;
import Modorid.Protocol.Handshake;
import Modorid.Protocol.Heartbeat;
import Modorid.Protocol.InputEvent;
import Modorid.Protocol.InputEventType;
import Modorid.Protocol.InputPacket;
import Modorid.Protocol.KeyframeRequest;
import Modorid.Protocol.ScreenState;
import Modorid.Protocol.VideoFlags;
import Modorid.Protocol.VideoFrame;
import com.google.flatbuffers.ByteVector;
import com.google.flatbuffers.FlatBufferBuilder;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Objects;

/**
 * Unprefixed FlatBuffers codec wrapping {@code flatc --java} bindings generated from
 * {@code protocol-spec/{video,input,control}.fbs}.
 *
 * <p>All decoders enforce payload bounds, exact 4-byte {@code file_identifier} checks, and
 * structural vtable/vector bounds verification before reading fields. Error messages and
 * {@code toString()} outputs intentionally omit raw payload bytes, keycodes, and coordinates
 * ({@code T-08}).
 */
public final class ProtocolCodec {
    private static final int MIN_FLATBUF_HEADER_LEN = 8;
    private static final int INPUT_EVENT_STRUCT_LEN = 24;
    private static final int KNOWN_VIDEO_FLAGS_MASK = VideoFlags.CONFIG | VideoFlags.END_OF_STREAM;
    private static final int KNOWN_CAPABILITY_FLAGS_MASK = CapabilityFlags.H264
            | CapabilityFlags.HEVC
            | CapabilityFlags.DARK_SCREEN
            | CapabilityFlags.CLIPBOARD_TEXT
            | CapabilityFlags.BIOMETRIC_REQUIRED;

    private ProtocolCodec() {
    }

    /** Immutable decoded representation of {@code Modorid.Protocol.InputPacket}. */
    public static final class DecodedInput {
        private final int type;
        private final int pointerId;
        private final int modifiers;
        private final float x;
        private final float y;
        private final long keycode;
        private final long timestampUs;

        public DecodedInput(
                int type,
                int pointerId,
                int modifiers,
                float x,
                float y,
                long keycode,
                long timestampUs) {
            this.type = type;
            this.pointerId = pointerId;
            this.modifiers = modifiers;
            this.x = x;
            this.y = y;
            this.keycode = keycode;
            this.timestampUs = timestampUs;
        }

        public int type() {
            return type;
        }

        public int pointerId() {
            return pointerId;
        }

        public int modifiers() {
            return modifiers;
        }

        public float x() {
            return x;
        }

        public float y() {
            return y;
        }

        public long keycode() {
            return keycode;
        }

        public long timestampUs() {
            return timestampUs;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof DecodedInput other)) {
                return false;
            }
            return type == other.type
                    && pointerId == other.pointerId
                    && modifiers == other.modifiers
                    && Float.compare(x, other.x) == 0
                    && Float.compare(y, other.y) == 0
                    && keycode == other.keycode
                    && timestampUs == other.timestampUs;
        }

        @Override
        public int hashCode() {
            return Objects.hash(type, pointerId, modifiers, x, y, keycode, timestampUs);
        }

        @Override
        public String toString() {
            // Omit keycode, modifiers, and touch coordinates per T-08.
            return "DecodedInput{type=" + InputEventType.name(type) + "}";
        }
    }

    /** Discriminant enum for {@code Modorid.Protocol.ControlPayload} (excludes {@code NONE}). */
    public enum ControlKind {
        HANDSHAKE,
        HEARTBEAT,
        KEYFRAME_REQUEST,
        DISCONNECT_NOTICE
    }

    /** Immutable representation of {@code Modorid.Protocol.DeviceCapabilities}. */
    public static final class Capabilities {
        private final int maxWidth;
        private final int maxHeight;
        private final int maxFps;
        private final int capabilityFlags;

        public Capabilities(int maxWidth, int maxHeight, int maxFps, int capabilityFlags) {
            checkU16("maxWidth", maxWidth);
            checkU16("maxHeight", maxHeight);
            checkU8("maxFps", maxFps);
            checkU8("capabilityFlags", capabilityFlags);
            if ((capabilityFlags & ~KNOWN_CAPABILITY_FLAGS_MASK) != 0) {
                throw new IllegalArgumentException("unknown capability flags");
            }
            this.maxWidth = maxWidth;
            this.maxHeight = maxHeight;
            this.maxFps = maxFps;
            this.capabilityFlags = capabilityFlags;
        }

        public int maxWidth() {
            return maxWidth;
        }

        public int maxHeight() {
            return maxHeight;
        }

        public int maxFps() {
            return maxFps;
        }

        public int capabilityFlags() {
            return capabilityFlags;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof Capabilities other)) {
                return false;
            }
            return maxWidth == other.maxWidth
                    && maxHeight == other.maxHeight
                    && maxFps == other.maxFps
                    && capabilityFlags == other.capabilityFlags;
        }

        @Override
        public int hashCode() {
            return Objects.hash(maxWidth, maxHeight, maxFps, capabilityFlags);
        }

        @Override
        public String toString() {
            return "Capabilities{maxWidth=" + maxWidth
                    + ", maxHeight=" + maxHeight
                    + ", maxFps=" + maxFps
                    + ", flags=" + capabilityFlags + "}";
        }
    }

    /** Immutable decoded representation of {@code Modorid.Protocol.Handshake}. */
    public static final class HandshakeData {
        private final int protocolVersion;
        private final byte[] rotatingBleHash;
        private final byte[] ephemeralPublicKey;
        private final byte[] keyIdFingerprint;
        private final Capabilities capabilities;
        private final byte[] nonce;

        public HandshakeData(
                int protocolVersion,
                byte[] rotatingBleHash,
                byte[] ephemeralPublicKey,
                byte[] keyIdFingerprint,
                Capabilities capabilities,
                byte[] nonce) {
            checkU16("protocolVersion", protocolVersion);
            this.protocolVersion = protocolVersion;
            this.rotatingBleHash = Objects.requireNonNull(rotatingBleHash, "rotatingBleHash").clone();
            this.ephemeralPublicKey =
                    Objects.requireNonNull(ephemeralPublicKey, "ephemeralPublicKey").clone();
            this.keyIdFingerprint = keyIdFingerprint != null ? keyIdFingerprint.clone() : null;
            this.capabilities = capabilities;
            this.nonce = nonce != null ? nonce.clone() : null;
        }

        public int protocolVersion() {
            return protocolVersion;
        }

        public byte[] rotatingBleHash() {
            return rotatingBleHash.clone();
        }

        public byte[] ephemeralPublicKey() {
            return ephemeralPublicKey.clone();
        }

        public byte[] keyIdFingerprint() {
            return keyIdFingerprint != null ? keyIdFingerprint.clone() : null;
        }

        public Capabilities capabilities() {
            return capabilities;
        }

        public byte[] nonce() {
            return nonce != null ? nonce.clone() : null;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof HandshakeData other)) {
                return false;
            }
            return protocolVersion == other.protocolVersion
                    && Arrays.equals(rotatingBleHash, other.rotatingBleHash)
                    && Arrays.equals(ephemeralPublicKey, other.ephemeralPublicKey)
                    && Arrays.equals(keyIdFingerprint, other.keyIdFingerprint)
                    && Objects.equals(capabilities, other.capabilities)
                    && Arrays.equals(nonce, other.nonce);
        }

        @Override
        public int hashCode() {
            int result = Objects.hash(protocolVersion, capabilities);
            result = 31 * result + Arrays.hashCode(rotatingBleHash);
            result = 31 * result + Arrays.hashCode(ephemeralPublicKey);
            result = 31 * result + Arrays.hashCode(keyIdFingerprint);
            result = 31 * result + Arrays.hashCode(nonce);
            return result;
        }

        @Override
        public String toString() {
            return "HandshakeData{protocolVersion=" + protocolVersion
                    + ", hashLen=" + rotatingBleHash.length
                    + ", ephKeyLen=" + ephemeralPublicKey.length
                    + ", hasFingerprint=" + (keyIdFingerprint != null)
                    + ", hasCapabilities=" + (capabilities != null)
                    + ", hasNonce=" + (nonce != null) + "}";
        }
    }

    /** Immutable decoded representation of {@code Modorid.Protocol.Heartbeat}. */
    public static final class HeartbeatData {
        private final long sequence;
        private final long timestampUs;
        private final int batteryPercent;
        private final boolean isCharging;
        private final int screenState;

        public HeartbeatData(
                long sequence,
                long timestampUs,
                int batteryPercent,
                boolean isCharging,
                int screenState) {
            this.sequence = sequence;
            this.timestampUs = timestampUs;
            this.batteryPercent = batteryPercent;
            this.isCharging = isCharging;
            this.screenState = screenState;
        }

        public long sequence() {
            return sequence;
        }

        public long timestampUs() {
            return timestampUs;
        }

        public int batteryPercent() {
            return batteryPercent;
        }

        public boolean isCharging() {
            return isCharging;
        }

        public int screenState() {
            return screenState;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof HeartbeatData other)) {
                return false;
            }
            return sequence == other.sequence
                    && timestampUs == other.timestampUs
                    && batteryPercent == other.batteryPercent
                    && isCharging == other.isCharging
                    && screenState == other.screenState;
        }

        @Override
        public int hashCode() {
            return Objects.hash(sequence, timestampUs, batteryPercent, isCharging, screenState);
        }

        @Override
        public String toString() {
            return "HeartbeatData{sequence=" + sequence
                    + ", batteryPercent=" + batteryPercent
                    + ", isCharging=" + isCharging
                    + ", screenState=" + ScreenState.name(screenState) + "}";
        }
    }

    /** Immutable decoded representation of {@code Modorid.Protocol.KeyframeRequest}. */
    public static final class KeyframeRequestData {
        private final long lastReceivedFrameId;
        private final long timestampUs;

        public KeyframeRequestData(long lastReceivedFrameId, long timestampUs) {
            this.lastReceivedFrameId = lastReceivedFrameId;
            this.timestampUs = timestampUs;
        }

        public long lastReceivedFrameId() {
            return lastReceivedFrameId;
        }

        public long timestampUs() {
            return timestampUs;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof KeyframeRequestData other)) {
                return false;
            }
            return lastReceivedFrameId == other.lastReceivedFrameId
                    && timestampUs == other.timestampUs;
        }

        @Override
        public int hashCode() {
            return Objects.hash(lastReceivedFrameId, timestampUs);
        }

        @Override
        public String toString() {
            return "KeyframeRequestData{lastReceivedFrameId=" + lastReceivedFrameId + "}";
        }
    }

    /** Immutable decoded representation of {@code Modorid.Protocol.ControlMessage}. */
    public static final class DecodedControl {
        private final ControlKind kind;
        private final HandshakeData handshake;
        private final HeartbeatData heartbeat;
        private final KeyframeRequestData keyframeRequest;
        private final int disconnectReason;

        private DecodedControl(
                ControlKind kind,
                HandshakeData handshake,
                HeartbeatData heartbeat,
                KeyframeRequestData keyframeRequest,
                int disconnectReason) {
            this.kind = kind;
            this.handshake = handshake;
            this.heartbeat = heartbeat;
            this.keyframeRequest = keyframeRequest;
            this.disconnectReason = disconnectReason;
        }

        public static DecodedControl handshake(HandshakeData data) {
            return new DecodedControl(
                    ControlKind.HANDSHAKE, Objects.requireNonNull(data, "data"), null, null, -1);
        }

        public static DecodedControl heartbeat(HeartbeatData data) {
            return new DecodedControl(
                    ControlKind.HEARTBEAT, null, Objects.requireNonNull(data, "data"), null, -1);
        }

        public static DecodedControl keyframeRequest(KeyframeRequestData data) {
            return new DecodedControl(
                    ControlKind.KEYFRAME_REQUEST,
                    null,
                    null,
                    Objects.requireNonNull(data, "data"),
                    -1);
        }

        public static DecodedControl disconnectNotice(int reason) {
            checkDisconnectReason(reason);
            return new DecodedControl(ControlKind.DISCONNECT_NOTICE, null, null, null, reason);
        }

        public ControlKind kind() {
            return kind;
        }

        public HandshakeData handshake() {
            return handshake;
        }

        public HeartbeatData heartbeat() {
            return heartbeat;
        }

        public KeyframeRequestData keyframeRequest() {
            return keyframeRequest;
        }

        public int disconnectReason() {
            return disconnectReason;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof DecodedControl other)) {
                return false;
            }
            return kind == other.kind
                    && disconnectReason == other.disconnectReason
                    && Objects.equals(handshake, other.handshake)
                    && Objects.equals(heartbeat, other.heartbeat)
                    && Objects.equals(keyframeRequest, other.keyframeRequest);
        }

        @Override
        public int hashCode() {
            return Objects.hash(kind, handshake, heartbeat, keyframeRequest, disconnectReason);
        }

        @Override
        public String toString() {
            return "DecodedControl{kind=" + kind + "}";
        }
    }

    /** Encodes an unprefixed {@code VideoFrame} buffer with file identifier {@code MVID}. */
    public static byte[] encodeVideoFrame(
            long frameId,
            long timestampUs,
            boolean isKeyframe,
            byte codecId,
            byte flags,
            int width,
            int height,
            int fragmentIndex,
            int fragmentCount,
            byte[] nalPayload) {
        Objects.requireNonNull(nalPayload, "nalPayload");
        int codec = codecId & 0xFF;
        if (codec > CodecId.HEVC) {
            throw new IllegalArgumentException("invalid codecId: " + codec);
        }
        int flagBits = flags & 0xFF;
        if ((flagBits & ~KNOWN_VIDEO_FLAGS_MASK) != 0) {
            throw new IllegalArgumentException("unknown video flags");
        }
        checkU16("width", width);
        checkU16("height", height);
        checkU16("fragmentIndex", fragmentIndex);
        checkU16("fragmentCount", fragmentCount);
        if (fragmentCount == 0 || fragmentIndex >= fragmentCount) {
            throw new IllegalArgumentException("invalid fragment range");
        }

        int initialCapacity = Math.min(
                WireFraming.MAX_VIDEO_PAYLOAD, Math.max(128, nalPayload.length + 64));
        FlatBufferBuilder builder = new FlatBufferBuilder(initialCapacity);
        int payloadOffset = VideoFrame.createPayloadVector(builder, nalPayload);
        int frameOffset = VideoFrame.createVideoFrame(
                builder,
                frameId,
                timestampUs,
                isKeyframe,
                codec,
                flagBits,
                width,
                height,
                fragmentIndex,
                fragmentCount,
                payloadOffset);
        VideoFrame.finishVideoFrameBuffer(builder, frameOffset);
        byte[] encoded = builder.sizedByteArray();
        if (encoded.length > WireFraming.MAX_VIDEO_PAYLOAD) {
            throw new IllegalArgumentException(
                    "encoded VideoFrame length " + encoded.length
                            + " exceeds max " + WireFraming.MAX_VIDEO_PAYLOAD);
        }
        return encoded;
    }

    /** Encodes an unprefixed {@code InputPacket} buffer with file identifier {@code MINP}. */
    public static byte[] encodeInputPacket(
            int type,
            int pointerId,
            int modifiers,
            float x,
            float y,
            long keycode,
            long timestampUs) {
        checkInputEventType(type);
        checkU8("pointerId", pointerId);
        checkU16("modifiers", modifiers);
        checkU32("keycode", keycode);
        if (!Float.isFinite(x) || !Float.isFinite(y)) {
            throw new IllegalArgumentException("input coordinates must be finite");
        }

        FlatBufferBuilder builder = new FlatBufferBuilder(64);
        // Inline FlatBuffers structs must be constructed after startTable so endTable records
        // the full objectSize (4B vtable offset + 24B InputEvent = 28B).
        InputPacket.startInputPacket(builder);
        int eventOffset = InputEvent.createInputEvent(
                builder, type, pointerId, modifiers, x, y, keycode, timestampUs);
        InputPacket.addEvent(builder, eventOffset);
        int rootOffset = InputPacket.endInputPacket(builder);
        InputPacket.finishInputPacketBuffer(builder, rootOffset);
        byte[] encoded = builder.sizedByteArray();
        if (encoded.length > WireFraming.MAX_INPUT_PAYLOAD) {
            throw new IllegalStateException(
                    "encoded InputPacket length " + encoded.length
                            + " exceeds max " + WireFraming.MAX_INPUT_PAYLOAD);
        }
        return encoded;
    }

    /**
     * Decodes an unprefixed {@code InputPacket} buffer after enforcing {@code < 64 B}, the
     * {@code MINP} file identifier, and structural bounds checks.
     */
    public static DecodedInput decodeInputPacket(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes");
        if (bytes.length < MIN_FLATBUF_HEADER_LEN || bytes.length > WireFraming.MAX_INPUT_PAYLOAD) {
            throw new IllegalArgumentException(
                    "invalid InputPacket length: " + bytes.length);
        }
        ByteBuffer bb = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        if (!InputPacket.InputPacketBufferHasIdentifier(bb)) {
            throw new IllegalArgumentException("missing or invalid MINP file identifier");
        }
        try {
            int tablePos = verifyRootTable(bb, bytes.length);
            int eventRel = verifyFieldOffset(bb, tablePos, bytes.length, 4, INPUT_EVENT_STRUCT_LEN);
            if (eventRel == 0) {
                throw new IllegalArgumentException("missing required InputPacket.event");
            }
            InputPacket packet = InputPacket.getRootAsInputPacket(bb);
            InputEvent event = packet.event();
            if (event == null) {
                throw new IllegalArgumentException("missing required InputPacket.event");
            }
            int type = event.type();
            checkInputEventType(type);
            float x = event.x();
            float y = event.y();
            if (!Float.isFinite(x) || !Float.isFinite(y)) {
                throw new IllegalArgumentException("non-finite coordinates in InputPacket");
            }
            return new DecodedInput(
                    type,
                    event.pointerId(),
                    event.modifiers(),
                    x,
                    y,
                    event.keycode(),
                    event.timestampUs());
        } catch (BufferUnderflowException | IndexOutOfBoundsException e) {
            throw new IllegalArgumentException("malformed InputPacket structure", e);
        }
    }

    /** Encodes an unprefixed {@code ControlMessage} containing a {@code Handshake} payload. */
    public static byte[] encodeHandshake(
            int protocolVersion,
            byte[] rotatingBleHash,
            byte[] ephemeralPublicKey,
            byte[] keyIdFingerprint,
            Capabilities capabilities,
            byte[] nonce) {
        checkU16("protocolVersion", protocolVersion);
        Objects.requireNonNull(rotatingBleHash, "rotatingBleHash");
        Objects.requireNonNull(ephemeralPublicKey, "ephemeralPublicKey");

        FlatBufferBuilder builder = new FlatBufferBuilder(256);
        int hashOffset = Handshake.createRotatingBleHashVector(builder, rotatingBleHash);
        int ephOffset = Handshake.createEphemeralPublicKeyVector(builder, ephemeralPublicKey);
        int fpOffset = keyIdFingerprint != null
                ? Handshake.createKeyIdFingerprintVector(builder, keyIdFingerprint)
                : 0;
        int capsOffset = capabilities != null
                ? DeviceCapabilities.createDeviceCapabilities(
                        builder,
                        capabilities.maxWidth(),
                        capabilities.maxHeight(),
                        capabilities.maxFps(),
                        capabilities.capabilityFlags())
                : 0;
        int nonceOffset = nonce != null ? Handshake.createNonceVector(builder, nonce) : 0;
        int handshakeOffset = Handshake.createHandshake(
                builder, protocolVersion, hashOffset, ephOffset, fpOffset, capsOffset, nonceOffset);
        return finishControlMessage(builder, ControlPayload.Handshake, handshakeOffset);
    }

    /** Encodes an unprefixed {@code ControlMessage} containing a {@code Heartbeat} payload. */
    public static byte[] encodeHeartbeat(
            long sequence,
            long timestampUs,
            int batteryPercent,
            boolean isCharging,
            int screenState) {
        checkBatteryPercent(batteryPercent);
        checkScreenState(screenState);

        FlatBufferBuilder builder = new FlatBufferBuilder(64);
        int hbOffset = Heartbeat.createHeartbeat(
                builder, sequence, timestampUs, batteryPercent, isCharging, screenState);
        return finishControlMessage(builder, ControlPayload.Heartbeat, hbOffset);
    }

    /**
     * Encodes an unprefixed {@code ControlMessage} containing a {@code KeyframeRequest} payload.
     */
    public static byte[] encodeKeyframeRequest(long lastReceivedFrameId, long timestampUs) {
        FlatBufferBuilder builder = new FlatBufferBuilder(64);
        int reqOffset = KeyframeRequest.createKeyframeRequest(
                builder, lastReceivedFrameId, timestampUs);
        return finishControlMessage(builder, ControlPayload.KeyframeRequest, reqOffset);
    }

    /**
     * Encodes an unprefixed {@code ControlMessage} containing a {@code DisconnectNotice} payload.
     */
    public static byte[] encodeDisconnectNotice(byte reason) {
        int r = reason & 0xFF;
        checkDisconnectReason(r);

        FlatBufferBuilder builder = new FlatBufferBuilder(48);
        int noticeOffset = DisconnectNotice.createDisconnectNotice(builder, r);
        return finishControlMessage(builder, ControlPayload.DisconnectNotice, noticeOffset);
    }

    /**
     * Decodes an unprefixed {@code ControlMessage} buffer after enforcing {@code <= 4096 B}, the
     * {@code MCTL} file identifier, non-{@code NONE} union discriminant, and structural bounds.
     */
    public static DecodedControl decodeControlMessage(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes");
        if (bytes.length < MIN_FLATBUF_HEADER_LEN
                || bytes.length > WireFraming.MAX_CONTROL_PAYLOAD) {
            throw new IllegalArgumentException(
                    "invalid ControlMessage length: " + bytes.length);
        }
        ByteBuffer bb = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        if (!ControlMessage.ControlMessageBufferHasIdentifier(bb)) {
            throw new IllegalArgumentException("missing or invalid MCTL file identifier");
        }
        try {
            int rootPos = verifyRootTable(bb, bytes.length);
            int typeRel = verifyFieldOffset(bb, rootPos, bytes.length, 4, 1);
            int payloadRel = verifyFieldOffset(bb, rootPos, bytes.length, 6, 4);
            if (typeRel == 0 || payloadRel == 0) {
                throw new IllegalArgumentException("missing required ControlMessage.payload");
            }
            int payloadType = bb.get(rootPos + typeRel) & 0xFF;
            if (payloadType == ControlPayload.NONE) {
                throw new IllegalArgumentException("ControlPayload.NONE is rejected");
            }
            int unionTablePos = resolveIndirectTable(bb, rootPos + payloadRel, bytes.length);
            verifyTableHeader(bb, unionTablePos, bytes.length);

            ControlMessage msg = ControlMessage.getRootAsControlMessage(bb);
            return switch (payloadType) {
                case ControlPayload.Handshake -> decodeHandshake(bb, unionTablePos, bytes.length, msg);
                case ControlPayload.Heartbeat -> decodeHeartbeat(bb, unionTablePos, bytes.length, msg);
                case ControlPayload.KeyframeRequest ->
                        decodeKeyframeRequest(bb, unionTablePos, bytes.length, msg);
                case ControlPayload.DisconnectNotice ->
                        decodeDisconnectNotice(bb, unionTablePos, bytes.length, msg);
                default -> throw new IllegalArgumentException(
                        "unknown ControlPayload discriminant: " + payloadType);
            };
        } catch (BufferUnderflowException | IndexOutOfBoundsException e) {
            throw new IllegalArgumentException("malformed ControlMessage structure", e);
        }
    }

    private static byte[] finishControlMessage(
            FlatBufferBuilder builder, byte payloadType, int payloadOffset) {
        int msgOffset = ControlMessage.createControlMessage(builder, payloadType, payloadOffset);
        ControlMessage.finishControlMessageBuffer(builder, msgOffset);
        byte[] encoded = builder.sizedByteArray();
        if (encoded.length > WireFraming.MAX_CONTROL_PAYLOAD) {
            throw new IllegalArgumentException(
                    "encoded ControlMessage length " + encoded.length
                            + " exceeds max " + WireFraming.MAX_CONTROL_PAYLOAD);
        }
        return encoded;
    }

    private static DecodedControl decodeHandshake(
            ByteBuffer bb, int tablePos, int bufLen, ControlMessage msg) {
        verifyFieldOffset(bb, tablePos, bufLen, 4, 2);
        int hashRel = verifyFieldOffset(bb, tablePos, bufLen, 6, 4);
        int ephRel = verifyFieldOffset(bb, tablePos, bufLen, 8, 4);
        if (hashRel == 0 || ephRel == 0) {
            throw new IllegalArgumentException("missing required Handshake fields");
        }
        verifyByteVector(bb, tablePos + hashRel, bufLen);
        verifyByteVector(bb, tablePos + ephRel, bufLen);
        int fpRel = verifyFieldOffset(bb, tablePos, bufLen, 10, 4);
        if (fpRel != 0) {
            verifyByteVector(bb, tablePos + fpRel, bufLen);
        }
        int capsRel = verifyFieldOffset(bb, tablePos, bufLen, 12, 4);
        if (capsRel != 0) {
            int capsPos = resolveIndirectTable(bb, tablePos + capsRel, bufLen);
            verifyTableHeader(bb, capsPos, bufLen);
            verifyFieldOffset(bb, capsPos, bufLen, 4, 2);
            verifyFieldOffset(bb, capsPos, bufLen, 6, 2);
            verifyFieldOffset(bb, capsPos, bufLen, 8, 1);
            verifyFieldOffset(bb, capsPos, bufLen, 10, 1);
        }
        int nonceRel = verifyFieldOffset(bb, tablePos, bufLen, 14, 4);
        if (nonceRel != 0) {
            verifyByteVector(bb, tablePos + nonceRel, bufLen);
        }

        Handshake hs = new Handshake();
        if (msg.payload(hs) == null) {
            throw new IllegalArgumentException("missing required Handshake payload");
        }
        byte[] hash = copyByteVector(hs.rotatingBleHashVector());
        byte[] eph = copyByteVector(hs.ephemeralPublicKeyVector());
        byte[] fp = fpRel != 0 ? copyByteVector(hs.keyIdFingerprintVector()) : null;
        byte[] nonce = nonceRel != 0 ? copyByteVector(hs.nonceVector()) : null;
        Capabilities caps = null;
        if (capsRel != 0) {
            DeviceCapabilities dc = hs.capabilities();
            if (dc != null) {
                caps = new Capabilities(
                        dc.maxWidth(), dc.maxHeight(), dc.maxFps(), dc.capabilities());
            }
        }
        return DecodedControl.handshake(
                new HandshakeData(hs.protocolVersion(), hash, eph, fp, caps, nonce));
    }

    private static DecodedControl decodeHeartbeat(
            ByteBuffer bb, int tablePos, int bufLen, ControlMessage msg) {
        verifyFieldOffset(bb, tablePos, bufLen, 4, 8);
        verifyFieldOffset(bb, tablePos, bufLen, 6, 8);
        verifyFieldOffset(bb, tablePos, bufLen, 8, 1);
        verifyFieldOffset(bb, tablePos, bufLen, 10, 1);
        verifyFieldOffset(bb, tablePos, bufLen, 12, 1);

        Heartbeat hb = new Heartbeat();
        if (msg.payload(hb) == null) {
            throw new IllegalArgumentException("missing required Heartbeat payload");
        }
        int battery = hb.batteryPercent();
        checkBatteryPercent(battery);
        int state = hb.screenState();
        checkScreenState(state);
        return DecodedControl.heartbeat(
                new HeartbeatData(hb.sequence(), hb.timestampUs(), battery, hb.isCharging(), state));
    }

    private static DecodedControl decodeKeyframeRequest(
            ByteBuffer bb, int tablePos, int bufLen, ControlMessage msg) {
        verifyFieldOffset(bb, tablePos, bufLen, 4, 8);
        verifyFieldOffset(bb, tablePos, bufLen, 6, 8);

        KeyframeRequest req = new KeyframeRequest();
        if (msg.payload(req) == null) {
            throw new IllegalArgumentException("missing required KeyframeRequest payload");
        }
        return DecodedControl.keyframeRequest(
                new KeyframeRequestData(req.lastReceivedFrameId(), req.timestampUs()));
    }

    private static DecodedControl decodeDisconnectNotice(
            ByteBuffer bb, int tablePos, int bufLen, ControlMessage msg) {
        verifyFieldOffset(bb, tablePos, bufLen, 4, 1);

        DisconnectNotice notice = new DisconnectNotice();
        if (msg.payload(notice) == null) {
            throw new IllegalArgumentException("missing required DisconnectNotice payload");
        }
        int reason = notice.reason();
        checkDisconnectReason(reason);
        return DecodedControl.disconnectNotice(reason);
    }

    private static byte[] copyByteVector(ByteVector vec) {
        if (vec == null) {
            throw new IllegalArgumentException("missing byte vector");
        }
        int len = vec.length();
        byte[] copy = new byte[len];
        for (int i = 0; i < len; i++) {
            copy[i] = vec.get(i);
        }
        return copy;
    }

    private static int verifyRootTable(ByteBuffer bb, int bufLen) {
        int rootPos = bb.getInt(0);
        if (rootPos < MIN_FLATBUF_HEADER_LEN || rootPos > bufLen - 4) {
            throw new IllegalArgumentException("invalid root table offset");
        }
        verifyTableHeader(bb, rootPos, bufLen);
        return rootPos;
    }

    private static void verifyTableHeader(ByteBuffer bb, int tablePos, int bufLen) {
        if (tablePos < MIN_FLATBUF_HEADER_LEN || tablePos > bufLen - 4) {
            throw new IllegalArgumentException("invalid table position");
        }
        int vtableRel = bb.getInt(tablePos);
        long vtablePosLong = (long) tablePos - (long) vtableRel;
        if (vtablePosLong < MIN_FLATBUF_HEADER_LEN || vtablePosLong > bufLen - 4) {
            throw new IllegalArgumentException("invalid vtable position");
        }
        int vtablePos = (int) vtablePosLong;
        int vtableLen = bb.getShort(vtablePos) & 0xFFFF;
        int objectSize = bb.getShort(vtablePos + 2) & 0xFFFF;
        if (vtableLen < 4 || (vtableLen & 1) != 0 || vtableLen > bufLen - vtablePos) {
            throw new IllegalArgumentException("invalid vtable length");
        }
        if (objectSize < 4 || objectSize > bufLen - tablePos) {
            throw new IllegalArgumentException("invalid table object size");
        }
    }

    /** Returns the relative field offset inside {@code tablePos}, or {@code 0} if absent. */
    private static int verifyFieldOffset(
            ByteBuffer bb, int tablePos, int bufLen, int vtableFieldOffset, int fieldSize) {
        int vtablePos = tablePos - bb.getInt(tablePos);
        int vtableLen = bb.getShort(vtablePos) & 0xFFFF;
        int objectSize = bb.getShort(vtablePos + 2) & 0xFFFF;
        if (vtableFieldOffset + 2 > vtableLen) {
            return 0;
        }
        int fieldRel = bb.getShort(vtablePos + vtableFieldOffset) & 0xFFFF;
        if (fieldRel == 0) {
            return 0;
        }
        if (fieldRel < 4 || fieldRel + fieldSize > objectSize || tablePos + fieldRel + fieldSize > bufLen) {
            throw new IllegalArgumentException("field offset out of bounds");
        }
        return fieldRel;
    }

    private static int resolveIndirectTable(ByteBuffer bb, int slotPos, int bufLen) {
        int rel = bb.getInt(slotPos);
        long targetLong = (long) slotPos + (long) rel;
        if (rel < 0 || targetLong < MIN_FLATBUF_HEADER_LEN || targetLong > bufLen - 4) {
            throw new IllegalArgumentException("invalid indirect table offset");
        }
        return (int) targetLong;
    }

    private static void verifyByteVector(ByteBuffer bb, int slotPos, int bufLen) {
        int rel = bb.getInt(slotPos);
        long vecPosLong = (long) slotPos + (long) rel;
        if (rel < 0 || vecPosLong < MIN_FLATBUF_HEADER_LEN || vecPosLong > bufLen - 4) {
            throw new IllegalArgumentException("invalid vector offset");
        }
        int vecPos = (int) vecPosLong;
        long len = (long) bb.getInt(vecPos) & 0xFFFFFFFFL;
        if (len > (long) bufLen - (long) vecPos - 4L) {
            throw new IllegalArgumentException("vector length out of bounds");
        }
    }

    private static void checkInputEventType(int type) {
        if (type < InputEventType.TOUCH_DOWN || type > InputEventType.KEY) {
            throw new IllegalArgumentException("invalid InputEventType: " + type);
        }
    }

    private static void checkBatteryPercent(int batteryPercent) {
        if ((batteryPercent < 0 || batteryPercent > 100) && batteryPercent != 255) {
            throw new IllegalArgumentException("invalid battery percent: " + batteryPercent);
        }
    }

    private static void checkScreenState(int screenState) {
        if (screenState < ScreenState.UNKNOWN || screenState > ScreenState.LOCKED) {
            throw new IllegalArgumentException("invalid ScreenState: " + screenState);
        }
    }

    private static void checkDisconnectReason(int reason) {
        if (reason < DisconnectReason.USER_CLOSED || reason > DisconnectReason.PROTOCOL_MISMATCH) {
            throw new IllegalArgumentException("invalid DisconnectReason: " + reason);
        }
    }

    private static void checkU8(String name, int value) {
        if (value < 0 || value > 0xFF) {
            throw new IllegalArgumentException(name + " out of u8 range");
        }
    }

    private static void checkU16(String name, int value) {
        if (value < 0 || value > 0xFFFF) {
            throw new IllegalArgumentException(name + " out of u16 range");
        }
    }

    private static void checkU32(String name, long value) {
        if (value < 0 || value > 0xFFFFFFFFL) {
            throw new IllegalArgumentException(name + " out of u32 range");
        }
    }
}
