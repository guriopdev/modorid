package dev.modorid.app;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.LongSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java allowlist-first structured JSONL logger with rotation and export re-scrubbing
 * ({@code REQ-13}, {@code NFR-09}, {@code T-08}, {@code docs/THREAT_MODEL.md} §5).
 *
 * <p>Uses the same allowlist fields, event codes, and redaction markers as Rust
 * {@code modorid-logging}. Never accepts free-form message strings or denylisted secrets/PII.
 */
public final class SanitizedJsonLogger {
    public static final String DEFAULT_FILE_STEM = "modorid";
    public static final long DEFAULT_MAX_FILE_BYTES = 5L * 1024L * 1024L;
    public static final int DEFAULT_MAX_FILES = 3;
    public static final long DEFAULT_MAX_AGE_MILLIS = 7L * 86_400_000L;
    public static final long MIN_MAX_FILE_BYTES = 128L;
    public static final long MAX_EXPORT_BYTES = 16L * 1024L * 1024L;
    private static final int MAX_ERROR_CODE_LEN = 64;

    private static final Pattern FILE_STEM_PATTERN = Pattern.compile("^[A-Za-z0-9_-]+$");
    private static final Pattern SESSION_TAG_PATTERN = Pattern.compile("^[0-9a-f]{8,16}$");
    private static final Pattern UTC_MILLIS_PATTERN =
            Pattern.compile("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d{3}Z$");

    // Pre-compiled deterministic scrubbing patterns matching modorid-logging (Plan 4.1).
    private static final Pattern PEM_CLOSED_PATTERN = Pattern.compile(
            "(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----");
    private static final Pattern PEM_UNCLOSED_PATTERN = Pattern.compile(
            "(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*$");
    private static final Pattern AUTH_SCHEME_PATTERN = Pattern.compile(
            "(?i)\\b(Bearer|Basic)\\s+[A-Za-z0-9._~+/=-]{4,}");
    private static final Pattern JWT_PATTERN = Pattern.compile(
            "\\beyJ[A-Za-z0-9_-]{3,}\\.[A-Za-z0-9_-]{3,}\\.[A-Za-z0-9_-]{2,}\\b");
    private static final Pattern CREDENTIAL_KV_PATTERN = Pattern.compile(
            "(?i)(?<![A-Za-z0-9_])(oauth_token|access_token|refresh_token|id_token|private_key|"
                    + "ble_secret|api_key|clipboard_text|authorization|password|passwd|passcode|"
                    + "clipboard|secret|cookie|token|pin)([\"']?)\\s*([=:])\\s*"
                    + "(\"[^\"]*\"|'[^']*'|[^\\s,;}\\]]+)");
    private static final Pattern EMAIL_PATTERN = Pattern.compile(
            "\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b");
    private static final Pattern MAC_PATTERN = Pattern.compile(
            "(?i)(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])"
                    + "|(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])");
    private static final Pattern IPV6_PATTERN = Pattern.compile(
            "(?i)(?<![0-9A-Fa-f:])(?:"
                    + "(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
                    + "|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,5}"
                    + "|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
                    + "|::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4}"
                    + ")(?:%[A-Za-z0-9_.-]+)?(?![0-9A-Fa-f:])");
    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "(?<![0-9.])(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.){3}"
                    + "(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?![0-9.])");
    private static final Pattern LONG_HEX_PATTERN = Pattern.compile(
            "(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])");

    private static final Set<String> ALLOWED_JSON_KEYS = Set.of(
            "ts",
            "level",
            "component",
            "event",
            "protocol_version",
            "codec",
            "frame_count",
            "dropped_count",
            "encode_ms",
            "decode_ms",
            "heartbeat_seq",
            "rtt_ms",
            "input_len",
            "error_code",
            "session_tag");

    /** Log severity matching {@code modorid-logging::LogLevel}. */
    public enum Level {
        DEBUG,
        INFO,
        WARN,
        ERROR;

        public String wireName() {
            return name();
        }

        static Level fromWireName(String value) {
            for (Level level : values()) {
                if (level.name().equals(value)) {
                    return level;
                }
            }
            return null;
        }
    }

    /** Allowlisted subsystem identifier matching {@code modorid-logging::LogComponent}. */
    public enum Component {
        TRANSPORT,
        BLE,
        CODEC,
        HELPER,
        AUTH,
        BIOMETRIC,
        DISPLAY,
        CLIPBOARD,
        LOGGING,
        UI;

        public String wireName() {
            return name().toLowerCase(Locale.ROOT);
        }

        static Component fromWireName(String value) {
            for (Component component : values()) {
                if (component.wireName().equals(value)) {
                    return component;
                }
            }
            return null;
        }
    }

    /** Enumerated log events with exact parity to Rust {@code modorid-logging::LogEventCode}. */
    public enum EventCode {
        SESSION_STARTING,
        SESSION_STREAMING,
        SESSION_STOPPED,
        BIOMETRIC_APPROVED,
        BIOMETRIC_BLOCKED,
        BIOMETRIC_ERROR,
        DARK_SCREEN_ENABLED,
        DARK_SCREEN_RESTORED,
        PHYSICAL_UNLOCK_ABORT,
        P2P_FALLBACK_LAN,
        HEARTBEAT_TIMEOUT,
        CLIPBOARD_SYNC_TOGGLED,
        CLIPBOARD_SYNC_DROPPED,
        LOG_EXPORTED,
        LOG_ROTATED,
        POLICY_VIOLATION,
        TRANSPORT_ERROR,
        PROTOCOL_ERROR,
        BLE_SCAN_STATE;

        public String wireName() {
            return name().toLowerCase(Locale.ROOT);
        }

        static EventCode fromWireName(String value) {
            for (EventCode code : values()) {
                if (code.wireName().equals(value)) {
                    return code;
                }
            }
            return null;
        }
    }

    /** Video codec tag matching {@code modorid-logging::CodecTag}. */
    public enum CodecTag {
        H264,
        HEVC;

        public String wireName() {
            return name();
        }

        static CodecTag fromWireName(String value) {
            for (CodecTag tag : values()) {
                if (tag.name().equals(value)) {
                    return tag;
                }
            }
            return null;
        }
    }

    /** Result of running defense-in-depth scrubbing over arbitrary text. */
    public static final class RedactionResult {
        private final String text;
        private final int redactionCount;

        private RedactionResult(String text, int redactionCount) {
            this.text = text;
            this.redactionCount = redactionCount;
        }

        public String getText() {
            return text;
        }

        public int getRedactionCount() {
            return redactionCount;
        }
    }

    /** Allowlisted immutable structured log record. */
    public static final class LogRecord {
        private final String ts;
        private final Level level;
        private final Component component;
        private final EventCode event;
        private final Integer protocolVersion;
        private final CodecTag codec;
        private final Long frameCount;
        private final Long droppedCount;
        private final Long encodeMs;
        private final Long decodeMs;
        private final Long heartbeatSeq;
        private final Long rttMs;
        private final Integer inputLen;
        private final String errorCode;
        private final int errorCodeRedactions;
        private final String sessionTag;

        private LogRecord(Builder builder) {
            this.ts = builder.ts != null ? validateTimestamp(builder.ts)
                    : formatUtcRfc3339Millis(System.currentTimeMillis());
            this.level = Objects.requireNonNull(builder.level, "level");
            this.component = Objects.requireNonNull(builder.component, "component");
            this.event = Objects.requireNonNull(builder.event, "event");
            this.protocolVersion = requireNonNegativeInt(builder.protocolVersion, "protocolVersion");
            this.codec = builder.codec;
            this.frameCount = requireNonNegativeLong(builder.frameCount, "frameCount");
            this.droppedCount = requireNonNegativeLong(builder.droppedCount, "droppedCount");
            this.encodeMs = requireNonNegativeLong(builder.encodeMs, "encodeMs");
            this.decodeMs = requireNonNegativeLong(builder.decodeMs, "decodeMs");
            this.heartbeatSeq = requireNonNegativeLong(builder.heartbeatSeq, "heartbeatSeq");
            this.rttMs = requireNonNegativeLong(builder.rttMs, "rttMs");
            this.inputLen = requireNonNegativeInt(builder.inputLen, "inputLen");
            if (builder.errorCode != null) {
                RedactionResult scrubbed = redactSensitiveText(builder.errorCode);
                this.errorCode = normalizeErrorCode(scrubbed.getText());
                this.errorCodeRedactions = scrubbed.getRedactionCount();
            } else {
                this.errorCode = null;
                this.errorCodeRedactions = 0;
            }
            if (builder.sessionTag != null) {
                this.sessionTag = validateSessionTag(builder.sessionTag);
            } else {
                this.sessionTag = null;
            }
        }

        public static Builder builder(Level level, Component component, EventCode event) {
            return new Builder(level, component, event);
        }

        public String getTs() {
            return ts;
        }

        public Level getLevel() {
            return level;
        }

        public Component getComponent() {
            return component;
        }

        public EventCode getEvent() {
            return event;
        }

        public Integer getProtocolVersion() {
            return protocolVersion;
        }

        public CodecTag getCodec() {
            return codec;
        }

        public Long getFrameCount() {
            return frameCount;
        }

        public Long getDroppedCount() {
            return droppedCount;
        }

        public Long getEncodeMs() {
            return encodeMs;
        }

        public Long getDecodeMs() {
            return decodeMs;
        }

        public Long getHeartbeatSeq() {
            return heartbeatSeq;
        }

        public Long getRttMs() {
            return rttMs;
        }

        public Integer getInputLen() {
            return inputLen;
        }

        public String getErrorCode() {
            return errorCode;
        }

        public int getErrorCodeRedactions() {
            return errorCodeRedactions;
        }

        public String getSessionTag() {
            return sessionTag;
        }

        /** Serializes this record as a single compact RFC 8259 JSON object without trailing newline. */
        public String toJsonLine() {
            StringBuilder out = new StringBuilder(192);
            out.append('{');
            appendJsonStringField(out, "ts", ts, false);
            appendJsonStringField(out, "level", level.wireName(), true);
            appendJsonStringField(out, "component", component.wireName(), true);
            appendJsonStringField(out, "event", event.wireName(), true);
            if (protocolVersion != null) {
                appendJsonNumberField(out, "protocol_version", protocolVersion.longValue());
            }
            if (codec != null) {
                appendJsonStringField(out, "codec", codec.wireName(), true);
            }
            if (frameCount != null) {
                appendJsonNumberField(out, "frame_count", frameCount.longValue());
            }
            if (droppedCount != null) {
                appendJsonNumberField(out, "dropped_count", droppedCount.longValue());
            }
            if (encodeMs != null) {
                appendJsonNumberField(out, "encode_ms", encodeMs.longValue());
            }
            if (decodeMs != null) {
                appendJsonNumberField(out, "decode_ms", decodeMs.longValue());
            }
            if (heartbeatSeq != null) {
                appendJsonNumberField(out, "heartbeat_seq", heartbeatSeq.longValue());
            }
            if (rttMs != null) {
                appendJsonNumberField(out, "rtt_ms", rttMs.longValue());
            }
            if (inputLen != null) {
                appendJsonNumberField(out, "input_len", inputLen.longValue());
            }
            if (errorCode != null) {
                appendJsonStringField(out, "error_code", errorCode, true);
            }
            if (sessionTag != null) {
                appendJsonStringField(out, "session_tag", sessionTag, true);
            }
            out.append('}');
            return out.toString();
        }

        @Override
        public String toString() {
            return "LogRecord{level=" + level
                    + ", component=" + component.wireName()
                    + ", event=" + event.wireName() + "}";
        }

        /** Builder accepting exclusively allowlisted fields. */
        public static final class Builder {
            private String ts;
            private final Level level;
            private final Component component;
            private final EventCode event;
            private Integer protocolVersion;
            private CodecTag codec;
            private Long frameCount;
            private Long droppedCount;
            private Long encodeMs;
            private Long decodeMs;
            private Long heartbeatSeq;
            private Long rttMs;
            private Integer inputLen;
            private String errorCode;
            private String sessionTag;

            private Builder(Level level, Component component, EventCode event) {
                this.level = level;
                this.component = component;
                this.event = event;
            }

            public Builder ts(String ts) {
                this.ts = ts;
                return this;
            }

            public Builder tsEpochMillis(long epochMillis) {
                this.ts = formatUtcRfc3339Millis(epochMillis);
                return this;
            }

            public Builder protocolVersion(int protocolVersion) {
                this.protocolVersion = protocolVersion;
                return this;
            }

            public Builder codec(CodecTag codec) {
                this.codec = codec;
                return this;
            }

            public Builder frameCount(long frameCount) {
                this.frameCount = frameCount;
                return this;
            }

            public Builder droppedCount(long droppedCount) {
                this.droppedCount = droppedCount;
                return this;
            }

            public Builder encodeMs(long encodeMs) {
                this.encodeMs = encodeMs;
                return this;
            }

            public Builder decodeMs(long decodeMs) {
                this.decodeMs = decodeMs;
                return this;
            }

            public Builder heartbeatSeq(long heartbeatSeq) {
                this.heartbeatSeq = heartbeatSeq;
                return this;
            }

            public Builder rttMs(long rttMs) {
                this.rttMs = rttMs;
                return this;
            }

            public Builder inputLen(int inputLen) {
                this.inputLen = inputLen;
                return this;
            }

            public Builder errorCode(String errorCode) {
                this.errorCode = errorCode;
                return this;
            }

            public Builder sessionTag(String sessionTag) {
                this.sessionTag = sessionTag;
                return this;
            }

            public LogRecord build() {
                return new LogRecord(this);
            }
        }
    }

    /** Result of pre-export sanitization across rotated JSONL log files. */
    public static final class ExportResult {
        private final String jsonl;
        private final int recordCount;
        private final int droppedLineCount;
        private final int redactionCount;

        private ExportResult(
                String jsonl, int recordCount, int droppedLineCount, int redactionCount) {
            this.jsonl = jsonl;
            this.recordCount = recordCount;
            this.droppedLineCount = droppedLineCount;
            this.redactionCount = redactionCount;
        }

        public String getJsonl() {
            return jsonl;
        }

        public int getRecordCount() {
            return recordCount;
        }

        public int getDroppedLineCount() {
            return droppedLineCount;
        }

        public int getRedactionCount() {
            return redactionCount;
        }

        @Override
        public String toString() {
            return "ExportResult{recordCount=" + recordCount
                    + ", droppedLineCount=" + droppedLineCount
                    + ", redactionCount=" + redactionCount + "}";
        }
    }

    private final Path dir;
    private final String fileStem;
    private final long maxFileBytes;
    private final int maxFiles;
    private final long maxAgeMillis;
    private final LongSupplier clockMillis;

    /** Creates a rotating logger using default 5 MiB / 3 files / 7 day retention settings. */
    public SanitizedJsonLogger(Path dir) {
        this(
                dir,
                DEFAULT_FILE_STEM,
                DEFAULT_MAX_FILE_BYTES,
                DEFAULT_MAX_FILES,
                DEFAULT_MAX_AGE_MILLIS,
                System::currentTimeMillis);
    }

    /** Creates a rotating logger with explicit retention bounds. */
    public SanitizedJsonLogger(
            Path dir,
            String fileStem,
            long maxFileBytes,
            int maxFiles,
            long maxAgeMillis) {
        this(dir, fileStem, maxFileBytes, maxFiles, maxAgeMillis, System::currentTimeMillis);
    }

    /** Creates a rotating logger with an injectable UTC epoch-millisecond clock. */
    public SanitizedJsonLogger(
            Path dir,
            String fileStem,
            long maxFileBytes,
            int maxFiles,
            long maxAgeMillis,
            LongSupplier clockMillis) {
        this.dir = Objects.requireNonNull(dir, "dir");
        this.fileStem = validateFileStem(fileStem);
        if (maxFileBytes < MIN_MAX_FILE_BYTES) {
            throw new IllegalArgumentException(
                    "maxFileBytes must be >= " + MIN_MAX_FILE_BYTES);
        }
        if (maxFiles < 1) {
            throw new IllegalArgumentException("maxFiles must be >= 1");
        }
        if (maxAgeMillis < 0L) {
            throw new IllegalArgumentException("maxAgeMillis must be >= 0");
        }
        this.maxFileBytes = maxFileBytes;
        this.maxFiles = maxFiles;
        this.maxAgeMillis = maxAgeMillis;
        this.clockMillis = Objects.requireNonNull(clockMillis, "clockMillis");
    }

    public String getFileStem() {
        return fileStem;
    }

    public long getMaxFileBytes() {
        return maxFileBytes;
    }

    public int getMaxFiles() {
        return maxFiles;
    }

    public long getMaxAgeMillis() {
        return maxAgeMillis;
    }

    /** Formats epoch milliseconds as UTC RFC 3339 ({@code yyyy-MM-ddTHH:mm:ss.SSSZ}). */
    public static String formatUtcRfc3339Millis(long epochMillis) {
        if (epochMillis < 0L) {
            throw new IllegalArgumentException("epochMillis must be non-negative");
        }
        long totalSeconds = epochMillis / 1000L;
        long millis = epochMillis % 1000L;
        long days = Math.floorDiv(totalSeconds, 86_400L);
        long secondOfDay = Math.floorMod(totalSeconds, 86_400L);
        long hour = secondOfDay / 3600L;
        long minute = (secondOfDay % 3600L) / 60L;
        long second = secondOfDay % 60L;

        // Howard Hinnant civil-from-days algorithm (exact match with Rust modorid-logging).
        long z = days + 719_468L;
        long era = (z >= 0L ? z : z - 146_096L) / 146_097L;
        long doe = z - era * 146_097L;
        long yoe = (doe - doe / 1460L + doe / 36_524L - doe / 146_096L) / 365L;
        long y = yoe + era * 400L;
        long doy = doe - (365L * yoe + yoe / 4L - yoe / 100L);
        long mp = (5L * doy + 2L) / 153L;
        long d = doy - (153L * mp + 2L) / 5L + 1L;
        long m = mp + (mp < 10L ? 3L : -9L);
        if (m <= 2L) {
            y += 1L;
        }

        return String.format(
                Locale.ROOT,
                "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
                y,
                m,
                d,
                hour,
                minute,
                second,
                millis);
    }

    /** Scrubs sensitive tokens, keys, credentials, PII, IPs, MACs, hex blobs, and control chars. */
    public static RedactionResult redactSensitiveText(String input) {
        if (input == null || input.isEmpty()) {
            return new RedactionResult("", 0);
        }
        int total = 0;
        RedactionResult step;

        step = replaceAll(PEM_CLOSED_PATTERN, input, "[REDACTED_PEM]");
        total += step.getRedactionCount();

        step = replaceAll(PEM_UNCLOSED_PATTERN, step.getText(), "[REDACTED_PEM]");
        total += step.getRedactionCount();

        step = replaceAuthSchemes(step.getText());
        total += step.getRedactionCount();

        step = replaceAll(JWT_PATTERN, step.getText(), "[REDACTED_JWT]");
        total += step.getRedactionCount();

        step = replaceCredentialPairs(step.getText());
        total += step.getRedactionCount();

        step = replaceAll(EMAIL_PATTERN, step.getText(), "[REDACTED_EMAIL]");
        total += step.getRedactionCount();

        step = replaceAll(MAC_PATTERN, step.getText(), "[REDACTED_MAC]");
        total += step.getRedactionCount();

        step = replaceAll(IPV6_PATTERN, step.getText(), "[REDACTED_IP]");
        total += step.getRedactionCount();

        step = replaceAll(IPV4_PATTERN, step.getText(), "[REDACTED_IP]");
        total += step.getRedactionCount();

        step = replaceAll(LONG_HEX_PATTERN, step.getText(), "[REDACTED_HEX]");
        total += step.getRedactionCount();

        step = stripControlChars(step.getText());
        total += step.getRedactionCount();

        return new RedactionResult(step.getText(), total);
    }

    /** Escapes a Java string per RFC 8259 JSON string rules. */
    public static String escapeJsonString(String value) {
        StringBuilder out = new StringBuilder(value.length() + 16);
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
        return out.toString();
    }

    /** Writes one allowlisted log record, pruning expired files and rotating by size/count. */
    public synchronized void log(LogRecord record) throws IOException {
        Objects.requireNonNull(record, "record");
        Files.createDirectories(dir);
        pruneExpired(clockMillis.getAsLong());

        String line = record.toJsonLine() + "\n";
        byte[] bytes = line.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > maxFileBytes) {
            throw new IllegalArgumentException("serialized log record exceeds maxFileBytes");
        }

        Path active = activeLogPath();
        if (Files.exists(active)) {
            long currentSize = Files.size(active);
            if (currentSize > 0L && currentSize + bytes.length > maxFileBytes) {
                rotateFiles();
            }
        }

        Files.write(
                active,
                bytes,
                StandardOpenOption.CREATE,
                StandardOpenOption.APPEND,
                StandardOpenOption.WRITE);
        Files.setLastModifiedTime(active, FileTime.fromMillis(clockMillis.getAsLong()));
    }

    /** Deletes active or rotated log files older than {@link #getMaxAgeMillis()}. */
    public synchronized int pruneExpired(long nowMillis) throws IOException {
        if (!Files.isDirectory(dir)) {
            return 0;
        }
        int deleted = 0;
        for (Path file : listLogFilesOldestFirst()) {
            long modified = Files.getLastModifiedTime(file).toMillis();
            if (nowMillis - modified > maxAgeMillis) {
                Files.deleteIfExists(file);
                deleted++;
            }
        }
        return deleted;
    }

    /** Lists existing active and rotated log files ordered oldest to newest. */
    public synchronized List<Path> listLogFilesOldestFirst() throws IOException {
        if (!Files.isDirectory(dir)) {
            return List.of();
        }
        List<IndexedLogFile> found = new ArrayList<>();
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir)) {
            for (Path entry : stream) {
                if (!Files.isRegularFile(entry)) {
                    continue;
                }
                int index = parseRotationIndex(entry.getFileName().toString());
                if (index >= 0) {
                    found.add(new IndexedLogFile(index, entry));
                }
            }
        }
        // Higher rotation index is older; index 0 is the active file.
        found.sort(Comparator.comparingInt((IndexedLogFile f) -> f.index).reversed());
        List<Path> paths = new ArrayList<>(found.size());
        for (IndexedLogFile item : found) {
            paths.add(item.path);
        }
        return paths;
    }

    /**
     * Prunes expired files, re-reads all retained log files oldest-to-newest, validates every line
     * against the strict allowlist schema, drops poisoned/broken lines, and re-scrubs values.
     */
    public synchronized ExportResult exportSanitized() throws IOException {
        return exportSanitized(clockMillis.getAsLong());
    }

    /** Same as {@link #exportSanitized()} using an explicit UTC epoch-millisecond timestamp. */
    public synchronized ExportResult exportSanitized(long nowMillis) throws IOException {
        pruneExpired(nowMillis);
        List<Path> files = listLogFilesOldestFirst();
        StringBuilder jsonl = new StringBuilder();
        int recordCount = 0;
        int droppedLineCount = 0;
        int redactionCount = 0;
        long bytesRead = 0L;

        for (Path file : files) {
            if (bytesRead >= MAX_EXPORT_BYTES) {
                break;
            }
            try (BufferedReader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
                String line;
                while ((line = reader.readLine()) != null) {
                    long lineBytes = line.getBytes(StandardCharsets.UTF_8).length + 1L;
                    if (bytesRead + lineBytes > MAX_EXPORT_BYTES) {
                        droppedLineCount++;
                        break;
                    }
                    bytesRead += lineBytes;
                    if (line.isBlank()) {
                        continue;
                    }
                    ScrubbedLineResult scrubbed = scrubAndValidateJsonLine(line);
                    if (scrubbed == null) {
                        droppedLineCount++;
                        continue;
                    }
                    if (recordCount > 0) {
                        jsonl.append('\n');
                    }
                    jsonl.append(scrubbed.sanitizedJson);
                    recordCount++;
                    redactionCount += scrubbed.redactions;
                }
            } catch (IOException malformedUtf8) {
                droppedLineCount++;
            }
        }
        return new ExportResult(jsonl.toString(), recordCount, droppedLineCount, redactionCount);
    }

    @Override
    public String toString() {
        return "SanitizedJsonLogger{fileStem=" + fileStem
                + ", maxFileBytes=" + maxFileBytes
                + ", maxFiles=" + maxFiles
                + ", maxAgeMillis=" + maxAgeMillis + "}";
    }

    private Path activeLogPath() {
        return dir.resolve(fileStem + ".jsonl");
    }

    private Path rotatedLogPath(int index) {
        return dir.resolve(fileStem + "." + index + ".jsonl");
    }

    private void rotateFiles() throws IOException {
        Path active = activeLogPath();
        if (maxFiles == 1) {
            Files.deleteIfExists(active);
            return;
        }
        Files.deleteIfExists(rotatedLogPath(maxFiles - 1));
        for (int i = maxFiles - 2; i >= 1; i--) {
            Path src = rotatedLogPath(i);
            if (Files.exists(src)) {
                Files.move(src, rotatedLogPath(i + 1),
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            }
        }
        if (Files.exists(active)) {
            Files.move(active, rotatedLogPath(1),
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private int parseRotationIndex(String fileName) {
        String activeName = fileStem + ".jsonl";
        if (fileName.equals(activeName)) {
            return 0;
        }
        String prefix = fileStem + ".";
        String suffix = ".jsonl";
        if (!fileName.startsWith(prefix) || !fileName.endsWith(suffix)) {
            return -1;
        }
        String middle = fileName.substring(prefix.length(), fileName.length() - suffix.length());
        if (middle.isEmpty()) {
            return -1;
        }
        for (int i = 0; i < middle.length(); i++) {
            char c = middle.charAt(i);
            if (c < '0' || c > '9') {
                return -1;
            }
        }
        try {
            int parsed = Integer.parseInt(middle);
            return parsed >= 1 ? parsed : -1;
        } catch (NumberFormatException overflow) {
            return -1;
        }
    }

    static ScrubbedLineResult scrubAndValidateJsonLine(String rawLine) {
        Map<String, Object> parsed;
        try {
            parsed = StrictFlatJsonParser.parseObject(rawLine);
        } catch (IllegalArgumentException invalid) {
            return null;
        }
        if (parsed.isEmpty()) {
            return null;
        }
        for (String key : parsed.keySet()) {
            if (!ALLOWED_JSON_KEYS.contains(key)) {
                return null;
            }
        }
        try {
            String ts = requireString(parsed, "ts");
            String levelRaw = requireString(parsed, "level");
            String componentRaw = requireString(parsed, "component");
            String eventRaw = requireString(parsed, "event");

            Level level = Level.fromWireName(levelRaw);
            Component component = Component.fromWireName(componentRaw);
            EventCode event = EventCode.fromWireName(eventRaw);
            if (level == null || component == null || event == null) {
                return null;
            }

            LogRecord.Builder builder = LogRecord.builder(level, component, event).ts(ts);
            if (parsed.containsKey("protocol_version")) {
                builder.protocolVersion(requireNonNegativeIntValue(parsed.get("protocol_version")));
            }
            if (parsed.containsKey("codec")) {
                CodecTag tag = CodecTag.fromWireName(requireString(parsed, "codec"));
                if (tag == null) {
                    return null;
                }
                builder.codec(tag);
            }
            if (parsed.containsKey("frame_count")) {
                builder.frameCount(requireNonNegativeLongValue(parsed.get("frame_count")));
            }
            if (parsed.containsKey("dropped_count")) {
                builder.droppedCount(requireNonNegativeLongValue(parsed.get("dropped_count")));
            }
            if (parsed.containsKey("encode_ms")) {
                builder.encodeMs(requireNonNegativeLongValue(parsed.get("encode_ms")));
            }
            if (parsed.containsKey("decode_ms")) {
                builder.decodeMs(requireNonNegativeLongValue(parsed.get("decode_ms")));
            }
            if (parsed.containsKey("heartbeat_seq")) {
                builder.heartbeatSeq(requireNonNegativeLongValue(parsed.get("heartbeat_seq")));
            }
            if (parsed.containsKey("rtt_ms")) {
                builder.rttMs(requireNonNegativeLongValue(parsed.get("rtt_ms")));
            }
            if (parsed.containsKey("input_len")) {
                builder.inputLen(requireNonNegativeIntValue(parsed.get("input_len")));
            }
            if (parsed.containsKey("error_code")) {
                builder.errorCode(requireString(parsed, "error_code"));
            }
            if (parsed.containsKey("session_tag")) {
                builder.sessionTag(requireString(parsed, "session_tag"));
            }

            LogRecord record = builder.build();
            return new ScrubbedLineResult(record.toJsonLine(), record.getErrorCodeRedactions());
        } catch (IllegalArgumentException invalidField) {
            return null;
        }
    }

    private static String requireString(Map<String, Object> map, String key) {
        Object value = map.get(key);
        if (!(value instanceof String str)) {
            throw new IllegalArgumentException("expected string field: " + key);
        }
        return str;
    }

    private static int requireNonNegativeIntValue(Object value) {
        long parsed = requireNonNegativeLongValue(value);
        if (parsed > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("integer field overflow");
        }
        return (int) parsed;
    }

    private static long requireNonNegativeLongValue(Object value) {
        if (!(value instanceof Long num) || num < 0L) {
            throw new IllegalArgumentException("expected non-negative integer");
        }
        return num;
    }

    private static String validateFileStem(String fileStem) {
        if (fileStem == null || !FILE_STEM_PATTERN.matcher(fileStem).matches()) {
            throw new IllegalArgumentException(
                    "fileStem must match ^[A-Za-z0-9_-]+$");
        }
        return fileStem;
    }

    private static String validateTimestamp(String ts) {
        if (ts == null || !UTC_MILLIS_PATTERN.matcher(ts).matches()) {
            throw new IllegalArgumentException("ts must be UTC RFC 3339 millis");
        }
        return ts;
    }

    private static String validateSessionTag(String sessionTag) {
        if (sessionTag == null || !SESSION_TAG_PATTERN.matcher(sessionTag).matches()) {
            throw new IllegalArgumentException("sessionTag must be 8-16 lowercase hex chars");
        }
        return sessionTag;
    }

    private static Integer requireNonNegativeInt(Integer value, String label) {
        if (value != null && value < 0) {
            throw new IllegalArgumentException(label + " must be non-negative");
        }
        return value;
    }

    private static Long requireNonNegativeLong(Long value, String label) {
        if (value != null && value < 0L) {
            throw new IllegalArgumentException(label + " must be non-negative");
        }
        return value;
    }

    private static String normalizeErrorCode(String scrubbed) {
        StringBuilder out = new StringBuilder(Math.min(scrubbed.length(), MAX_ERROR_CODE_LEN));
        boolean prevUnderscore = false;
        for (int i = 0; i < scrubbed.length() && out.length() < MAX_ERROR_CODE_LEN; i++) {
            char c = scrubbed.charAt(i);
            boolean allowed = (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '_'
                    || c == ':'
                    || c == '-';
            if (allowed) {
                out.append(c);
                prevUnderscore = (c == '_');
            } else if (!prevUnderscore) {
                out.append('_');
                prevUnderscore = true;
            }
        }
        return out.toString();
    }

    private static RedactionResult replaceAll(Pattern pattern, String input, String replacement) {
        Matcher matcher = pattern.matcher(input);
        StringBuilder sb = new StringBuilder();
        int count = 0;
        while (matcher.find()) {
            matcher.appendReplacement(sb, Matcher.quoteReplacement(replacement));
            count++;
        }
        if (count == 0) {
            return new RedactionResult(input, 0);
        }
        matcher.appendTail(sb);
        return new RedactionResult(sb.toString(), count);
    }

    private static RedactionResult replaceAuthSchemes(String input) {
        Matcher matcher = AUTH_SCHEME_PATTERN.matcher(input);
        StringBuilder sb = new StringBuilder();
        int count = 0;
        while (matcher.find()) {
            String scheme = matcher.group(1);
            matcher.appendReplacement(sb, Matcher.quoteReplacement(scheme + " [REDACTED_TOKEN]"));
            count++;
        }
        if (count == 0) {
            return new RedactionResult(input, 0);
        }
        matcher.appendTail(sb);
        return new RedactionResult(sb.toString(), count);
    }

    private static RedactionResult replaceCredentialPairs(String input) {
        Matcher matcher = CREDENTIAL_KV_PATTERN.matcher(input);
        StringBuilder sb = new StringBuilder();
        int count = 0;
        while (matcher.find()) {
            String key = matcher.group(1);
            String value = matcher.group(4);
            if (value.startsWith("[REDACTED")
                    || value.startsWith("\"[REDACTED")
                    || value.startsWith("'[REDACTED")) {
                matcher.appendReplacement(sb, Matcher.quoteReplacement(matcher.group(0)));
                continue;
            }
            if (key.equalsIgnoreCase("authorization")
                    && (value.equalsIgnoreCase("Bearer") || value.equalsIgnoreCase("Basic"))) {
                // AUTH_SCHEME_PATTERN already redacted the token following Bearer/Basic.
                matcher.appendReplacement(sb, Matcher.quoteReplacement(key + "=[REDACTED]"));
                count++;
                continue;
            }
            matcher.appendReplacement(sb, Matcher.quoteReplacement(key + "=[REDACTED]"));
            count++;
        }
        if (count == 0) {
            return new RedactionResult(input, 0);
        }
        matcher.appendTail(sb);
        return new RedactionResult(sb.toString(), count);
    }

    private static RedactionResult stripControlChars(String input) {
        StringBuilder sb = null;
        int removed = 0;
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                if (sb == null) {
                    sb = new StringBuilder(input.length());
                    sb.append(input, 0, i);
                }
                removed++;
            } else if (sb != null) {
                sb.append(c);
            }
        }
        return sb == null ? new RedactionResult(input, 0) : new RedactionResult(sb.toString(), removed);
    }

    private static void appendJsonStringField(
            StringBuilder out, String key, String value, boolean comma) {
        if (comma) {
            out.append(',');
        }
        out.append('"').append(key).append("\":").append(escapeJsonString(value));
    }

    private static void appendJsonNumberField(StringBuilder out, String key, long value) {
        out.append(",\"").append(key).append("\":").append(value);
    }

    private static final class IndexedLogFile {
        final int index;
        final Path path;

        IndexedLogFile(int index, Path path) {
            this.index = index;
            this.path = path;
        }
    }

    static final class ScrubbedLineResult {
        final String sanitizedJson;
        final int redactions;

        ScrubbedLineResult(String sanitizedJson, int redactions) {
            this.sanitizedJson = sanitizedJson;
            this.redactions = redactions;
        }
    }

    /**
     * Strict zero-dependency RFC 8259 parser accepting only flat JSON objects whose values are
     * strings or non-negative integer numbers, rejecting duplicate keys and trailing tokens.
     */
    private static final class StrictFlatJsonParser {
        private final String src;
        private int pos;

        private StrictFlatJsonParser(String src) {
            this.src = src;
        }

        static Map<String, Object> parseObject(String raw) {
            StrictFlatJsonParser parser = new StrictFlatJsonParser(raw);
            Map<String, Object> result = parser.readObject();
            parser.skipWhitespace();
            if (parser.pos != parser.src.length()) {
                throw new IllegalArgumentException("trailing JSON content");
            }
            return result;
        }

        private Map<String, Object> readObject() {
            skipWhitespace();
            expect('{');
            skipWhitespace();
            Map<String, Object> map = new LinkedHashMap<>();
            if (peek() == '}') {
                pos++;
                return map;
            }
            while (true) {
                skipWhitespace();
                String key = readString();
                if (map.containsKey(key)) {
                    throw new IllegalArgumentException("duplicate JSON key");
                }
                skipWhitespace();
                expect(':');
                skipWhitespace();
                Object value;
                char next = peek();
                if (next == '"') {
                    value = readString();
                } else if (next >= '0' && next <= '9') {
                    value = readNonNegativeLong();
                } else {
                    throw new IllegalArgumentException("unsupported JSON value type");
                }
                map.put(key, value);
                skipWhitespace();
                char sep = peek();
                if (sep == ',') {
                    pos++;
                } else if (sep == '}') {
                    pos++;
                    return map;
                } else {
                    throw new IllegalArgumentException("expected ',' or '}'");
                }
            }
        }

        private String readString() {
            expect('"');
            StringBuilder out = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return out.toString();
                }
                if (c < 0x20) {
                    throw new IllegalArgumentException("unescaped control character in JSON string");
                }
                if (c == '\\') {
                    if (pos >= src.length()) {
                        throw new IllegalArgumentException("unterminated escape sequence");
                    }
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"' -> out.append('"');
                        case '\\' -> out.append('\\');
                        case '/' -> out.append('/');
                        case 'b' -> out.append('\b');
                        case 'f' -> out.append('\f');
                        case 'n' -> out.append('\n');
                        case 'r' -> out.append('\r');
                        case 't' -> out.append('\t');
                        case 'u' -> {
                            char decoded = readHexQuad();
                            if (Character.isHighSurrogate(decoded)) {
                                if (pos + 6 > src.length()
                                        || src.charAt(pos) != '\\'
                                        || src.charAt(pos + 1) != 'u') {
                                    throw new IllegalArgumentException("unpaired high surrogate");
                                }
                                pos += 2;
                                char low = readHexQuad();
                                if (!Character.isLowSurrogate(low)) {
                                    throw new IllegalArgumentException("invalid low surrogate");
                                }
                                out.append(decoded).append(low);
                            } else if (Character.isLowSurrogate(decoded)) {
                                throw new IllegalArgumentException("unpaired low surrogate");
                            } else {
                                out.append(decoded);
                            }
                        }
                        default -> throw new IllegalArgumentException("invalid JSON escape");
                    }
                } else {
                    out.append(c);
                }
            }
            throw new IllegalArgumentException("unterminated JSON string");
        }

        private char readHexQuad() {
            if (pos + 4 > src.length()) {
                throw new IllegalArgumentException("truncated unicode escape");
            }
            int code = 0;
            for (int i = 0; i < 4; i++) {
                int digit = Character.digit(src.charAt(pos++), 16);
                if (digit < 0) {
                    throw new IllegalArgumentException("invalid hex digit in unicode escape");
                }
                code = (code << 4) | digit;
            }
            return (char) code;
        }

        private long readNonNegativeLong() {
            int start = pos;
            if (src.charAt(pos) == '0') {
                pos++;
                if (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    throw new IllegalArgumentException("leading zero in JSON number");
                }
            } else {
                while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    pos++;
                }
            }
            if (pos < src.length()) {
                char after = src.charAt(pos);
                if (after == '.' || after == 'e' || after == 'E') {
                    throw new IllegalArgumentException("fractional/exponent JSON numbers rejected");
                }
            }
            try {
                return Long.parseLong(src.substring(start, pos));
            } catch (NumberFormatException overflow) {
                throw new IllegalArgumentException("JSON integer overflow");
            }
        }

        private void skipWhitespace() {
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    return;
                }
            }
        }

        private char peek() {
            if (pos >= src.length()) {
                throw new IllegalArgumentException("unexpected end of JSON");
            }
            return src.charAt(pos);
        }

        private void expect(char expected) {
            if (pos >= src.length() || src.charAt(pos) != expected) {
                throw new IllegalArgumentException("unexpected JSON token");
            }
            pos++;
        }
    }
}
