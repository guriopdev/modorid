package dev.modorid.app.android;

import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Build;
import android.os.PersistableBundle;
import dev.modorid.app.ClipboardSyncPolicy;
import dev.modorid.app.ClipboardSyncPolicy.SanitizedClipboardResult;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

/**
 * Android {@link ClipboardManager} bridge strictly gated by {@link ClipboardSyncPolicy}
 * ({@code REQ-13}, {@code T-08}).
 *
 * <p>Does not touch {@link ClipboardManager#getPrimaryClip()} while sync is disabled, accepts
 * strictly {@link ClipDescription#MIMETYPE_TEXT_PLAIN} items without HTML/URI/Intent payloads,
 * marks written clips sensitive on API 33+ to suppress preview leakage, and never logs clipboard
 * content.
 */
public final class AndroidClipboardBridge {
    private static final String CLIP_LABEL = "modorid";

    private final ClipboardManager clipboardManager;
    private final ClipboardSyncPolicy policy;

    public AndroidClipboardBridge(Context context, ClipboardSyncPolicy policy) {
        this(requireClipboardManager(context), policy);
    }

    public AndroidClipboardBridge(ClipboardManager clipboardManager, ClipboardSyncPolicy policy) {
        this.clipboardManager = Objects.requireNonNull(clipboardManager, "clipboardManager");
        this.policy = Objects.requireNonNull(policy, "policy");
    }

    /** Reads outgoing clipboard text strictly when opted in and MIME is pure {@code text/plain}. */
    public SanitizedClipboardResult readOutgoingText() {
        if (!policy.isEnabled()) {
            return policy.prepareOutgoingText(null, null);
        }
        if (!clipboardManager.hasPrimaryClip()) {
            return policy.prepareOutgoingText(ClipboardSyncPolicy.MIME_TEXT_PLAIN, null);
        }
        ClipData clip = clipboardManager.getPrimaryClip();
        if (clip == null || clip.getItemCount() == 0) {
            return policy.prepareOutgoingText(ClipboardSyncPolicy.MIME_TEXT_PLAIN, null);
        }

        ClipDescription description = clip.getDescription();
        if (!isStrictlyPlainText(description)) {
            return policy.prepareOutgoingText("application/octet-stream", null);
        }

        ClipData.Item item = clip.getItemAt(0);
        if (item == null || item.getUri() != null || item.getIntent() != null
                || item.getHtmlText() != null) {
            return policy.prepareOutgoingText("application/octet-stream", null);
        }

        CharSequence text = item.getText();
        return policy.prepareOutgoingText(
                ClipDescription.MIMETYPE_TEXT_PLAIN, text == null ? null : text.toString());
    }

    /** Validates and applies incoming peer UTF-8 plain text bytes when sync is enabled. */
    public SanitizedClipboardResult applyIncomingText(byte[] payload) {
        SanitizedClipboardResult result = policy.prepareIncomingBytes(payload);
        if (!result.isAccepted()) {
            return result;
        }
        byte[] utf8 = result.getUtf8Bytes();
        try {
            ClipData clip = ClipData.newPlainText(
                    CLIP_LABEL, new String(utf8, StandardCharsets.UTF_8));
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                Api33SensitiveClip.markSensitive(clip);
            }
            clipboardManager.setPrimaryClip(clip);
            return result;
        } finally {
            Arrays.fill(utf8, (byte) 0);
        }
    }

    @Override
    public String toString() {
        return "AndroidClipboardBridge{policy=" + policy + "}";
    }

    private static ClipboardManager requireClipboardManager(Context context) {
        Objects.requireNonNull(context, "context");
        ClipboardManager manager =
                (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
        if (manager == null) {
            throw new IllegalStateException("ClipboardManager system service unavailable");
        }
        return manager;
    }

    private static boolean isStrictlyPlainText(ClipDescription description) {
        if (description == null || !description.hasMimeType(ClipDescription.MIMETYPE_TEXT_PLAIN)) {
            return false;
        }
        int mimeCount = description.getMimeTypeCount();
        for (int i = 0; i < mimeCount; i++) {
            String mime = description.getMimeType(i);
            if (!ClipDescription.MIMETYPE_TEXT_PLAIN.equalsIgnoreCase(mime)) {
                return false;
            }
        }
        return true;
    }

    private static final class Api33SensitiveClip {
        private Api33SensitiveClip() {
        }

        static void markSensitive(ClipData clip) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                PersistableBundle extras = new PersistableBundle();
                extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
                clip.getDescription().setExtras(extras);
            }
        }
    }
}
