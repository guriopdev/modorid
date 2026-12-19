(function () {
  "use strict";

  const tauriInvoke =
    (window.__TAURI__ &&
      window.__TAURI__.core &&
      typeof window.__TAURI__.core.invoke === "function" &&
      window.__TAURI__.core.invoke.bind(window.__TAURI__.core)) ||
    (window.__TAURI_INTERNALS__ &&
      typeof window.__TAURI_INTERNALS__.invoke === "function" &&
      window.__TAURI_INTERNALS__.invoke.bind(window.__TAURI_INTERNALS__)) ||
    null;

  const isTauriMode = tauriInvoke !== null;

  const LANE_LABELS = {
    wifi_direct_p2p: "Wi-Fi Direct (STA+P2P)",
    lan_fallback: "LAN Fallback (Encrypted)",
    usb_loopback: "USB Loopback",
  };

  const LANE_DETAILS = {
    wifi_direct_p2p:
      "Channel-matched STA+P2P direct radio link using scoped link-local IPv6 and pinned TLS 1.3.",
    lan_fallback:
      "Automatic LAN fallback carrier protected identically by QUIC + TLS 1.3 with pinned Ed25519 keys.",
    usb_loopback:
      "Localhost adb-forward loopback bridge restricted strictly to this machine.",
  };

  const FALLBACK_LABELS = {
    none: "None",
    wifi_direct_disabled: "Wi-Fi Direct disabled",
    wifi_direct_unsupported: "Wi-Fi Direct unsupported",
    hotspot_active: "Hotspot active",
    channel_match_unsupported: "Channel match unsupported",
    probe_timeout: "Probe timeout",
    p2p_group_failed: "P2P group failed",
  };

  const SCAN_LABELS = {
    idle: "Idle",
    scanning: "Scanning",
    peer_found: "Peer Found",
    unavailable: "Unavailable",
  };

  const SESSION_LABELS = {
    idle: "Idle",
    connecting: "Connecting",
    streaming: "Streaming",
    stopping: "Stopping",
  };

  const MAX_DEMO_LOG_EVENTS = 80;

  const el = {
    modeBanner: document.getElementById("mode-banner"),
    demoControls: document.getElementById("demo-controls"),
    tokenDemoChip: document.getElementById("token-demo-chip"),
    sessionStatePill: document.getElementById("session-state-pill"),
    headerSecurityPill: document.getElementById("header-security-pill"),
    bleStatePill: document.getElementById("ble-state-pill"),
    bleStateText: document.getElementById("ble-state-text"),
    signalBars: document.getElementById("signal-bars"),
    rssiValue: document.getElementById("rssi-value"),
    peerIdValue: document.getElementById("peer-id-value"),
    shortTokenId: document.getElementById("short-token-id"),
    rotatingHashHex: document.getElementById("rotating-hash-hex"),
    scanBtn: document.getElementById("scan-btn"),
    scanHint: document.getElementById("scan-hint"),
    securityPill: document.getElementById("security-pill"),
    securityText: document.getElementById("security-text"),
    lanePill: document.getElementById("lane-pill"),
    laneLabel: document.getElementById("lane-label"),
    laneDetail: document.getElementById("lane-detail"),
    fallbackReasonValue: document.getElementById("fallback-reason-value"),
    sessionLifecycleValue: document.getElementById("session-lifecycle-value"),
    protocolVersionValue: document.getElementById("protocol-version-value"),
    connectBtn: document.getElementById("connect-btn"),
    connectHint: document.getElementById("connect-hint"),
    toggleBiometric: document.getElementById("toggle-biometric"),
    biometricPill: document.getElementById("biometric-pill"),
    toggleDarkScreen: document.getElementById("toggle-dark-screen"),
    darkScreenPill: document.getElementById("dark-screen-pill"),
    toggleAbortUnlock: document.getElementById("toggle-abort-unlock"),
    abortUnlockPill: document.getElementById("abort-unlock-pill"),
    toggleClipboardSync: document.getElementById("toggle-clipboard-sync"),
    clipboardSyncPill: document.getElementById("clipboard-sync-pill"),
    exportLogsBtn: document.getElementById("export-logs-btn"),
    exportSummaryChip: document.getElementById("export-summary-chip"),
    demoWifiDirectBtn: document.getElementById("demo-wifi-direct-btn"),
    demoHotspotBtn: document.getElementById("demo-hotspot-btn"),
    demoP2pOffBtn: document.getElementById("demo-p2p-off-btn"),
    demoRotateBtn: document.getElementById("demo-rotate-btn"),
    demoUnlockBtn: document.getElementById("demo-unlock-btn"),
    demoPowerBtn: document.getElementById("demo-power-btn"),
    demoResetBtn: document.getElementById("demo-reset-btn"),
    biometricDialog: document.getElementById("biometric-dialog"),
    bioApproveBtn: document.getElementById("bio-approve-btn"),
    bioCancelBtn: document.getElementById("bio-cancel-btn"),
    logsDialog: document.getElementById("logs-dialog"),
    logsDialogModePill: document.getElementById("logs-dialog-mode-pill"),
    logsRecordCount: document.getElementById("logs-record-count"),
    logsDroppedCount: document.getElementById("logs-dropped-count"),
    logsRedactionCount: document.getElementById("logs-redaction-count"),
    logsPreviewText: document.getElementById("logs-preview-text"),
    logsDownloadLink: document.getElementById("logs-download-link"),
    logsCloseBtn: document.getElementById("logs-close-btn"),
    statusMessage: document.getElementById("status-message"),
    stepBle: document.getElementById("step-ble"),
    stepMatch: document.getElementById("step-match"),
    stepLane: document.getElementById("step-lane"),
    stepSession: document.getElementById("step-session"),
  };

  let discovery = {
    scan_state: "idle",
    peer: null,
    fallback_reason: "none",
    active_lane: null,
    protocol_version: 1,
  };

  let session = {
    state: "idle",
    protocol_version: 1,
    target_mode: null,
  };

  let security = {
    biometric_required: true,
    dark_screen_enabled: false,
    abort_on_physical_unlock: true,
    clipboard_sync_enabled: false,
    biometric_backend: isTauriMode ? "unavailable" : "demo_preview",
  };

  let biometricStatus = "required";
  let darkScreenStatus = "off";
  let demoCounter = 1;
  let demoSessionSeq = 0;
  let activeDemoSessionTag = null;
  let demoLogEvents = [];
  let demoScanTimer = null;
  let demoConnectTimer = null;
  let pollTimer = null;
  let pollInFlight = false;
  let actionBusy = false;
  let securityUpdateBusy = false;
  let bioDialogResolved = false;
  let activeLogBlobUrl = null;

  function clearDemoTimers() {
    if (demoScanTimer !== null) {
      window.clearTimeout(demoScanTimer);
      demoScanTimer = null;
    }
    if (demoConnectTimer !== null) {
      window.clearTimeout(demoConnectTimer);
      demoConnectTimer = null;
    }
  }

  function revokeLogBlobUrl() {
    if (activeLogBlobUrl !== null) {
      URL.revokeObjectURL(activeLogBlobUrl);
      activeLogBlobUrl = null;
    }
    el.logsDownloadLink.removeAttribute("href");
    el.logsDownloadLink.classList.add("is-disabled");
  }

  function recordDemoLog(level, component, eventCode, sessionTag, errorCode) {
    if (isTauriMode) {
      return;
    }
    const entry = {
      ts: new Date().toISOString(),
      level: level,
      component: component,
      event: eventCode,
      protocol_version: 1,
    };
    if (sessionTag) {
      entry.session_tag = sessionTag;
    }
    if (errorCode) {
      entry.error_code = errorCode;
    }
    demoLogEvents.push(entry);
    if (demoLogEvents.length > MAX_DEMO_LOG_EVENTS) {
      demoLogEvents = demoLogEvents.slice(demoLogEvents.length - MAX_DEMO_LOG_EVENTS);
    }
  }

  function nextDemoSessionTag() {
    demoSessionSeq += 1;
    return demoSessionSeq.toString(16).padStart(8, "0");
  }

  function generateSyntheticToken() {
    const bytes = new Uint8Array(8);
    if (window.crypto && typeof window.crypto.getRandomValues === "function") {
      window.crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < bytes.length; i += 1) {
        bytes[i] = (demoCounter * 37 + i * 29) & 0xff;
      }
      demoCounter += 1;
    }
    let hex = "";
    for (let i = 0; i < bytes.length; i += 1) {
      hex += bytes[i].toString(16).padStart(2, "0");
    }
    const shortId = hex.slice(0, 4) + "-" + hex.slice(12, 16);
    return { hex: hex, shortId: shortId };
  }

  function setStatusMessage(text, tone) {
    el.statusMessage.textContent = text;
    el.statusMessage.classList.remove("status-error", "status-ok");
    if (tone === "error") {
      el.statusMessage.classList.add("status-error");
    } else if (tone === "ok") {
      el.statusMessage.classList.add("status-ok");
    }
  }

  function formatError(err) {
    if (typeof err === "string") {
      return err;
    }
    if (err && typeof err.message === "string") {
      return err.message;
    }
    return "Operation rejected by backend policy.";
  }

  function setPillVariant(node, variant) {
    node.classList.remove(
      "pill-idle",
      "pill-scanning",
      "pill-active",
      "pill-fallback",
      "pill-secure",
      "pill-unavailable"
    );
    node.classList.add(variant);
  }

  function rssiToBars(rssi) {
    if (typeof rssi !== "number" || Number.isNaN(rssi)) {
      return 0;
    }
    if (rssi >= -55) return 4;
    if (rssi >= -65) return 3;
    if (rssi >= -75) return 2;
    return 1;
  }

  function setStepClass(node, variant) {
    node.classList.remove("step-active", "step-done", "step-fallback");
    if (variant) {
      node.classList.add(variant);
    }
  }

  function syncBiometricDisplayFromPolicy() {
    if (!security.biometric_required) {
      biometricStatus = "disabled";
    } else if (biometricStatus === "disabled") {
      biometricStatus = "required";
    }
  }

  function syncDarkScreenDisplayFromState() {
    const active = session.state === "connecting" || session.state === "streaming";
    if (!security.dark_screen_enabled) {
      if (darkScreenStatus !== "restored") {
        darkScreenStatus = "off";
      }
      return;
    }
    if (active && darkScreenStatus !== "restored") {
      darkScreenStatus = "panel_off";
    } else if (!active && darkScreenStatus !== "restored") {
      darkScreenStatus = "armed";
    }
  }

  function renderSecurityControls() {
    el.toggleBiometric.checked = Boolean(security.biometric_required);
    el.toggleDarkScreen.checked = Boolean(security.dark_screen_enabled);
    el.toggleAbortUnlock.checked = Boolean(security.abort_on_physical_unlock);
    el.toggleClipboardSync.checked = Boolean(security.clipboard_sync_enabled);

    const disableToggles = securityUpdateBusy;
    el.toggleBiometric.disabled = disableToggles;
    el.toggleDarkScreen.disabled = disableToggles;
    el.toggleAbortUnlock.disabled = disableToggles;
    el.toggleClipboardSync.disabled = disableToggles;

    if (biometricStatus === "approved") {
      el.biometricPill.textContent = "Approved";
      setPillVariant(el.biometricPill, "pill-active");
    } else if (biometricStatus === "blocked") {
      el.biometricPill.textContent = "Blocked";
      setPillVariant(el.biometricPill, "pill-unavailable");
    } else if (biometricStatus === "disabled") {
      el.biometricPill.textContent = "Disabled";
      setPillVariant(el.biometricPill, "pill-fallback");
    } else {
      el.biometricPill.textContent = "Required";
      setPillVariant(el.biometricPill, "pill-active");
    }

    if (darkScreenStatus === "panel_off") {
      el.darkScreenPill.textContent = "Panel Off";
      setPillVariant(el.darkScreenPill, "pill-scanning");
    } else if (darkScreenStatus === "armed") {
      el.darkScreenPill.textContent = "Armed";
      setPillVariant(el.darkScreenPill, "pill-active");
    } else if (darkScreenStatus === "restored") {
      el.darkScreenPill.textContent = "Restored";
      setPillVariant(el.darkScreenPill, "pill-secure");
    } else {
      el.darkScreenPill.textContent = "Off";
      setPillVariant(el.darkScreenPill, "pill-idle");
    }

    if (security.abort_on_physical_unlock) {
      el.abortUnlockPill.textContent = "Enabled";
      setPillVariant(el.abortUnlockPill, "pill-active");
    } else {
      el.abortUnlockPill.textContent = "Off";
      setPillVariant(el.abortUnlockPill, "pill-idle");
    }

    if (security.clipboard_sync_enabled) {
      el.clipboardSyncPill.textContent = "Opted In";
      setPillVariant(el.clipboardSyncPill, "pill-fallback");
    } else {
      el.clipboardSyncPill.textContent = "Off";
      setPillVariant(el.clipboardSyncPill, "pill-idle");
    }
  }

  function render() {
    const scanState = discovery.scan_state || "idle";
    const peer = discovery.peer || null;
    const fallbackReason = discovery.fallback_reason || "none";
    const activeLane = discovery.active_lane || null;
    const sessionState = session.state || "idle";
    const protocolVersion =
      discovery.protocol_version || session.protocol_version || 1;

    // Mode chrome
    el.modeBanner.classList.toggle("is-hidden", isTauriMode);
    el.demoControls.classList.toggle("is-hidden", isTauriMode);
    el.tokenDemoChip.classList.toggle("is-hidden", isTauriMode);

    // Header session pill
    el.sessionStatePill.textContent = SESSION_LABELS[sessionState] || "Idle";
    if (sessionState === "streaming") {
      setPillVariant(el.sessionStatePill, "pill-active");
    } else if (sessionState === "connecting") {
      setPillVariant(el.sessionStatePill, "pill-scanning");
    } else if (sessionState === "stopping") {
      setPillVariant(el.sessionStatePill, "pill-fallback");
    } else {
      setPillVariant(el.sessionStatePill, "pill-idle");
    }

    // BLE discovery pill & hint
    el.bleStateText.textContent = SCAN_LABELS[scanState] || "Idle";
    if (scanState === "scanning") {
      setPillVariant(el.bleStatePill, "pill-scanning");
      el.scanBtn.textContent = "Stop Scan";
      el.scanHint.textContent = "Listening for rotating truncated-hash BLE beacons...";
    } else if (scanState === "peer_found") {
      setPillVariant(el.bleStatePill, "pill-active");
      el.scanBtn.textContent = "Stop Scan";
      el.scanHint.textContent = "Paired beacon matched within 5-minute rotation window.";
    } else if (scanState === "unavailable") {
      setPillVariant(el.bleStatePill, "pill-unavailable");
      el.scanBtn.textContent = "Scan BLE";
      el.scanHint.textContent = "Bluetooth LE adapter unavailable on this host.";
    } else {
      setPillVariant(el.bleStatePill, "pill-idle");
      el.scanBtn.textContent = "Scan BLE";
      el.scanHint.textContent = "Ready to scan nearby paired device.";
    }
    el.scanBtn.disabled = actionBusy || sessionState !== "idle";

    // Signal strength & opaque peer ref
    const bars = peer ? rssiToBars(peer.rssi_dbm) : 0;
    el.signalBars.classList.remove("bars-0", "bars-1", "bars-2", "bars-3", "bars-4");
    el.signalBars.classList.add("bars-" + String(bars));
    el.rssiValue.textContent =
      peer && typeof peer.rssi_dbm === "number" ? String(peer.rssi_dbm) + " dBm" : "—";
    el.peerIdValue.textContent = peer ? peer.peer_id : "None";

    // Rotating hash display
    if (peer) {
      el.shortTokenId.textContent = peer.short_token_id;
      el.rotatingHashHex.textContent = peer.rotating_hash_hex;
    } else if (scanState === "scanning") {
      el.shortTokenId.textContent = "SCAN";
      el.rotatingHashHex.textContent = "Matching rotating HKDF-SHA256 window...";
    } else {
      el.shortTokenId.textContent = "---- ----";
      el.rotatingHashHex.textContent = "Awaiting paired beacon";
    }

    // Security posture (never displays plaintext LAN as valid)
    const effectiveMode =
      session.target_mode || (peer ? peer.security_mode : "tls13_pinned");
    if (effectiveMode === "loopback_only") {
      el.securityText.textContent = "USB Loopback Only";
      setPillVariant(el.securityPill, "pill-secure");
      setPillVariant(el.headerSecurityPill, "pill-secure");
    } else if (effectiveMode === "insecure_lan_dev_only") {
      el.securityText.textContent = "Refused (CON-04)";
      setPillVariant(el.securityPill, "pill-unavailable");
      setPillVariant(el.headerSecurityPill, "pill-unavailable");
    } else {
      el.securityText.textContent = "TLS 1.3 · Pinned Ed25519";
      setPillVariant(el.securityPill, "pill-secure");
      setPillVariant(el.headerSecurityPill, "pill-secure");
    }

    // Transport lane readout
    const shownLane = activeLane || (peer ? peer.lane : null);
    if (shownLane) {
      el.laneLabel.textContent = LANE_LABELS[shownLane] || "Encrypted Lane";
      el.laneDetail.textContent =
        LANE_DETAILS[shownLane] ||
        "Encrypted carrier selected with pinned Ed25519 verification.";
      if (activeLane) {
        if (shownLane === "lan_fallback") {
          el.lanePill.textContent = "Fallback Active";
          setPillVariant(el.lanePill, "pill-fallback");
        } else {
          el.lanePill.textContent =
            sessionState === "streaming" ? "Connected" : "Negotiating";
          setPillVariant(
            el.lanePill,
            sessionState === "streaming" ? "pill-active" : "pill-scanning"
          );
        }
      } else {
        el.lanePill.textContent =
          shownLane === "lan_fallback" ? "Fallback Ready" : "Ready";
        setPillVariant(
          el.lanePill,
          shownLane === "lan_fallback" ? "pill-fallback" : "pill-active"
        );
      }
    } else {
      el.lanePill.textContent = "Disconnected";
      setPillVariant(el.lanePill, "pill-idle");
      el.laneLabel.textContent = "No active lane";
      el.laneDetail.textContent =
        "Discovered peer lane will be selected automatically with pinned TLS 1.3 enforcement.";
    }

    el.fallbackReasonValue.textContent = FALLBACK_LABELS[fallbackReason] || "None";
    el.sessionLifecycleValue.textContent = SESSION_LABELS[sessionState] || "Idle";
    el.protocolVersionValue.textContent = "v" + String(protocolVersion);

    // Primary Connect / Disconnect action
    const isSessionActive =
      sessionState === "connecting" ||
      sessionState === "streaming" ||
      sessionState === "stopping";
    el.connectBtn.classList.remove("btn-accent", "btn-danger");
    if (isSessionActive) {
      el.connectBtn.textContent = "Disconnect";
      el.connectBtn.classList.add("btn-danger");
      el.connectBtn.disabled = actionBusy;
      el.connectHint.textContent =
        sessionState === "connecting"
          ? "Completing pinned TLS 1.3 handshake..."
          : "Encrypted lane active. Click Disconnect to close cleanly.";
    } else {
      el.connectBtn.textContent = "Connect";
      el.connectBtn.classList.add("btn-accent");
      el.connectBtn.disabled = actionBusy || !peer || scanState !== "peer_found";
      el.connectHint.textContent = peer
        ? "Ready to open " + (LANE_LABELS[peer.lane] || "encrypted") + " lane."
        : "Scan and match a paired beacon to enable encrypted connect.";
    }

    // Pipeline stepper
    setStepClass(
      el.stepBle,
      scanState === "scanning"
        ? "step-active"
        : scanState === "peer_found"
          ? "step-done"
          : ""
    );
    setStepClass(el.stepMatch, peer ? "step-done" : "");
    setStepClass(
      el.stepLane,
      activeLane === "lan_fallback"
        ? "step-fallback"
        : activeLane
          ? "step-done"
          : shownLane === "lan_fallback"
            ? "step-fallback"
            : shownLane
              ? "step-active"
              : ""
    );
    setStepClass(
      el.stepSession,
      sessionState === "streaming"
        ? "step-done"
        : sessionState === "connecting"
          ? "step-active"
          : ""
    );

    renderSecurityControls();
  }

  async function refreshTauriStatus() {
    if (!isTauriMode || pollInFlight) {
      return;
    }
    pollInFlight = true;
    try {
      const results = await Promise.all([
        tauriInvoke("get_discovery_status"),
        tauriInvoke("get_session_status"),
        tauriInvoke("get_security_settings"),
      ]);
      discovery = results[0];
      session = results[1];
      security = results[2];
      syncBiometricDisplayFromPolicy();
      syncDarkScreenDisplayFromState();
      render();
    } catch (err) {
      setStatusMessage(formatError(err), "error");
    } finally {
      pollInFlight = false;
    }
  }

  async function handleSecurityToggle(field, checkboxNode, labelText) {
    const prevValue = Boolean(security[field]);
    const nextValue = Boolean(checkboxNode.checked);
    if (isTauriMode) {
      securityUpdateBusy = true;
      renderSecurityControls();
      try {
        const reqPayload = {};
        reqPayload[field] = nextValue;
        security = await tauriInvoke("update_security_settings", { req: reqPayload });
        if (field === "biometric_required") {
          biometricStatus = security.biometric_required ? "required" : "disabled";
        } else if (field === "dark_screen_enabled") {
          if (security.dark_screen_enabled) {
            darkScreenStatus =
              session.state === "connecting" || session.state === "streaming"
                ? "panel_off"
                : "armed";
          } else {
            darkScreenStatus = darkScreenStatus === "panel_off" ? "restored" : "off";
          }
        }
        setStatusMessage(
          labelText + (nextValue ? " enabled." : " disabled."),
          "ok"
        );
      } catch (err) {
        checkboxNode.checked = prevValue;
        setStatusMessage(formatError(err), "error");
      } finally {
        securityUpdateBusy = false;
        renderSecurityControls();
      }
      return;
    }

    // Preview simulation
    security[field] = nextValue;
    if (field === "biometric_required") {
      biometricStatus = nextValue ? "required" : "disabled";
      setStatusMessage(
        "DEMO: Per-session biometric gate " + (nextValue ? "required." : "disabled."),
        ""
      );
    } else if (field === "dark_screen_enabled") {
      if (nextValue) {
        const active = session.state === "connecting" || session.state === "streaming";
        darkScreenStatus = active ? "panel_off" : "armed";
        recordDemoLog(
          "INFO",
          "display",
          "dark_screen_enabled",
          activeDemoSessionTag,
          null
        );
        setStatusMessage(
          active
            ? "DEMO: Dark Screen Mode enabled — physical panel off while streaming."
            : "DEMO: Dark Screen Mode armed for next session.",
          "ok"
        );
      } else {
        const wasOff = darkScreenStatus === "panel_off";
        darkScreenStatus = wasOff ? "restored" : "off";
        if (wasOff) {
          recordDemoLog(
            "INFO",
            "display",
            "dark_screen_restored",
            activeDemoSessionTag,
            null
          );
        }
        setStatusMessage(
          wasOff
            ? "DEMO: Dark Screen Mode disabled — physical panel restored."
            : "DEMO: Dark Screen Mode turned off.",
          ""
        );
      }
    } else if (field === "abort_on_physical_unlock") {
      setStatusMessage(
        "DEMO: Abort on physical unlock " + (nextValue ? "enabled." : "disabled."),
        ""
      );
    } else if (field === "clipboard_sync_enabled") {
      recordDemoLog("INFO", "clipboard", "clipboard_sync_toggled", null, null);
      setStatusMessage(
        "DEMO: Opt-in text clipboard sync " +
          (nextValue ? "enabled (UTF-8 <= 64 KiB, never logged)." : "disabled."),
        ""
      );
    }
    renderSecurityControls();
  }

  function startDemoConnect(targetLane, securityMode) {
    clearDemoTimers();
    const sessionTag = activeDemoSessionTag || nextDemoSessionTag();
    activeDemoSessionTag = sessionTag;
    session = {
      state: "connecting",
      protocol_version: 1,
      target_mode: securityMode || "tls13_pinned",
    };
    discovery.active_lane = targetLane;
    if (security.dark_screen_enabled) {
      darkScreenStatus = "panel_off";
      recordDemoLog("INFO", "display", "dark_screen_enabled", sessionTag, null);
    } else {
      darkScreenStatus = "off";
    }
    recordDemoLog("INFO", "transport", "session_starting", sessionTag, null);
    setStatusMessage(
      "DEMO: Negotiating " +
        (LANE_LABELS[targetLane] || "encrypted") +
        " with pinned TLS 1.3...",
      ""
    );
    render();
    demoConnectTimer = window.setTimeout(function () {
      demoConnectTimer = null;
      session = {
        state: "streaming",
        protocol_version: 1,
        target_mode: "tls13_pinned",
      };
      recordDemoLog("INFO", "transport", "session_streaming", sessionTag, null);
      setStatusMessage(
        "DEMO: Connected over " +
          (LANE_LABELS[targetLane] || "encrypted") +
          (security.dark_screen_enabled
            ? " (TLS 1.3 · Pinned Ed25519 · Dark Screen Panel Off)."
            : " (TLS 1.3 · Pinned Ed25519)."),
        "ok"
      );
      render();
    }, 450);
  }

  function handleDemoBiometricCancel() {
    if (bioDialogResolved) {
      return;
    }
    bioDialogResolved = true;
    if (el.biometricDialog.open) {
      el.biometricDialog.close();
    }
    const sessionTag = activeDemoSessionTag || nextDemoSessionTag();
    activeDemoSessionTag = null;
    session = {
      state: "idle",
      protocol_version: 1,
      target_mode: null,
    };
    discovery.active_lane = null;
    biometricStatus = "blocked";
    recordDemoLog(
      "WARN",
      "biometric",
      "biometric_blocked",
      sessionTag,
      "cancelled"
    );
    setStatusMessage(
      "DEMO: Biometric prompt cancelled — session startup blocked (100% blocked on cancel).",
      "error"
    );
    render();
  }

  function handleDemoBiometricApprove() {
    if (bioDialogResolved) {
      return;
    }
    bioDialogResolved = true;
    if (el.biometricDialog.open) {
      el.biometricDialog.close();
    }
    if (!discovery.peer) {
      activeDemoSessionTag = null;
      biometricStatus = "required";
      render();
      return;
    }
    const sessionTag = activeDemoSessionTag || nextDemoSessionTag();
    activeDemoSessionTag = sessionTag;
    biometricStatus = "approved";
    recordDemoLog("INFO", "biometric", "biometric_approved", sessionTag, null);
    startDemoConnect(discovery.peer.lane, discovery.peer.security_mode);
  }

  async function handleScanToggle() {
    if (actionBusy || session.state !== "idle") {
      return;
    }
    if (isTauriMode) {
      actionBusy = true;
      render();
      try {
        const command =
          discovery.scan_state === "scanning" || discovery.scan_state === "peer_found"
            ? "stop_ble_scan"
            : "start_ble_scan";
        discovery = await tauriInvoke(command);
        setStatusMessage(
          command === "start_ble_scan"
            ? "BLE proximity scan started."
            : "BLE proximity scan stopped.",
          "ok"
        );
      } catch (err) {
        setStatusMessage(formatError(err), "error");
      } finally {
        actionBusy = false;
        render();
      }
      return;
    }

    // Preview simulation
    clearDemoTimers();
    if (discovery.scan_state === "scanning" || discovery.scan_state === "peer_found") {
      discovery = {
        scan_state: "idle",
        peer: null,
        fallback_reason: "none",
        active_lane: null,
        protocol_version: 1,
      };
      recordDemoLog("INFO", "ble", "ble_scan_state", null, null);
      setStatusMessage("DEMO: BLE scan stopped.", "");
      render();
      return;
    }

    discovery = {
      scan_state: "scanning",
      peer: null,
      fallback_reason: "none",
      active_lane: null,
      protocol_version: 1,
    };
    recordDemoLog("INFO", "ble", "ble_scan_state", null, null);
    setStatusMessage("DEMO: Scanning for rotating truncated-hash beacon...", "");
    render();
    demoScanTimer = window.setTimeout(function () {
      demoScanTimer = null;
      simulatePeer("wifi_direct_p2p", "none", -52);
    }, 1100);
  }

  async function handleConnectToggle() {
    if (actionBusy) {
      return;
    }
    const disconnecting =
      session.state === "connecting" ||
      session.state === "streaming" ||
      session.state === "stopping";

    if (isTauriMode) {
      actionBusy = true;
      render();
      try {
        if (disconnecting) {
          const hadPanelOff = darkScreenStatus === "panel_off";
          session = await tauriInvoke("stop_session");
          discovery = await tauriInvoke("get_discovery_status");
          if (hadPanelOff) {
            darkScreenStatus = "restored";
          } else {
            syncDarkScreenDisplayFromState();
          }
          if (security.biometric_required && biometricStatus === "approved") {
            biometricStatus = "required";
          }
          setStatusMessage("Session disconnected cleanly.", "ok");
        } else if (discovery.peer) {
          session = await tauriInvoke("connect_discovered_peer", {
            peerId: discovery.peer.peer_id,
          });
          discovery = await tauriInvoke("get_discovery_status");
          if (security.biometric_required) {
            biometricStatus = "approved";
          }
          if (security.dark_screen_enabled) {
            darkScreenStatus = "panel_off";
          }
          setStatusMessage("Encrypted lane handshake initiated.", "ok");
        }
      } catch (err) {
        if (err && err.code === "biometric_blocked") {
          biometricStatus = "blocked";
        }
        setStatusMessage(formatError(err), "error");
      } finally {
        actionBusy = false;
        render();
      }
      return;
    }

    // Preview simulation
    clearDemoTimers();
    if (disconnecting) {
      const wasPanelOff = darkScreenStatus === "panel_off";
      const stoppedTag = activeDemoSessionTag;
      activeDemoSessionTag = null;
      session = {
        state: "idle",
        protocol_version: 1,
        target_mode: null,
      };
      discovery.active_lane = null;
      if (wasPanelOff) {
        darkScreenStatus = "restored";
        recordDemoLog("INFO", "display", "dark_screen_restored", stoppedTag, null);
      } else {
        darkScreenStatus = security.dark_screen_enabled ? "armed" : "off";
      }
      if (security.biometric_required && biometricStatus === "approved") {
        biometricStatus = "required";
      }
      recordDemoLog("INFO", "transport", "session_stopped", stoppedTag, null);
      setStatusMessage(
        wasPanelOff
          ? "DEMO: Session disconnected and dark screen restored."
          : "DEMO: Session disconnected. Peer remains ready.",
        ""
      );
      render();
      return;
    }

    if (!discovery.peer) {
      return;
    }
    activeDemoSessionTag = nextDemoSessionTag();
    if (security.biometric_required) {
      bioDialogResolved = false;
      el.biometricDialog.showModal();
      return;
    }
    biometricStatus = "disabled";
    startDemoConnect(discovery.peer.lane, discovery.peer.security_mode);
  }

  function showLogsBundle(bundle, modeLabel, filename) {
    revokeLogBlobUrl();
    const jsonlText = typeof bundle.jsonl === "string" ? bundle.jsonl : "";
    const recordCount = Number(bundle.record_count) || 0;
    const droppedCount = Number(bundle.dropped_line_count) || 0;
    const redactionCount = Number(bundle.redaction_count) || 0;

    el.logsDialogModePill.textContent = modeLabel;
    el.logsRecordCount.textContent = String(recordCount);
    el.logsDroppedCount.textContent = String(droppedCount);
    el.logsRedactionCount.textContent = String(redactionCount);
    el.logsPreviewText.textContent =
      jsonlText.length > 0
        ? jsonlText
        : "(No sanitized log records recorded yet.)";
    el.exportSummaryChip.textContent =
      String(recordCount) + " records · " + String(redactionCount) + " redacted";
    setPillVariant(el.exportSummaryChip, "pill-secure");

    const blob = new Blob([jsonlText], {
      type: "application/x-ndjson;charset=utf-8",
    });
    activeLogBlobUrl = URL.createObjectURL(blob);
    el.logsDownloadLink.href = activeLogBlobUrl;
    el.logsDownloadLink.download = filename;
    el.logsDownloadLink.classList.remove("is-disabled");
    el.logsDialog.showModal();
  }

  async function handleExportLogs() {
    if (isTauriMode) {
      try {
        const bundle = await tauriInvoke("export_sanitized_logs");
        showLogsBundle(
          bundle,
          "Backend Scrubbed",
          "modorid-sanitized-logs.jsonl"
        );
        setStatusMessage("Exported sanitized diagnostic logs from Rust backend.", "ok");
      } catch (err) {
        setStatusMessage(formatError(err), "error");
      }
      return;
    }

    // Preview simulation: allowlisted schema events only (zero secrets/PII/IPs/clipboard text)
    recordDemoLog("INFO", "logging", "log_exported", null, null);
    const jsonl = demoLogEvents.map(function (item) {
      return JSON.stringify(item);
    }).join("\n");
    showLogsBundle(
      {
        schema_version: 1,
        exported_at: new Date().toISOString(),
        record_count: demoLogEvents.length,
        dropped_line_count: 0,
        redaction_count: 0,
        jsonl: jsonl.length > 0 ? jsonl + "\n" : "",
      },
      "DEMO Allowlist Verified",
      "modorid-sanitized-logs-demo.jsonl"
    );
    setStatusMessage(
      "DEMO: Prepared sanitized JSONL bundle (" +
        String(demoLogEvents.length) +
        " allowlisted records, zero secrets).",
      "ok"
    );
  }

  function simulatePeer(lane, fallbackReason, rssiDbm) {
    if (isTauriMode) {
      return;
    }
    clearDemoTimers();
    const token = generateSyntheticToken();
    activeDemoSessionTag = null;
    session = {
      state: "idle",
      protocol_version: 1,
      target_mode: null,
    };
    discovery = {
      scan_state: "peer_found",
      peer: {
        peer_id: "peer-demo-01",
        rotating_hash_hex: token.hex,
        short_token_id: token.shortId,
        rssi_dbm: rssiDbm,
        lane: lane,
        security_mode: "tls13_pinned",
      },
      fallback_reason: fallbackReason,
      active_lane: null,
      protocol_version: 1,
    };
    if (biometricStatus === "approved") {
      biometricStatus = security.biometric_required ? "required" : "disabled";
    }
    if (security.dark_screen_enabled && darkScreenStatus !== "restored") {
      darkScreenStatus = "armed";
    }
    if (lane === "lan_fallback") {
      recordDemoLog("WARN", "transport", "p2p_fallback_lan", null, fallbackReason);
      setStatusMessage(
        "DEMO: Peer found — automatic encrypted LAN fallback (" +
          (FALLBACK_LABELS[fallbackReason] || fallbackReason) +
          ").",
        "ok"
      );
    } else {
      recordDemoLog("INFO", "ble", "ble_scan_state", null, null);
      setStatusMessage(
        "DEMO: Peer found — channel-matched Wi-Fi Direct (STA+P2P) ready.",
        "ok"
      );
    }
    render();
  }

  function rotateDemoToken() {
    if (isTauriMode) {
      return;
    }
    const token = generateSyntheticToken();
    if (!discovery.peer) {
      simulatePeer("wifi_direct_p2p", "none", -54);
      discovery.peer.rotating_hash_hex = token.hex;
      discovery.peer.short_token_id = token.shortId;
      render();
      setStatusMessage("DEMO: Synthetic peer token generated (" + token.shortId + ").", "ok");
      return;
    }
    discovery.peer.rotating_hash_hex = token.hex;
    discovery.peer.short_token_id = token.shortId;
    render();
    setStatusMessage("DEMO: Rotating hash ID updated to " + token.shortId + ".", "ok");
  }

  function simulatePhysicalUnlock() {
    if (isTauriMode) {
      return;
    }
    const active = session.state === "connecting" || session.state === "streaming";
    if (!active) {
      setStatusMessage(
        "DEMO: Physical unlock simulated while Idle (no active session to abort).",
        ""
      );
      return;
    }
    if (!security.abort_on_physical_unlock) {
      setStatusMessage(
        "DEMO: Physical unlock detected — session continued (Abort on Physical Unlock is OFF).",
        ""
      );
      return;
    }
    clearDemoTimers();
    const abortedTag = activeDemoSessionTag;
    const wasPanelOff = darkScreenStatus === "panel_off";
    activeDemoSessionTag = null;
    session = {
      state: "idle",
      protocol_version: 1,
      target_mode: null,
    };
    discovery.active_lane = null;
    darkScreenStatus = wasPanelOff || security.dark_screen_enabled ? "restored" : "off";
    if (security.biometric_required && biometricStatus === "approved") {
      biometricStatus = "required";
    }
    recordDemoLog("WARN", "display", "physical_unlock_abort", abortedTag, null);
    if (wasPanelOff) {
      recordDemoLog("INFO", "display", "dark_screen_restored", abortedTag, null);
    }
    setStatusMessage(
      "DEMO: Physical unlock detected — session aborted and physical display restored.",
      "error"
    );
    render();
  }

  function simulatePowerButton() {
    if (isTauriMode) {
      return;
    }
    if (darkScreenStatus === "panel_off") {
      darkScreenStatus = "restored";
      recordDemoLog(
        "INFO",
        "display",
        "dark_screen_restored",
        activeDemoSessionTag,
        null
      );
      setStatusMessage(
        "DEMO: Power button pressed — physical display restored immediately.",
        "ok"
      );
      render();
      return;
    }
    setStatusMessage(
      "DEMO: Power button simulated — physical display is already on.",
      ""
    );
  }

  function resetDemo() {
    if (isTauriMode) {
      return;
    }
    clearDemoTimers();
    revokeLogBlobUrl();
    activeDemoSessionTag = null;
    session = {
      state: "idle",
      protocol_version: 1,
      target_mode: null,
    };
    discovery = {
      scan_state: "idle",
      peer: null,
      fallback_reason: "none",
      active_lane: null,
      protocol_version: 1,
    };
    security = {
      biometric_required: true,
      dark_screen_enabled: false,
      abort_on_physical_unlock: true,
      clipboard_sync_enabled: false,
      biometric_backend: "demo_preview",
    };
    biometricStatus = "required";
    darkScreenStatus = "off";
    demoLogEvents = [];
    el.exportSummaryChip.textContent = "No export yet";
    setPillVariant(el.exportSummaryChip, "pill-idle");
    setStatusMessage("DEMO: State reset to fail-closed Level 4 defaults.", "");
    render();
  }

  function bindEvents() {
    el.scanBtn.addEventListener("click", handleScanToggle);
    el.connectBtn.addEventListener("click", handleConnectToggle);
    el.toggleBiometric.addEventListener("change", function () {
      handleSecurityToggle(
        "biometric_required",
        el.toggleBiometric,
        "Per-session biometric gate"
      );
    });
    el.toggleDarkScreen.addEventListener("change", function () {
      handleSecurityToggle(
        "dark_screen_enabled",
        el.toggleDarkScreen,
        "Dark Screen Mode"
      );
    });
    el.toggleAbortUnlock.addEventListener("change", function () {
      handleSecurityToggle(
        "abort_on_physical_unlock",
        el.toggleAbortUnlock,
        "Abort on physical unlock"
      );
    });
    el.toggleClipboardSync.addEventListener("change", function () {
      handleSecurityToggle(
        "clipboard_sync_enabled",
        el.toggleClipboardSync,
        "Opt-in text clipboard sync"
      );
    });
    el.exportLogsBtn.addEventListener("click", handleExportLogs);
    el.bioApproveBtn.addEventListener("click", handleDemoBiometricApprove);
    el.bioCancelBtn.addEventListener("click", handleDemoBiometricCancel);
    el.biometricDialog.addEventListener("cancel", function (event) {
      event.preventDefault();
      handleDemoBiometricCancel();
    });
    el.logsCloseBtn.addEventListener("click", function () {
      if (el.logsDialog.open) {
        el.logsDialog.close();
      }
      revokeLogBlobUrl();
    });
    el.logsDialog.addEventListener("close", function () {
      revokeLogBlobUrl();
    });
    el.demoWifiDirectBtn.addEventListener("click", function () {
      simulatePeer("wifi_direct_p2p", "none", -52);
    });
    el.demoHotspotBtn.addEventListener("click", function () {
      simulatePeer("lan_fallback", "hotspot_active", -61);
    });
    el.demoP2pOffBtn.addEventListener("click", function () {
      simulatePeer("lan_fallback", "wifi_direct_disabled", -68);
    });
    el.demoRotateBtn.addEventListener("click", rotateDemoToken);
    el.demoUnlockBtn.addEventListener("click", simulatePhysicalUnlock);
    el.demoPowerBtn.addEventListener("click", simulatePowerButton);
    el.demoResetBtn.addEventListener("click", resetDemo);
    window.addEventListener("beforeunload", function () {
      clearDemoTimers();
      revokeLogBlobUrl();
      if (pollTimer !== null) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
    });
  }

  bindEvents();
  if (isTauriMode) {
    setStatusMessage("Connected to Modorid Rust backend.", "");
    render();
    refreshTauriStatus();
    pollTimer = window.setInterval(refreshTauriStatus, 1500);
  } else {
    recordDemoLog("INFO", "ui", "ble_scan_state", null, null);
    render();
  }
})();
