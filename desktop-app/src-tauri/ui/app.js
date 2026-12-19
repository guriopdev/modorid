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
    demoWifiDirectBtn: document.getElementById("demo-wifi-direct-btn"),
    demoHotspotBtn: document.getElementById("demo-hotspot-btn"),
    demoP2pOffBtn: document.getElementById("demo-p2p-off-btn"),
    demoRotateBtn: document.getElementById("demo-rotate-btn"),
    demoResetBtn: document.getElementById("demo-reset-btn"),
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

  let demoCounter = 1;
  let demoScanTimer = null;
  let demoConnectTimer = null;
  let pollTimer = null;
  let pollInFlight = false;
  let actionBusy = false;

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
      ]);
      discovery = results[0];
      session = results[1];
      render();
    } catch (err) {
      setStatusMessage(formatError(err), "error");
    } finally {
      pollInFlight = false;
    }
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
          session = await tauriInvoke("stop_session");
          discovery = await tauriInvoke("get_discovery_status");
          setStatusMessage("Session disconnected cleanly.", "ok");
        } else if (discovery.peer) {
          session = await tauriInvoke("connect_discovered_peer", {
            peerId: discovery.peer.peer_id,
          });
          discovery = await tauriInvoke("get_discovery_status");
          setStatusMessage("Encrypted lane handshake initiated.", "ok");
        }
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
    if (disconnecting) {
      session = {
        state: "idle",
        protocol_version: 1,
        target_mode: null,
      };
      discovery.active_lane = null;
      setStatusMessage("DEMO: Session disconnected. Peer remains ready.", "");
      render();
      return;
    }

    if (!discovery.peer) {
      return;
    }
    const targetLane = discovery.peer.lane;
    session = {
      state: "connecting",
      protocol_version: 1,
      target_mode: discovery.peer.security_mode,
    };
    discovery.active_lane = targetLane;
    setStatusMessage(
      "DEMO: Negotiating " + (LANE_LABELS[targetLane] || "encrypted") + " with pinned TLS 1.3...",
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
      setStatusMessage(
        "DEMO: Connected over " + (LANE_LABELS[targetLane] || "encrypted") + " (TLS 1.3 · Pinned Ed25519).",
        "ok"
      );
      render();
    }, 450);
  }

  function simulatePeer(lane, fallbackReason, rssiDbm) {
    if (isTauriMode) {
      return;
    }
    clearDemoTimers();
    const token = generateSyntheticToken();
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
    if (lane === "lan_fallback") {
      setStatusMessage(
        "DEMO: Peer found — automatic encrypted LAN fallback (" +
          (FALLBACK_LABELS[fallbackReason] || fallbackReason) +
          ").",
        "ok"
      );
    } else {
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

  function resetDemo() {
    if (isTauriMode) {
      return;
    }
    clearDemoTimers();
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
    setStatusMessage("DEMO: State reset to Idle.", "");
    render();
  }

  function bindEvents() {
    el.scanBtn.addEventListener("click", handleScanToggle);
    el.connectBtn.addEventListener("click", handleConnectToggle);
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
    el.demoResetBtn.addEventListener("click", resetDemo);
    window.addEventListener("beforeunload", function () {
      clearDemoTimers();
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
    render();
  }
})();
