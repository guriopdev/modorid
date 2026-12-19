#![allow(dead_code)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const MAX_UDP_DATAGRAM_BYTES: usize = 65_535;
const LOOPBACK_EPHEMERAL: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

/// Deterministic SplitMix64 PRNG for reproducible packet-loss simulation.
#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn should_drop(&mut self, drop_percent: u8) -> bool {
        if drop_percent == 0 {
            return false;
        }
        if drop_percent >= 100 {
            return true;
        }
        (self.next_u64() % 100) < u64::from(drop_percent)
    }
}

/// Configuration for the user-space loopback UDP forwarding, capture, and fault proxy.
#[derive(Debug, Clone, Copy)]
pub struct UdpProxyConfig {
    pub upstream: SocketAddr,
    pub capture_bytes: bool,
    pub drop_percent: u8,
    pub skip_initial_packets: u64,
    pub seed: u64,
}

/// Snapshot of packet, byte, and deterministic drop counts observed by `UdpProxyHandle`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdpProxyStats {
    pub client_to_server_packets: u64,
    pub server_to_client_packets: u64,
    pub client_to_server_bytes: u64,
    pub server_to_client_bytes: u64,
    pub dropped_c2s: u64,
    pub dropped_s2c: u64,
}

struct ProxyShared {
    cut: AtomicBool,
    drop_percent: AtomicU8,
    capture_bytes: bool,
    captured: Mutex<Vec<Vec<u8>>>,
    c2s_packets: AtomicU64,
    s2c_packets: AtomicU64,
    c2s_bytes: AtomicU64,
    s2c_bytes: AtomicU64,
    dropped_c2s: AtomicU64,
    dropped_s2c: AtomicU64,
}

impl ProxyShared {
    fn new(config: UdpProxyConfig) -> Self {
        Self {
            cut: AtomicBool::new(false),
            drop_percent: AtomicU8::new(config.drop_percent.min(100)),
            capture_bytes: config.capture_bytes,
            captured: Mutex::new(Vec::new()),
            c2s_packets: AtomicU64::new(0),
            s2c_packets: AtomicU64::new(0),
            c2s_bytes: AtomicU64::new(0),
            s2c_bytes: AtomicU64::new(0),
            dropped_c2s: AtomicU64::new(0),
            dropped_s2c: AtomicU64::new(0),
        }
    }

    fn record_packet(&self, is_c2s: bool, bytes: &[u8]) {
        if is_c2s {
            self.c2s_packets.fetch_add(1, Ordering::Relaxed);
            self.c2s_bytes
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        } else {
            self.s2c_packets.fetch_add(1, Ordering::Relaxed);
            self.s2c_bytes
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        }
        if self.capture_bytes {
            self.captured
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(bytes.to_vec());
        }
    }

    fn snapshot(&self) -> UdpProxyStats {
        UdpProxyStats {
            client_to_server_packets: self.c2s_packets.load(Ordering::Relaxed),
            server_to_client_packets: self.s2c_packets.load(Ordering::Relaxed),
            client_to_server_bytes: self.c2s_bytes.load(Ordering::Relaxed),
            server_to_client_bytes: self.s2c_bytes.load(Ordering::Relaxed),
            dropped_c2s: self.dropped_c2s.load(Ordering::Relaxed),
            dropped_s2c: self.dropped_s2c.load(Ordering::Relaxed),
        }
    }
}

/// Real loopback UDP proxy enabling raw wire capture, deterministic loss, and silent cable pull.
pub struct UdpProxyHandle {
    listen_addr: SocketAddr,
    shared: Arc<ProxyShared>,
    shutdown_tx: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl UdpProxyHandle {
    /// Binds client-facing and upstream-facing UDP sockets on `127.0.0.1:0` and starts forwarding.
    pub async fn spawn(config: UdpProxyConfig) -> io::Result<Self> {
        let client_sock = UdpSocket::bind(LOOPBACK_EPHEMERAL).await?;
        let upstream_sock = UdpSocket::bind(LOOPBACK_EPHEMERAL).await?;
        let listen_addr = client_sock.local_addr()?;

        let shared = Arc::new(ProxyShared::new(config));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(run_proxy_loop(
            client_sock,
            upstream_sock,
            config,
            Arc::clone(&shared),
            shutdown_rx,
        ));

        Ok(Self {
            listen_addr,
            shared,
            shutdown_tx,
            task: Mutex::new(Some(task)),
        })
    }

    /// Returns the client-facing `127.0.0.1:<port>` address clients should connect to.
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Simulates an instant cable pull: silently discards packets in both directions with no ICMP/RST.
    pub fn cut_link(&self) {
        self.shared.cut.store(true, Ordering::Release);
    }

    /// Dynamically updates the bidirectional packet-drop percentage (`0..=100`).
    pub fn set_drop_percent(&self, percent: u8) {
        self.shared
            .drop_percent
            .store(percent.min(100), Ordering::Release);
    }

    /// Returns a clone of all raw UDP datagram payloads captured in both directions.
    pub fn captured_packets(&self) -> Vec<Vec<u8>> {
        self.shared
            .captured
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Returns a snapshot of observed packet, byte, and drop counters.
    pub fn stats(&self) -> UdpProxyStats {
        self.shared.snapshot()
    }

    /// Stops forwarding cleanly and aborts the background proxy loop if still running.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.lock().unwrap_or_else(|e| e.into_inner()).take() {
            handle.abort();
        }
    }
}

impl Drop for UdpProxyHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn run_proxy_loop(
    client_sock: UdpSocket,
    upstream_sock: UdpSocket,
    config: UdpProxyConfig,
    shared: Arc<ProxyShared>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut c2s_buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
    let mut s2c_buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
    let mut remembered_client: Option<SocketAddr> = None;
    let mut seen_packets: u64 = 0;
    let mut rng = SplitMix64::new(config.seed);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            res = client_sock.recv_from(&mut c2s_buf) => {
                let (len, src) = match res {
                    Ok(pair) => pair,
                    Err(err) if err.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(_) => break,
                };
                if remembered_client.is_none() {
                    remembered_client = Some(src);
                }
                if remembered_client != Some(src) {
                    continue;
                }
                // Keep socket open and silently discard packets when link is cut to avoid
                // Windows ICMP Port Unreachable (`WSAECONNRESET`) masking the 2 s watchdog.
                if shared.cut.load(Ordering::Acquire) {
                    continue;
                }
                let payload = &c2s_buf[..len];
                seen_packets = seen_packets.saturating_add(1);
                shared.record_packet(true, payload);

                let drop_pct = shared.drop_percent.load(Ordering::Acquire);
                if seen_packets > config.skip_initial_packets && rng.should_drop(drop_pct) {
                    shared.dropped_c2s.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let _ = upstream_sock.send_to(payload, config.upstream).await;
            }
            res = upstream_sock.recv_from(&mut s2c_buf) => {
                let (len, src) = match res {
                    Ok(pair) => pair,
                    Err(err) if err.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(_) => break,
                };
                if src != config.upstream {
                    continue;
                }
                let Some(client_addr) = remembered_client else {
                    continue;
                };
                if shared.cut.load(Ordering::Acquire) {
                    continue;
                }
                let payload = &s2c_buf[..len];
                seen_packets = seen_packets.saturating_add(1);
                shared.record_packet(false, payload);

                let drop_pct = shared.drop_percent.load(Ordering::Acquire);
                if seen_packets > config.skip_initial_packets && rng.should_drop(drop_pct) {
                    shared.dropped_s2c.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let _ = client_sock.send_to(payload, client_addr).await;
            }
        }
    }
}
