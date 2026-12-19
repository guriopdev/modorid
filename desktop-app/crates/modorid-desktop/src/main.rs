//! `modorid-desktop` CLI receiver binary (Level 1 USB/LAN dev carrier & Level 2 QUIC/TLS 1.3).

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use modorid_core::decoder::NullTestDecoder;
use modorid_core::queue::LatestFrameQueue;
use modorid_desktop::{
    build_quic_pin_set, build_quic_target_addr, build_transport_config, parse_args,
    run_quic_session, run_session, run_smoke_loopback, run_smoke_quic_loopback, usage_text,
    RunMode,
};
use modorid_transport::{
    AdbForwardGuard, DeviceIdentity, QuicSession, SystemAdbRunner, TcpSession,
};
use tokio::sync::watch;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match parse_args(std::env::args().skip(1)) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}\n\n{}", usage_text());
            return ExitCode::from(2);
        }
    };

    if cli.help {
        print!("{}", usage_text());
        return ExitCode::SUCCESS;
    }

    if cli.smoke_loopback {
        return match run_smoke_loopback().await {
            Ok(stats) => {
                println!("smoke-loopback passed: {stats:?}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("smoke-loopback failed: {err}");
                ExitCode::FAILURE
            }
        };
    }

    if cli.smoke_quic_loopback {
        return match run_smoke_quic_loopback().await {
            Ok(stats) => {
                println!("smoke-quic-loopback passed: {stats:?}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("smoke-quic-loopback failed: {err}");
                ExitCode::FAILURE
            }
        };
    }

    if cli.mode == RunMode::Quic {
        let pins = match build_quic_pin_set(&cli) {
            Ok(pins) => pins,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(2);
            }
        };
        let server_addr = match build_quic_target_addr(&cli) {
            Ok(addr) => addr,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(2);
            }
        };
        eprintln!(
            "notice: using ephemeral session Ed25519 identity; Phase 4 persists long-term identity in OS Credential Vault"
        );
        let identity = match DeviceIdentity::generate() {
            Ok(id) => id,
            Err(err) => {
                eprintln!("error: failed to generate session identity: {err}");
                return ExitCode::FAILURE;
            }
        };
        let bind_addr = if server_addr.is_ipv6() {
            SocketAddr::from(([0u16; 8], 0))
        } else {
            SocketAddr::from(([0u8, 0, 0, 0], 0))
        };
        let session = match QuicSession::connect(bind_addr, server_addr, identity, pins).await {
            Ok(s) => s,
            Err(err) => {
                eprintln!("error: failed to establish QUIC session to {server_addr}: {err}");
                return ExitCode::FAILURE;
            }
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = shutdown_tx.send(true);
            }
        });

        let decoder = Box::new(NullTestDecoder::new());
        let queue = Arc::new(LatestFrameQueue::new());
        return match run_quic_session(session, decoder, queue, shutdown_rx).await {
            Ok(stats) => {
                println!("session ended: {stats:?}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("session error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let transport_cfg = match build_transport_config(&cli) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    let mut adb_guard = if cli.mode == RunMode::Usb {
        if let Some(serial) = cli.adb_serial.clone() {
            match AdbForwardGuard::establish(SystemAdbRunner, Some(serial), cli.port, cli.port) {
                Ok(guard) => Some(guard),
                Err(err) => {
                    eprintln!("error: failed to establish adb forward: {err}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    let session = match TcpSession::connect(&transport_cfg).await {
        Ok(s) => Arc::new(s),
        Err(err) => {
            eprintln!("error: failed to connect to {}: {err}", transport_cfg.addr);
            if let Some(guard) = adb_guard.as_mut() {
                let _ = guard.cleanup();
            }
            return ExitCode::FAILURE;
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = shutdown_tx.send(true);
        }
    });

    // Default Level 1 builds run NullTestDecoder until optional `ffmpeg-hw` dev libs are installed.
    let decoder = Box::new(NullTestDecoder::new());
    let queue = Arc::new(LatestFrameQueue::new());
    let result = run_session(session, decoder, queue, shutdown_rx).await;

    if let Some(guard) = adb_guard.as_mut() {
        if let Err(err) = guard.cleanup() {
            eprintln!("warning: adb forward cleanup failed: {err}");
        }
    }

    match result {
        Ok(stats) => {
            println!("session ended: {stats:?}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("session error: {err}");
            ExitCode::FAILURE
        }
    }
}
