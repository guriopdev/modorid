use std::process::Command;

use crate::error::TransportError;

const MAX_ADB_SERIAL_LEN: usize = 64;

/// Connection state reported by `adb devices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdbDeviceState {
    Device,
    Unauthorized,
    Offline,
}

/// Device entry parsed from `adb devices` stdout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdbDevice {
    pub serial: String,
    pub state: AdbDeviceState,
}

/// Validates an Android device serial against CLI flag injection and shell metacharacters.
///
/// Permitted characters are ASCII `[A-Za-z0-9._:-]`, length `1..=64`, not starting with `'-'`.
pub fn validate_serial(serial: &str) -> Result<(), TransportError> {
    if serial.is_empty() || serial.len() > MAX_ADB_SERIAL_LEN {
        return Err(TransportError::InvalidAdbSerial(
            "serial length must be between 1 and 64 characters".to_string(),
        ));
    }
    if serial.starts_with('-') {
        return Err(TransportError::InvalidAdbSerial(
            "serial must not start with '-'".to_string(),
        ));
    }
    if !serial
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
    {
        return Err(TransportError::InvalidAdbSerial(
            "serial contains disallowed characters".to_string(),
        ));
    }
    Ok(())
}

/// Builds argument list for `adb [-s <serial>] forward tcp:<local> tcp:<remote>`.
pub fn build_forward_args(
    serial: Option<&str>,
    local_port: u16,
    remote_port: u16,
) -> Result<Vec<String>, TransportError> {
    if local_port == 0 || remote_port == 0 {
        return Err(TransportError::AdbFailed(
            "forward ports must be non-zero".to_string(),
        ));
    }
    let mut args = Vec::with_capacity(5);
    if let Some(s) = serial {
        validate_serial(s)?;
        args.push("-s".to_string());
        args.push(s.to_string());
    }
    args.push("forward".to_string());
    args.push(format!("tcp:{local_port}"));
    args.push(format!("tcp:{remote_port}"));
    Ok(args)
}

/// Builds argument list for `adb [-s <serial>] forward --remove tcp:<local>`.
pub fn build_remove_forward_args(
    serial: Option<&str>,
    local_port: u16,
) -> Result<Vec<String>, TransportError> {
    if local_port == 0 {
        return Err(TransportError::AdbFailed(
            "forward port must be non-zero".to_string(),
        ));
    }
    let mut args = Vec::with_capacity(5);
    if let Some(s) = serial {
        validate_serial(s)?;
        args.push("-s".to_string());
        args.push(s.to_string());
    }
    args.push("forward".to_string());
    args.push("--remove".to_string());
    args.push(format!("tcp:{local_port}"));
    Ok(args)
}

/// Parses `adb devices` output (`<serial>\tdevice|unauthorized|offline`), ignoring headers/blanks.
pub fn parse_adb_devices(output: &str) -> Vec<AdbDevice> {
    let mut devices = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line == "List of devices attached" || line.starts_with('*') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(serial), Some(status)) = (parts.next(), parts.next()) else {
            continue;
        };
        if validate_serial(serial).is_err() {
            continue;
        }
        let state = match status {
            "device" => AdbDeviceState::Device,
            "unauthorized" => AdbDeviceState::Unauthorized,
            "offline" => AdbDeviceState::Offline,
            _ => continue,
        };
        devices.push(AdbDevice {
            serial: serial.to_string(),
            state,
        });
    }
    devices
}

/// Abstraction over running `adb` subcommands without invoking a system shell.
pub trait AdbRunner: Send + Sync {
    fn run(&self, args: &[String]) -> Result<String, TransportError>;
}

/// Production runner invoking the `adb` binary directly via `std::process::Command` (no shell).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemAdbRunner;

impl AdbRunner for SystemAdbRunner {
    fn run(&self, args: &[String]) -> Result<String, TransportError> {
        let output = Command::new("adb")
            .args(args)
            .output()
            .map_err(|err| TransportError::AdbFailed(format!("failed to spawn adb: {err}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(TransportError::AdbFailed(format!(
                "exit {}: {stderr}",
                output
                    .status
                    .code()
                    .map_or_else(|| "signal".to_string(), |c| c.to_string())
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// Queries attached devices using the provided `AdbRunner`.
pub fn list_devices(runner: &dyn AdbRunner) -> Result<Vec<AdbDevice>, TransportError> {
    let args = vec!["devices".to_string()];
    let stdout = runner.run(&args)?;
    Ok(parse_adb_devices(&stdout))
}

/// RAII guard representing an active `adb forward tcp:<local> tcp:<remote>` mapping.
///
/// Calls `forward --remove tcp:<local>` on explicit [`AdbForwardGuard::cleanup`] and best-effort
/// on `Drop` if cleanup has not already been attempted.
pub struct AdbForwardGuard<R: AdbRunner> {
    runner: R,
    serial: Option<String>,
    local_port: u16,
    remote_port: u16,
    cleaned: bool,
}

impl<R: AdbRunner> AdbForwardGuard<R> {
    /// Establishes a USB TCP port forward and returns a guard that removes it on cleanup/drop.
    pub fn establish(
        runner: R,
        serial: Option<String>,
        local_port: u16,
        remote_port: u16,
    ) -> Result<Self, TransportError> {
        let args = build_forward_args(serial.as_deref(), local_port, remote_port)?;
        let _ = runner.run(&args)?;
        Ok(Self {
            runner,
            serial,
            local_port,
            remote_port,
            cleaned: false,
        })
    }

    pub fn serial(&self) -> Option<&str> {
        self.serial.as_deref()
    }

    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    pub fn remote_port(&self) -> u16 {
        self.remote_port
    }

    /// Removes the forwarded port mapping idempotently.
    pub fn cleanup(&mut self) -> Result<(), TransportError> {
        if self.cleaned {
            return Ok(());
        }
        self.cleaned = true;
        let args = build_remove_forward_args(self.serial.as_deref(), self.local_port)?;
        let _ = self.runner.run(&args)?;
        Ok(())
    }
}

impl<R: AdbRunner> Drop for AdbForwardGuard<R> {
    fn drop(&mut self) {
        if !self.cleaned {
            if let Err(err) = self.cleanup() {
                tracing::debug!(error = %err, "adb forward cleanup during drop failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct FakeAdbRunner {
        calls: Arc<Mutex<Vec<Vec<String>>>>,
        stdout: String,
    }

    impl FakeAdbRunner {
        fn with_stdout(stdout: &str) -> Self {
            Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                stdout: stdout.to_string(),
            }
        }

        fn recorded_calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().expect("calls lock").clone()
        }
    }

    impl AdbRunner for FakeAdbRunner {
        fn run(&self, args: &[String]) -> Result<String, TransportError> {
            self.calls.lock().expect("calls lock").push(args.to_vec());
            Ok(self.stdout.clone())
        }
    }

    #[test]
    fn validate_serial_accepts_usb_and_tcp_serials() {
        for serial in ["emulator-5554", "192.168.1.5:5555", "R58M12345AB_1"] {
            assert!(validate_serial(serial).is_ok(), "expected valid: {serial}");
        }
    }

    #[test]
    fn validate_serial_rejects_injection_empty_flags_and_overlong() {
        let overlong = "a".repeat(MAX_ADB_SERIAL_LEN + 1);
        for bad in [
            "abc; rm -rf /",
            "",
            "--bad",
            "-s",
            "ok\nline",
            "has space",
            "bad$var",
            overlong.as_str(),
        ] {
            assert!(
                matches!(
                    validate_serial(bad),
                    Err(TransportError::InvalidAdbSerial(_))
                ),
                "expected invalid: {bad:?}"
            );
        }
    }

    #[test]
    fn build_forward_and_remove_args_validate_ports_and_serial() {
        assert_eq!(
            build_forward_args(Some("emulator-5554"), 27183, 27183).expect("forward args"),
            vec!["-s", "emulator-5554", "forward", "tcp:27183", "tcp:27183"]
        );
        assert_eq!(
            build_forward_args(None, 27183, 27184).expect("forward args without serial"),
            vec!["forward", "tcp:27183", "tcp:27184"]
        );
        assert_eq!(
            build_remove_forward_args(Some("192.168.1.5:5555"), 27183).expect("remove args"),
            vec!["-s", "192.168.1.5:5555", "forward", "--remove", "tcp:27183"]
        );
        assert!(matches!(
            build_forward_args(None, 0, 27183),
            Err(TransportError::AdbFailed(_))
        ));
        assert!(matches!(
            build_forward_args(None, 27183, 0),
            Err(TransportError::AdbFailed(_))
        ));
        assert!(matches!(
            build_remove_forward_args(None, 0),
            Err(TransportError::AdbFailed(_))
        ));
        assert!(matches!(
            build_forward_args(Some("bad;id"), 27183, 27183),
            Err(TransportError::InvalidAdbSerial(_))
        ));
    }

    #[test]
    fn parse_adb_devices_handles_headers_blanks_crlf_and_states() {
        let sample = concat!(
            "* daemon not running; starting now at tcp:5037\r\n",
            "* daemon started successfully\r\n",
            "List of devices attached\r\n",
            "\r\n",
            "emulator-5554\tdevice\r\n",
            "192.168.1.5:5555\tunauthorized\n",
            "R58M12345AB\toffline\n",
            "bad;serial\tdevice\n",
            "ignored-dev\trecovery\n",
            "\n"
        );
        let parsed = parse_adb_devices(sample);
        assert_eq!(
            parsed,
            vec![
                AdbDevice {
                    serial: "emulator-5554".to_string(),
                    state: AdbDeviceState::Device,
                },
                AdbDevice {
                    serial: "192.168.1.5:5555".to_string(),
                    state: AdbDeviceState::Unauthorized,
                },
                AdbDevice {
                    serial: "R58M12345AB".to_string(),
                    state: AdbDeviceState::Offline,
                },
            ]
        );
    }

    #[test]
    fn forward_guard_cleans_up_explicitly_and_on_drop() {
        let runner = FakeAdbRunner::default();
        let mut guard = AdbForwardGuard::establish(
            runner.clone(),
            Some("emulator-5554".to_string()),
            27183,
            27184,
        )
        .expect("establish");
        assert_eq!(guard.local_port(), 27183);
        assert_eq!(guard.remote_port(), 27184);
        assert_eq!(guard.serial(), Some("emulator-5554"));

        guard.cleanup().expect("cleanup");
        guard.cleanup().expect("idempotent cleanup");
        drop(guard);

        assert_eq!(
            runner.recorded_calls(),
            vec![
                vec!["-s", "emulator-5554", "forward", "tcp:27183", "tcp:27184"],
                vec!["-s", "emulator-5554", "forward", "--remove", "tcp:27183"],
            ]
        );

        let drop_runner = FakeAdbRunner::default();
        {
            let _guard = AdbForwardGuard::establish(drop_runner.clone(), None, 27200, 27201)
                .expect("establish");
        }
        assert_eq!(
            drop_runner.recorded_calls(),
            vec![
                vec!["forward", "tcp:27200", "tcp:27201"],
                vec!["forward", "--remove", "tcp:27200"],
            ]
        );

        let list_runner =
            FakeAdbRunner::with_stdout("List of devices attached\nemulator-5554\tdevice\n");
        let devices = list_devices(&list_runner).expect("list devices");
        assert_eq!(devices.len(), 1);
        assert_eq!(list_runner.recorded_calls(), vec![vec!["devices"]]);
    }
}
