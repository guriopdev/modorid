//! Thread-safe bounded rotating `.jsonl` log writer with size, count, and age retention.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crate::schema::{LoggingError, SanitizedLogEvent};

/// Default per-file size cap (5 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;

/// Default total retained files including the active file.
pub const DEFAULT_MAX_FILES: usize = 3;

/// Default retention window (7 days in seconds).
pub const DEFAULT_MAX_AGE_SECS: u64 = 7 * 86_400;

/// Minimum allowed `max_file_bytes` so valid JSONL events can fit cleanly.
pub const MIN_MAX_FILE_BYTES: u64 = 128;

/// Maximum permitted `file_stem` byte length.
const MAX_FILE_STEM_LEN: usize = 64;

/// Rotation and retention configuration for `RotatingJsonLogWriter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    pub dir: PathBuf,
    pub file_stem: String,
    pub max_file_bytes: u64,
    pub max_files: usize,
    pub max_age: Duration,
}

impl LogConfig {
    /// Creates a config with policy defaults (5 MiB, 3 files, 7-day retention).
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            file_stem: "modorid".to_owned(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_files: DEFAULT_MAX_FILES,
            max_age: Duration::from_secs(DEFAULT_MAX_AGE_SECS),
        }
    }

    pub fn with_file_stem(mut self, stem: impl Into<String>) -> Result<Self, LoggingError> {
        let stem = stem.into();
        validate_file_stem(&stem)?;
        self.file_stem = stem;
        Ok(self)
    }

    pub fn with_max_file_bytes(mut self, max_file_bytes: u64) -> Result<Self, LoggingError> {
        if max_file_bytes < MIN_MAX_FILE_BYTES {
            return Err(LoggingError::InvalidConfig {
                reason: "max_file_bytes must be >= 128",
            });
        }
        self.max_file_bytes = max_file_bytes;
        Ok(self)
    }

    pub fn with_max_files(mut self, max_files: usize) -> Result<Self, LoggingError> {
        if max_files < 1 {
            return Err(LoggingError::InvalidConfig {
                reason: "max_files must be >= 1",
            });
        }
        self.max_files = max_files;
        Ok(self)
    }

    pub fn with_max_age(mut self, max_age: Duration) -> Self {
        self.max_age = max_age;
        self
    }

    /// Validates `file_stem` (path-traversal safe), `max_file_bytes`, and `max_files`.
    pub fn validate(&self) -> Result<(), LoggingError> {
        validate_file_stem(&self.file_stem)?;
        if self.max_file_bytes < MIN_MAX_FILE_BYTES {
            return Err(LoggingError::InvalidConfig {
                reason: "max_file_bytes must be >= 128",
            });
        }
        if self.max_files < 1 {
            return Err(LoggingError::InvalidConfig {
                reason: "max_files must be >= 1",
            });
        }
        Ok(())
    }

    pub fn active_path(&self) -> PathBuf {
        self.dir.join(format!("{}.jsonl", self.file_stem))
    }

    pub fn rotated_path(&self, index: usize) -> PathBuf {
        if index == 0 {
            self.active_path()
        } else {
            self.dir.join(format!("{}.{index}.jsonl", self.file_stem))
        }
    }
}

fn validate_file_stem(stem: &str) -> Result<(), LoggingError> {
    if stem.is_empty() || stem.len() > MAX_FILE_STEM_LEN {
        return Err(LoggingError::InvalidConfig {
            reason: "file_stem must be 1..=64 ASCII [A-Za-z0-9_-] characters",
        });
    }
    if !stem
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(LoggingError::InvalidConfig {
            reason: "file_stem contains disallowed characters",
        });
    }
    Ok(())
}

struct WriterState {
    config: LogConfig,
    file: Option<File>,
    current_size: u64,
}

/// Cloneable thread-safe JSONL writer enforcing bounded size, count, and age retention.
#[derive(Clone)]
pub struct RotatingJsonLogWriter {
    inner: Arc<Mutex<WriterState>>,
}

impl fmt::Debug for RotatingJsonLogWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("RotatingJsonLogWriter")
            .field("file_stem", &state.config.file_stem)
            .field("max_file_bytes", &state.config.max_file_bytes)
            .field("max_files", &state.config.max_files)
            .field("current_size", &state.current_size)
            .finish()
    }
}

impl RotatingJsonLogWriter {
    /// Opens (or creates) the rotating log directory and prunes expired files against `now`.
    pub fn open(config: LogConfig) -> Result<Self, LoggingError> {
        Self::open_at(config, SystemTime::now())
    }

    /// Opens the writer using an explicit reference timestamp for deterministic age pruning.
    pub fn open_at(config: LogConfig, now: SystemTime) -> Result<Self, LoggingError> {
        config.validate()?;
        fs::create_dir_all(&config.dir)?;
        let _ = prune_expired_at(&config, now)?;
        let (file, current_size) = open_active_file(&config)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(WriterState {
                config,
                file: Some(file),
                current_size,
            })),
        })
    }

    /// Writes a single allowlisted `SanitizedLogEvent` as one UTF-8 JSONL line.
    pub fn write_event(&self, event: &SanitizedLogEvent) -> Result<(), LoggingError> {
        self.write_event_at(event, SystemTime::now())
    }

    /// Writes an event using an explicit reference timestamp for rotation age pruning.
    pub fn write_event_at(
        &self,
        event: &SanitizedLogEvent,
        now: SystemTime,
    ) -> Result<(), LoggingError> {
        event.validate()?;
        let mut line =
            serde_json::to_string(event).map_err(|_| LoggingError::SerializationFailed)?;
        line.push('\n');
        let line_len = line.len() as u64;

        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if line_len > state.config.max_file_bytes {
            return Err(LoggingError::EventTooLarge {
                size: line.len(),
                limit: state.config.max_file_bytes,
            });
        }

        if state.current_size > 0
            && state.current_size.saturating_add(line_len) > state.config.max_file_bytes
        {
            // Drop active handle before renaming so Windows does not fail with sharing violation.
            state.file.take();
            rotate_files(&state.config, now)?;
            let (fresh, size) = open_active_file(&state.config)?;
            state.file = Some(fresh);
            state.current_size = size;
        } else if state.file.is_none() {
            let (fresh, size) = open_active_file(&state.config)?;
            state.file = Some(fresh);
            state.current_size = size;
        }

        let file = state
            .file
            .as_mut()
            .ok_or(LoggingError::Io {
                kind: std::io::ErrorKind::Other,
            })?;
        file.write_all(line.as_bytes())?;
        file.flush()?;
        state.current_size = state.current_size.saturating_add(line_len);
        Ok(())
    }

    /// Removes any matching log file whose modification time exceeds `config.max_age`.
    pub fn prune_expired(&self, now: SystemTime) -> Result<usize, LoggingError> {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        state.file.take();
        let removed = prune_expired_at(&state.config, now)?;
        let (file, current_size) = open_active_file(&state.config)?;
        state.file = Some(file);
        state.current_size = current_size;
        Ok(removed)
    }

    /// Lists existing active and rotated log files ordered oldest -> newest.
    pub fn list_log_files(&self) -> Result<Vec<PathBuf>, LoggingError> {
        let state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        list_log_files_for_config(&state.config)
    }

    pub fn config(&self) -> LogConfig {
        let state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        state.config.clone()
    }
}

fn open_active_file(config: &LogConfig) -> Result<(File, u64), LoggingError> {
    fs::create_dir_all(&config.dir)?;
    let path = config.active_path();
    let file = OpenOptions::new().create(true).append(true).open(&path)?;
    let size = file.metadata()?.len();
    Ok((file, size))
}

fn rotate_files(config: &LogConfig, now: SystemTime) -> Result<(), LoggingError> {
    let _ = prune_expired_at(config, now)?;

    if config.max_files == 1 {
        remove_matching_backups(config, 1)?;
        let active = config.active_path();
        if active.exists() {
            File::create(&active)?;
        }
        return Ok(());
    }

    // Delete oldest slot and any leftover higher-index backups from an earlier larger config.
    remove_matching_backups(config, config.max_files - 1)?;

    for idx in (1..config.max_files - 1).rev() {
        let src = config.rotated_path(idx);
        if src.exists() {
            let dst = config.rotated_path(idx + 1);
            if dst.exists() {
                fs::remove_file(&dst)?;
            }
            fs::rename(&src, &dst)?;
        }
    }

    let active = config.active_path();
    if active.exists() {
        let first_backup = config.rotated_path(1);
        if first_backup.exists() {
            fs::remove_file(&first_backup)?;
        }
        fs::rename(&active, &first_backup)?;
    }

    Ok(())
}

fn remove_matching_backups(config: &LogConfig, min_index: usize) -> Result<(), LoggingError> {
    for (index, path) in list_indexed_log_files(config)? {
        if index >= min_index {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
    }
    Ok(())
}

/// Deletes matching log files strictly older than `config.max_age` relative to `now`.
pub(crate) fn prune_expired_at(config: &LogConfig, now: SystemTime) -> Result<usize, LoggingError> {
    config.validate()?;
    let mut removed = 0usize;
    for (_, path) in list_indexed_log_files(config)? {
        let metadata = match fs::metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        if let Ok(modified) = metadata.modified() {
            if now
                .duration_since(modified)
                .is_ok_and(|age| age > config.max_age)
            {
                match fs::remove_file(&path) {
                    Ok(()) => removed += 1,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err.into()),
                }
            }
        }
    }
    Ok(removed)
}

/// Lists matching active and rotated log files ordered oldest -> newest.
pub(crate) fn list_log_files_for_config(config: &LogConfig) -> Result<Vec<PathBuf>, LoggingError> {
    config.validate()?;
    let mut indexed = list_indexed_log_files(config)?;
    // Higher numeric suffix is older; index 0 (`{stem}.jsonl`) is newest.
    indexed.sort_by_key(|a| std::cmp::Reverse(a.0));
    Ok(indexed.into_iter().map(|(_, path)| path).collect())
}

fn list_indexed_log_files(config: &LogConfig) -> Result<Vec<(usize, PathBuf)>, LoggingError> {
    let entries = match fs::read_dir(&config.dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.into()),
    };

    let mut out = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(index) = parse_log_file_index(name_str, &config.file_stem) {
            out.push((index, entry.path()));
        }
    }
    Ok(out)
}

fn parse_log_file_index(file_name: &str, stem: &str) -> Option<usize> {
    let active_name = format!("{stem}.jsonl");
    if file_name == active_name {
        return Some(0);
    }
    let prefix = format!("{stem}.");
    let suffix = ".jsonl";
    let mid = file_name.strip_prefix(&prefix)?.strip_suffix(suffix)?;
    if mid.is_empty() || mid.starts_with('0') || !mid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    mid.parse::<usize>().ok().filter(|&n| n >= 1)
}
