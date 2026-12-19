use std::fmt;

use hkdf::Hkdf;
use modorid_transport::encode_hex;
use sha2::Sha256;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::DiscoveryError;

/// Canonical 128-bit Modorid BLE Service UUID (`"modorid1"` prefix, matching Android `RotatingBleToken`).
pub const BLE_SERVICE_UUID_STR: &str = "6d6f646f-7269-6431-8000-00805f9b34fb";

/// Little-endian wire encoding of `BLE_SERVICE_UUID_STR` inside BLE AD type `0x21`.
pub const BLE_SERVICE_UUID_LE: [u8; 16] = [
    0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80, 0x31, 0x64, 0x69, 0x72, 0x6f, 0x64, 0x6f, 0x6d,
];

/// Domain separation salt for RFC 5869 HKDF-SHA256 rotating BLE beacon derivation (`T-04`).
pub const BLE_DOMAIN_TAG: &[u8] = b"modorid-ble-beacon-v1";

/// Required byte length of the per-pair BLE derivation secret.
pub const BLE_SECRET_LEN: usize = 32;

/// Truncated rotating BLE token byte length (64 bits).
pub const BLE_TOKEN_LEN: usize = 8;

/// Discrete beacon rotation interval in seconds (5 minutes).
pub const BLE_ROTATION_WINDOW_SECS: u64 = 300;

/// Maximum legacy BLE advertising payload size per Bluetooth Core Spec.
pub const MAX_LEGACY_ADV_BYTES: usize = 31;

/// Exact encoded byte length of Flags (3 B) + 128-bit Service Data (26 B).
pub const ENCODED_ADV_LEN: usize = 29;

const AD_TYPE_FLAGS: u8 = 0x01;
const AD_FLAGS_LE_GENERAL_NO_BREDR: u8 = 0x06;
const AD_TYPE_SHORT_LOCAL_NAME: u8 = 0x08;
const AD_TYPE_COMPLETE_LOCAL_NAME: u8 = 0x09;
const AD_TYPE_TX_POWER_LEVEL: u8 = 0x0A;
const AD_TYPE_SERVICE_DATA_128: u8 = 0x21;
const AD_TYPE_MANUFACTURER_DATA: u8 = 0xFF;
const SERVICE_DATA_128_RECORD_LEN: usize = 25; // 1B type + 16B UUID + 8B token

/// Hardware-vault-backed per-pair secret used to derive rotating BLE beacon hashes (`CON-02`, `T-04`).
///
/// Automatically zeroized on drop and redacted from `Debug` output.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BleDerivationSecret([u8; BLE_SECRET_LEN]);

impl fmt::Debug for BleDerivationSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl BleDerivationSecret {
    /// Constructs a derivation secret from an exact 32-byte array.
    pub fn new(bytes: [u8; BLE_SECRET_LEN]) -> Self {
        Self(bytes)
    }

    /// Constructs a derivation secret from a byte slice, rejecting any length other than 32.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, DiscoveryError> {
        let arr: [u8; BLE_SECRET_LEN] = bytes
            .try_into()
            .map_err(|_| DiscoveryError::InvalidSecretLength)?;
        Ok(Self(arr))
    }

    /// Borrows the raw 32-byte secret strictly for local cryptographic derivation.
    pub fn as_bytes(&self) -> &[u8; BLE_SECRET_LEN] {
        &self.0
    }

    /// Explicitly overwrites the secret buffer with zeros.
    pub fn wipe(&mut self) {
        self.zeroize();
    }

    /// Returns `true` iff every byte of the secret buffer is zero (constant-time check).
    pub fn is_zeroized(&self) -> bool {
        let zeros = [0u8; BLE_SECRET_LEN];
        bool::from(self.0.ct_eq(&zeros))
    }
}

/// Converts a Unix epoch timestamp (seconds) into a discrete 300-second rotation bucket.
pub fn epoch_to_bucket(unix_epoch_secs: u64) -> u64 {
    unix_epoch_secs / BLE_ROTATION_WINDOW_SECS
}

/// Derives an 8-byte truncated rotating BLE beacon token via RFC 5869 HKDF-SHA256.
///
/// Matches Android `RotatingBleToken` byte-for-byte:
/// - `salt = b"modorid-ble-beacon-v1"`
/// - `ikm  = secret` (32 bytes)
/// - `info = bucket.to_be_bytes()` (8 bytes big-endian)
/// - `okm  = first 8 bytes`
pub fn derive_ble_token(
    secret: &BleDerivationSecret,
    bucket: u64,
) -> Result<[u8; BLE_TOKEN_LEN], DiscoveryError> {
    let hk = Hkdf::<Sha256>::new(Some(BLE_DOMAIN_TAG), secret.as_bytes());
    let mut out = [0u8; BLE_TOKEN_LEN];
    hk.expand(&bucket.to_be_bytes(), &mut out)
        .map_err(|_| DiscoveryError::InvalidEpoch)?;
    Ok(out)
}

/// Formats an 8-byte rotating token into a short non-PII UI display tag (e.g. `"0f08-260d"`).
pub fn format_short_token_id(token: &[u8; BLE_TOKEN_LEN]) -> String {
    let hex = encode_hex(token);
    format!("{}-{}", &hex[..4], &hex[12..16])
}

/// Encodes a rotating token as a 29-byte legacy BLE AD payload (Flags 3 B + `0x21` Service Data 26 B).
pub fn encode_ble_service_data(token: &[u8; BLE_TOKEN_LEN]) -> [u8; ENCODED_ADV_LEN] {
    let mut ad = [0u8; ENCODED_ADV_LEN];
    ad[0] = 0x02;
    ad[1] = AD_TYPE_FLAGS;
    ad[2] = AD_FLAGS_LE_GENERAL_NO_BREDR;
    ad[3] = SERVICE_DATA_128_RECORD_LEN as u8;
    ad[4] = AD_TYPE_SERVICE_DATA_128;
    ad[5..21].copy_from_slice(&BLE_SERVICE_UUID_LE);
    ad[21..29].copy_from_slice(token);
    ad
}

/// Bounds-checked LTV parser extracting the 8-byte Modorid rotating token from a legacy BLE AD payload.
///
/// Rejects oversized (`> 31` B), zero-length, truncated, malformed, or duplicate `0x21` records,
/// and enforces an exact match on `BLE_SERVICE_UUID_LE`.
pub fn parse_ble_service_data(ad_payload: &[u8]) -> Option<[u8; BLE_TOKEN_LEN]> {
    if ad_payload.is_empty() || ad_payload.len() > MAX_LEGACY_ADV_BYTES {
        return None;
    }

    let mut offset = 0usize;
    let mut found: Option<[u8; BLE_TOKEN_LEN]> = None;

    while offset < ad_payload.len() {
        let len = ad_payload[offset] as usize;
        if len == 0 {
            return None;
        }
        let record_end = offset.checked_add(1)?.checked_add(len)?;
        if record_end > ad_payload.len() {
            return None;
        }

        let ad_type = ad_payload[offset + 1];
        let value = &ad_payload[offset + 2..record_end];

        if ad_type == AD_TYPE_SERVICE_DATA_128 {
            if len != SERVICE_DATA_128_RECORD_LEN || found.is_some() {
                return None;
            }
            if value[..16] != BLE_SERVICE_UUID_LE {
                return None;
            }
            let mut token = [0u8; BLE_TOKEN_LEN];
            token.copy_from_slice(&value[16..24]);
            found = Some(token);
        }

        offset = record_end;
    }

    found
}

/// Audits a raw BLE advertisement payload to guarantee absence of static PII and secret leakage (`CON-02`).
///
/// Rejects:
/// - payloads larger than `MAX_LEGACY_ADV_BYTES` (31 bytes),
/// - zero-length or truncated LTV records,
/// - AD types `0x08` (Shortened Local Name), `0x09` (Complete Local Name),
///   `0x0A` (TX Power Level), and `0xFF` (Manufacturer Specific Data),
/// - any 8-byte slice of `raw_secret`,
/// - any case-insensitive occurrence of non-empty strings in `forbidden_markers`.
pub fn audit_ad_no_static_pii(
    ad_payload: &[u8],
    raw_secret: &[u8; BLE_SECRET_LEN],
    forbidden_markers: &[&str],
) -> Result<(), DiscoveryError> {
    if ad_payload.len() > MAX_LEGACY_ADV_BYTES {
        return Err(DiscoveryError::PrivacyAuditFailed(
            "payload exceeds 31-byte legacy BLE limit".to_owned(),
        ));
    }

    let mut offset = 0usize;
    while offset < ad_payload.len() {
        let len = ad_payload[offset] as usize;
        if len == 0 {
            return Err(DiscoveryError::PrivacyAuditFailed(
                "zero-length LTV record rejected".to_owned(),
            ));
        }
        let record_end = offset
            .checked_add(1)
            .and_then(|v| v.checked_add(len))
            .ok_or_else(|| {
                DiscoveryError::PrivacyAuditFailed("LTV length overflow".to_owned())
            })?;
        if record_end > ad_payload.len() {
            return Err(DiscoveryError::PrivacyAuditFailed(
                "truncated LTV record rejected".to_owned(),
            ));
        }

        let ad_type = ad_payload[offset + 1];
        match ad_type {
            AD_TYPE_SHORT_LOCAL_NAME => {
                return Err(DiscoveryError::PrivacyAuditFailed(
                    "AD type 0x08 (Shortened Local Name) is forbidden".to_owned(),
                ));
            }
            AD_TYPE_COMPLETE_LOCAL_NAME => {
                return Err(DiscoveryError::PrivacyAuditFailed(
                    "AD type 0x09 (Complete Local Name) is forbidden".to_owned(),
                ));
            }
            AD_TYPE_TX_POWER_LEVEL => {
                return Err(DiscoveryError::PrivacyAuditFailed(
                    "AD type 0x0A (TX Power Level) is forbidden".to_owned(),
                ));
            }
            AD_TYPE_MANUFACTURER_DATA => {
                return Err(DiscoveryError::PrivacyAuditFailed(
                    "AD type 0xFF (Manufacturer Specific Data) is forbidden".to_owned(),
                ));
            }
            _ => {}
        }

        offset = record_end;
    }

    if ad_payload.len() >= BLE_TOKEN_LEN {
        for secret_slice in raw_secret.windows(BLE_TOKEN_LEN) {
            if ad_payload
                .windows(BLE_TOKEN_LEN)
                .any(|cand| cand == secret_slice)
            {
                return Err(DiscoveryError::PrivacyAuditFailed(
                    "raw derivation secret slice detected in BLE payload".to_owned(),
                ));
            }
        }
    }

    let folded_payload: Vec<u8> = ad_payload.iter().map(|b| b.to_ascii_lowercase()).collect();
    for marker in forbidden_markers {
        if marker.is_empty() {
            continue;
        }
        let folded_marker: Vec<u8> = marker.bytes().map(|b| b.to_ascii_lowercase()).collect();
        if folded_marker.len() <= folded_payload.len()
            && folded_payload
                .windows(folded_marker.len())
                .any(|w| w == folded_marker.as_slice())
        {
            return Err(DiscoveryError::PrivacyAuditFailed(
                "forbidden static PII marker detected in BLE payload".to_owned(),
            ));
        }
    }

    Ok(())
}

/// Paired device entry held by `RotatingHashMatcher`.
pub struct PairedBeaconEntry {
    pub peer_id: String,
    pub key_fingerprint_hex: String,
    secret: BleDerivationSecret,
}

impl fmt::Debug for PairedBeaconEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairedBeaconEntry")
            .field("peer_id", &self.peer_id)
            .field("key_fingerprint_hex", &self.key_fingerprint_hex)
            .field("secret", &"[redacted]")
            .finish()
    }
}

impl PairedBeaconEntry {
    /// Creates a new paired beacon record using a zeroize-on-drop derivation secret.
    pub fn new(
        peer_id: impl Into<String>,
        key_fingerprint_hex: impl Into<String>,
        secret: BleDerivationSecret,
    ) -> Self {
        Self {
            peer_id: peer_id.into(),
            key_fingerprint_hex: key_fingerprint_hex.into(),
            secret,
        }
    }
}

/// Non-PII match result produced when an observed rotating token validates against a paired peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedBeacon {
    pub peer_id: String,
    pub key_fingerprint_hex: String,
    pub matched_bucket: u64,
}

/// Constant-time rotating BLE token matcher across all paired peers and `[bucket-1, bucket, bucket+1]`.
#[derive(Debug, Default)]
pub struct RotatingHashMatcher {
    entries: Vec<PairedBeaconEntry>,
}

impl RotatingHashMatcher {
    /// Constructs a matcher over the provided paired device entries.
    pub fn new(entries: Vec<PairedBeaconEntry>) -> Self {
        Self { entries }
    }

    /// Returns the number of configured paired peers.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no paired peers are configured.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Matches an observed 8-byte rotating token at `unix_epoch_secs` in constant time.
    ///
    /// Evaluates every paired entry and every valid bucket in `[bucket-1, bucket, bucket+1]`
    /// without early-return branching (`T-04`). Gracefully suppresses underflow at `bucket == 0`
    /// and overflow at `bucket == u64::MAX`.
    pub fn match_token(
        &self,
        token: &[u8; BLE_TOKEN_LEN],
        unix_epoch_secs: u64,
    ) -> Option<MatchedBeacon> {
        let bucket = epoch_to_bucket(unix_epoch_secs);
        let candidates: [(u64, u8); 3] = [
            (bucket.saturating_sub(1), u8::from(bucket > 0)),
            (bucket, 1),
            (bucket.saturating_add(1), u8::from(bucket < u64::MAX)),
        ];

        let mut any_match = Choice::from(0u8);
        let mut matched_idx: u64 = 0;
        let mut matched_bucket: u64 = 0;

        for (idx, entry) in self.entries.iter().enumerate() {
            for (cand_bucket, is_valid) in candidates {
                let derived = derive_ble_token(&entry.secret, cand_bucket).unwrap_or([0u8; BLE_TOKEN_LEN]);
                let eq = token.ct_eq(&derived) & Choice::from(is_valid);
                let take = eq & !any_match;
                matched_idx.conditional_assign(&(idx as u64), take);
                matched_bucket.conditional_assign(&cand_bucket, take);
                any_match |= eq;
            }
        }

        if bool::from(any_match) {
            let entry = &self.entries[matched_idx as usize];
            Some(MatchedBeacon {
                peer_id: entry.peer_id.clone(),
                key_fingerprint_hex: entry.key_fingerprint_hex.clone(),
                matched_bucket,
            })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn golden_secret_bytes() -> [u8; BLE_SECRET_LEN] {
        let mut bytes = [0u8; BLE_SECRET_LEN];
        for (idx, b) in bytes.iter_mut().enumerate() {
            *b = idx as u8;
        }
        bytes
    }

    #[test]
    fn golden_hkdf_sha256_vector_matches_python() {
        let secret = BleDerivationSecret::new(golden_secret_bytes());
        let bucket = epoch_to_bucket(1_766_158_499);
        assert_eq!(bucket, 5_887_194);
        let token = derive_ble_token(&secret, bucket).expect("HKDF derivation should succeed");
        let hex = encode_hex(&token);
        println!("rust_golden_ble_token_hex={hex}");
        assert_eq!(hex, "0f0871d250da260d");
        assert_eq!(token, [0x0f, 0x08, 0x71, 0xd2, 0x50, 0xda, 0x26, 0x0d]);
        assert_eq!(format_short_token_id(&token), "0f08-260d");
    }

    #[test]
    fn window_boundary_rotation_and_skew_tolerance() {
        let secret_bytes = golden_secret_bytes();
        let entry = PairedBeaconEntry::new(
            "peer-alpha",
            "0123456789abcdef",
            BleDerivationSecret::new(secret_bytes),
        );
        let matcher = RotatingHashMatcher::new(vec![entry]);
        let secret = BleDerivationSecret::new(secret_bytes);

        let before_boundary = 1_766_158_499u64;
        let at_boundary = 1_766_158_500u64;
        let b_prev = epoch_to_bucket(before_boundary);
        let b_curr = epoch_to_bucket(at_boundary);
        assert_eq!(b_prev, 5_887_194);
        assert_eq!(b_curr, 5_887_195);

        let tok_prev = derive_ble_token(&secret, b_curr - 1).unwrap();
        let tok_curr = derive_ble_token(&secret, b_curr).unwrap();
        let tok_next = derive_ble_token(&secret, b_curr + 1).unwrap();
        let tok_too_old = derive_ble_token(&secret, b_curr - 2).unwrap();
        let tok_too_new = derive_ble_token(&secret, b_curr + 2).unwrap();

        assert_ne!(tok_prev, tok_curr);
        assert_ne!(tok_curr, tok_next);

        assert_eq!(
            matcher.match_token(&tok_prev, at_boundary).map(|m| m.matched_bucket),
            Some(b_curr - 1)
        );
        assert_eq!(
            matcher.match_token(&tok_curr, at_boundary).map(|m| m.matched_bucket),
            Some(b_curr)
        );
        assert_eq!(
            matcher.match_token(&tok_next, at_boundary).map(|m| m.matched_bucket),
            Some(b_curr + 1)
        );
        assert_eq!(matcher.match_token(&tok_too_old, at_boundary), None);
        assert_eq!(matcher.match_token(&tok_too_new, at_boundary), None);
    }

    #[test]
    fn bucket_zero_underflow_and_u64_max_overflow_are_safe() {
        let secret_bytes = golden_secret_bytes();
        let matcher = RotatingHashMatcher::new(vec![PairedBeaconEntry::new(
            "peer-zero",
            "deadbeef00112233",
            BleDerivationSecret::new(secret_bytes),
        )]);
        let secret = BleDerivationSecret::new(secret_bytes);

        let tok_0 = derive_ble_token(&secret, 0).unwrap();
        let tok_1 = derive_ble_token(&secret, 1).unwrap();
        let tok_2 = derive_ble_token(&secret, 2).unwrap();
        assert_eq!(matcher.match_token(&tok_0, 0).map(|m| m.matched_bucket), Some(0));
        assert_eq!(matcher.match_token(&tok_1, 0).map(|m| m.matched_bucket), Some(1));
        assert_eq!(matcher.match_token(&tok_2, 0), None);

        let max_bucket = epoch_to_bucket(u64::MAX);
        let tok_max = derive_ble_token(&secret, max_bucket).unwrap();
        assert_eq!(
            matcher.match_token(&tok_max, u64::MAX).map(|m| m.matched_bucket),
            Some(max_bucket)
        );
    }

    #[test]
    fn one_bit_secret_mismatch_rejected_and_second_entry_matches() {
        let s1 = golden_secret_bytes();
        let mut s2 = s1;
        s2[0] ^= 0x01;

        let matcher_single = RotatingHashMatcher::new(vec![PairedBeaconEntry::new(
            "peer-1",
            "1111111111111111",
            BleDerivationSecret::new(s1),
        )]);
        let tok_s2 = derive_ble_token(&BleDerivationSecret::new(s2), 5_887_194).unwrap();
        assert_eq!(matcher_single.match_token(&tok_s2, 1_766_158_499), None);

        let matcher_multi = RotatingHashMatcher::new(vec![
            PairedBeaconEntry::new("peer-1", "1111111111111111", BleDerivationSecret::new(s1)),
            PairedBeaconEntry::new("peer-2", "2222222222222222", BleDerivationSecret::new(s2)),
        ]);
        let matched = matcher_multi
            .match_token(&tok_s2, 1_766_158_499)
            .expect("second entry should match");
        assert_eq!(matched.peer_id, "peer-2");
        assert_eq!(matched.key_fingerprint_hex, "2222222222222222");
    }

    #[test]
    fn secret_debug_redacted_and_wipe_zeroizes() {
        let mut secret = BleDerivationSecret::new(golden_secret_bytes());
        assert!(!secret.is_zeroized());
        assert_eq!(format!("{secret:?}"), "[redacted]");

        let entry = PairedBeaconEntry::new(
            "peer-redacted",
            "abcdef0123456789",
            BleDerivationSecret::new(golden_secret_bytes()),
        );
        let entry_dbg = format!("{entry:?}");
        assert!(entry_dbg.contains("[redacted]"));
        assert!(!entry_dbg.contains("00010203"));

        secret.wipe();
        assert!(secret.is_zeroized());
        assert_eq!(secret.as_bytes(), &[0u8; BLE_SECRET_LEN]);
        assert_eq!(
            BleDerivationSecret::try_from_slice(&[1u8; 31]).unwrap_err(),
            DiscoveryError::InvalidSecretLength
        );
    }

    #[test]
    fn ad_roundtrip_and_malformed_record_rejection() {
        let token = [0x0f, 0x08, 0x71, 0xd2, 0x50, 0xda, 0x26, 0x0d];
        let ad = encode_ble_service_data(&token);
        assert_eq!(ad.len(), 29);
        assert!(ad.len() <= MAX_LEGACY_ADV_BYTES);
        assert_eq!(parse_ble_service_data(&ad), Some(token));

        // Bad UUID byte rejected.
        let mut bad_uuid = ad;
        bad_uuid[5] ^= 0xFF;
        assert_eq!(parse_ble_service_data(&bad_uuid), None);

        // Truncated AD rejected.
        assert_eq!(parse_ble_service_data(&ad[..28]), None);

        // Trailing zero-length LTV record rejected.
        let mut zero_len = ad.to_vec();
        zero_len.push(0x00);
        assert_eq!(parse_ble_service_data(&zero_len), None);

        // Oversized (> 31 B) AD rejected.
        let mut oversized = ad.to_vec();
        oversized.extend_from_slice(&[0x02, 0x01, 0x06]);
        assert_eq!(oversized.len(), 32);
        assert_eq!(parse_ble_service_data(&oversized), None);

        // Wrong service data length rejected.
        let mut short_sd = ad.to_vec();
        short_sd[3] = 24;
        assert_eq!(parse_ble_service_data(&short_sd), None);

        // Duplicate 0x21 record rejected (even if oversized, build minimal check with non-25 len).
        let mut dup = vec![0x02, 0x21, 0xaa];
        dup.extend_from_slice(&ad[3..]);
        assert_eq!(parse_ble_service_data(&dup), None);
    }

    #[test]
    fn privacy_audit_rejects_names_tx_power_mfr_pii_and_raw_secret() {
        let raw_secret = golden_secret_bytes();
        let token = derive_ble_token(&BleDerivationSecret::new(raw_secret), 5_887_194).unwrap();
        let valid_ad = encode_ble_service_data(&token);
        assert!(audit_ad_no_static_pii(
            &valid_ad,
            &raw_secret,
            &["alice@example.com", "AA:BB:CC:DD:EE:FF", "Pixel"]
        )
        .is_ok());

        for (ad_type, label) in [
            (0x08u8, "short name"),
            (0x09u8, "complete name"),
            (0x0Au8, "tx power"),
            (0xFFu8, "manufacturer data"),
        ] {
            let payload = [0x02, ad_type, 0x41];
            assert!(
                matches!(
                    audit_ad_no_static_pii(&payload, &raw_secret, &[]),
                    Err(DiscoveryError::PrivacyAuditFailed(_))
                ),
                "expected {label} rejection"
            );
        }

        // Email marker detected case-insensitively without echoing the marker in error text.
        let email_ad = [
            16, 0x16, b'a', b'L', b'i', b'C', b'e', b'@', b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            b'.', b'c',
        ];
        let err = audit_ad_no_static_pii(&email_ad, &raw_secret, &["alice@example.c"]).unwrap_err();
        assert!(!err.to_string().to_lowercase().contains("alice"));

        // MAC marker detected.
        let mac_ad = [13, 0x16, b'a', b'a', b':', b'b', b'b', b':', b'c', b'c', b':', b'd', b'd', b'e'];
        assert!(audit_ad_no_static_pii(&mac_ad, &raw_secret, &["aa:bb:cc:dde"]).is_err());

        // Embedded 8-byte raw secret slice detected.
        let mut leaked_secret_ad = valid_ad;
        leaked_secret_ad[21..29].copy_from_slice(&raw_secret[4..12]);
        assert!(audit_ad_no_static_pii(&leaked_secret_ad, &raw_secret, &[]).is_err());

        // Oversized payload rejected.
        assert!(audit_ad_no_static_pii(&[0x01u8; 32], &raw_secret, &[]).is_err());
    }
}
