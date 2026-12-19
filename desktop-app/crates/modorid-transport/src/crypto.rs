use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use hkdf::Hkdf;
use rcgen::{CertificateParams, DnType, IsCa, KeyPair, PKCS_ED25519};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as RingKeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, PeerIncompatible, SignatureScheme,
    SupportedCipherSuite,
};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::TransportError;

/// Fixed ALPN identifier for Modorid Level 2+ QUIC sessions.
pub const MODORID_ALPN: &[u8] = b"modorid/1";

/// Fixed non-PII virtual server name sent in TLS 1.3 SNI (`CON-02`).
pub const MODORID_SNI: &str = "modorid.local";

/// Raw Ed25519 public key length in bytes.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Truncated SHA-256 key fingerprint length in bytes (matches Java `PinnedKeyVerifier`).
pub const KEY_ID_FINGERPRINT_LEN: usize = 8;

/// Exact RFC 8410 DER prefix for an Ed25519 `SubjectPublicKeyInfo` structure.
pub const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
];

const ED25519_SPKI_LEN: usize = ED25519_SPKI_PREFIX.len() + ED25519_PUBLIC_KEY_LEN;
const QUIC_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(6);
const SESSION_KDF_INFO: &[u8] = b"modorid-v1-session";
const SESSION_NONCE_LEN: usize = 16;

/// Returns the first 8 bytes of `SHA-256(raw_ed25519_pub)`.
pub fn key_id_fingerprint(raw_ed25519_pub: &[u8; ED25519_PUBLIC_KEY_LEN]) -> [u8; KEY_ID_FINGERPRINT_LEN] {
    let digest = Sha256::digest(raw_ed25519_pub);
    let mut fp = [0u8; KEY_ID_FINGERPRINT_LEN];
    fp.copy_from_slice(&digest[..KEY_ID_FINGERPRINT_LEN]);
    fp
}

/// Encodes `bytes` as lowercase hexadecimal ASCII.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Decodes exactly 64 ASCII hex characters into a raw 32-byte Ed25519 public key.
pub fn decode_ed25519_hex(hex: &str) -> Result<[u8; ED25519_PUBLIC_KEY_LEN], TransportError> {
    let raw = hex.as_bytes();
    if raw.len() != ED25519_PUBLIC_KEY_LEN * 2 {
        return Err(TransportError::InvalidCertificate(
            "expected 64-character hex Ed25519 public key".to_owned(),
        ));
    }
    let mut out = [0u8; ED25519_PUBLIC_KEY_LEN];
    for (idx, dst) in out.iter_mut().enumerate() {
        let hi = decode_nibble(raw[idx * 2])?;
        let lo = decode_nibble(raw[idx * 2 + 1])?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_nibble(byte: u8) -> Result<u8, TransportError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(TransportError::InvalidCertificate(
            "non-hex character in Ed25519 public key".to_owned(),
        )),
    }
}

/// Fills an array of `N` bytes from the OS CSPRNG via `getrandom`.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], TransportError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf)
        .map_err(|err| TransportError::HandshakeFailed(format!("CSPRNG failure: {err}")))?;
    Ok(buf)
}

/// Extracts a raw 32-byte Ed25519 public key from a DER-encoded `SubjectPublicKeyInfo`.
///
/// Enforces the exact 44-byte RFC 8410 Ed25519 SPKI encoding and rejects all other key types.
pub fn extract_ed25519_public_key_from_spki(
    spki_der: &[u8],
) -> Result<[u8; ED25519_PUBLIC_KEY_LEN], TransportError> {
    if spki_der.len() != ED25519_SPKI_LEN {
        return Err(TransportError::InvalidCertificate(
            "unexpected SPKI length for Ed25519".to_owned(),
        ));
    }
    if spki_der[..ED25519_SPKI_PREFIX.len()] != ED25519_SPKI_PREFIX {
        return Err(TransportError::InvalidCertificate(
            "certificate public key is not Ed25519".to_owned(),
        ));
    }
    let mut key = [0u8; ED25519_PUBLIC_KEY_LEN];
    key.copy_from_slice(&spki_der[ED25519_SPKI_PREFIX.len()..]);
    Ok(key)
}

/// Extracts a raw 32-byte Ed25519 public key from an X.509 DER certificate.
///
/// Uses a strict, bounds-checked ASN.1 DER TLV walker that rejects indefinite lengths,
/// non-canonical lengths, trailing bytes, and non-Ed25519 public keys.
pub fn extract_ed25519_public_key_from_cert_der(
    cert_der: &[u8],
) -> Result<[u8; ED25519_PUBLIC_KEY_LEN], TransportError> {
    let (cert_body, outer_rest) = expect_tag(cert_der, 0x30, "Certificate")?;
    if !outer_rest.is_empty() {
        return Err(TransportError::InvalidCertificate(
            "trailing bytes after X.509 Certificate".to_owned(),
        ));
    }

    let (tbs_body, after_tbs) = expect_tag(cert_body, 0x30, "TBSCertificate")?;
    // Verify outer certificate structure ends cleanly with signatureAlgorithm + signatureValue.
    let (_sig_alg, after_sig_alg) = expect_tag(after_tbs, 0x30, "signatureAlgorithm")?;
    let (_sig_val, cert_tail) = expect_tag(after_sig_alg, 0x03, "signatureValue")?;
    if !cert_tail.is_empty() {
        return Err(TransportError::InvalidCertificate(
            "unexpected trailing fields in X.509 Certificate".to_owned(),
        ));
    }

    let mut cursor = tbs_body;
    // Optional [0] EXPLICIT version tag (0xA0) for X.509 v2/v3 certificates.
    if cursor.first().copied() == Some(0xA0) {
        let (_version, rest) = expect_tag(cursor, 0xA0, "version")?;
        cursor = rest;
    }

    let (_serial, cursor) = expect_tag(cursor, 0x02, "serialNumber")?;
    let (_tbs_sig_alg, cursor) = expect_tag(cursor, 0x30, "tbs.signature")?;
    let (_issuer, cursor) = expect_tag(cursor, 0x30, "issuer")?;
    let (_validity, cursor) = expect_tag(cursor, 0x30, "validity")?;
    let (_subject, cursor) = expect_tag(cursor, 0x30, "subject")?;

    let (spki_tag, _spki_body, _after_spki) = read_der_tlv(cursor)?;
    if spki_tag != 0x30 {
        return Err(TransportError::InvalidCertificate(
            "expected SEQUENCE for subjectPublicKeyInfo".to_owned(),
        ));
    }
    let spki_total_len = cursor.len() - _after_spki.len();
    extract_ed25519_public_key_from_spki(&cursor[..spki_total_len])
}

fn expect_tag<'a>(
    input: &'a [u8],
    expected_tag: u8,
    field: &str,
) -> Result<(&'a [u8], &'a [u8]), TransportError> {
    let (tag, content, rest) = read_der_tlv(input)?;
    if tag != expected_tag {
        return Err(TransportError::InvalidCertificate(format!(
            "unexpected DER tag for {field}"
        )));
    }
    Ok((content, rest))
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), TransportError> {
    let (&tag, after_tag) = input.split_first().ok_or_else(|| {
        TransportError::InvalidCertificate("truncated DER element".to_owned())
    })?;
    let (&len_byte, after_len_byte) = after_tag.split_first().ok_or_else(|| {
        TransportError::InvalidCertificate("truncated DER length".to_owned())
    })?;

    let (content_len, value_start) = if len_byte < 0x80 {
        (len_byte as usize, after_len_byte)
    } else if len_byte == 0x80 {
        return Err(TransportError::InvalidCertificate(
            "indefinite DER length rejected".to_owned(),
        ));
    } else {
        let count = (len_byte & 0x7F) as usize;
        if count > 4 || after_len_byte.len() < count {
            return Err(TransportError::InvalidCertificate(
                "invalid or truncated DER long-form length".to_owned(),
            ));
        }
        let len_bytes = &after_len_byte[..count];
        if len_bytes[0] == 0 {
            return Err(TransportError::InvalidCertificate(
                "non-canonical DER length leading zero".to_owned(),
            ));
        }
        let mut len: usize = 0;
        for &b in len_bytes {
            len = len
                .checked_shl(8)
                .and_then(|v| v.checked_add(b as usize))
                .ok_or_else(|| {
                    TransportError::InvalidCertificate("DER length overflow".to_owned())
                })?;
        }
        if len < 0x80 {
            return Err(TransportError::InvalidCertificate(
                "non-canonical DER long-form length".to_owned(),
            ));
        }
        (len, &after_len_byte[count..])
    };

    if value_start.len() < content_len {
        return Err(TransportError::InvalidCertificate(
            "DER content truncated".to_owned(),
        ));
    }
    let (content, rest) = value_start.split_at(content_len);
    Ok((tag, content, rest))
}

/// Long-term Ed25519 device identity paired with a minimal self-signed X.509 v3 DER certificate.
pub struct DeviceIdentity {
    public_key: [u8; ED25519_PUBLIC_KEY_LEN],
    pkcs8_der: Zeroizing<Vec<u8>>,
    cert_der: CertificateDer<'static>,
}

impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("fingerprint", &encode_hex(&self.fingerprint()))
            .field("pkcs8_der", &"[redacted]")
            .finish()
    }
}

impl DeviceIdentity {
    /// Generates a fresh Ed25519 identity keypair and self-signed certificate for `MODORID_SNI`.
    pub fn generate() -> Result<Self, TransportError> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| {
            TransportError::HandshakeFailed("Ed25519 identity key generation failed".to_owned())
        })?;
        Self::from_pkcs8_der(doc.as_ref())
    }

    /// Reconstructs a `DeviceIdentity` from PKCS#8 v1/v2 Ed25519 DER bytes.
    pub fn from_pkcs8_der(pkcs8: &[u8]) -> Result<Self, TransportError> {
        let ring_pair = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| {
            TransportError::InvalidCertificate("invalid Ed25519 PKCS#8 private key".to_owned())
        })?;
        let raw_pub = ring_pair.public_key().as_ref();
        let public_key: [u8; ED25519_PUBLIC_KEY_LEN] = raw_pub.try_into().map_err(|_| {
            TransportError::InvalidCertificate("unexpected Ed25519 public key length".to_owned())
        })?;

        let pkcs8_der = Zeroizing::new(pkcs8.to_vec());
        let pkcs8_ref = PrivatePkcs8KeyDer::from(pkcs8_der.as_slice());
        let rcgen_key = KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8_ref, &PKCS_ED25519)
            .map_err(|err| {
                TransportError::InvalidCertificate(format!(
                    "failed to load Ed25519 key for certificate generation: {err}"
                ))
            })?;

        let mut params = CertificateParams::new(vec![MODORID_SNI.to_owned()]).map_err(|err| {
            TransportError::InvalidCertificate(format!("invalid certificate SAN: {err}"))
        })?;
        params.distinguished_name.push(DnType::CommonName, MODORID_SNI);
        params.is_ca = IsCa::NoCa;

        let cert = params.self_signed(&rcgen_key).map_err(|err| {
            TransportError::InvalidCertificate(format!(
                "failed to self-sign Ed25519 certificate: {err}"
            ))
        })?;
        let cert_der = cert.der().clone().into_owned();

        // Fail closed if the generated certificate does not carry the exact raw Ed25519 key.
        let extracted = extract_ed25519_public_key_from_cert_der(cert_der.as_ref())?;
        if !bool::from(extracted.ct_eq(&public_key)) {
            return Err(TransportError::InvalidCertificate(
                "self-signed certificate key mismatch".to_owned(),
            ));
        }

        Ok(Self {
            public_key,
            pkcs8_der,
            cert_der,
        })
    }

    /// Returns the raw 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        self.public_key
    }

    /// Returns the truncated 8-byte SHA-256 fingerprint of the public key.
    pub fn fingerprint(&self) -> [u8; KEY_ID_FINGERPRINT_LEN] {
        key_id_fingerprint(&self.public_key)
    }

    /// Returns an owned copy of the self-signed X.509 v3 DER certificate.
    pub fn cert_der(&self) -> CertificateDer<'static> {
        self.cert_der.clone()
    }

    /// Clones the PKCS#8 private key for handoff to `rustls` config builders.
    pub fn clone_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8_der.to_vec()))
    }

    /// Exports the PKCS#8 private key wrapped in `Zeroizing` for `KeyVault` persistence.
    pub fn export_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        self.pkcs8_der.clone()
    }
}

/// Constant-time allowlist and revocation set of pinned Ed25519 peer public keys (`T-02`).
#[derive(Clone, Default)]
pub struct PeerPinSet {
    pinned: Vec<[u8; ED25519_PUBLIC_KEY_LEN]>,
    revoked: Vec<[u8; ED25519_PUBLIC_KEY_LEN]>,
}

impl fmt::Debug for PeerPinSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerPinSet")
            .field("pinned_count", &self.pinned.len())
            .field("revoked_count", &self.revoked.len())
            .finish()
    }
}

impl PeerPinSet {
    /// Creates a new pin set with the provided trusted Ed25519 public keys.
    pub fn new(pinned: impl IntoIterator<Item = [u8; ED25519_PUBLIC_KEY_LEN]>) -> Self {
        Self {
            pinned: pinned.into_iter().collect(),
            revoked: Vec::new(),
        }
    }

    /// Creates a pin set containing both pinned keys and explicitly revoked keys.
    pub fn with_revoked(
        pinned: impl IntoIterator<Item = [u8; ED25519_PUBLIC_KEY_LEN]>,
        revoked: impl IntoIterator<Item = [u8; ED25519_PUBLIC_KEY_LEN]>,
    ) -> Self {
        Self {
            pinned: pinned.into_iter().collect(),
            revoked: revoked.into_iter().collect(),
        }
    }

    /// Marks `key` as revoked. Revocation always overrides membership in `pinned`.
    pub fn revoke(&mut self, key: [u8; ED25519_PUBLIC_KEY_LEN]) {
        if !self.is_revoked(&key) {
            self.revoked.push(key);
        }
    }

    /// Returns `true` if no pinned keys are configured.
    pub fn is_empty(&self) -> bool {
        self.pinned.is_empty()
    }

    fn revoked_choice(&self, candidate: &[u8; ED25519_PUBLIC_KEY_LEN]) -> Choice {
        let mut revoked = Choice::from(0u8);
        for entry in &self.revoked {
            revoked |= candidate.ct_eq(entry);
        }
        revoked
    }

    fn pinned_choice(&self, candidate: &[u8; ED25519_PUBLIC_KEY_LEN]) -> Choice {
        let mut pinned = Choice::from(0u8);
        for entry in &self.pinned {
            pinned |= candidate.ct_eq(entry);
        }
        pinned
    }

    /// Returns `true` iff `candidate` appears in the revocation list.
    pub fn is_revoked(&self, candidate: &[u8; ED25519_PUBLIC_KEY_LEN]) -> bool {
        bool::from(self.revoked_choice(candidate))
    }

    /// Returns `true` iff `candidate` is pinned AND not revoked, using constant-time scans.
    pub fn is_trusted(&self, candidate: &[u8; ED25519_PUBLIC_KEY_LEN]) -> bool {
        let revoked = self.revoked_choice(candidate);
        let pinned = self.pinned_choice(candidate);
        bool::from((!revoked) & pinned)
    }

    /// Returns `true` iff `fp` matches the 8-byte SHA-256 fingerprint of a trusted, non-revoked key.
    pub fn matches_fingerprint(&self, fp: &[u8]) -> bool {
        if fp.len() != KEY_ID_FINGERPRINT_LEN {
            return false;
        }
        let mut matched = Choice::from(0u8);
        for key in &self.pinned {
            let key_fp = key_id_fingerprint(key);
            let fp_eq = fp.ct_eq(&key_fp);
            let not_revoked = !self.revoked_choice(key);
            matched |= fp_eq & not_revoked;
        }
        bool::from(matched)
    }
}

fn tls13_crypto_provider() -> Arc<CryptoProvider> {
    // `rustls 0.23.48+` marks `ring::default_provider()` deprecated solely for lacking PQ KX.
    // `ring 0.17.14` is the verified `stable-x86_64-pc-windows-gnu` provider (avoiding `aws-lc-rs`/MSVC).
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider
        .cipher_suites
        .retain(|suite| matches!(suite, SupportedCipherSuite::Tls13(_)));
    Arc::new(provider)
}

fn verify_pinned_cert(
    pins: &PeerPinSet,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> Result<(), rustls::Error> {
    if pins.is_empty() {
        return Err(rustls::Error::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ));
    }
    if !intermediates.is_empty() {
        return Err(rustls::Error::InvalidCertificate(
            CertificateError::BadEncoding,
        ));
    }
    let candidate = extract_ed25519_public_key_from_cert_der(end_entity.as_ref())
        .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
    let revoked = pins.revoked_choice(&candidate);
    let pinned = pins.pinned_choice(&candidate);
    if bool::from(revoked) {
        return Err(rustls::Error::InvalidCertificate(CertificateError::Revoked));
    }
    if !bool::from(pinned) {
        return Err(rustls::Error::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ));
    }
    Ok(())
}

/// TLS 1.3 server certificate verifier enforcing pinned Ed25519 keys (`T-02`).
#[derive(Debug)]
pub struct PinnedServerCertVerifier {
    pins: PeerPinSet,
    provider: Arc<CryptoProvider>,
}

impl PinnedServerCertVerifier {
    /// Creates a new server verifier with the default TLS 1.3 `ring` provider.
    pub fn new(pins: PeerPinSet) -> Result<Self, TransportError> {
        Self::with_provider(pins, tls13_crypto_provider())
    }

    /// Creates a new server verifier bound to an explicit `CryptoProvider`.
    pub fn with_provider(
        pins: PeerPinSet,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, TransportError> {
        if pins.is_empty() {
            return Err(TransportError::EmptyPinSet);
        }
        Ok(Self { pins, provider })
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        verify_pinned_cert(&self.pins, end_entity, intermediates)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::BadSignature,
            ));
        }
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// TLS 1.3 client certificate verifier enforcing mandatory mutual Ed25519 pinning (`T-02`).
#[derive(Debug)]
pub struct PinnedClientCertVerifier {
    pins: PeerPinSet,
    provider: Arc<CryptoProvider>,
}

impl PinnedClientCertVerifier {
    /// Creates a new client verifier with the default TLS 1.3 `ring` provider.
    pub fn new(pins: PeerPinSet) -> Result<Self, TransportError> {
        Self::with_provider(pins, tls13_crypto_provider())
    }

    /// Creates a new client verifier bound to an explicit `CryptoProvider`.
    pub fn with_provider(
        pins: PeerPinSet,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, TransportError> {
        if pins.is_empty() {
            return Err(TransportError::EmptyPinSet);
        }
        Ok(Self { pins, provider })
    }
}

impl ClientCertVerifier for PinnedClientCertVerifier {
    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        verify_pinned_cert(&self.pins, end_entity, intermediates)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::BadSignature,
            ));
        }
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

fn hardened_transport_config() -> Result<quinn::TransportConfig, TransportError> {
    let mut cfg = quinn::TransportConfig::default();
    let idle = QUIC_MAX_IDLE_TIMEOUT.try_into().map_err(|_| {
        TransportError::HandshakeFailed("invalid QUIC max idle timeout".to_owned())
    })?;
    cfg.max_idle_timeout(Some(idle));
    cfg.keep_alive_interval(None);
    cfg.max_concurrent_bidi_streams(1u32.into());
    cfg.max_concurrent_uni_streams(0u32.into());
    Ok(cfg)
}

/// Builds a TLS 1.3-only `quinn::ClientConfig` enforcing mutual pinned-Ed25519 authentication.
pub fn build_quic_client_config(
    identity: &DeviceIdentity,
    pins: PeerPinSet,
) -> Result<quinn::ClientConfig, TransportError> {
    let provider = tls13_crypto_provider();
    let verifier = Arc::new(PinnedServerCertVerifier::with_provider(
        pins,
        provider.clone(),
    )?);
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| TransportError::HandshakeFailed(format!("TLS 1.3 setup failed: {err}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![identity.cert_der()], identity.clone_key_der())
        .map_err(|err| {
            TransportError::InvalidCertificate(format!("client identity rejected: {err}"))
        })?;
    tls.alpn_protocols = vec![MODORID_ALPN.to_vec()];
    tls.enable_early_data = false;

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls)).map_err(
        |err| TransportError::HandshakeFailed(format!("QUIC client TLS config error: {err}")),
    )?;
    let mut config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    config.transport_config(Arc::new(hardened_transport_config()?));
    Ok(config)
}

/// Builds a TLS 1.3-only `quinn::ServerConfig` enforcing mandatory mutual pinned-Ed25519 auth.
pub fn build_quic_server_config(
    identity: &DeviceIdentity,
    pins: PeerPinSet,
) -> Result<quinn::ServerConfig, TransportError> {
    let provider = tls13_crypto_provider();
    let verifier = Arc::new(PinnedClientCertVerifier::with_provider(
        pins,
        provider.clone(),
    )?);
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| TransportError::HandshakeFailed(format!("TLS 1.3 setup failed: {err}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![identity.cert_der()], identity.clone_key_der())
        .map_err(|err| {
            TransportError::InvalidCertificate(format!("server identity rejected: {err}"))
        })?;
    tls.alpn_protocols = vec![MODORID_ALPN.to_vec()];
    tls.max_early_data_size = 0;

    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).map_err(
        |err| TransportError::HandshakeFailed(format!("QUIC server TLS config error: {err}")),
    )?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    config.transport_config(Arc::new(hardened_transport_config()?));
    Ok(config)
}

/// Per-connection ephemeral X25519 key pair and anti-replay handshake nonce.
pub struct EphemeralKeyPair {
    secret: StaticSecret,
    public_key: [u8; ED25519_PUBLIC_KEY_LEN],
    nonce: Zeroizing<[u8; SESSION_NONCE_LEN]>,
}

impl fmt::Debug for EphemeralKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralKeyPair")
            .field("public_key", &"[ephemeral]")
            .field("secret", &"[redacted]")
            .field("nonce", &"[redacted]")
            .finish()
    }
}

impl EphemeralKeyPair {
    /// Generates a fresh per-session X25519 key pair and 16-byte random nonce.
    pub fn generate() -> Result<Self, TransportError> {
        let mut raw_secret = random_bytes::<32>()?;
        let secret = StaticSecret::from(raw_secret);
        raw_secret.zeroize();
        let public_key = PublicKey::from(&secret).to_bytes();
        let nonce = Zeroizing::new(random_bytes::<SESSION_NONCE_LEN>()?);
        Ok(Self {
            secret,
            public_key,
            nonce,
        })
    }

    /// Returns the 32-byte X25519 ephemeral public key.
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// Returns the 16-byte random anti-replay nonce.
    pub fn nonce(&self) -> &[u8; SESSION_NONCE_LEN] {
        &self.nonce
    }

    /// Derives symmetric directional session secrets via X25519 DH + HKDF-SHA256.
    ///
    /// Initiator and responder swap `(tx, rx)` so `initiator.tx_key() == responder.rx_key()`.
    pub fn derive_session_secrets(
        &self,
        peer_public: &[u8; 32],
        peer_nonce: &[u8; SESSION_NONCE_LEN],
        is_initiator: bool,
    ) -> Result<EphemeralSessionSecrets, TransportError> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*peer_public));
        if !shared.was_contributory() {
            return Err(TransportError::HandshakeFailed(
                "non-contributory X25519 shared secret rejected".to_owned(),
            ));
        }

        let mut salt = [0u8; SESSION_NONCE_LEN * 2];
        if is_initiator {
            salt[..SESSION_NONCE_LEN].copy_from_slice(self.nonce.as_ref());
            salt[SESSION_NONCE_LEN..].copy_from_slice(peer_nonce);
        } else {
            salt[..SESSION_NONCE_LEN].copy_from_slice(peer_nonce);
            salt[SESSION_NONCE_LEN..].copy_from_slice(self.nonce.as_ref());
        }

        let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
        salt.zeroize();

        let mut okm = Zeroizing::new([0u8; 96]);
        hkdf.expand(SESSION_KDF_INFO, okm.as_mut_slice()).map_err(|_| {
            TransportError::HandshakeFailed("HKDF-SHA256 expansion failed".to_owned())
        })?;

        let mut ephemeral_secret = shared.to_bytes();
        let mut derived_tx_key = [0u8; 32];
        let mut derived_rx_key = [0u8; 32];
        let mut nonce_seed = [0u8; 32];
        if is_initiator {
            derived_tx_key.copy_from_slice(&okm[0..32]);
            derived_rx_key.copy_from_slice(&okm[32..64]);
        } else {
            derived_tx_key.copy_from_slice(&okm[32..64]);
            derived_rx_key.copy_from_slice(&okm[0..32]);
        }
        nonce_seed.copy_from_slice(&okm[64..96]);

        let secrets = EphemeralSessionSecrets {
            ephemeral_secret,
            derived_tx_key,
            derived_rx_key,
            nonce_seed,
        };
        ephemeral_secret.zeroize();
        derived_tx_key.zeroize();
        derived_rx_key.zeroize();
        nonce_seed.zeroize();
        Ok(secrets)
    }
}

/// Ephemeral session key material wiped explicitly on teardown and automatically on drop (`NFR-06`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EphemeralSessionSecrets {
    ephemeral_secret: [u8; 32],
    derived_tx_key: [u8; 32],
    derived_rx_key: [u8; 32],
    nonce_seed: [u8; 32],
}

impl fmt::Debug for EphemeralSessionSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralSessionSecrets")
            .field("zeroized", &self.is_zeroized())
            .finish()
    }
}

impl EphemeralSessionSecrets {
    /// Returns the derived transmit key.
    pub fn tx_key(&self) -> &[u8; 32] {
        &self.derived_tx_key
    }

    /// Returns the derived receive key.
    pub fn rx_key(&self) -> &[u8; 32] {
        &self.derived_rx_key
    }

    /// Returns the derived session nonce seed.
    pub fn nonce_seed(&self) -> &[u8; 32] {
        &self.nonce_seed
    }

    /// Explicitly overwrites all secret bytes with `0x00`.
    pub fn wipe(&mut self) {
        self.zeroize();
    }

    /// Returns `true` iff every byte of all secret buffers equals `0x00`.
    pub fn is_zeroized(&self) -> bool {
        let mut acc = 0u8;
        for b in &self.ephemeral_secret {
            acc |= *b;
        }
        for b in &self.derived_tx_key {
            acc |= *b;
        }
        for b in &self.derived_rx_key {
            acc |= *b;
        }
        for b in &self.nonce_seed {
            acc |= *b;
        }
        acc == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_dss(scheme: SignatureScheme, sig: &[u8]) -> DigitallySignedStruct {
        use rustls::internal::msgs::codec::{Codec, Reader};

        let scheme_wire: u16 = scheme.into();
        let sig_len = u16::try_from(sig.len()).expect("signature fits in u16");
        let mut wire = Vec::with_capacity(4 + sig.len());
        wire.extend_from_slice(&scheme_wire.to_be_bytes());
        wire.extend_from_slice(&sig_len.to_be_bytes());
        wire.extend_from_slice(sig);
        DigitallySignedStruct::read(&mut Reader::init(&wire)).expect("valid DigitallySignedStruct")
    }

    fn forge_signed_tls13_dss(pkcs8: &[u8], msg: &[u8], scheme: SignatureScheme) -> DigitallySignedStruct {
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8).expect("valid Ed25519 PKCS#8");
        let sig = pair.sign(msg);
        build_dss(scheme, sig.as_ref())
    }

    #[test]
    fn identity_cert_spki_matches_public_key_and_fingerprint() {
        let id = DeviceIdentity::generate().expect("generate identity");
        let extracted = extract_ed25519_public_key_from_cert_der(id.cert_der().as_ref())
            .expect("extract Ed25519 SPKI");
        assert_eq!(extracted, id.public_key_bytes());

        let hex = encode_hex(&extracted);
        assert_eq!(hex.len(), 64);
        assert_eq!(decode_ed25519_hex(&hex).expect("decode hex"), extracted);

        let expected_digest = Sha256::digest(extracted);
        assert_eq!(id.fingerprint(), expected_digest[..8]);
        assert!(!format!("{id:?}").contains(&hex));
    }

    #[test]
    fn spki_and_cert_parser_reject_malformed_and_non_ed25519() {
        let id = DeviceIdentity::generate().expect("generate identity");
        let mut valid_spki = Vec::with_capacity(ED25519_SPKI_LEN);
        valid_spki.extend_from_slice(&ED25519_SPKI_PREFIX);
        valid_spki.extend_from_slice(&id.public_key_bytes());
        assert_eq!(
            extract_ed25519_public_key_from_spki(&valid_spki).expect("valid SPKI"),
            id.public_key_bytes()
        );

        // Truncated DER.
        assert!(extract_ed25519_public_key_from_spki(&valid_spki[..43]).is_err());
        assert!(extract_ed25519_public_key_from_cert_der(&id.cert_der().as_ref()[..20]).is_err());

        // Trailing garbage after Certificate SEQUENCE.
        let mut trailing = id.cert_der().as_ref().to_vec();
        trailing.push(0x00);
        assert!(extract_ed25519_public_key_from_cert_der(&trailing).is_err());

        // Indefinite DER length (0x80).
        let indefinite = [0x30, 0x80, 0x30, 0x00, 0x00, 0x00];
        assert!(extract_ed25519_public_key_from_cert_der(&indefinite).is_err());

        // Non-canonical long-form DER length (0x81 0x01 encodes length 1 < 128).
        let non_canonical = [0x30, 0x81, 0x01, 0x00];
        assert!(extract_ed25519_public_key_from_cert_der(&non_canonical).is_err());

        // Non-Ed25519 SPKI (mutate OID byte from Ed25519 0x70 to X25519 0x6E).
        let mut non_ed25519_spki = valid_spki.clone();
        non_ed25519_spki[8] = 0x6E;
        assert!(extract_ed25519_public_key_from_spki(&non_ed25519_spki).is_err());

        // P-256 ECDSA certificate generated by rcgen must be rejected.
        let ec_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("p256 key");
        let ec_params = CertificateParams::new(vec![MODORID_SNI.to_owned()]).expect("params");
        let ec_cert = ec_params.self_signed(&ec_key).expect("ec cert");
        assert!(extract_ed25519_public_key_from_cert_der(ec_cert.der().as_ref()).is_err());

        // RSA-like OID prefix rejected.
        let mut rsa_prefix = valid_spki;
        rsa_prefix[6] = 0x2A;
        rsa_prefix[7] = 0x86;
        rsa_prefix[8] = 0x48;
        assert!(extract_ed25519_public_key_from_spki(&rsa_prefix).is_err());
    }

    #[test]
    fn peer_pin_set_enforces_pin_and_revocation_precedence() {
        let trusted = DeviceIdentity::generate().expect("trusted");
        let unknown = DeviceIdentity::generate().expect("unknown");
        let mut pins = PeerPinSet::new([trusted.public_key_bytes()]);

        assert!(!pins.is_empty());
        assert!(pins.is_trusted(&trusted.public_key_bytes()));
        assert!(!pins.is_trusted(&unknown.public_key_bytes()));
        assert!(pins.matches_fingerprint(&trusted.fingerprint()));
        assert!(!pins.matches_fingerprint(&unknown.fingerprint()));
        assert!(!pins.matches_fingerprint(&trusted.fingerprint()[..4]));

        pins.revoke(trusted.public_key_bytes());
        assert!(pins.is_revoked(&trusted.public_key_bytes()));
        assert!(!pins.is_trusted(&trusted.public_key_bytes()));
        assert!(!pins.matches_fingerprint(&trusted.fingerprint()));
    }

    #[test]
    fn empty_pin_set_fails_closed_for_client_and_server_configs() {
        let id = DeviceIdentity::generate().expect("identity");
        assert!(matches!(
            build_quic_client_config(&id, PeerPinSet::default()),
            Err(TransportError::EmptyPinSet)
        ));
        assert!(matches!(
            build_quic_server_config(&id, PeerPinSet::default()),
            Err(TransportError::EmptyPinSet)
        ));
    }

    #[test]
    fn mutual_verifiers_enforce_pin_and_tls13_signatures_and_reject_tls12() {
        let trusted = DeviceIdentity::generate().expect("trusted");
        let attacker = DeviceIdentity::generate().expect("attacker");
        let pins = PeerPinSet::new([trusted.public_key_bytes()]);
        let server_verifier = PinnedServerCertVerifier::new(pins.clone()).expect("server verifier");
        let client_verifier = PinnedClientCertVerifier::new(pins).expect("client verifier");

        assert!(client_verifier.client_auth_mandatory());
        assert_eq!(
            server_verifier.supported_verify_schemes(),
            vec![SignatureScheme::ED25519]
        );
        assert_eq!(
            client_verifier.supported_verify_schemes(),
            vec![SignatureScheme::ED25519]
        );

        let sni = ServerName::try_from(MODORID_SNI).expect("valid sni");
        let now = UnixTime::now();
        let trusted_cert = trusted.cert_der();
        let attacker_cert = attacker.cert_der();

        // Trusted cert accepted; untrusted rejected; unexpected intermediates rejected.
        assert!(server_verifier
            .verify_server_cert(&trusted_cert, &[], &sni, &[], now)
            .is_ok());
        assert!(server_verifier
            .verify_server_cert(&attacker_cert, &[], &sni, &[], now)
            .is_err());
        assert!(server_verifier
            .verify_server_cert(
                &trusted_cert,
                std::slice::from_ref(&attacker_cert),
                &sni,
                &[],
                now,
            )
            .is_err());
        assert!(client_verifier
            .verify_client_cert(&trusted_cert, &[], now)
            .is_ok());
        assert!(client_verifier
            .verify_client_cert(&attacker_cert, &[], now)
            .is_err());

        let msg = b"TLS 1.3, server CertificateVerify";
        let pkcs8 = trusted.export_pkcs8_der();
        let valid_dss = forge_signed_tls13_dss(&pkcs8, msg, SignatureScheme::ED25519);

        // TLS 1.2 signatures are ALWAYS rejected even with a valid signature.
        assert!(server_verifier
            .verify_tls12_signature(msg, &trusted_cert, &valid_dss)
            .is_err());
        assert!(client_verifier
            .verify_tls12_signature(msg, &trusted_cert, &valid_dss)
            .is_err());

        // Valid TLS 1.3 signature accepted.
        assert!(server_verifier
            .verify_tls13_signature(msg, &trusted_cert, &valid_dss)
            .is_ok());
        assert!(client_verifier
            .verify_tls13_signature(msg, &trusted_cert, &valid_dss)
            .is_ok());

        // Flipping a single signature byte must fail verification.
        let mut tampered_sig = valid_dss.signature().to_vec();
        tampered_sig[0] ^= 0x01;
        let bad_dss = build_dss(SignatureScheme::ED25519, &tampered_sig);
        assert!(server_verifier
            .verify_tls13_signature(msg, &trusted_cert, &bad_dss)
            .is_err());
        assert!(client_verifier
            .verify_tls13_signature(msg, &trusted_cert, &bad_dss)
            .is_err());

        // Non-Ed25519 scheme rejected even if bytes are present.
        let wrong_scheme = build_dss(SignatureScheme::ECDSA_NISTP256_SHA256, valid_dss.signature());
        assert!(server_verifier
            .verify_tls13_signature(msg, &trusted_cert, &wrong_scheme)
            .is_err());
    }

    #[test]
    fn ephemeral_secrets_match_across_peers_and_zeroize_real_bytes() {
        let init = EphemeralKeyPair::generate().expect("init keypair");
        let resp = EphemeralKeyPair::generate().expect("resp keypair");

        let mut init_secrets = init
            .derive_session_secrets(resp.public_key(), resp.nonce(), true)
            .expect("init secrets");
        let mut resp_secrets = resp
            .derive_session_secrets(init.public_key(), init.nonce(), false)
            .expect("resp secrets");

        assert!(!init_secrets.is_zeroized());
        assert!(!resp_secrets.is_zeroized());
        assert_eq!(init_secrets.tx_key(), resp_secrets.rx_key());
        assert_eq!(init_secrets.rx_key(), resp_secrets.tx_key());
        assert_eq!(init_secrets.nonce_seed(), resp_secrets.nonce_seed());
        assert_ne!(init_secrets.tx_key(), init_secrets.rx_key());

        // Low-order all-zero peer key must be rejected.
        assert!(init
            .derive_session_secrets(&[0u8; 32], resp.nonce(), true)
            .is_err());

        init_secrets.wipe();
        resp_secrets.wipe();
        assert!(init_secrets.is_zeroized());
        assert!(resp_secrets.is_zeroized());
        assert_eq!(init_secrets.tx_key(), &[0u8; 32]);
        assert_eq!(init_secrets.rx_key(), &[0u8; 32]);
        assert_eq!(init_secrets.nonce_seed(), &[0u8; 32]);
    }
}
