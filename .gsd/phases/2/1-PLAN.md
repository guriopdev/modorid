---
phase: 2
plan: 1
wave: 1
depends_on: []
gap_closure: false
files_modified:
  - desktop-app/Cargo.toml
  - desktop-app/crates/modorid-transport/Cargo.toml
  - desktop-app/crates/modorid-transport/src/error.rs
  - desktop-app/crates/modorid-transport/src/crypto.rs
  - desktop-app/crates/modorid-transport/src/vault.rs
  - desktop-app/crates/modorid-transport/src/lib.rs
autonomous: true
must_haves:
  truths:
    - "TLS 1.3 + QUIC crypto dependencies (`quinn`, `rustls` with TLS 1.2 disabled, `ed25519-dalek` or provider Ed25519, `x25519-dalek`, `sha2`, `hkdf`, `zeroize`, `subtle`) compile cleanly on `stable-x86_64-pc-windows-gnu` with zero MSVC requirements."
    - "`DeviceIdentity` generates Ed25519 long-term identity keys and self-signed minimal X.509 v3 DER certificates carrying Ed25519 SubjectPublicKeyInfo (zero CA dependency, fixed non-PII SNI `modorid.local`)."
    - "`PeerPinSet` + `PinnedServerCertVerifier` + `PinnedClientCertVerifier` enforce mutual TLS 1.3 pinned Ed25519 public-key verification in constant time, verify real TLS 1.3 handshake signatures (`verify_tls13_signature`), reject TLS 1.2 signatures, reject non-Ed25519/malformed SPKI DER, and reject unknown or revoked keys immediately (`T-02`)."
    - "`EphemeralSessionSecrets` performs X25519 DH + HKDF-SHA256 session secret derivation, implements `Zeroize` + `ZeroizeOnDrop`, and exposes explicit `wipe()` + `is_zeroized()` verifying actual secret bytes are `0x00` (`NFR-06`)."
    - "`KeyVault` trait establishes the hardware/OS Credential Vault storage boundary (`CON-03`) with an `InMemoryKeyVault` test adapter whose stored secrets are wiped on drop."
  artifacts:
    - "desktop-app/Cargo.toml"
    - "desktop-app/crates/modorid-transport/Cargo.toml"
    - "desktop-app/crates/modorid-transport/src/error.rs"
    - "desktop-app/crates/modorid-transport/src/crypto.rs"
    - "desktop-app/crates/modorid-transport/src/vault.rs"
    - "desktop-app/crates/modorid-transport/src/lib.rs"
  key_links:
    - "`crypto.rs` TLS 1.3 client/server configs and `EphemeralSessionSecrets` plug directly into `quinn` (`quic.rs` in Plan 2.3)."
    - "`key_id_fingerprint` uses SHA-256 truncated to 8 bytes, matching Java `PinnedKeyVerifier` (Plan 2.2) byte-for-byte."
---

# Plan 2.1: TLS 1.3 Crypto Backend Probe, Ed25519 Key Pinning, X25519 Secrets & `KeyVault`

## Objective
Select and lock a `stable-x86_64-pc-windows-gnu`-compatible TLS 1.3 / QUIC crypto backend inside `desktop-app/`, add Phase 2 transport error variants, implement mutual pinned-Ed25519 TLS 1.3 certificate verifiers with X25519 + HKDF-SHA256 ephemeral secrets backed by `zeroize`, and define the OS Credential Vault abstraction (`CON-03`) verified by unit tests.

## Context
Load these files for context:
- `.gsd/SPEC.md` (`CON-02`, `CON-03`, `CON-04`)
- `.gsd/ROADMAP.md` (Phase 2 Level Check)
- `docs/THREAT_MODEL.md` (§3.2 `T-02`/`T-03`, §4 hardware-backed storage & `zeroize`)
- `desktop-app/Cargo.toml`
- `desktop-app/crates/modorid-transport/Cargo.toml`
- `desktop-app/crates/modorid-transport/src/error.rs`
- `desktop-app/crates/modorid-transport/src/lib.rs`

Toolchain notes:
- `rustc` / `cargo` `1.100.1` (`stable-x86_64-pc-windows-gnu`, `clippy`, `rustfmt`) at `$env:USERPROFILE\.cargo\bin`; MSYS2 UCRT64 `gcc` at `C:\msys64\ucrt64\bin`. No MSVC `cl.exe` is installed.
- Do NOT run `git commit` or `git branch`; the orchestrator manages branch `feat/level-2-quic-transport` and commits.

## Tasks

<task type="auto">
  <name>Probe and lock `windows-gnu` TLS 1.3/QUIC crypto dependencies and extend `TransportError`</name>
  <files>
    desktop-app/Cargo.toml
    desktop-app/crates/modorid-transport/Cargo.toml
    desktop-app/crates/modorid-transport/src/error.rs
  </files>
  <action>
    1. Resolve compatible crate versions from crates.io (never guess stale versions) and test which `rustls 0.23.x` crypto provider compiles cleanly with `quinn 0.11.x` on `stable-x86_64-pc-windows-gnu`:
       - **First choice (pure Rust):** Check whether `rustls-rustcrypto` implements full QUIC TLS 1.3 (`rustls::crypto::quic::HeaderProtectionKey` + `PacketKey` + Ed25519 + X25519) with the resolved `quinn` and `rustls` versions.
       - **Preferred fallback (if `rustls-rustcrypto` lacks QUIC header protection or fails to compile cleanly on `windows-gnu`):** Use `ring` (`0.17.x`) via `quinn = { version = "0.11", default-features = false, features = ["runtime-tokio", "rustls-ring"] }` and `rustls = { version = "0.23", default-features = false, features = ["ring", "std", "logging"] }` — compiled cleanly by MSYS2 UCRT64 `gcc` (`C:\msys64\ucrt64\bin`). Explicitly keep `tls12` feature **OFF**!
       - **AVOID:** `aws-lc-rs` unless `ring` itself fails on `windows-gnu` (because `aws-lc-rs` often requires `cmake`/`nasm`/MSVC on Windows GNU).
       - Record in a brief comment in `desktop-app/Cargo.toml` (and in your return summary) which backend was verified and why.
    2. Add shared pure-Rust cryptographic deps to `desktop-app/Cargo.toml` (preserving existing entries `bytes`, `flatbuffers`, `serde`, `serde_json`, `thiserror`, `tokio`, `tracing`):
       - `quinn` (minimal features: `runtime-tokio`, `rustls-ring` or verified pure-Rust provider)
       - `rustls` (minimal features: NO `tls12`, explicit provider, `std`)
       - `rcgen` (matching `crypto` provider — e.g. `ring` feature if using `ring`, `default-features = false` + `pem` off unless needed; emit raw DER directly!)
       - `x25519-dalek` (with `static_secrets`, `zeroize` features — watch `rand_core` 0.6 vs 0.9 version alignment! Use `getrandom` or `rand_core` matching `x25519-dalek` / `ed25519-dalek`)
       - `ed25519-dalek` (optional if generating PKCS#8 directly via `ring::signature::Ed25519KeyPair`, or include with `rand_core` if signing/verifying outside TLS — keep one single canonical Ed25519 key type without conflicting `rand_core` versions!)
       - `sha2`, `hkdf`, `subtle`, `zeroize` (with `derive` feature), `getrandom` (pure Rust OS CSPRNG).
    3. Wire the new dependencies into `desktop-app/crates/modorid-transport/Cargo.toml` alongside `modorid-protocol`, `thiserror`, `tokio`, `tracing`.
    4. Extend `desktop-app/crates/modorid-transport/src/error.rs` with typed, secret-free error variants (`T-08` — never include raw keys, nonces, or frame payloads in error strings!):
       - `UntrustedPeer(String)`
       - `RevokedPeer`
       - `InvalidCertificate(String)`
       - `ProtocolMismatch { expected: u16, actual: u16 }`
       - `HandshakeFailed(String)`
       - `ReplayDetected`
       - `HeartbeatTimeout`
       - `DatagramError(String)`
       - `KeyVault(String)`
       - `EmptyPinSet`

    AVOID: Enabling `rustls` `tls12` feature, using `default-features = true` (which pulls `aws-lc-rs`), or calling `rustls::crypto::CryptoProvider::install_default()` (races in parallel tests — pass the `Arc<CryptoProvider>` explicitly to `builder_with_provider`).
    USE: Explicit TLS 1.3-only `CryptoProvider`, MSYS2 UCRT64 `gcc` if `ring` is selected, and zero-leak error text.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo check --manifest-path desktop-app/Cargo.toml -p modorid-transport
  </verify>
  <done>`cargo check -p modorid-transport` resolves and compiles `quinn`, `rustls` (TLS 1.3 only), `rcgen`, `x25519-dalek`, `sha2`, `hkdf`, `subtle`, and `zeroize` cleanly on `stable-x86_64-pc-windows-gnu` with zero errors.</done>
</task>

<task type="auto">
  <name>Implement `crypto.rs` (Ed25519 pinning, strict SPKI parser, mutual TLS 1.3 verifiers, X25519 + `zeroize`)</name>
  <files>
    desktop-app/crates/modorid-transport/src/crypto.rs
  </files>
  <action>
    Implement `desktop-app/crates/modorid-transport/src/crypto.rs` with zero `unsafe` blocks:
    1. **Constants & Helpers:**
       - `pub const MODORID_ALPN: &[u8] = b"modorid/1";`
       - `pub const MODORID_SNI: &str = "modorid.local";` (fixed non-PII virtual server name, `CON-02`!)
       - `pub const ED25519_PUBLIC_KEY_LEN: usize = 32;`
       - `pub const KEY_ID_FINGERPRINT_LEN: usize = 8;`
       - `pub const ED25519_SPKI_PREFIX: [u8; 12] = [0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00];` (exact RFC 8410 Ed25519 SubjectPublicKeyInfo prefix).
       - `pub fn key_id_fingerprint(raw_ed25519_pub: &[u8; 32]) -> [u8; 8]` returning the first 8 bytes of `SHA-256(raw_ed25519_pub)` (matching Java `PinnedKeyVerifier`!).
       - `pub fn encode_hex(bytes: &[u8]) -> String` and `pub fn decode_ed25519_hex(hex: &str) -> Result<[u8; 32], TransportError>` (strictly 64 ASCII hex chars, zero extra `hex` crate needed).
       - `pub fn random_bytes<const N: usize>() -> Result<[u8; N], TransportError>` via `getrandom`.
    2. **Strict DER X.509 Ed25519 SPKI Extractor:**
       - `pub fn extract_ed25519_public_key_from_cert_der(cert_der: &[u8]) -> Result<[u8; 32], TransportError>` using a minimal, bounds-checked, non-panicking ASN.1 DER TLV walker:
         - Parses outer `SEQUENCE` (`Certificate`) -> first child `SEQUENCE` (`TBSCertificate`).
         - Walks TBS fields in order: optional `[0] EXPLICIT` version (`0xA0`), `INTEGER` serial, `SEQUENCE` signature alg, `SEQUENCE` issuer, `SEQUENCE` validity, `SEQUENCE` subject, then `SEQUENCE` (`subjectPublicKeyInfo`)!
         - Checks exact length `== 44` (`12 + 32`), exact prefix `== ED25519_SPKI_PREFIX`, rejects trailing garbage in outer `Certificate`, rejects non-canonical/indefinite lengths (`0x80`), rejects RSA/ECDSA/P-256 certs immediately!
         - Helper `pub fn extract_ed25519_public_key_from_spki(spki_der: &[u8]) -> Result<[u8; 32], TransportError>` for direct SPKI checks and unit tests.
    3. **`DeviceIdentity`:**
       - Generates a fresh Ed25519 keypair (via `ring::signature::Ed25519KeyPair::generate_pkcs8` or verified provider keygen) and wraps it in a minimal self-signed X.509 v3 DER certificate via `rcgen` with SAN/CN `"modorid.local"` (non-PII!).
       - Stores private key PKCS#8 bytes inside `Zeroizing<Vec<u8>>` (wiped automatically on drop!).
       - Exposes `public_key_bytes(&self) -> [u8; 32]`, `fingerprint(&self) -> [u8; 8]`, `cert_der(&self) -> CertificateDer<'static>`, `clone_key_der(&self) -> PrivateKeyDer<'static>` (zeroizes temporary clones after handing off to `rustls`!).
       - Also supports `from_pkcs8_der(pkcs8: &[u8])` so `KeyVault` can reload persisted identities later.
    4. **`PeerPinSet`:**
       - Stores `pinned: Vec<[u8; 32]>` and `revoked: Vec<[u8; 32]>`.
       - `new(pinned)`, `revoke(&mut self, key)`, `is_empty(&self) -> bool`.
       - `is_trusted(&self, candidate: &[u8; 32]) -> bool`: checks ALL revoked entries and ALL pinned entries using `subtle::ConstantTimeEq` (`ct_eq`) without early-return branching on secret comparison; revoked ALWAYS wins over pinned (`revoked == 0 && pinned == 1`)!
       - `matches_fingerprint(&self, fp: &[u8]) -> bool` using constant-time comparison against trusted (non-revoked) keys' 8-byte SHA-256 fingerprints.
    5. **Mutual TLS 1.3 Certificate Verifiers & Config Builders:**
       - `PinnedServerCertVerifier` implementing `rustls::client::danger::ServerCertVerifier`:
         - Rejects empty pin set!
         - Extracts raw 32-byte Ed25519 key from `end_entity` DER; checks `pins.is_trusted(&key)` (returns `rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)` or `Revoked` on mismatch!).
         - `verify_tls12_signature`: ALWAYS returns `Err(rustls::Error::PeerIncompatible(PeerIncompatible::Tls12NotOffered))`!
         - `verify_tls13_signature`: calls `rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)` — **mandatory** so spoofed public keys without the matching private key fail!
         - `supported_verify_schemes`: restricts strictly to `vec![SignatureScheme::ED25519]`!
       - `PinnedClientCertVerifier` implementing `rustls::server::danger::ClientCertVerifier`:
         - `client_auth_mandatory(&self) -> bool { true }` (mutual auth mandatory!).
         - `root_hint_subjects(&self) -> &[DistinguishedName] { &[] }`.
         - `verify_client_cert`: same strict Ed25519 SPKI extraction + `pins.is_trusted(&key)` check!
         - `verify_tls12_signature`: hard-rejected!
         - `verify_tls13_signature`: calls `rustls::crypto::verify_tls13_signature(...)`!
         - `supported_verify_schemes`: `vec![SignatureScheme::ED25519]`!
       - `build_quic_client_config(identity: &DeviceIdentity, pins: PeerPinSet) -> Result<quinn::ClientConfig, TransportError>` (fails closed with `EmptyPinSet` if `pins.is_empty()`! Sets `TLS13` only, `alpn_protocols = vec![MODORID_ALPN.to_vec()]`, `max_idle_timeout = 6 s`, `keep_alive_interval = None`, `max_concurrent_bidi_streams = 1`, `max_concurrent_uni_streams = 0`).
       - `build_quic_server_config(identity: &DeviceIdentity, pins: PeerPinSet) -> Result<quinn::ServerConfig, TransportError>` (same hardening, `max_early_data_size = 0`, mutual client cert verifier required!).
    6. **Ephemeral Session Secrets (`Zeroize` + `ZeroizeOnDrop`):**
       - `EphemeralKeyPair` holding an X25519 `StaticSecret` (`ZeroizeOnDrop`) + `[u8; 32]` public key + random `[u8; 16]` nonce (wrapped in `Zeroizing<[u8; 16]>`).
       - `EphemeralSessionSecrets` storing `ephemeral_secret: [u8; 32]`, `derived_tx_key: [u8; 32]`, `derived_rx_key: [u8; 32]`, `nonce_seed: [u8; 32]` — deriving keys via X25519 DH + `hkdf::Hkdf::<sha2::Sha256>` (`info = b"modorid-v1-session"`) using role-swapped `(tx, rx)` so client `tx == server rx`!
       - Derives `Zeroize` and `ZeroizeOnDrop`; exposes `pub fn wipe(&mut self)` calling `self.zeroize()` explicitly AND `pub fn is_zeroized(&self) -> bool` returning `true` iff EVERY byte of all four `[u8; 32]` arrays equals `0x00` (real memory inspection, zero `unsafe`!).

    AVOID: Skipping `verify_tls13_signature`, returning `Ok` for `verify_tls12_signature`, allowing RSA/ECDSA certs, or storing a fake `wiped: bool` instead of checking actual `[u8; 32]` bytes are all zero!
    USE: Strict Ed25519 SPKI DER validation, constant-time `subtle::ConstantTimeEq`, mutual TLS 1.3 auth, explicit `CryptoProvider`, and real byte-checked `zeroize`.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo check --manifest-path desktop-app/Cargo.toml -p modorid-transport
  </verify>
  <done>`crypto.rs` compiles cleanly with zero errors under `stable-x86_64-pc-windows-gnu`.</done>
</task>

<task type="auto">
  <name>Implement `vault.rs` (`KeyVault` boundary), export modules in `lib.rs`, and run unit tests</name>
  <files>
    desktop-app/crates/modorid-transport/src/vault.rs
    desktop-app/crates/modorid-transport/src/lib.rs
  </files>
  <action>
    1. Create `desktop-app/crates/modorid-transport/src/vault.rs`:
       - Defines `pub trait KeyVault: Send + Sync` abstracting long-term hardware/OS-backed key storage (`CON-03`):
         - `store_identity_pkcs8(&self, account_id: &str, pkcs8_der: &[u8]) -> Result<(), TransportError>`
         - `load_identity_pkcs8(&self, account_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, TransportError>`
         - `delete_identity(&self, account_id: &str) -> Result<(), TransportError>`
         - `store_pinned_peer(&self, peer_id: &str, ed25519_pub: [u8; 32]) -> Result<(), TransportError>`
         - `load_pinned_peers(&self) -> Result<Vec<[u8; 32]>, TransportError>`
         - `revoke_peer(&self, ed25519_pub: [u8; 32]) -> Result<(), TransportError>`
         - `load_revoked_peers(&self) -> Result<Vec<[u8; 32]>, TransportError>`
       - Provides `InMemoryKeyVault` (using `Mutex` + `Zeroizing<Vec<u8>>` wiped on delete/drop!) for unit/integration tests and clearly documents Phase 4 OS Credential Vault / Windows DPAPI adapter plug-in point (never writes plaintext keys to disk!).
    2. Update `desktop-app/crates/modorid-transport/src/lib.rs` to export `pub mod crypto;` and `pub mod vault;` (preserving all existing Phase 1 exports untouched!).
    3. Add thorough `#[cfg(test)]` unit tests in `crypto.rs` and `vault.rs` covering:
       - `DeviceIdentity` generates valid Ed25519 cert whose extracted SPKI key matches `identity.public_key_bytes()`.
       - Strict SPKI parser rejects truncated DER, trailing bytes, non-canonical length (`0x80`), and non-Ed25519 (e.g., RSA/P-256 OID) keys.
       - `PeerPinSet` trusts pinned keys, rejects unknown keys, and rejects revoked keys even if still in `pinned`.
       - Empty `PeerPinSet` makes `build_quic_client_config` and `build_quic_server_config` fail with `EmptyPinSet`.
       - `PinnedServerCertVerifier` and `PinnedClientCertVerifier` reject TLS 1.2 signatures (`verify_tls12_signature`), accept real trusted Ed25519 certs, reject untrusted certs, and reject `verify_tls13_signature` with a flipped signature byte!
       - `EphemeralSessionSecrets` derived by initiator and responder match (`init.tx == resp.rx`, `init.rx == resp.tx`), are non-zero before teardown, and satisfy `is_zeroized() == true` (all bytes `0x00`) after `wipe()`.
       - `InMemoryKeyVault` stores/loads/deletes PKCS#8 identity bytes, pins/revokes peers, and rejects empty peer/account IDs.

    AVOID: Writing private keys to plaintext files or modifying any Phase 1 `tcp.rs`/`adb.rs`/`traits.rs` tests.
    USE: `Zeroizing` wrappers everywhere secret bytes reside and strict fail-closed vault + verifier tests.
  </action>
  <verify>
    $env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User") + ";$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin"
    cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport --lib
    cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-transport --all-targets -- -D warnings
  </verify>
  <done>All unit tests in `modorid-transport` (Phase 1 `tcp`/`adb` + Phase 2 `crypto`/`vault`) pass 100%, and `cargo clippy -p modorid-transport --all-targets -- -D warnings` exits 0.</done>
</task>

## Must-Haves
- [ ] TLS 1.3-only `quinn` + `rustls` crypto provider builds cleanly on `stable-x86_64-pc-windows-gnu` with chosen backend documented.
- [ ] Mutual Ed25519 public-key pinning checks exact RFC 8410 SPKI DER, constant-time pin/revocation lookup, and real TLS 1.3 signature proof-of-possession.
- [ ] `EphemeralSessionSecrets` derives X25519 + HKDF-SHA256 keys and proves real byte-level zeroization on `wipe()`.
- [ ] `KeyVault` trait establishes hardware/OS storage boundary (`CON-03`) with zero plaintext disk storage.

## Success Criteria
- [ ] All 3 tasks verified passing
- [ ] Zero Phase 1 regressions in `modorid-transport`
- [ ] Report exact verified crypto provider (`ring` vs pure-Rust) and crate versions in execution summary
