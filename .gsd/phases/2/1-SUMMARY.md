---
phase: 2
plan: 1
completed_at: 2026-12-19
status: complete
---

# Summary: Plan 2.1 — TLS 1.3 Crypto Backend Probe, Ed25519 Key Pinning, X25519 Secrets & `KeyVault`

## Results
- 3/3 tasks completed and verified on `stable-x86_64-pc-windows-gnu` (`rustc 1.100.1`, `cargo 1.100.1`, MSYS2 UCRT64 `gcc 16.1.0`, zero MSVC).
- No `git add` or `git commit` run (per orchestrator git rule — files left ready for orchestrator commits).
- `mirror-helper/`, `.gsd/STATE.md`, and `.gsd/ROADMAP.md` untouched.

## Tasks Completed
| Task | Description | Commit | Status |
|------|-------------|--------|--------|
| 1 | Probe and lock `windows-gnu` TLS 1.3/QUIC crypto dependencies and extend `TransportError` | Pending orchestrator commit | ✅ |
| 2 | Implement `crypto.rs` (Ed25519 pinning, strict SPKI parser, mutual TLS 1.3 verifiers, X25519 + `zeroize`) | Pending orchestrator commit | ✅ |
| 3 | Implement `vault.rs` (`KeyVault` boundary), export modules in `lib.rs`, and run unit tests + clippy | Pending orchestrator commit | ✅ |

## Crypto Backend Probe Findings
1. **First choice checked (`rustls-rustcrypto v0.1.0-pre.0` — pure Rust):** Rejected empirically after inspecting downloaded crate source:
   - `src/lib.rs` sets `quic: None` on `TLS13_AES_128_GCM_SHA256` (line 224), `TLS13_AES_256_GCM_SHA384` (line 236), and `TLS13_CHACHA20_POLY1305_SHA256` (line 250).
   - `src/quic.rs` leaves `HeaderProtectionKey::{encrypt_in_place, decrypt_in_place, sample_len}` and `KeyBuilder::packet_key` as `todo!()`.
   - `quinn v0.11.12` only exposes `rustls-ring`, `rustls-aws-lc-rs`, and `rustls-aws-lc-rs-fips` (no custom-provider feature).
2. **Selected backend (`ring v0.17.14`):** Verified compiling cleanly with MSYS2 UCRT64 `gcc 16.1.0` on `stable-x86_64-pc-windows-gnu`, avoiding `aws-lc-rs`/MSVC entirely.
   - `quinn = "0.11.12"` (`default-features = false`, `features = ["runtime-tokio", "rustls-ring"]`)
   - `rustls = "0.23.49"` (`default-features = false`, `features = ["ring", "std", "logging"]` — `tls12` explicitly OFF)
   - `rcgen = "0.14.12"` (`default-features = false`, `features = ["crypto", "ring", "zeroize"]`)
   - `ring = "0.17.14"`
   - `x25519-dalek = "3.0.0"` (`default-features = false`, `features = ["precomputed-tables", "static_secrets", "zeroize"]`)
   - `sha2 = "0.11.3"`
   - `hkdf = "0.13.0"`
   - `subtle = "2.6.1"`
   - `zeroize = "1.9.2"` (`features = ["derive"]`)
   - `getrandom = "0.4.4"`
   - Also confirmed no `rand_core` conflict by calling `getrandom::fill` directly and passing raw `[u8; 32]` into `x25519_dalek::StaticSecret::from` (zeroized immediately after).
3. **Deprecation note:** `rustls v0.23.48+` marks `rustls::crypto::ring::default_provider()` `#[deprecated(since = "0.23.48", note = "no support for post-quantum algorithms")]`. There is no other public `ring` provider constructor in `rustls::crypto::ring` (`Ring` struct is private), so a scoped `#[allow(deprecated)]` is placed on that call with rationale, and `provider.cipher_suites` is additionally filtered to `SupportedCipherSuite::Tls13(_)` for defense in depth.

## Verification
- `cargo check --manifest-path desktop-app/Cargo.toml -p modorid-transport`: ✅ Exit 0 (`Finished dev profile in 1m 29s`; locked 69 packages including `ring v0.17.14`, `quinn v0.11.12`, `rustls v0.23.49`, `rcgen v0.14.12`, `x25519-dalek v3.0.0`, `sha2 v0.11.3`, `hkdf v0.13.0`, `subtle v2.6.1`, `zeroize v1.9.2`, `getrandom v0.4.4`). Note: 3 pre-existing workspace warnings for `bytes`, `serde`, `serde_json` unused when targeting `-p modorid-transport` alone.
- `cargo test --manifest-path desktop-app/Cargo.toml -p modorid-transport --lib`: ✅ Exit 0 (`test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s`):
  - All 8 Phase 1 tests passed (`adb::tests::*`, `tcp::tests::*`).
  - All 8 new Phase 2 tests passed:
    - `crypto::tests::identity_cert_spki_matches_public_key_and_fingerprint`
    - `crypto::tests::spki_and_cert_parser_reject_malformed_and_non_ed25519`
    - `crypto::tests::peer_pin_set_enforces_pin_and_revocation_precedence`
    - `crypto::tests::empty_pin_set_fails_closed_for_client_and_server_configs`
    - `crypto::tests::mutual_verifiers_enforce_pin_and_tls13_signatures_and_reject_tls12`
    - `crypto::tests::ephemeral_secrets_match_across_peers_and_zeroize_real_bytes`
    - `vault::tests::in_memory_vault_identity_crud_and_validation`
    - `vault::tests::in_memory_vault_pins_and_revokes_peers`
- `cargo clippy --manifest-path desktop-app/Cargo.toml -p modorid-transport --all-targets -- -D warnings`: ✅ Exit 0 (0 crate warnings/errors).
- `cargo tree --manifest-path desktop-app/Cargo.toml -p modorid-transport -e features -i rustls`: ✅ Confirmed resolved `rustls v0.23.49` features are strictly `log`, `logging`, `ring`, `std` (no `tls12`, no `aws_lc_rs`, no `prefer-post-quantum`).
- `Select-String '\bunsafe\b'` on `crypto.rs` and `vault.rs`: ✅ 0 matches.
- `git status --short`: ✅ Only planned files (`desktop-app/Cargo.toml`, `desktop-app/Cargo.lock`, `desktop-app/crates/modorid-transport/Cargo.toml`, `desktop-app/crates/modorid-transport/src/{error.rs,lib.rs,crypto.rs,vault.rs}`) plus `.gsd/phases/2/1-SUMMARY.md` modified/created.

## Deviations Applied
- `[Rule 2 - Missing Critical]` Added `SharedSecret::was_contributory()` check in `EphemeralKeyPair::derive_session_secrets` (rejects all-zero/low-order X25519 peer public keys) and explicit unit test assertion.
- `[Rule 2 - Missing Critical]` Verified outer X.509 `Certificate` ends cleanly with `signatureAlgorithm` (`SEQUENCE`) + `signatureValue` (`BIT STRING`) in `extract_ed25519_public_key_from_cert_der`, and rejected unexpected non-empty `intermediates` chains in `verify_pinned_cert`.
- `[Rule 2 - Missing Critical]` Filtered `provider.cipher_suites` to `SupportedCipherSuite::Tls13(_)` in `tls13_crypto_provider()` as defense in depth against Cargo feature unification re-enabling `rustls/tls12`.
- `[Rule 3 - Blocking]` `DigitallySignedStruct::new` is `pub(crate)` in `rustls v0.23.49`; added a test-only `build_dss` helper using the public `rustls::internal::msgs::codec::{Codec, Reader}` wire decoder.
- `[Rule 3 - Blocking]` Added scoped `#[allow(deprecated)]` on `rustls::crypto::ring::default_provider()` due to `rustls 0.23.48+` deprecating non-PQ `ring`.
- `[Rule 1 - Bug]` Fixed 2 clippy lints (`clippy::for_kv_map` in `vault.rs`, `clippy::cloned_ref_to_slice_refs` in `crypto.rs` test) before final pass.

## Deferred / Follow-Up Notes
- `DeviceIdentity::clone_key_der()` passes an owned `PrivateKeyDer::Pkcs8(Vec<u8>)` to `rustls` config builders (which own and drop it without guaranteed zeroization). `DeviceIdentity` itself stores `pkcs8_der` in `Zeroizing<Vec<u8>>` and `export_pkcs8_der()` returns `Zeroizing<Vec<u8>>`.
- `build_quic_client_config` / `build_quic_server_config` happy-path end-to-end handshake will be exercised in Plan 2.3 (`quic.rs` loopback integration tests).
- `rustls 0.23.48+` post-quantum deprecation note on `ring` can be revisited if/when a `windows-gnu`-friendly PQ provider ships without MSVC/`aws-lc-rs` friction.
- `modorid-transport` workspace-check note: `bytes`, `serde`, `serde_json` emit `cargo::unused_workspace_dependencies` warnings only when running cargo scoped to `-p modorid-transport`.

## Files Changed
- `desktop-app/Cargo.toml` — Documented verified `ring` backend probe and added workspace crypto deps (`getrandom`, `hkdf`, `quinn`, `rcgen`, `ring`, `rustls`, `sha2`, `subtle`, `x25519-dalek`, `zeroize`).
- `desktop-app/Cargo.lock` — Updated lockfile (69 packages added).
- `desktop-app/crates/modorid-transport/Cargo.toml` — Wired new workspace crypto deps into `modorid-transport`.
- `desktop-app/crates/modorid-transport/src/error.rs` — Added 10 secret-free Level 2 `TransportError` variants.
- `desktop-app/crates/modorid-transport/src/crypto.rs` — New module: constants, hex/CSPRNG helpers, strict RFC 8410 Ed25519 SPKI/X.509 DER parser, `DeviceIdentity`, constant-time `PeerPinSet`, mutual TLS 1.3 `PinnedServerCertVerifier`/`PinnedClientCertVerifier`, QUIC config builders, `EphemeralKeyPair`/`EphemeralSessionSecrets` with byte-checked `zeroize`, and 6 unit tests.
- `desktop-app/crates/modorid-transport/src/vault.rs` — New module: `KeyVault` trait (`CON-03`), `InMemoryKeyVault` with `Zeroizing` storage wiped on delete/drop, and 2 unit tests.
- `desktop-app/crates/modorid-transport/src/lib.rs` — Exported `crypto` and `vault` modules and public re-exports.
- `.gsd/phases/2/1-SUMMARY.md` — Execution summary.

## Suggested Commit Messages
1. `feat(phase-2): lock ring TLS 1.3 QUIC backend and extend TransportError`
   - Files: `desktop-app/Cargo.toml`, `desktop-app/Cargo.lock`, `desktop-app/crates/modorid-transport/Cargo.toml`, `desktop-app/crates/modorid-transport/src/error.rs`
2. `feat(phase-2): implement Ed25519 pinning, TLS 1.3 verifiers, and X25519 zeroized secrets`
   - Files: `desktop-app/crates/modorid-transport/src/crypto.rs`
3. `feat(phase-2): add KeyVault boundary, InMemoryKeyVault, and modorid-transport exports`
   - Files: `desktop-app/crates/modorid-transport/src/vault.rs`, `desktop-app/crates/modorid-transport/src/lib.rs`, `.gsd/phases/2/1-SUMMARY.md`
