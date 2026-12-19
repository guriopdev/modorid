use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use zeroize::{Zeroize, Zeroizing};

use crate::crypto::ED25519_PUBLIC_KEY_LEN;
use crate::TransportError;

/// Hardware/OS-backed key storage abstraction (`CON-03`).
///
/// Production desktop builds plug in the Phase 4 OS Credential Vault adapter here
/// (Windows DPAPI-backed Credential Vault primary, macOS Keychain and Linux Secret Service
/// portable adapters). Implementations must never persist plaintext private keys to disk.
pub trait KeyVault: Send + Sync {
    /// Stores PKCS#8-encoded long-term Ed25519 identity key material for `account_id`.
    fn store_identity_pkcs8(
        &self,
        account_id: &str,
        pkcs8_der: &[u8],
    ) -> Result<(), TransportError>;

    /// Loads PKCS#8-encoded identity key material wrapped in `Zeroizing`.
    fn load_identity_pkcs8(
        &self,
        account_id: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, TransportError>;

    /// Deletes and wipes stored identity key material for `account_id`.
    fn delete_identity(&self, account_id: &str) -> Result<(), TransportError>;

    /// Stores a pinned peer's raw 32-byte Ed25519 public key under `peer_id`.
    fn store_pinned_peer(
        &self,
        peer_id: &str,
        ed25519_pub: [u8; ED25519_PUBLIC_KEY_LEN],
    ) -> Result<(), TransportError>;

    /// Returns all pinned peer public keys currently stored in the vault.
    fn load_pinned_peers(&self) -> Result<Vec<[u8; ED25519_PUBLIC_KEY_LEN]>, TransportError>;

    /// Permanently adds `ed25519_pub` to the revocation denylist.
    fn revoke_peer(&self, ed25519_pub: [u8; ED25519_PUBLIC_KEY_LEN]) -> Result<(), TransportError>;

    /// Returns all revoked peer public keys currently recorded in the vault.
    fn load_revoked_peers(&self) -> Result<Vec<[u8; ED25519_PUBLIC_KEY_LEN]>, TransportError>;
}

#[derive(Default)]
struct VaultState {
    identities: BTreeMap<String, Zeroizing<Vec<u8>>>,
    pinned_peers: BTreeMap<String, [u8; ED25519_PUBLIC_KEY_LEN]>,
    revoked_peers: Vec<[u8; ED25519_PUBLIC_KEY_LEN]>,
}

/// Volatile in-memory [`KeyVault`] adapter for unit and integration tests.
///
/// All stored PKCS#8 identity buffers are wrapped in [`Zeroizing`] and explicitly wiped
/// on deletion and drop. This adapter never writes secrets to disk.
#[derive(Default)]
pub struct InMemoryKeyVault {
    state: Mutex<VaultState>,
}

impl fmt::Debug for InMemoryKeyVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.state.lock() {
            Ok(guard) => f
                .debug_struct("InMemoryKeyVault")
                .field("identities", &guard.identities.len())
                .field("pinned_peers", &guard.pinned_peers.len())
                .field("revoked_peers", &guard.revoked_peers.len())
                .finish(),
            Err(_) => f.debug_struct("InMemoryKeyVault").finish_non_exhaustive(),
        }
    }
}

impl InMemoryKeyVault {
    /// Creates an empty in-memory vault.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, VaultState>, TransportError> {
        self.state
            .lock()
            .map_err(|_| TransportError::KeyVault("key vault mutex poisoned".to_owned()))
    }
}

impl Drop for InMemoryKeyVault {
    fn drop(&mut self) {
        if let Ok(state) = self.state.get_mut() {
            for secret in state.identities.values_mut() {
                secret.zeroize();
            }
            state.identities.clear();
            state.pinned_peers.clear();
            state.revoked_peers.clear();
        }
    }
}

fn validate_id(kind: &str, id: &str) -> Result<(), TransportError> {
    if id.trim().is_empty() {
        return Err(TransportError::KeyVault(format!(
            "{kind} identifier must not be empty"
        )));
    }
    Ok(())
}

impl KeyVault for InMemoryKeyVault {
    fn store_identity_pkcs8(
        &self,
        account_id: &str,
        pkcs8_der: &[u8],
    ) -> Result<(), TransportError> {
        validate_id("account", account_id)?;
        if pkcs8_der.is_empty() {
            return Err(TransportError::KeyVault(
                "identity PKCS#8 payload must not be empty".to_owned(),
            ));
        }
        let mut guard = self.lock()?;
        if let Some(mut previous) = guard
            .identities
            .insert(account_id.to_owned(), Zeroizing::new(pkcs8_der.to_vec()))
        {
            previous.zeroize();
        }
        Ok(())
    }

    fn load_identity_pkcs8(
        &self,
        account_id: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, TransportError> {
        validate_id("account", account_id)?;
        let guard = self.lock()?;
        Ok(guard.identities.get(account_id).cloned())
    }

    fn delete_identity(&self, account_id: &str) -> Result<(), TransportError> {
        validate_id("account", account_id)?;
        let mut guard = self.lock()?;
        if let Some(mut removed) = guard.identities.remove(account_id) {
            removed.zeroize();
        }
        Ok(())
    }

    fn store_pinned_peer(
        &self,
        peer_id: &str,
        ed25519_pub: [u8; ED25519_PUBLIC_KEY_LEN],
    ) -> Result<(), TransportError> {
        validate_id("peer", peer_id)?;
        let mut guard = self.lock()?;
        guard.pinned_peers.insert(peer_id.to_owned(), ed25519_pub);
        Ok(())
    }

    fn load_pinned_peers(&self) -> Result<Vec<[u8; ED25519_PUBLIC_KEY_LEN]>, TransportError> {
        let guard = self.lock()?;
        Ok(guard.pinned_peers.values().copied().collect())
    }

    fn revoke_peer(&self, ed25519_pub: [u8; ED25519_PUBLIC_KEY_LEN]) -> Result<(), TransportError> {
        let mut guard = self.lock()?;
        if !guard.revoked_peers.contains(&ed25519_pub) {
            guard.revoked_peers.push(ed25519_pub);
        }
        Ok(())
    }

    fn load_revoked_peers(&self) -> Result<Vec<[u8; ED25519_PUBLIC_KEY_LEN]>, TransportError> {
        let guard = self.lock()?;
        Ok(guard.revoked_peers.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{DeviceIdentity, PeerPinSet};

    #[test]
    fn in_memory_vault_identity_crud_and_validation() {
        let vault = InMemoryKeyVault::new();
        let identity = DeviceIdentity::generate().expect("generate identity");
        let pkcs8 = identity.export_pkcs8_der();

        assert!(vault.store_identity_pkcs8("", &pkcs8).is_err());
        assert!(vault.store_identity_pkcs8("   ", &pkcs8).is_err());
        assert!(vault.load_identity_pkcs8("").is_err());
        assert!(vault.delete_identity("").is_err());
        assert!(vault.store_identity_pkcs8("acct-1", &[]).is_err());

        assert!(vault
            .load_identity_pkcs8("acct-1")
            .expect("load missing")
            .is_none());

        vault
            .store_identity_pkcs8("acct-1", &pkcs8)
            .expect("store identity");
        let loaded = vault
            .load_identity_pkcs8("acct-1")
            .expect("load identity")
            .expect("present");
        assert_eq!(loaded.as_slice(), pkcs8.as_slice());

        let reloaded = DeviceIdentity::from_pkcs8_der(&loaded).expect("reload identity");
        assert_eq!(reloaded.public_key_bytes(), identity.public_key_bytes());

        // Debug output must not expose secret key material.
        let dbg = format!("{vault:?}");
        assert!(dbg.contains("identities: 1"));

        vault.delete_identity("acct-1").expect("delete identity");
        assert!(vault
            .load_identity_pkcs8("acct-1")
            .expect("load deleted")
            .is_none());
    }

    #[test]
    fn in_memory_vault_pins_and_revokes_peers() {
        let vault = InMemoryKeyVault::new();
        let phone = DeviceIdentity::generate().expect("phone");
        let tablet = DeviceIdentity::generate().expect("tablet");

        assert!(vault
            .store_pinned_peer("", phone.public_key_bytes())
            .is_err());
        assert!(vault
            .store_pinned_peer("\t", phone.public_key_bytes())
            .is_err());

        vault
            .store_pinned_peer("phone-1", phone.public_key_bytes())
            .expect("pin phone");
        vault
            .store_pinned_peer("tablet-1", tablet.public_key_bytes())
            .expect("pin tablet");

        let pinned = vault.load_pinned_peers().expect("load pinned");
        assert_eq!(pinned.len(), 2);

        vault
            .revoke_peer(phone.public_key_bytes())
            .expect("revoke phone");
        // Duplicate revoke is idempotent.
        vault
            .revoke_peer(phone.public_key_bytes())
            .expect("revoke phone again");

        let revoked = vault.load_revoked_peers().expect("load revoked");
        assert_eq!(revoked, vec![phone.public_key_bytes()]);

        let pin_set = PeerPinSet::with_revoked(pinned, revoked);
        assert!(!pin_set.is_trusted(&phone.public_key_bytes()));
        assert!(pin_set.is_trusted(&tablet.public_key_bytes()));
    }
}
