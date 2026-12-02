use crate::external::ksym_storage;
use crate::models::{CleInterneChiffree, DocumentCleRechiffrage};
use millegrilles_common_rust::base64::engine::general_purpose::STANDARD_NO_PAD as base64_nopad;
use millegrilles_common_rust::certificats::VerificateurPermissions;
use millegrilles_common_rust::chacha20poly1305::aead::{Aead, Nonce};
use millegrilles_common_rust::chacha20poly1305::{ChaCha20Poly1305, KeyInit, XChaCha20Poly1305};
use millegrilles_common_rust::constantes::RolesCertificats;
use millegrilles_common_rust::error::Error as CommonError;
use millegrilles_common_rust::millegrilles_cryptographie::chiffrage::CleSecrete;
use millegrilles_common_rust::millegrilles_cryptographie::ksym::CleSecreteHybride;
use millegrilles_common_rust::millegrilles_cryptographie::x25519::{CleSecreteX25519, chiffrer_asymmetrique_ed25519, dechiffrer_asymmetrique_ed25519};
use millegrilles_common_rust::millegrilles_cryptographie::x509::EnveloppePrivee;
use millegrilles_common_rust::{multibase, rand};
use millegrilles_common_rust::multibase::Base;
use millegrilles_common_rust::openssl::pkey::{PKey, Public};
use std::fmt::{Debug, Formatter};
use std::sync::{Arc, Mutex};
use crate::external::mongo::KEY_LOCAL;

/// Version identifier for the Ksym key generation algorithm.
///
/// Tracks which key format is active in the handler, enabling
/// backward compatibility during the transition from flat 32-byte
/// keys to X448+ML-KEM-1024 hybrid keys (D-017.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyGenerationVersion {
    /// Legacy: flat 32-byte random key (CleSecreteX25519).
    Legacy,
    /// Hybrid: X448 + ML-KEM-1024 keypair (CleSecreteHybride).
    Hybrid,
}

impl KeyGenerationVersion {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::Hybrid => "hybrid",
        }
    }
}

/// Active key material — either legacy 32-byte or hybrid keypair.
#[derive(Clone)]
pub enum ActiveKsymKey {
    Legacy(CleSecreteX25519),
    Hybrid(CleSecreteHybride),
}

impl ActiveKsymKey {
    /// Get the XChaCha20Poly1305 32-byte key.
    pub fn chacha_key(&self) -> [u8; 32] {
        match self {
            Self::Legacy(ks) => ks.0,
            Self::Hybrid(ks) => ks.chacha_key,
        }
    }
}

pub struct SymmetricEncryptionHandler {
    /// Enveloppe de la cle prive locale.
    /// Utiliser pour dechiffrer messages recus (e.g. cles a conserver).
    enveloppe_privee: Arc<EnveloppePrivee>,
    /// Cle symmetrique utilisee pour chiffrer/dechiffrer la table MaitreDesCles/cles.
    /// Can be legacy (32-byte flat) or hybrid (X448+ML-KEM-1024).
    cle_symmetrique: Mutex<Option<ActiveKsymKey>>,
    /// Tracks which key generation algorithm is active.
    key_version: Mutex<KeyGenerationVersion>,
}

impl Clone for SymmetricEncryptionHandler {
    fn clone(&self) -> Self {
        let guard = self.cle_symmetrique.lock().expect("lock");
        let cle_secrete = match &*guard {
            Some(ActiveKsymKey::Legacy(inner)) => Some(ActiveKsymKey::Legacy(CleSecrete(inner.0))),
            Some(ActiveKsymKey::Hybrid(inner)) => Some(ActiveKsymKey::Hybrid(inner.clone())),
            None => None
        };
        let version = *self.key_version.lock().expect("lock");
        Self {
            enveloppe_privee: self.enveloppe_privee.clone(),
            cle_symmetrique: Mutex::new(cle_secrete),
            key_version: Mutex::new(version),
        }
    }
}

impl Debug for SymmetricEncryptionHandler {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let fingerprint = match self.fingerprint() {
            Ok(inner) => inner,
            Err(_e) => Err(std::fmt::Error{})?
        };
        let version = self.key_version();
        f.write_str(format!("HandlerCleRechiffrage fingerprint={} version={}", fingerprint, version.as_str()).as_str())
    }
}

impl SymmetricEncryptionHandler {
    pub fn with_certificate(enveloppe_privee: Arc<EnveloppePrivee>) -> Self {
        // Ensure the certificate is for KeyMasters
        let is_keymaster = enveloppe_privee.enveloppe_pub.verifier_roles(
            vec![RolesCertificats::MaitreDesCles]).expect("Failure on verifier roles");
        if ! is_keymaster {
            panic!("The certificate is not for KeyMasters (must be RolesCertificats::MaitreDesCles)");
        }

        Self {
            enveloppe_privee,
            cle_symmetrique: Mutex::new(None),
            key_version: Mutex::new(KeyGenerationVersion::Legacy),
        }
    }

    pub fn fingerprint(&self) -> Result<String, CommonError> {
        Ok(self.enveloppe_privee.fingerprint()?)
    }

    /// Get the CA's Ed25519 public key (for preparing hybrid config entries).
    pub fn get_ca_public_key(&self) -> Result<PKey<Public>, CommonError> {
        Ok(self.enveloppe_privee.enveloppe_ca.certificat.public_key()?)
    }

    /// Get the active key generation version.
    pub fn key_version(&self) -> KeyGenerationVersion {
        *self.key_version.lock().expect("lock")
    }

    /// Set the active key generation version.
    pub fn set_key_version(&self, version: KeyGenerationVersion) {
        *self.key_version.lock().expect("lock") = version;
    }

    pub fn is_ready(&self) -> bool {
        // Si on a un certificat, le rechiffreur est pret
        self.cle_symmetrique.lock().expect("lock").is_some()
    }

    /// Generate a new legacy flat key (32 bytes, backward-compatible).
    pub fn generate_new_key(&self) -> Result<(), CommonError> {
        // Generer une cle secrete 32 bytes pour chiffrage symmetrique
        let mut guard = self.cle_symmetrique.lock().expect("lock");
        *guard = Some(ActiveKsymKey::Legacy(CleSecrete::generer()));
        *self.key_version.lock().expect("lock") = KeyGenerationVersion::Legacy;
        Ok(())
    }

    /// Generate a new hybrid Ksym key (X448 + ML-KEM-1024).
    pub fn generate_new_hybrid_key(&self) -> Result<(), CommonError> {
        let ksym = CleSecreteHybride::generer()
            .map_err(|e| CommonError::String(format!("generate_new_hybrid_key: keygen error: {:?}", e)))?;
        let mut guard = self.cle_symmetrique.lock().expect("lock");
        *guard = Some(ActiveKsymKey::Hybrid(ksym));
        *self.key_version.lock().expect("lock") = KeyGenerationVersion::Hybrid;
        Ok(())
    }

    /// Get the encrypted key for legacy flat key (32 bytes, Ed25519 asymmetric).
    pub fn get_encrypted_key(&self, cle_publique: &PKey<Public>) -> Result<String, CommonError> {
        match self.cle_symmetrique.lock().expect("lock").as_ref() {
            Some(ActiveKsymKey::Legacy(inner)) => {
                let cle_symmetrique = &inner.0[..];
                let cle_chiffree = chiffrer_asymmetrique_ed25519(
                    cle_symmetrique, cle_publique)?;
                Ok(multibase::encode(Base::Base64, &cle_chiffree[..]))
            },
            _ => Err(CommonError::Str("get_encrypted_key: key not legacy format"))?,
        }
    }

    /// Get the self-encrypted key for legacy flat key.
    pub fn get_self_encrypted_key(&self) -> Result<DocumentCleRechiffrage, CommonError> {
        let public_certificate = self.enveloppe_privee.enveloppe_pub.as_ref();
        let instance_id = public_certificate.get_common_name()?;
        let local_fingerprint = public_certificate.fingerprint()?;
        let pubkey = public_certificate.certificat.public_key()?;
        let key = self.get_encrypted_key(&pubkey)?;

        Ok(DocumentCleRechiffrage {
            type_: KEY_LOCAL.to_string(),
            instance_id: instance_id.to_string(),
            fingerprint: Some(local_fingerprint.clone()),
            cle: key,
            ..Default::default()
        })
    }

    /// Set the key from an encrypted base64 string (legacy format).
    pub fn set_key<S>(&self, cle: S) -> Result<(), CommonError>
        where S: AsRef<str>
    {
        let cle = cle.as_ref();
        let enveloppe_privee = self.enveloppe_privee.as_ref();
        let cle_bytes = multibase::decode(cle)?;
        let cle_secrete = dechiffrer_asymmetrique_ed25519(&cle_bytes.1[..], &enveloppe_privee.cle_privee)?;
        let mut guard = self.cle_symmetrique.lock().expect("lock");
        *guard = Some(ActiveKsymKey::Legacy(cle_secrete));
        *self.key_version.lock().expect("lock") = KeyGenerationVersion::Legacy;

        Ok(())
    }

    /// Sets the legacy secret key directly.
    pub fn set_secret_key(&self, key: CleSecreteX25519) -> Result<(), CommonError> {
        let mut guard = self.cle_symmetrique.lock().expect("lock");
        *guard = Some(ActiveKsymKey::Legacy(key));
        *self.key_version.lock().expect("lock") = KeyGenerationVersion::Legacy;
        Ok(())
    }

    /// Set the hybrid key directly from a CleSecreteHybride.
    pub fn set_hybrid_key(&self, key: CleSecreteHybride) -> Result<(), CommonError> {
        let mut guard = self.cle_symmetrique.lock().expect("lock");
        *guard = Some(ActiveKsymKey::Hybrid(key));
        *self.key_version.lock().expect("lock") = KeyGenerationVersion::Hybrid;
        Ok(())
    }

    /// Load a hybrid Ksym key from a MongoDB config entry.
    ///
    /// Uses the classical path (Ed25519/X25519) for decryption.
    /// The ML-KEM component is extracted from the decrypted key for
    /// future PQC verification (not done at load time by default).
    pub fn load_hybrid_key_from_doc(
        &self,
        doc: &DocumentCleRechiffrage,
    ) -> Result<(), CommonError> {
        let enveloppe_privee = self.enveloppe_privee.as_ref();
        let ksym = ksym_storage::charger_ksym_hybride(
            doc,
            &enveloppe_privee.cle_privee,
            // ML-KEM PEM is not needed for initial loading — it's inside the Ksym
            "",
        )?;
        self.set_hybrid_key(ksym)?;
        Ok(())
    }

    pub fn encrypt(&self, cle: &[u8]) -> Result<CleInterneChiffree, CommonError> {
        let (nonce, ciphertext) = {
            let guard = self.cle_symmetrique.lock().expect("lock");
            match guard.as_ref() {
                Some(inner) => {
                    let chacha_key = inner.chacha_key();
                    let cipher = XChaCha20Poly1305::new((&chacha_key).into());
                    let mut nonce: [u8; 24] = [0u8; 24];
                    rand::fill(&mut nonce[..]);
                    let nonce = Nonce::<XChaCha20Poly1305>::from(nonce);
                    let ciphertext = match cipher.encrypt(&nonce, cle) {
                        Ok(inner) => inner,
                        Err(e) => Err(format!("maitredescles_volatil chiffrer_cle_secrete Erreur encrypt {:?}", e))?
                    };
                    (nonce, ciphertext)
                },
                None => panic!("Cle secrete non initialisee")
            }
        };

        let nonce_string: String = multibase::encode(Base::Base64, &nonce[..]);
        let cle_chiffree = multibase::encode(Base::Base64, &ciphertext[..]);

        Ok(CleInterneChiffree {cle: cle_chiffree, nonce: nonce_string})
    }

    pub fn decrypt(&self, cle: CleInterneChiffree) -> Result<CleSecrete<32>, CommonError> {
        let nonce = multibase::decode(cle.nonce)?;
        let cle_chiffree = multibase::decode(cle.cle)?;
        let mut nonce_bytes: [u8; 24] = [0u8; 24];
        nonce_bytes.copy_from_slice(&nonce.1[0..24]);
        let nonce = Nonce::<XChaCha20Poly1305>::from(nonce_bytes);

        let guard = self.cle_symmetrique.lock().expect("lock");
        match guard.as_ref() {
            Some(inner) => {
                let chacha_key = inner.chacha_key();
                let cipher = XChaCha20Poly1305::new((&chacha_key).into());
                let cle_secrete = match cipher.decrypt(&nonce, &cle_chiffree.1[..]) {
                    Ok(inner) => {
                        let mut buffer = [0u8; 32];
                        buffer.copy_from_slice(&inner[0..32]);
                        CleSecrete(buffer)
                    },
                    Err(e) => Err(format!("maitredescles_volatil chiffrer_cle_secrete Erreur decrypt {:?}", e))?
                };

                Ok(cle_secrete)
            },
            None => Err(CommonError::Str("Secret key not initialised"))
        }
    }

    /// Prepare Ksym MongoDB config entries — hybrid-aware.
    ///
    /// Returns local config entries appropriate for the active key version:
    /// - **Legacy**: returns a single legacy-format entry encrypted with the given public key
    /// - **Hybrid**: returns CA + local hybrid entries encrypted with dual-path (Ed25519/X25519 + ML-KEM)
    ///
    /// The `asymmetric_pub` should be the CA's Ed25519 public key for CA entries,
    /// or the KeyMaster's Ed25519 public key for local entries.
    pub fn prepare_config_entries(
        &self,
        asymmetric_pub: &PKey<Public>,
    ) -> Result<Vec<DocumentCleRechiffrage>, CommonError> {
        match self.key_version() {
            KeyGenerationVersion::Hybrid => {
                let (ca_entry, local_entry) = self.prepare_hybrid_config_entries(asymmetric_pub)?;
                Ok(vec![ca_entry, local_entry])
            },
            KeyGenerationVersion::Legacy => {
                let local_entry = self.get_self_encrypted_for_public_key(asymmetric_pub)?;
                Ok(vec![local_entry])
            },
        }
    }

    /// Prepare local-only Ksym config entries using the instance's own public key.
    ///
    /// This is a convenience wrapper around `prepare_config_entries` that uses
    /// the instance's Ed25519 public key from the private envelope. Used for
    /// repair scenarios where we want to create a local entry from an existing key.
    pub fn prepare_config_entries_for_self(&self) -> Result<Vec<DocumentCleRechiffrage>, CommonError> {
        let pub_key = self.enveloppe_privee.enveloppe_pub.certificat.public_key()?;
        self.prepare_config_entries(&pub_key)
    }

    /// Encrypt the active Ksym for a given public key — hybrid-aware.
    ///
    /// - **Legacy**: encrypts the 32-byte key with the given Ed25519 public key
    /// - **Hybrid**: returns the hybrid-encrypted local config entry
    pub fn get_encrypted_key_variant(&self, cle_publique: &PKey<Public>) -> Result<Vec<DocumentCleRechiffrage>, CommonError> {
        match self.key_version() {
            KeyGenerationVersion::Hybrid => {
                let guard = self.cle_symmetrique.lock().expect("lock");
                let ksym = match guard.as_ref() {
                    Some(ActiveKsymKey::Hybrid(ks)) => ks.clone(),
                    _ => return Err(CommonError::Str("get_encrypted_key_variant: no hybrid key loaded"))?,
                };
                drop(guard);

                let enveloppe_privee = self.enveloppe_privee.as_ref();
                let instance_id = enveloppe_privee.enveloppe_pub.get_common_name()?;
                let fingerprint = enveloppe_privee.fingerprint()?;
                let km_pub = enveloppe_privee.enveloppe_pub.certificat.public_key()?;

                // Prepare hybrid entries with the given public key (for local entry encryption)
                let local_entry = ksym_storage::preparer_ksym_hybride_entries(
                    &ksym, cle_publique, &km_pub, &instance_id, &fingerprint,
                )?;
                // Return only the local entry (index 1)
                Ok(vec![local_entry.1])
            },
            KeyGenerationVersion::Legacy => {
                let key = self.get_encrypted_key(cle_publique)?;
                let public_certificate = self.enveloppe_privee.enveloppe_pub.as_ref();
                let instance_id = public_certificate.get_common_name()?;
                let local_fingerprint = public_certificate.fingerprint()?;

                Ok(vec![DocumentCleRechiffrage {
                    type_: KEY_LOCAL.to_string(),
                    instance_id: instance_id.to_string(),
                    fingerprint: Some(local_fingerprint.clone()),
                    cle: key,
                    ..Default::default()
                }])
            },
        }
    }

    /// Encrypt the active Ksym for a given public key (legacy only helper).
    fn get_self_encrypted_for_public_key(
        &self,
        cle_publique: &PKey<Public>,
    ) -> Result<DocumentCleRechiffrage, CommonError> {
        let key = self.get_encrypted_key(cle_publique)?;
        let public_certificate = self.enveloppe_privee.enveloppe_pub.as_ref();
        let instance_id = public_certificate.get_common_name()?;
        let local_fingerprint = public_certificate.fingerprint()?;

        Ok(DocumentCleRechiffrage {
            type_: KEY_LOCAL.to_string(),
            instance_id: instance_id.to_string(),
            fingerprint: Some(local_fingerprint.clone()),
            cle: key,
            ..Default::default()
        })
    }

    /// Prepare hybrid Ksym MongoDB config entries (CA + local).
    /// Called during initial hybrid key generation.
    pub fn prepare_hybrid_config_entries(
        &self,
        ca_pub: &PKey<Public>,
    ) -> Result<(DocumentCleRechiffrage, DocumentCleRechiffrage), CommonError> {
        let guard = self.cle_symmetrique.lock().expect("lock");
        let ksym = match guard.as_ref() {
            Some(ActiveKsymKey::Hybrid(ks)) => ks.clone(),
            _ => return Err(CommonError::Str("prepare_hybrid_config_entries: no hybrid key loaded"))?,
        };
        drop(guard);

        let enveloppe_privee = self.enveloppe_privee.as_ref();
        let instance_id = enveloppe_privee.enveloppe_pub.get_common_name()?;
        let fingerprint = enveloppe_privee.fingerprint()?;
        let km_pub = enveloppe_privee.enveloppe_pub.certificat.public_key()?;

        ksym_storage::preparer_ksym_hybride_entries(
            &ksym, ca_pub, &km_pub, &instance_id, &fingerprint,
        )
    }

    /// Generate a new hybrid key and re-encrypt the local config entry.
    ///
    /// This is the first step of migration: swaps the in-memory key from
    /// legacy to hybrid. The symmetric_cles entries are NOT re-encrypted here —
    /// that requires a separate migration flow (decrypt with old key, re-encrypt
    /// with new key, save back).
    ///
    /// Returns the new hybrid config entries (local only, encrypted with
    /// this instance's Ed25519 key).
    pub fn generer_ksym_hybride_migration(&self) -> Result<DocumentCleRechiffrage, CommonError> {
        // Generate new hybrid key (replaces current key in memory)
        self.generate_new_hybrid_key()?;

        // Prepare local entry encrypted with this instance's Ed25519 key
        let enveloppe_privee = self.enveloppe_privee.as_ref();
        let instance_id = enveloppe_privee.enveloppe_pub.get_common_name()?;
        let fingerprint = enveloppe_privee.fingerprint()?;
        let km_pub = enveloppe_privee.enveloppe_pub.certificat.public_key()?;

        let (_, local_entry) = self.prepare_hybrid_config_entries(&km_pub)?;
        Ok(local_entry)
    }

    /// Securely destroy the active Ksym key from memory.
    pub fn detruire_ksym(&self) {
        let mut guard = self.cle_symmetrique.lock().expect("lock");
        if let Some(ref mut ksym) = *guard {
            match ksym {
                ActiveKsymKey::Hybrid(ks) => {
                    ksym_storage::detruire_ksym_hybride(ks);
                },
                ActiveKsymKey::Legacy(ks) => {
                    ks.0.iter_mut().for_each(|b| *b = 0);
                },
            }
        }
        *guard = None;
    }
}
