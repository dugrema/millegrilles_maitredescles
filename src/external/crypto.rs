use crate::external::backup_key::recuperer_cle_publique_backup;
use crate::external::ksym_storage;
use crate::external::mongo::KEY_LOCAL;
use crate::models::{CleInterneChiffree, DocumentCleRechiffrage};
use millegrilles_common_rust::certificats::VerificateurPermissions;
use millegrilles_common_rust::chacha20poly1305::aead::{Aead, Nonce};
use millegrilles_common_rust::chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use millegrilles_common_rust::constantes::RolesCertificats;
use millegrilles_common_rust::error::Error as CommonError;
use millegrilles_common_rust::millegrilles_cryptographie::chiffrage::CleSecrete;
use millegrilles_common_rust::millegrilles_cryptographie::ksym::CleSecreteHybride;
use millegrilles_common_rust::millegrilles_cryptographie::x509::EnveloppePrivee;
use millegrilles_common_rust::multibase;
use millegrilles_common_rust::multibase::Base;
use millegrilles_common_rust::openssl::pkey::{Id, PKey, Public};
use millegrilles_common_rust::rand;
use millegrilles_common_rust::v3::facades::message_outbound::MessageOutboundFacade;
use std::fmt::{Debug, Formatter};
use std::sync::{Arc, Mutex};

/// Handler for the KeyMaster symmetric key (**Ksym**) — X448+ML-KEM-1024
/// hybrid key (D-017.6), used to encrypt/decrypt the `MaitreDesCles/cles`
/// table.
///
/// structfix issue 9 (DB doc §1.2): the key is **always** hybrid — the legacy
/// flat 32-byte variant (`KeyGenerationVersion::Legacy` / `ActiveKsymKey::Legacy`)
/// is removed (clean break, nothing to migrate). The persisted configuration
/// format is the flat shape: **local entries** version 2 (classical X-Key wrap
/// + PQC integrity binding), **CA entries** version 3 (true hybrid wrap —
/// D-037, decryption requires both backup private keys). BinData throughout.
pub struct SymmetricEncryptionHandler {
    /// Enveloppe de la cle prive locale.
    /// Utiliser pour dechiffrer messages recus (e.g. cles a conserver).
    enveloppe_privee: Arc<EnveloppePrivee>,
    /// Cle symmetrique utilisee pour chiffrer/dechiffrer la table MaitreDesCles/cles.
    cle_symmetrique: Mutex<Option<CleSecreteHybride>>,
}

impl Clone for SymmetricEncryptionHandler {
    fn clone(&self) -> Self {
        let guard = self.cle_symmetrique.lock().expect("lock");
        let cle_secrete = guard.clone();
        Self {
            enveloppe_privee: self.enveloppe_privee.clone(),
            cle_symmetrique: Mutex::new(cle_secrete),
        }
    }
}

impl Debug for SymmetricEncryptionHandler {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let fingerprint = match self.fingerprint() {
            Ok(inner) => inner,
            Err(_e) => Err(std::fmt::Error{})?
        };
        f.write_str(format!("HandlerCleRechiffrage fingerprint={}", fingerprint).as_str())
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
        }
    }

    pub fn fingerprint(&self) -> Result<String, CommonError> {
        Ok(self.enveloppe_privee.fingerprint()?)
    }

    /// Cle publique X (X25519/X448) de cette instance — dérivée de la cle
    /// privée de chiffrement de l'enveloppe (`private_encryption_key`,
    /// extension X-Key OID 1.2.3.4.7). Destination des entrées de
    /// configuration locales (DB doc §1.2).
    pub fn cle_x_publique(&self) -> Result<PKey<Public>, CommonError> {
        let cle_privee = &self.enveloppe_privee.private_encryption_key.key;
        let id = cle_privee.id();
        if id != Id::X25519 && id != Id::X448 {
            return Err(CommonError::String(format!(
                "cle_x_publique: private_encryption_key n'est pas une cle ECDH (id {:?})", id)));
        }
        let pub_raw = cle_privee.raw_public_key()?;
        PKey::public_key_from_raw_bytes(&pub_raw, id)
            .map_err(|e| CommonError::String(format!("cle_x_publique: cle publique invalide : {:?}", e)))
    }

    pub fn is_ready(&self) -> bool {
        // Si on a un certificat, le rechiffreur est pret
        self.cle_symmetrique.lock().expect("lock").is_some()
    }

    /// Generate a new hybrid Ksym key (X448 + ML-KEM-1024) and set it active.
    pub fn generer_nouvelle_cle(&self) -> Result<(), CommonError> {
        let ksym = CleSecreteHybride::generer()
            .map_err(|e| CommonError::String(format!("generer_nouvelle_cle: keygen error: {:?}", e)))?;
        self.set_ksym(ksym)
    }

    /// Set the active Ksym key directly from a CleSecreteHybride.
    pub fn set_ksym(&self, key: CleSecreteHybride) -> Result<(), CommonError> {
        let mut guard = self.cle_symmetrique.lock().expect("lock");
        *guard = Some(key);
        Ok(())
    }

    /// Load the active Ksym from a local MongoDB configuration entry
    /// (DB doc §1.2 flat format). Decryption uses the instance X-Key
    /// (`private_encryption_key`) — the classical wrap target of local entries.
    pub fn charger_ksym(&self, doc: &DocumentCleRechiffrage) -> Result<(), CommonError> {
        let ksym = ksym_storage::dechiffrer_entree_configuration(
            doc,
            &self.enveloppe_privee.private_encryption_key.key,
        )?;
        self.set_ksym(ksym)?;
        Ok(())
    }

    pub fn encrypt(&self, cle: &[u8]) -> Result<CleInterneChiffree, CommonError> {
        let (nonce, ciphertext) = {
            let guard = self.cle_symmetrique.lock().expect("lock");
            match guard.as_ref() {
                Some(ksym) => {
                    let chacha_key = ksym.chacha_key;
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
            Some(ksym) => {
                let chacha_key = ksym.chacha_key;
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

    /// Prepare a flat Ksym configuration entry (DB doc §1.2, version 2) for
    /// the given recipient X key, with the supplied identity fields.
    pub fn preparer_entree(
        &self,
        destinataire_x_pub: &PKey<Public>,
        type_: &str,
        instance_id: &str,
        fingerprint: Option<&str>,
    ) -> Result<DocumentCleRechiffrage, CommonError> {
        let guard = self.cle_symmetrique.lock().expect("lock");
        let ksym = match guard.as_ref() {
            Some(ks) => ks.clone(),
            _ => return Err(CommonError::Str("preparer_entree: no Ksym key loaded"))?,
        };
        drop(guard);

        ksym_storage::preparer_entree_configuration(
            &ksym, type_, instance_id, fingerprint, destinataire_x_pub,
        )
    }

    /// Prepare a local-type Ksym configuration entry (DB doc §1.2) wrapped
    /// for this instance's own X-Key, with the envelope identity fields.
    pub fn preparer_entree_locale(&self) -> Result<DocumentCleRechiffrage, CommonError> {
        let local_x_pub = self.cle_x_publique()?;
        let instance_id = self.enveloppe_privee.enveloppe_pub.get_common_name()?;
        let fingerprint = self.enveloppe_privee.fingerprint()?;
        self.preparer_entree(&local_x_pub, KEY_LOCAL, instance_id.as_str(), Some(fingerprint.as_str()))
    }

    /// Prepare the bootstrap Ksym configuration entries (DB doc §1.2):
    /// - **CA entry** (version 3, D-037): **true hybrid wrap** for the system
    ///   backup public key (X448 + ML-KEM-1024, fetched from CoreTopologie —
    ///   fail closed D-021). The CA entry is the offline recovery artifact:
    ///   decryption requires **both** backup private keys (D-022 restore path).
    /// - **Local entry** (version 2): wrapped for this instance's own X-Key
    ///   (`private_encryption_key`) — runtime-decryptable at startup. Stays
    ///   classical-only until certificates carry the X-PQC extension
    ///   (OID 1.2.3.4.8) — see `docs/keymaster_review_20261209.md` §5.2.
    pub async fn prepare_config_entries(
        &self,
        outbound: &MessageOutboundFacade,
    ) -> Result<(DocumentCleRechiffrage, DocumentCleRechiffrage), CommonError> {
        // CA entry: system backup public key (X448 + ML-KEM-1024). The fetch
        // validates `algo_classical == "x448"` fail-closed (§11.4 gate) and
        // cross-checks `backupKeyId` locally; both public halves and the key
        // id come from the response material, never hard-coded.
        let backup = recuperer_cle_publique_backup(outbound).await?;
        let backup_x_pub = PKey::public_key_from_raw_bytes(&backup.pub_key_classical_raw, Id::X448)
            .map_err(|e| CommonError::String(format!("prepare_config_entries: cle X448 de backup invalide : {:?}", e)))?;

        let ksym = {
            let guard = self.cle_symmetrique.lock().expect("lock");
            match guard.as_ref() {
                Some(ks) => ks.clone(),
                _ => return Err(CommonError::Str("prepare_config_entries: no Ksym key loaded"))?,
            }
        };

        let ca_entry = ksym_storage::preparer_entree_configuration_ca(
            &ksym,
            &backup_x_pub,
            &backup.pub_key_pq_raw,
            &backup.algo_pq,
            &backup.backup_key_id,
        )?;
        let local_entry = self.preparer_entree_locale()?;

        Ok((ca_entry, local_entry))
    }

    /// Securely destroy the active Ksym key from memory.
    pub fn detruire_ksym(&self) {
        let mut guard = self.cle_symmetrique.lock().expect("lock");
        if let Some(ref mut ksym) = *guard {
            ksym_storage::detruire_ksym_hybride(ksym);
        }
        *guard = None;
    }
}