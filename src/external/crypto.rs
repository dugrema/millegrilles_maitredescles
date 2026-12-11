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
use millegrilles_common_rust::millegrilles_cryptographie::cle_x;
use millegrilles_common_rust::millegrilles_cryptographie::ksym::CleSecreteHybride;
use millegrilles_common_rust::millegrilles_cryptographie::x509::{AlgoClePQ, AlgoCleX, EnveloppePrivee};
use millegrilles_common_rust::multibase;
use millegrilles_common_rust::multibase::Base;
use millegrilles_common_rust::openssl::pkey::{Id, PKey, Public};
use millegrilles_common_rust::rand;
use millegrilles_common_rust::tracing::{info, warn};
use millegrilles_common_rust::v3::facades::message_outbound::MessageOutboundFacade;
use std::fmt::{Debug, Formatter};
use std::sync::{Arc, Mutex};

/// Capacites de chiffrement de l'instance — **declaration du certificat**
/// KeyMaster, verifiee contre les cles runtime au chargement
/// (`verifier_correspondance_cles_chiffrement`, fail-closed — gap G1).
///
/// Le certificat est la declaration autoritaire de ce que l'instance peut
/// reellement faire: l'entree locale Ksym est selectionnee depuis ces
/// capacites (`docs/ksym_cert_driven_protection.md` §3.3). L'entree backup
/// est une **politique** (toujours la cle de backup systeme X448 +
/// ML-KEM-1024) et ignore ces capacites.
#[derive(Clone, Copy, Debug)]
pub struct CapacitesChiffrement {
    /// Algorithme classique — extension X-Key (OID 1.2.3.4.7), verifiee
    /// egale a `private_encryption_key`.
    pub classical: AlgoCleX,
    /// Algorithme PQC — extension X-PQC-Key (OID 1.2.3.4.8), verifiee egale
    /// a `private_post_quantum_encryption_key`. `None` = certificat
    /// classique-seul (entree locale en wrap classique v2).
    pub pqc: Option<AlgoClePQ>,
}

/// Handler for the KeyMaster symmetric key (**Ksym**) — X448+ML-KEM-1024
/// hybrid key (D-017.6), used to encrypt/decrypt the `MaitreDesCles/cles`
/// table.
///
/// structfix issue 9 (DB doc §1.2): the key is **always** hybrid — the legacy
/// flat 32-byte variant (`KeyGenerationVersion::Legacy` / `ActiveKsymKey::Legacy`)
/// is removed (clean break, nothing to migrate). The persisted configuration
/// format is the flat shape: **local entries** version 2 (classical X-Key wrap
/// + PQC integrity binding), **backup entries** version 3 (true hybrid wrap —
/// D-037, decryption requires both backup private keys; renamed from `CA` —
/// see `ksym_storage` module docs). BinData throughout.
pub struct SymmetricEncryptionHandler {
    /// Enveloppe de la cle prive locale.
    /// Utiliser pour dechiffrer messages recus (e.g. cles a conserver).
    enveloppe_privee: Arc<EnveloppePrivee>,
    /// Cle symmetrique utilisee pour chiffrer/dechiffrer la table MaitreDesCles/cles.
    cle_symmetrique: Mutex<Option<CleSecreteHybride>>,
    /// Capacites de chiffrement declarees par le certificat (verifiees au
    /// chargement) — selection de l'entree locale (H1/H4).
    capacites: CapacitesChiffrement,
}

impl Clone for SymmetricEncryptionHandler {
    fn clone(&self) -> Self {
        let guard = self.cle_symmetrique.lock().expect("lock");
        let cle_secrete = guard.clone();
        Self {
            enveloppe_privee: self.enveloppe_privee.clone(),
            cle_symmetrique: Mutex::new(cle_secrete),
            capacites: self.capacites,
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
    pub fn with_certificate(enveloppe_privee: Arc<EnveloppePrivee>) -> Result<Self, CommonError> {
        // Ensure the certificate is for KeyMasters
        let is_keymaster = enveloppe_privee.enveloppe_pub.verifier_roles(
            vec![RolesCertificats::MaitreDesCles]).expect("Failure on verifier roles");
        if ! is_keymaster {
            return Err(CommonError::Str(
                "with_certificate: the certificate is not for KeyMasters (must be RolesCertificats::MaitreDesCles)"));
        }

        // H1/H4: derive the encryption capabilities from the certificate
        // (fail-closed) and log them — the certificate is the authoritative
        // declaration of what the instance can do.
        let capacites = verifier_capacites_chiffrement(&enveloppe_privee)?;
        info!("KeyMaster encryption capabilities: classical={} pqc={} — local Ksym entry: {}",
            capacites.classical.nom(),
            capacites.pqc.map(|p| p.nom()).unwrap_or("none"),
            if capacites.pqc.is_some() {
                "hybrid wrap v4 (pas encore implemente — wrap classique v2 en attendant, phase 2)"
            } else {
                "classical wrap v2 + PQC integrity binding"
            });

        Ok(Self {
            enveloppe_privee,
            cle_symmetrique: Mutex::new(None),
            capacites,
        })
    }

    pub fn fingerprint(&self) -> Result<String, CommonError> {
        Ok(self.enveloppe_privee.fingerprint()?)
    }

    /// Cle publique X de cette instance (X25519, X448, P-384 ou P-521) —
    /// dérivée de la cle privée de chiffrement de l'enveloppe
    /// (`private_encryption_key`, extension X-Key OID 1.2.3.4.7). Destination
    /// des entrées de configuration locales (DB doc §1.2).
    pub fn cle_x_publique(&self) -> Result<PKey<Public>, CommonError> {
        let private_encryption = &self.enveloppe_privee.private_encryption_key;
        let algo = private_encryption.algo;
        // Extraction adaptee a l'algorithme — les cles EC (P-384/P-521)
        // n'ont pas d'encodage raw OpenSSL (point SEC1 X||Y).
        let pub_raw = cle_x::cle_publique_brute(private_encryption.key.as_ref(), algo)?;
        cle_x::pkey_publique_depuis_brut(algo, &pub_raw)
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
                // F3 (review 2026-12-09): return Err instead of panicking — a
                // panic killed the consumer task silently. The Ksym is loaded
                // during startup (prepare_symmetric_key); messages arriving
                // before that point fail loud here instead.
                None => return Err(CommonError::Str(
                    "encrypt: cle symmetrique (Ksym) non chargee — KeyMaster pas encore initialise (prepare_symmetric_key)")),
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
    /// - **Backup entry** (version 3, D-037): **true hybrid wrap** for the
    ///   system backup public key (X448 + ML-KEM-1024, fetched from
    ///   CoreTopologie — fail closed D-021). The backup entry is the offline
    ///   recovery artifact: decryption requires **both** backup private keys
    ///   (D-022 restore path). Policy, not capability — the certificate plays
    ///   no role in its algorithm selection.
    /// - **Local entry** (version 2): wrapped for this instance's own X-Key
    ///   (`private_encryption_key`) — runtime-decryptable at startup. Stays
    ///   classical-only until certificates carry the X-PQC extension
    ///   (OID 1.2.3.4.8) — true hybrid local wrap (version 4) is selected
    ///   from the verified certificate capabilities
    ///   (`docs/ksym_cert_driven_protection.md` §3.3).
    pub async fn prepare_config_entries(
        &self,
        outbound: &MessageOutboundFacade,
    ) -> Result<(DocumentCleRechiffrage, DocumentCleRechiffrage), CommonError> {
        // Backup entry: system backup public key (X448 + ML-KEM-1024). The fetch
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

        let backup_entry = ksym_storage::preparer_entree_configuration_backup(
            &ksym,
            &backup_x_pub,
            &backup.pub_key_pq_raw,
            &backup.algo_pq,
            &backup.backup_key_id,
        )?;
        let local_entry = self.preparer_entree_locale()?;

        Ok((backup_entry, local_entry))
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

/// Derive the instance encryption capabilities from its certificate (H1/H4).
///
/// The correspondence between the certificate key extensions (X-Key OID
/// 1.2.3.4.7, X-PQC-Key OID 1.2.3.4.8) and the runtime private keys is
/// already verified at load time, fail-closed
/// (`EnveloppePrivee::verifier_correspondance` →
/// `verifier_correspondance_cles_chiffrement` — gap G1). This applies the
/// KeyMaster-specific policy on top:
///
/// - X-Key extension **required** (V2-only, D-029): a KeyMaster without it
///   cannot participate in V2 traffic at all — refuse to start.
/// - Cert declares X-PQC but no runtime ML-KEM key: fatal — enforced at load
///   time by the library check (nothing to repeat here).
/// - Runtime ML-KEM key but cert declares no X-PQC: warn (unused capability —
///   the certificate is authoritative; the local entry stays classical).
fn verifier_capacites_chiffrement(enveloppe_privee: &EnveloppePrivee) -> Result<CapacitesChiffrement, CommonError> {
    let x_key = enveloppe_privee.enveloppe_pub.get_x_key()?.ok_or_else(|| CommonError::Str(
        "verifier_capacites_chiffrement: le certificat KeyMaster n'a pas d'extension X-Key (OID 1.2.3.4.7) — requise (V2-only, D-029)"))?;

    let x_pqc = enveloppe_privee.enveloppe_pub.get_x_pqc_key()?;

    if x_pqc.is_none() && enveloppe_privee.private_post_quantum_encryption_key.is_some() {
        warn!("verifier_capacites_chiffrement: cle privee ML-KEM presente (MLKEMKEYFILE) mais le certificat n'a pas d'extension X-PQC-Key (OID 1.2.3.4.8) — capacite non utilisee, entree locale en wrap classique v2");
    }

    Ok(CapacitesChiffrement {
        classical: x_key.algo,
        pqc: x_pqc.map(|k| k.algo),
    })
}