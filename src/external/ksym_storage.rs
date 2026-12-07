//! Ksym storage — flat configuration entries (DB doc §1.2, issue 9), hybrid
//! encrypt/decrypt, and secure destruction.
//!
//! The serialized Ksym (`CleSecreteHybride`) is protected at rest by two
//! independent paths:
//! - **Classical** (`enc_key` + `enc_algo`): asymmetric wrap for the
//!   recipient X key (`chiffrer_asymmetrique_x_large`) — local entries use
//!   the KeyMaster's own X key (`private_encryption_key`, runtime-decryptable),
//!   CA entries use the system backup key (X448 — decryption only by the
//!   operator holding the backup private key, D-022).
//! - **PQC** (`pqc_key.ct`/`pqc_key.ss` + `pqc_algo`): ML-KEM-1024
//!   encapsulation for Ksym's own ML-KEM public key — an integrity binding
//!   verified at decryption against the decapsulation result (the ML-KEM
//!   private key travels inside the classical-wrapped blob).
//!
//! The legacy `cle` field (Ed25519 wrap — dual-use banned) and the nested
//! `cle_hybride` structure are gone; nothing is migrated (V2-only clean
//! break, dev1 rebuilt from scratch).
//!
//! See [`rust_ksym_hybrid`](../../../docs/rust_ksym_hybrid.md) for the full
//! design and `docs/keymaster_db_data_structures.md` §1.2 for the document
//! shape.

use millegrilles_common_rust::error::Error as CommonError;
use millegrilles_common_rust::millegrilles_cryptographie::kem::MlkemParam;
use millegrilles_common_rust::millegrilles_cryptographie::ksym::{
    CleSecreteHybride, encapsuler_ksym, decapsuler_ksym,
    chiffrer_asymmetrique_x_large, dechiffrer_asymmetrique_x_large,
};
use millegrilles_common_rust::openssl::pkey::{Id, PKey, Private, Public};
use millegrilles_common_rust::tracing::{error, info, warn};

use crate::models::{DocumentCleRechiffrage, PqcKsymWrap};

/// ML-KEM parameter used for Ksym (always 1024 for 256-bit PQC security).
const MLKEM_PARAM: MlkemParam = MlkemParam::Mlkem1024;

/// Marqueur de format du document de configuration plat (DB doc §1.2/§1.4).
pub const VERSION_FORMAT_PLAT: i32 = 2;

// ─── Algorithm stamping ────────────────────────────────────────────────────────

/// Nom de l'algorithme classique d'une cle X — estampillé depuis le matériel
/// de la cle lui-même (jamais codé en dur aval; champ `enc_algo`, DB doc §1.2).
fn algo_cle_x(id: Id) -> Result<&'static str, CommonError> {
    match id {
        Id::X25519 => Ok("x25519"),
        Id::X448 => Ok("x448"),
        _ => Err(CommonError::Str("ksym_storage: la cle de wrap doit etre X25519 ou X448")),
    }
}

// ─── Entry preparation ─────────────────────────────────────────────────────────

/// Prepare a flat Ksym configuration entry (DB doc §1.2, version 2) for a
/// recipient X key.
///
/// - **Local entries**: `destinataire_x_pub` = le KeyMaster's own X key
///   (`private_encryption_key`) — decryptable at startup.
/// - **CA entries**: `destinataire_x_pub` = la cle publique de backup système
///   (X448) — decryptable only offline by the backup private key holder
///   (D-022 restore path).
///
/// The `enc_algo` value is stamped from the key material (never hard-coded);
/// the PQC material is an ML-KEM-1024 encapsulation for Ksym's own key
/// (integrity binding).
pub fn preparer_entree_configuration(
    ksym: &CleSecreteHybride,
    type_: &str,
    instance_id: &str,
    fingerprint: Option<&str>,
    destinataire_x_pub: &PKey<Public>,
) -> Result<DocumentCleRechiffrage, CommonError> {
    let serialized = ksym.serialiser();

    // Classical path: wrap for the recipient X key (curve dispatched from the
    // key; algorithm name stamped from the key material).
    let enc_algo = algo_cle_x(destinataire_x_pub.id())?.to_string();
    let enc_key = chiffrer_asymmetrique_x_large(&serialized, destinataire_x_pub)
        .map_err(|e| CommonError::String(format!("ksym_storage: echec du wrap classique : {:?}", e)))?;

    // PQC path: ML-KEM-1024 encapsulation for Ksym's own ML-KEM public key.
    let payload = encapsuler_ksym(&ksym.mlkem_public_key_raw)
        .map_err(|e| CommonError::String(format!("ksym_storage: echec de l'encapsulation ML-KEM : {:?}", e)))?;

    Ok(DocumentCleRechiffrage {
        type_: type_.to_string(),
        instance_id: instance_id.to_string(),
        fingerprint: fingerprint.map(|s| s.to_string()),
        version: VERSION_FORMAT_PLAT,
        enc_key,
        enc_algo,
        pqc_key: PqcKsymWrap { ct: payload.mlkem_ct, ss: payload.mlkem_shared_secret },
        pqc_algo: MLKEM_PARAM.algo().to_string(),
    })
}

// ─── Entry decryption ──────────────────────────────────────────────────────────

/// Decrypt a flat Ksym configuration entry with the recipient X private key
/// and verify the PQC integrity binding.
pub fn dechiffrer_entree_configuration(
    doc: &DocumentCleRechiffrage,
    destinataire_x_priv: &PKey<Private>,
) -> Result<CleSecreteHybride, CommonError> {
    if doc.version != VERSION_FORMAT_PLAT {
        return Err(CommonError::String(format!(
            "ksym_storage: format de configuration inattendu (version {} — attendu {}); aucune migration legacy (DB doc §1.2)",
            doc.version, VERSION_FORMAT_PLAT)));
    }

    // Sanity check: the persisted algorithm must match the recipient key curve.
    let algo_attendu = algo_cle_x(destinataire_x_priv.id())?;
    if doc.enc_algo != algo_attendu {
        return Err(CommonError::String(format!(
            "ksym_storage: enc_algo '{}' inattendu pour cette cle (attendu '{}')",
            doc.enc_algo, algo_attendu)));
    }

    // Classical path
    let serialized = dechiffrer_asymmetrique_x_large(&doc.enc_key, destinataire_x_priv)
        .map_err(|e| CommonError::String(format!("ksym_storage: echec du dechiffrement classique : {:?}", e)))?;

    let ksym = CleSecreteHybride::deserialiser(&serialized).map_err(|e| {
        error!("Ksym: erreur de deserialisation apres dechiffrement reussi: {:?}", e);
        CommonError::Str("Ksym: deserialisation echouee apres dechiffrement")
    })?;

    // PQC path: integrity verification (warn-only — the classical path is authoritative)
    verifier_chemin_pqc(doc, &ksym);

    Ok(ksym)
}

/// Verify the PQC integrity binding: the decapsulated shared secret (ML-KEM
/// private key extracted from the decrypted Ksym) must match the stored one.
fn verifier_chemin_pqc(doc: &DocumentCleRechiffrage, ksym: &CleSecreteHybride) {
    let decapsulated_ss = match decapsuler_ksym(&doc.pqc_key.ct, &ksym.mlkem_private_key_pem) {
        Ok(ss) => ss,
        Err(e) => {
            error!("Ksym: verification PQC echouee — decapsulation impossible: {:?}", e);
            warn!("Ksym: continuation avec le chemin classique — materiel de configuration possiblement tampe");
            return;
        }
    };

    if decapsulated_ss == doc.pqc_key.ss {
        info!("Ksym: hybrid verification OK — ML-KEM shared secret matches");
    } else {
        error!("Ksym: hybrid verification FAILED — ML-KEM shared secret mismatch! Possible key compromise.");
        warn!("Ksym: proceeding with classical path despite PQC verification failure");
    }
}

// ─── Destruction ──────────────────────────────────────────────────────────────

/// Securely destroy a Ksym hybrid key from memory.
///
/// Zeroes out sensitive fields and clears the PEM string.
pub fn detruire_ksym_hybride(ksym: &mut CleSecreteHybride) {
    // Zero out X448 private key
    ksym.x448_private_key.iter_mut().for_each(|b| *b = 0);
    // Zero out derived key
    ksym.chacha_key.iter_mut().for_each(|b| *b = 0);
    // Clear ML-KEM PEM
    ksym.mlkem_private_key_pem.clear();
    // Note: public keys don't need zeroing (non-sensitive)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cle_publique(pair: &PKey<Private>) -> PKey<Public> {
        let id = pair.id();
        PKey::public_key_from_raw_bytes(&pair.raw_public_key().expect("raw pub"), id).expect("public")
    }

    /// Round-trip complet de l'entrée plate (DB doc §1.2): préparation pour
    /// une cle X25519 → déchiffrement avec la cle privée correspondante,
    /// liaison d'intégrité PQC vérifiée.
    #[test]
    fn entree_configuration_round_trip_x25519() {
        let ksym = CleSecreteHybride::generer().expect("generer ksym");
        let pair = PKey::generate_x25519().expect("generate_x25519");

        let doc = preparer_entree_configuration(&ksym, "local", "instance-1", Some("fp1"), &cle_publique(&pair))
            .expect("preparer");
        assert_eq!(doc.version, VERSION_FORMAT_PLAT);
        assert_eq!(doc.enc_algo, "x25519");
        assert_eq!(doc.pqc_algo, "mlkem-1024");
        assert_eq!(doc.type_, "local");
        assert_eq!(doc.fingerprint.as_deref(), Some("fp1"));

        let restored = dechiffrer_entree_configuration(&doc, &pair).expect("dechiffrer");
        assert_eq!(restored.x448_private_key, ksym.x448_private_key);
        assert_eq!(restored.mlkem_private_key_pem, ksym.mlkem_private_key_pem);
        assert_eq!(restored.x448_public_key, ksym.x448_public_key);
        assert_eq!(restored.chacha_key, ksym.chacha_key);
    }

    /// Entrée CA (cle de backup X448): `enc_algo` estampillé depuis la cle.
    #[test]
    fn entree_configuration_round_trip_x448() {
        let ksym = CleSecreteHybride::generer().expect("generer ksym");
        let pair = PKey::generate_x448().expect("generate_x448");

        let doc = preparer_entree_configuration(&ksym, "CA", "CA", None, &cle_publique(&pair))
            .expect("preparer");
        assert_eq!(doc.enc_algo, "x448");
        assert_eq!(doc.type_, "CA");
        assert_eq!(doc.fingerprint, None);

        let restored = dechiffrer_entree_configuration(&doc, &pair).expect("dechiffrer");
        assert_eq!(restored.x448_private_key, ksym.x448_private_key);
    }

    /// Mauvaise cle (courbe différente) → échec fail-closed.
    #[test]
    fn entree_configuration_mauvaise_cle_echoue() {
        let ksym = CleSecreteHybride::generer().expect("generer ksym");
        let pair_x25519 = PKey::generate_x25519().expect("generate_x25519");
        let pair_x448 = PKey::generate_x448().expect("generate_x448");

        let doc = preparer_entree_configuration(&ksym, "local", "i", None, &cle_publique(&pair_x25519))
            .expect("preparer");
        // enc_algo "x25519" vs cle X448 → refus explicite avant déchiffrement.
        assert!(dechiffrer_entree_configuration(&doc, &pair_x448).is_err());
    }

    /// Format legacy (version != 2) → erreur explicite (rien à migrer).
    #[test]
    fn entree_configuration_version_legacy_echoue() {
        let ksym = CleSecreteHybride::generer().expect("generer ksym");
        let pair = PKey::generate_x25519().expect("generate_x25519");

        let mut doc = preparer_entree_configuration(&ksym, "local", "i", None, &cle_publique(&pair))
            .expect("preparer");
        doc.version = 1;
        match dechiffrer_entree_configuration(&doc, &pair) {
            Err(e) => assert!(e.to_string().contains("version 1"), "erreur inattendue: {}", e),
            Ok(_) => panic!("version 1 devrait etre refusée"),
        }
    }
}