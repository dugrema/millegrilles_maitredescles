//! Ksym storage — flat configuration entries (DB doc §1.2, issue 9),
//! encrypt/decrypt, and secure destruction.
//!
//! The serialized Ksym (`CleSecreteHybride`) is protected at rest, with two
//! entry types discriminated by `version`:
//!
//! - **Local entries** (version 2): classical wrap for the KeyMaster's own
//!   X key (`private_encryption_key`, runtime-decryptable at startup —
//!   `chiffrer_asymmetrique_x_large`, blob `[eph_pub][nonce: 24][ct+tag]`)
//!   plus a PQC **integrity binding** (`pqc_key.ct`/`pqc_key.ss`: ML-KEM-1024
//!   encapsulation for Ksym's own public key, warn-on-mismatch — the
//!   classical path is authoritative). The algorithms are selected from the
//!   KeyMaster certificate (X-Key OID 1.2.3.4.7, X-PQC-Key OID 1.2.3.4.8 —
//!   verified against the runtime keys at load, fail-closed); a **true hybrid
//!   local wrap** (version 4) lands with the X-PQC certificate issuance —
//!   `docs/ksym_cert_driven_protection.md` §3.3.
//! - **Backup entries** (version 3, D-037): **true hybrid wrap** for the
//!   system backup key — ephemeral X448 ECDH + ML-KEM-1024 encapsulation,
//!   `data_key = BLAKE2s-256(shared_x448 || shared_mlkem)` (§11.3
//!   `kdf_backup`). Decryption **requires both** backup private keys
//!   (fail-closed by construction — no classical-only fallback exists);
//!   this is the offline recovery artifact (D-022). The entry is **policy,
//!   not capability**: always the system backup key (X448 + ML-KEM-1024 from
//!   CoreTopologie), never cert-driven.
//!
//! **Rename `CA` → `backup`** (2026-12-10): the second entry type was
//! historically named `CA` ("Ksym encrypted for the root CA's Ed25519 key",
//! the removed «Coup D'Oeil» mediation). Since D-035/D-037 it is wrapped for
//! the **system backup key** and has nothing to do with the root CA
//! certificate — and "CA" collides with the KeyMaster's *registry role*
//! (`MaitreDesClesCAServiceImpl`, `MaitreDesCles/CA/cles`). The `type`/
//! `instance_id` values are renamed to `"backup"` by a startup migration
//! (`flow/migration.rs`); the wrap material is untouched (regenerating would
//! orphan the live Ksym).
//!
//! The legacy `cle` field (Ed25519 wrap — dual-use banned) and the nested
//! `cle_hybride` structure are gone; nothing is migrated (clean break, dev1
//! rebuilt from scratch).
//!
//! See [`rust_ksym_hybrid`](../../../docs/rust_ksym_hybrid.md) for the full
//! design, `docs/keymaster_db_data_structures.md` §1.2 for the document
//! shape, `docs/keymaster_review_20261209.md` §5 for the D-037 revision, and
//! `docs/ksym_cert_driven_protection.md` for the certificate-driven design.

use millegrilles_common_rust::error::Error as CommonError;
use millegrilles_common_rust::millegrilles_cryptographie::cle_entree::{
    chiffrer_payload_backup, dechiffrer_payload_backup,
};
use millegrilles_common_rust::millegrilles_cryptographie::cle_x;
use millegrilles_common_rust::millegrilles_cryptographie::kem::MlkemParam;
use millegrilles_common_rust::millegrilles_cryptographie::ksym::{
    CleSecreteHybride, encapsuler_ksym, decapsuler_ksym,
    chiffrer_asymmetrique_x_large, dechiffrer_asymmetrique_x_large,
};
use millegrilles_common_rust::openssl::pkey::{HasPublic, PKey, PKeyRef, Private, Public};
use millegrilles_common_rust::tracing::{error, info, warn};

use crate::external::mongo::KEY_BACKUP;
use crate::models::{DocumentCleRechiffrage, PqcKsymWrap};

/// ML-KEM parameter used for Ksym (always 1024 for 256-bit PQC security).
const MLKEM_PARAM: MlkemParam = MlkemParam::Mlkem1024;

/// Marqueur de format du document de configuration plat — entrées **locales**
/// (DB doc §1.2/§1.4): wrap classique X-Key + liaison d'intégrité PQC.
pub const VERSION_FORMAT_PLAT: i32 = 2;

/// Marqueur de format des entrées **backup** — wrap hybride véritable D-037:
/// `data_key = BLAKE2s-256(shared_x448 || shared_mlkem)`, déchiffrement avec
/// les **deux** clefs privées de backup requis. (Anciennement nommé `CA` —
/// voir le rename `CA` → `backup` dans la doc du module.)
pub const VERSION_FORMAT_BACKUP_HYBRIDE: i32 = 3;

// ─── Algorithm stamping ────────────────────────────────────────────────────────

/// Nom de l'algorithme classique d'une cle X — estampillé depuis le matériel
/// de la cle lui-même (jamais codé en dur aval; champ `enc_algo`, DB doc §1.2).
/// Detection via [`cle_x::algo_depuis_cle`] (X25519, X448, P-384, P-521 — les
/// courbes EC sont discrminees par le groupe).
fn algo_cle_x<T: HasPublic>(cle: &PKeyRef<T>) -> Result<&'static str, CommonError> {
    Ok(cle_x::algo_depuis_cle(cle)?.nom())
}

// ─── Entry preparation ─────────────────────────────────────────────────────────

/// Prepare a **local** Ksym configuration entry (DB doc §1.2, version 2)
/// wrapped for the KeyMaster's own X key (`private_encryption_key`) —
/// decryptable at startup.
///
/// Backup entries use [`preparer_entree_configuration_backup`] instead (version 3,
/// true hybrid wrap, D-037).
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
    let enc_algo = algo_cle_x(destinataire_x_pub)?.to_string();
    let enc_key = chiffrer_asymmetrique_x_large(&serialized, destinataire_x_pub)
        .map_err(|e| CommonError::String(format!("ksym_storage: echec du wrap classique : {:?}", e)))?;

    // PQC path: ML-KEM-1024 encapsulation for Ksym's own ML-KEM public key.
    let payload = encapsuler_ksym(&ksym.pqckey_public_key_raw)
        .map_err(|e| CommonError::String(format!("ksym_storage: echec de l'encapsulation ML-KEM : {:?}", e)))?;

    Ok(DocumentCleRechiffrage {
        type_: type_.to_string(),
        instance_id: instance_id.to_string(),
        fingerprint: fingerprint.map(|s| s.to_string()),
        version: VERSION_FORMAT_PLAT,
        enc_key,
        enc_algo,
        pqc_key: PqcKsymWrap { ct: payload.pqckey_ct, ss: Some(payload.pqckey_shared_secret) },
        pqc_algo: MLKEM_PARAM.algo().to_string(),
        backup_key_id: None, // entrée locale — pas de cle de backup
    })
}

/// Prepare a **backup** Ksym configuration entry (version 3, D-037): true
/// hybrid wrap for the system backup key — `data_key = BLAKE2s-256(shared_x448
/// || shared_mlkem)` (§11.3), decryption requires **both** backup private keys
/// (fail-closed by construction). This is the offline recovery artifact
/// (D-022 restore path).
///
/// - `backup_x_pub` must be X448 (§11.4, validated by the primitive);
/// - `backup_pq_pub_raw` is the raw (non-SPKI) ML-KEM public key as
///   distributed by CoreTopologie;
/// - `backup_key_id` is stamped for the restore-time cross-check (fail-closed
///   against the provided backup private keys).
///
/// Algorithms are stamped from the key material / parsed parameter, never
/// hard-coded. There is no `pqc_key.ss` field: the shared secret is
/// re-derived at decapsulation and bound into the KDF (D-037).
pub fn preparer_entree_configuration_backup(
    ksym: &CleSecreteHybride,
    backup_x_pub: &PKey<Public>,
    backup_pq_pub_raw: &[u8],
    pqc_algo: &str,
    backup_key_id: &str,
) -> Result<DocumentCleRechiffrage, CommonError> {
    let serialized = ksym.serialiser();

    // Hybrid wrap (§11.3): ephemeral X448 ECDH + ML-KEM encapsulation for the
    // backup public keys; the AEAD key is derived from BOTH shared secrets.
    let enc_algo = algo_cle_x(backup_x_pub)?.to_string();
    let chiffre = chiffrer_payload_backup(&serialized, backup_x_pub, backup_pq_pub_raw, pqc_algo)
        .map_err(|e| CommonError::String(format!("ksym_storage: echec du wrap hybride backup : {:?}", e)))?;

    Ok(DocumentCleRechiffrage {
        type_: KEY_BACKUP.to_string(),
        instance_id: KEY_BACKUP.to_string(),
        fingerprint: None,
        version: VERSION_FORMAT_BACKUP_HYBRIDE,
        // [eph_pub_x448][nonce: 12][ct+tag]
        enc_key: chiffre.blob,
        enc_algo,
        // D-037: ct seul — le secret partagé est re-dérivé à la décapsulation.
        pqc_key: PqcKsymWrap { ct: chiffre.enc_pqc, ss: None },
        pqc_algo: chiffre.pqc_algo,
        backup_key_id: Some(backup_key_id.to_string()),
    })
}

// ─── Entry decryption ──────────────────────────────────────────────────────────

/// Decrypt a **local** Ksym configuration entry (version 2) with the recipient
/// X private key (the instance's own X-Key) and verify the PQC integrity
/// binding (warn-only — the classical path is authoritative).
///
/// Backup entries use [`dechiffrer_entree_configuration_backup`] instead (version 3,
/// true hybrid wrap requiring both backup private keys, D-037).
pub fn dechiffrer_entree_configuration(
    doc: &DocumentCleRechiffrage,
    destinataire_x_priv: &PKey<Private>,
) -> Result<CleSecreteHybride, CommonError> {
    if doc.version != VERSION_FORMAT_PLAT {
        return Err(CommonError::String(format!(
            "ksym_storage: format de configuration inattendu (version {} — attendu {} pour une entree locale); aucune migration legacy (DB doc §1.2)",
            doc.version, VERSION_FORMAT_PLAT)));
    }

    // Sanity check: the persisted algorithm must match the recipient key curve.
    let algo_attendu = algo_cle_x(destinataire_x_priv)?;
    if doc.enc_algo != algo_attendu {
        return Err(CommonError::String(format!(
            "ksym_storage: enc_algo '{}' inattendu pour cette cle (attendu '{}')",
            doc.enc_algo, algo_attendu)));
    }

    // Version 2 shape: the integrity binding material (ss) must be present.
    let ss_attendu = match doc.pqc_key.ss.as_ref() {
        Some(ss) => ss.clone(),
        None => {
            return Err(CommonError::Str(
                "ksym_storage: entree locale version 2 malformee — pqc_key.ss absent"));
        }
    };

    // Classical path
    let serialized = dechiffrer_asymmetrique_x_large(&doc.enc_key, destinataire_x_priv)
        .map_err(|e| CommonError::String(format!("ksym_storage: echec du dechiffrement classique : {:?}", e)))?;

    let ksym = CleSecreteHybride::deserialiser(&serialized).map_err(|e| {
        error!("Ksym: erreur de deserialisation apres dechiffrement reussi: {:?}", e);
        CommonError::Str("Ksym: deserialisation echouee apres dechiffrement")
    })?;

    // PQC path: integrity verification (warn-only — the classical path is authoritative)
    verifier_chemin_pqc(&doc.pqc_key.ct, &ss_attendu, &ksym);

    Ok(ksym)
}

/// Decrypt a **backup** Ksym configuration entry (version 3, D-037) with the
/// system backup secret keys — **both** private halves are required: the X448
/// ECDH and the ML-KEM decapsulation both feed the KDF
/// (`BLAKE2s-256(shared_x448 || shared_mlkem)`), so a missing or wrong key on
/// either side fails the AEAD tag. There is no classical-only fallback.
///
/// This is the restore path (D-022, offline recovery).
pub fn dechiffrer_entree_configuration_backup(
    doc: &DocumentCleRechiffrage,
    backup_x_priv: &PKey<Private>,
    backup_pq_priv: &PKeyRef<Private>,
) -> Result<CleSecreteHybride, CommonError> {
    if doc.version != VERSION_FORMAT_BACKUP_HYBRIDE {
        return Err(CommonError::String(format!(
            "ksym_storage: format d'entree backup inattendu (version {} — attendu {}; les entrees backup v2 (wrap classique seul) ne sont plus supportees, D-037)",
            doc.version, VERSION_FORMAT_BACKUP_HYBRIDE)));
    }

    // Sanity check: the persisted algorithm must match the backup key.
    let algo_attendu = algo_cle_x(backup_x_priv)?;
    if doc.enc_algo != algo_attendu {
        return Err(CommonError::String(format!(
            "ksym_storage: enc_algo '{}' inattendu pour cette cle (attendu '{}')",
            doc.enc_algo, algo_attendu)));
    }

    // D-037 shape: the shared secret is re-derived at decapsulation — a stored
    // `ss` would be meaningless (and signals a foreign/malformed document).
    if doc.pqc_key.ss.is_some() {
        return Err(CommonError::Str(
            "ksym_storage: entree backup version 3 malformee — pqc_key.ss devrait etre absent (D-037)"));
    }

    // Validate the PQC algorithm against the stored name before decapsulation.
    MlkemParam::from_algo(&doc.pqc_algo).map_err(|e| CommonError::String(format!(
        "ksym_storage: pqc_algo '{}' invalide : {:?}", doc.pqc_algo, e)))?;

    // True hybrid decryption: both private keys feed the KDF — fail-closed.
    let serialized = dechiffrer_payload_backup(
        &doc.enc_key,
        &doc.pqc_key.ct,
        backup_x_priv,
        backup_pq_priv,
    ).map_err(|e| CommonError::String(format!(
        "ksym_storage: echec du dechiffrement hybride backup (les deux cles privees de backup sont requises) : {:?}", e)))?;

    let ksym = CleSecreteHybride::deserialiser(&serialized).map_err(|e| {
        error!("Ksym: erreur de deserialisation apres dechiffrement reussi: {:?}", e);
        CommonError::Str("Ksym: deserialisation echouee apres dechiffrement")
    })?;

    Ok(ksym)
}

/// Verify the PQC integrity binding (local entries, version 2): the
/// decapsulated shared secret (ML-KEM private key extracted from the decrypted
/// Ksym) must match the stored one. Warn-only — the classical path is
/// authoritative for local entries (D-035; backup entries no longer have this
/// path — D-037 enforces the hybrid construction structurally).
fn verifier_chemin_pqc(ct: &[u8], expected_ss: &[u8], ksym: &CleSecreteHybride) {
    let decapsulated_ss = match decapsuler_ksym(ct, &ksym.pqckey_private_key_pem) {
        Ok(ss) => ss,
        Err(e) => {
            error!("Ksym: verification PQC echouee — decapsulation impossible: {:?}", e);
            warn!("Ksym: continuation avec le chemin classique — materiel de configuration possiblement tampe");
            return;
        }
    };

    if decapsulated_ss == expected_ss {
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
    ksym.pqckey_private_key_pem.clear();
    // Note: public keys don't need zeroing (non-sensitive)
}

#[cfg(test)]
mod tests {
    use super::*;
    use millegrilles_common_rust::millegrilles_cryptographie::kem::generer_mlkem;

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
        assert_eq!(restored.pqckey_private_key_pem, ksym.pqckey_private_key_pem);
        assert_eq!(restored.x448_public_key, ksym.x448_public_key);
        assert_eq!(restored.chacha_key, ksym.chacha_key);
    }

    /// Mauvaise cle (courbe différente) → échec fail-closed.
    #[test]
    fn entree_configuration_mauvaise_cle_echoue() {
        let ksym = CleSecreteHybride::generer().expect("generer ksym");
        let pair_xkey = PKey::generate_x25519().expect("generate_x25519");
        let pair_x448 = PKey::generate_x448().expect("generate_x448");

        let doc = preparer_entree_configuration(&ksym, "local", "i", None, &cle_publique(&pair_xkey))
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

    /// Entrée locale v2 malformée (ss absent) → erreur explicite.
    #[test]
    fn entree_locale_v2_ss_absent_echoue() {
        let ksym = CleSecreteHybride::generer().expect("generer ksym");
        let pair = PKey::generate_x25519().expect("generate_x25519");

        let mut doc = preparer_entree_configuration(&ksym, "local", "i", None, &cle_publique(&pair))
            .expect("preparer");
        doc.pqc_key.ss = None;
        assert!(dechiffrer_entree_configuration(&doc, &pair).is_err());
    }

    // ── Entrée backup version 3 (D-037 — wrap hybride véritable) ────────────────

    /// Clefs de backup système (X448 + ML-KEM-1024), comme dans CoreTopologie.
    fn cles_backup() -> (PKey<Private>, PKey<Public>, PKey<Private>, Vec<u8>) {
        let backup_x_prive = PKey::generate_x448().expect("generate_x448");
        let backup_x_pub = cle_publique(&backup_x_prive);
        let (backup_pq_priv, _der, pub_raw) =
            generer_mlkem(MlkemParam::Mlkem1024).expect("generer mlkem");
        (backup_x_prive, backup_x_pub, backup_pq_priv, pub_raw)
    }

    /// Round-trip complet de l'entrée backup version 3: les deux cles privées de
    /// backup déchiffrent; champs estampillés depuis le matériel.
    #[test]
    fn entree_backup_v3_round_trip() {
        let ksym = CleSecreteHybride::generer().expect("generer ksym");
        let (backup_x_prive, backup_x_pub, backup_pq_priv, backup_pq_pub) = cles_backup();

        let doc = preparer_entree_configuration_backup(
            &ksym, &backup_x_pub, &backup_pq_pub, "mlkem-1024", "AbCdEfGhIjKlMnOpQrStUv",
        ).expect("preparer backup");

        assert_eq!(doc.version, VERSION_FORMAT_BACKUP_HYBRIDE);
        assert_eq!(doc.type_, "backup");
        assert_eq!(doc.instance_id, "backup");
        assert_eq!(doc.fingerprint, None);
        assert_eq!(doc.enc_algo, "x448"); // estampillé depuis la cle
        assert_eq!(doc.pqc_algo, "mlkem-1024");
        assert_eq!(doc.pqc_key.ss, None); // D-037: jamais stocké
        assert_eq!(doc.backup_key_id.as_deref(), Some("AbCdEfGhIjKlMnOpQrStUv"));
        // [eph_pub_x448: 56][nonce: 12][ct+tag: var]
        assert!(doc.enc_key.len() > 56 + 12 + 16);

        let restored = dechiffrer_entree_configuration_backup(
            &doc, &backup_x_prive, backup_pq_priv.as_ref(),
        ).expect("dechiffrer backup");
        assert_eq!(restored.x448_private_key, ksym.x448_private_key);
        assert_eq!(restored.pqckey_private_key_pem, ksym.pqckey_private_key_pem);
        assert_eq!(restored.x448_public_key, ksym.x448_public_key);
        assert_eq!(restored.chacha_key, ksym.chacha_key);
    }

    /// D-037 core property: la cle X448 seule ne suffit pas — mauvaise cle
    /// ML-KEM → échec AEAD (aucun chemin classique seul).
    #[test]
    fn entree_backup_v3_mauvaise_cle_mlkem_echoue() {
        let ksym = CleSecreteHybride::generer().expect("generer ksym");
        let (backup_x_prive, backup_x_pub, _backup_pq_priv, backup_pq_pub) = cles_backup();
        let (autre_pq_priv, _der, _raw) = generer_mlkem(MlkemParam::Mlkem1024).expect("generer mlkem");

        let doc = preparer_entree_configuration_backup(
            &ksym, &backup_x_pub, &backup_pq_pub, "mlkem-1024", "id1",
        ).expect("preparer backup");

        assert!(dechiffrer_entree_configuration_backup(&doc, &backup_x_prive, autre_pq_priv.as_ref()).is_err());
    }

    /// Mauvaise cle X448 → échec aussi (avec la bonne cle ML-KEM).
    #[test]
    fn entree_backup_v3_mauvaise_cle_x448_echoue() {
        let ksym = CleSecreteHybride::generer().expect("generer ksym");
        let (_backup_x_prive, backup_x_pub, backup_pq_priv, backup_pq_pub) = cles_backup();
        let autre_x_prive = PKey::generate_x448().expect("generate_x448");

        let doc = preparer_entree_configuration_backup(
            &ksym, &backup_x_pub, &backup_pq_pub, "mlkem-1024", "id1",
        ).expect("preparer backup");

        assert!(dechiffrer_entree_configuration_backup(&doc, &autre_x_prive, backup_pq_priv.as_ref()).is_err());
    }

    /// Entrée backup v2 (wrap classique seul, pré-D-037) → refus explicite.
    #[test]
    fn entree_backup_v2_refusee() {
        let ksym = CleSecreteHybride::generer().expect("generer ksym");
        let (backup_x_prive, backup_x_pub, backup_pq_priv, _backup_pq_pub) = cles_backup();

        let mut doc = preparer_entree_configuration(&ksym, "backup", "backup", None, &backup_x_pub)
            .expect("preparer v2");
        doc.version = 2; // wrap classique seul (ancien format)

        match dechiffrer_entree_configuration_backup(&doc, &backup_x_prive, backup_pq_priv.as_ref()) {
            Err(e) => assert!(e.to_string().contains("version 2"), "erreur inattendue: {}", e),
            Ok(_) => panic!("entree backup v2 devrait etre refusee (D-037)"),
        }
    }

    /// Entrée locale avec un document v3 → refus (dispatch par version).
    #[test]
    fn entree_locale_v3_refusee() {
        let ksym = CleSecreteHybride::generer().expect("generer ksym");
        let pair = PKey::generate_x25519().expect("generate_x25519");

        let mut doc = preparer_entree_configuration(&ksym, "local", "i", None, &cle_publique(&pair))
            .expect("preparer");
        doc.version = 3;
        assert!(dechiffrer_entree_configuration(&doc, &pair).is_err());
    }

    /// Wrap hybride backup vers une cle non-X448 → refus (§11.4).
    #[test]
    fn entree_backup_v3_rejet_non_x448() {
        let ksym = CleSecreteHybride::generer().expect("generer ksym");
        let pair_xkey = PKey::generate_x25519().expect("generate_x25519");

        assert!(preparer_entree_configuration_backup(
            &ksym, &cle_publique(&pair_xkey), &[0u8; 1568], "mlkem-1024", "id1",
        ).is_err());
    }
}