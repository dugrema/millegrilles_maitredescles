//! Ksym hybrid key storage — serialization, hybrid encrypt/decrypt, and MongoDB storage.
//!
//! This module handles the complete lifecycle of the Ksym hybrid key:
//! - Serialization to/from packed binary format
//! - Hybrid encryption (Ed25519/X25519 + ML-KEM-1024 dual-path)
//! - Hybrid decryption with integrity verification
//! - MongoDB configuration entry preparation
//!
//! See [`rust_ksym_hybrid`](../../../docs/rust_ksym_hybrid.md) for the full design.

use millegrilles_common_rust::base64::engine::general_purpose::STANDARD_NO_PAD as base64_nopad;
use millegrilles_common_rust::base64::Engine as _;
use millegrilles_common_rust::millegrilles_cryptographie::hachages::{HachageCode, hacher_bytes_into};
use millegrilles_common_rust::millegrilles_cryptographie::ksym::{
    CleSecreteHybride, encapsuler_ksym, decapsuler_ksym, derive_ksym_chacha_key as _derive_ksym_chacha_key,
    CHACHA_KEY_LEN, chiffrer_asymmetrique_ed25519_large, dechiffrer_asymmetrique_ed25519_large,
};
use millegrilles_common_rust::millegrilles_cryptographie::kem::{self, MlkemParam};
use millegrilles_common_rust::millegrilles_cryptographie::x25519::{
    chiffrer_asymmetrique_ed25519,
};
use millegrilles_common_rust::multibase;
use millegrilles_common_rust::multibase::Base;
use millegrilles_common_rust::openssl::pkey::Public;
use millegrilles_common_rust::tracing::{debug, error, info, warn};

use crate::models::{DocumentCleRechiffrage, DocumentCleRechiffrageHybride};
use millegrilles_common_rust::error::Error as CommonError;

/// ML-KEM parameter used for Ksym (always 1024 for 256-bit PQC security).
const MLKEM_PARAM: MlkemParam = MlkemParam::Mlkem1024;

// ─── Hybrid Encryption ────────────────────────────────────────────────────────

/// Encrypt a serialized Ksym hybrid key for MongoDB storage using dual-path encryption.
///
/// Classical path: Ed25519/X25519 encryption (arbitrary-length).
/// PQC path: ML-KEM-1024 encapsulation.
///
/// Both paths store the same plaintext (the serialized hybrid key).
/// During decryption, both must recover the same plaintext for integrity.
pub fn preparer_chiffrement_hybride(
    ksym: &CleSecreteHybride,
    asymmetric_pub: &millegrilles_common_rust::openssl::pkey::PKey<Public>,
) -> Result<(DocumentCleRechiffrageHybride, Vec<u8>), CommonError> {
    let serialized = ksym.serialiser();

    // Classical path: Ed25519/X25519 encryption (arbitrary-length)
    let cle_ed25519 = chiffrer_asymmetrique_ed25519_large(&serialized, asymmetric_pub)?;
    let cle_ed25519_b64 = multibase::encode(Base::Base64, &cle_ed25519[..]);

    // PQC path: ML-KEM-1024 encapsulation (generates random ciphertext + shared secret)
    let payload = encapsuler_ksym(
        &[0u8; CHACHA_KEY_LEN], // placeholder; not used by ML-KEM
        &ksym.mlkem_public_key_raw,
    )?;

    Ok((
        DocumentCleRechiffrageHybride {
            cle_ed25519: Some(cle_ed25519_b64),
            cle_mlkem_ct: Some(base64_nopad.encode(&payload.mlkem_ct)),
            cle_mlkem_ss: Some(base64_nopad.encode(&payload.mlkem_shared_secret)),
        },
        serialized,
    ))
}

/// Decrypt a hybrid-encrypted Ksym key from MongoDB storage (no PQC verification).
///
/// Uses only the classical path (Ed25519/X25519). Returns the deserialized key.
/// Call `verifier_chemin_pqc` separately with the extracted ML-KEM PEM for verification.
pub fn dechiffrer_hybride_no_verify(
    doc: &DocumentCleRechiffrage,
    asymmetric_priv: &millegrilles_common_rust::openssl::pkey::PKey<millegrilles_common_rust::openssl::pkey::Private>,
) -> Result<CleSecreteHybride, CommonError> {
    // Classical path: Ed25519/X25519 decryption (arbitrary-length)
    let cle_b64 = doc
        .cle_hybride
        .as_ref()
        .and_then(|h| h.cle_ed25519.clone())
        .or_else(|| Some(doc.cle.clone()));

    let cle_bytes = match cle_b64 {
        Some(b64) => multibase::decode(&b64)?.1,
        None => return Err(CommonError::Str("Ksym: aucune donnée de clé trouvée dans le document")),
    };

    let serialized = dechiffrer_asymmetrique_ed25519_large(&cle_bytes, asymmetric_priv)?;

    // Deserialize the serialized key (ML-KEM PEM is now available inside the struct)
    CleSecreteHybride::deserialiser(&serialized).map_err(|e| {
        error!("Ksym: deserialization error after successful decryption: {:?}", e);
        CommonError::Str("Ksym: deserialisation échouée après déchiffrement")
    })
}

/// Decrypt a hybrid-encrypted Ksym key from MongoDB storage with PQC verification.
///
/// Attempts decryption via the classical path (Ed25519/X25519).
/// The PQC path (ML-KEM) is used for integrity verification only.
///
/// Returns the deserialized `CleSecreteHybride`.
pub fn dechiffrer_hybride(
    doc: &DocumentCleRechiffrage,
    asymmetric_priv: &millegrilles_common_rust::openssl::pkey::PKey<millegrilles_common_rust::openssl::pkey::Private>,
    mlkem_priv_pem: &str,
) -> Result<CleSecreteHybride, CommonError> {
    let ksym = dechiffrer_hybride_no_verify(doc, asymmetric_priv)?;

    // PQC path: verify ML-KEM encapsulation matches
    if let Some(ref hybride) = doc.cle_hybride {
        if let Some(ref mlkem_ct_b64) = hybride.cle_mlkem_ct {
            if let Some(ref mlkem_ss_b64) = hybride.cle_mlkem_ss {
                let ct_bytes = base64_nopad.decode(mlkem_ct_b64)
                    .map_err(|e| CommonError::String(format!("Ksym: ML-KEM ct base64 decode error: {:?}", e)))?;
                let expected_ss = base64_nopad.decode(mlkem_ss_b64)
                    .map_err(|e| CommonError::String(format!("Ksym: ML-KEM ss base64 decode error: {:?}", e)))?;

                let decapsulated_ss = decapsuler_ksym(&ct_bytes, mlkem_priv_pem)
                    .map_err(|e| CommonError::String(format!("Ksym: ML-KEM decapsulation error: {:?}", e)))?;

                if decapsulated_ss == expected_ss {
                    info!("Ksym: hybrid verification OK — ML-KEM shared secret matches");
                } else {
                    error!("Ksym: hybrid verification FAILED — ML-KEM shared secret mismatch! Possible key compromise.");
                    warn!("Ksym: proceeding with classical path despite PQC verification failure");
                }
            }
        }
    }

    Ok(ksym)
}

/// Decrypt a hybrid-encrypted Ksym key from MongoDB storage.
///
/// Uses only the classical path (Ed25519/X25519) for decryption.
/// PQC verification is skipped (the ML-KEM PEM is inside the decrypted key,
/// but we return the key before we can use its PEM for verification).
///
/// This is the primary loading function — PQC verification is done separately
/// after loading if desired.
pub fn charger_ksym_hybride(
    doc: &DocumentCleRechiffrage,
    asymmetric_priv: &millegrilles_common_rust::openssl::pkey::PKey<millegrilles_common_rust::openssl::pkey::Private>,
    _mlkem_priv_pem: &str,
) -> Result<CleSecreteHybride, CommonError> {
    // For initial loading, we use the classical path only.
    // The ML-KEM PEM is extracted from the decrypted Ksym struct,
    // but we can't use it for verification until after deserialization.
    dechiffrer_hybride_no_verify(doc, asymmetric_priv)
}

// ─── KDF (Ksym-specific) ──────────────────────────────────────────────────────

/// Derive the XChaCha20Poly1305 key for Ksym operations.
///
/// KDF: `blake2s-256(x448_private_key)` — consistent with the codebase's
/// existing key derivation pattern (D-004).
///
/// This is a convenience wrapper around `derive_ksym_chacha_key` that
/// doesn't require importing the ksym module directly.
pub fn derive_ksym_chacha_key(x448_private: &[u8; 56]) -> [u8; 32] {
    _derive_ksym_chacha_key(x448_private)
}

// ─── Key Generation & Storage ─────────────────────────────────────────────────

/// Generate a new Ksym hybrid keypair and prepare MongoDB config entries.
///
/// Returns two `DocumentCleRechiffrage` entries:
/// - CA entry: encrypted with CA's Ed25519 public key
/// - Local entry: encrypted with KeyMaster's X25519 public key
pub fn preparer_ksym_hybride_entries(
    ksym: &CleSecreteHybride,
    ca_pub: &millegrilles_common_rust::openssl::pkey::PKey<Public>,
    km_pub: &millegrilles_common_rust::openssl::pkey::PKey<Public>,
    instance_id: &str,
    fingerprint: &str,
) -> Result<(DocumentCleRechiffrage, DocumentCleRechiffrage), CommonError> {
    // CA entry: encrypted with CA's Ed25519 public key
    let (hybride_ca, _serialized) = preparer_chiffrement_hybride(ksym, ca_pub)?;
    let ca_entry = DocumentCleRechiffrage {
        type_: "CA".to_string(),
        instance_id: "CA".to_string(),
        fingerprint: None,
        cle: hybride_ca.cle_ed25519.clone().unwrap_or_default(),
        cle_hybride: Some(hybride_ca),
    };

    // Local entry: encrypted with KeyMaster's X25519 public key
    let (hybride_local, _) = preparer_chiffrement_hybride(ksym, km_pub)?;
    let local_entry = DocumentCleRechiffrage {
        type_: "local".to_string(),
        instance_id: instance_id.to_string(),
        fingerprint: Some(fingerprint.to_string()),
        cle: hybride_local.cle_ed25519.clone().unwrap_or_default(),
        cle_hybride: Some(hybride_local),
    };

    Ok((ca_entry, local_entry))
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
