use crate::external::crypto::SymmetricEncryptionHandler;
use bson::serde_helpers::datetime::FromChrono04DateTime;
use millegrilles_common_rust::base64::Engine;
use millegrilles_common_rust::base64::engine::general_purpose::STANDARD_NO_PAD as base64_nopad;
use millegrilles_common_rust::chrono::{DateTime, Utc};
use millegrilles_common_rust::error::Error;
use millegrilles_common_rust::millegrilles_cryptographie::chiffrage::{CleSecrete, FormatChiffrage, optionformatchiffragestr};
use millegrilles_common_rust::millegrilles_cryptographie::chiffrage_cles::CleSecreteSerialisee;
use millegrilles_common_rust::millegrilles_cryptographie::chiffrage_docs::EncryptedDocument;
use millegrilles_common_rust::millegrilles_cryptographie::maitredescles::{SignatureDomaines, SignatureDomainesRef, SignatureDomainesVersion};
use millegrilles_common_rust::millegrilles_cryptographie::messages_structs::optionepochseconds;
use millegrilles_common_rust::millegrilles_cryptographie::x25519::CleSecreteX25519;
use millegrilles_common_rust::{bson, chrono};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Debug;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequeteClesNonDechiffrable {
    pub limite: Option<u64>,
    // pub page: Option<u64>,
    pub skip: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "optionepochseconds")]
    pub date_creation_min: Option<chrono::DateTime<Utc>>,
    pub exclude_hachage_bytes: Option<Vec<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecupererCleCa {
    pub signature: SignatureDomaines,
    pub cle_id: String,

    // Valeurs dechiffrage contenu V1 (obsolete)
    #[serde(default, skip_serializing_if="Option::is_none", with="optionformatchiffragestr")]
    pub format: Option<FormatChiffrage>,
    #[serde(skip_serializing_if="Option::is_none")]
    pub iv: Option<String>,
    #[serde(skip_serializing_if="Option::is_none")]
    pub tag: Option<String>,
    #[serde(skip_serializing_if="Option::is_none")]
    pub header: Option<String>,
}

impl<'a> TryFrom<RowClePartitionRef<'a>> for RecupererCleCa {
    type Error = Error;
    fn try_from(value: RowClePartitionRef<'a>) -> Result<Self, Self::Error> {
        Ok(Self {
            signature: value.signature.try_into()?,
            cle_id: value.cle_id.to_string(),
            format: value.format,
            iv: match value.iv { Some(inner) => Some(inner.to_string()), None => None },
            tag: match value.tag { Some(inner) => Some(inner.to_string()), None => None },
            header: match value.header { Some(inner) => Some(inner.to_string()), None => None },
        })
    }
}

impl<'a> TryFrom<RowCleCaRef<'a>> for RecupererCleCa {
    type Error = Error;
    fn try_from(value: RowCleCaRef<'a>) -> Result<Self, Self::Error> {
        Ok(Self {
            signature: value.signature.try_into()?,
            cle_id: value.cle_id.to_string(),
            format: value.format,
            iv: match value.iv { Some(inner) => Some(inner.to_string()), None => None },
            tag: match value.tag { Some(inner) => Some(inner.to_string()), None => None },
            header: match value.header { Some(inner) => Some(inner.to_string()), None => None },
        })
    }
}

// #[derive(Clone, Debug, Serialize, Deserialize)]
// pub struct ErrorMessage {
//     pub ok: bool,
//     pub code: Option<u16>,
//     pub err: Option<String>,
// }
//
// impl ErrorMessage {
//     pub fn ok() -> Self { Self { ok: true, code: None, err: None } }
// }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyDecryptionRefused {
    pub ok: bool,
    pub code: Option<usize>,
    pub err: Option<String>,
    pub acces: Option<String>,
}

pub struct CleInterneChiffree {
    pub cle: String,
    pub nonce: String,
}

impl TryFrom<RowClePartition> for CleInterneChiffree {
    type Error = Error;

    fn try_from(value: RowClePartition) -> Result<Self, Self::Error> {
        match value.cle_symmetrique.as_ref() {
            Some(cle) => match value.nonce_symmetrique.as_ref() {
                Some(nonce) => Ok(CleInterneChiffree { cle: cle.clone(), nonce: nonce.clone() }),
                None => Err(Error::Str("TryFrom<RowClePartition> cle_symmetrique manquante"))
            },
            None => Err(Error::Str("TryFrom<RowClePartition> nonce manquant"))
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RowClePartition {
    // Identite
    pub cle_id: String,
    pub signature: SignatureDomaines,

    pub cle_symmetrique: Option<String>,
    pub nonce_symmetrique: Option<String>,

    // Information de dechiffrage contenu (utilise avec signature version 0)
    #[serde(default, with="optionformatchiffragestr", skip_serializing_if="Option::is_none")]
    pub format: Option<FormatChiffrage>,
    #[serde(skip_serializing_if="Option::is_none")]
    pub iv: Option<String>,
    #[serde(skip_serializing_if="Option::is_none")]
    pub tag: Option<String>,
    #[serde(skip_serializing_if="Option::is_none")]
    pub header: Option<String>,

    // pub confirmation_ca: Option<bool>,
}

impl RowClePartition {

    pub fn to_cle_secrete_serialisee(self, rechiffrage_handler: &SymmetricEncryptionHandler)
                                     -> Result<CleSecreteSerialisee, Error>
    {
        let cle_interne = match self.cle_symmetrique.as_ref() {
            Some(cle) => match self.nonce_symmetrique.as_ref() {
                Some(nonce) => Ok(CleInterneChiffree { cle: cle.clone(), nonce: nonce.clone() }),
                None => Err(Error::Str("to_cle_secrete_serializee cle_symmetrique manquante"))
            },
            None => Err(Error::Str("to_cle_secrete_serializee nonce manquant"))
        }?;

        let cle_secrete = rechiffrage_handler.decrypt(cle_interne)?;

        let cle_id = self.cle_id.clone();

        // Retirer le 'm' multibase du iv/header pour convertir en format nonce
        let nonce = match self.iv {
            Some(inner) => Some(inner.as_str()[1..].to_string()),
            None => match self.header {
                Some(inner) => Some(inner.as_str()[1..].to_string()),
                None => None
            }
        };

        let verification = match self.tag {
            Some(inner) => Some(inner),
            None => match self.signature.version {
                SignatureDomainesVersion::NonSigne => Some(self.signature.signature.to_string()),
                _ => None
            }
        };

        Ok(CleSecreteSerialisee::from_cle_secrete(cle_secrete, Some(cle_id), self.format, nonce, verification)?)
    }

}

#[derive(Serialize, Deserialize)]
pub struct RowCleCaRef<'a> {
    pub cle_id: &'a str,
    pub signature: SignatureDomainesRef<'a>,
    //pub dirty: Option<bool>,
    pub symmetric_ready: Option<bool>,
    #[serde(with = "FromChrono04DateTime")]
    pub date_creation: DateTime<Utc>,

    // Information de dechiffrage contenu (utilise avec signature version 0)
    #[serde(default, skip_serializing_if = "Option::is_none", with = "optionformatchiffragestr")]
    pub format: Option<FormatChiffrage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iv: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<&'a str>,

}

/// Owned variant of RowCleCaRef for dynamic deserialization (D-017.4).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RowCleCaOwned {
    pub cle_id: String,
    pub signature: SignatureDomaines,
    pub symmetric_ready: Option<bool>,
    #[serde(with = "FromChrono04DateTime")]
    pub date_creation: DateTime<Utc>,

    #[serde(default, skip_serializing_if = "Option::is_none", with = "optionformatchiffragestr")]
    pub format: Option<FormatChiffrage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
}

impl TryFrom<RowCleCaOwned> for RecupererCleCa {
    type Error = Error;
    fn try_from(value: RowCleCaOwned) -> Result<Self, Self::Error> {
        Ok(Self {
            signature: value.signature.try_into().unwrap(),
            cle_id: value.cle_id,
            format: value.format,
            iv: value.iv,
            tag: value.tag,
            header: value.header,
        })
    }
}

/// Transaction de sauvegarde de cle CA version 2.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransactionCleV2 {
    pub signature: SignatureDomaines
}

/// Transaction de sauvegarde de cle CA version 3 (V2 key-entry, D-017.1).
///
/// Flat data container — no `SignatureDomaines` wrapper, no blob serialization.
/// Stores all V2 key entry fields as individual flat fields, preserving everything
/// the CA needs to recreate a `ca_cles` entry on restore.
///
/// **Backup fields are created by the CA server-side.** The client has NO access
/// to backup keys (not even the public component) — this is backend need-to-know.
/// During V2 dispatch, the CA:
/// 1. Derives `backup_key_id` from its own backup key's public key
///    (BLAKE2s-256 → 16 bytes → base64url)
/// 2. Encrypts the symmetric key with the backup key → produces `backup_ct`
/// 3. Stores both in the transaction and `ca_cles`
///
/// `ct` = client's original KeyMaster-facing encrypted payload (for symmetric service)
/// `backup_ct` = CA-generated backup-wrapped payload (stored in `ca_cles.ct`)
///
/// `senderIdmg` and `senderEdPub` come from the validated sender certificate,
/// not from the command (§6.2.2).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransactionCleV3 {
    /// Key identifier — base64url(Ed25519 sig, 86 chars) (§4.5).
    pub key_id: String,
    /// Domains the key grants access to.
    pub domaines: Vec<String>,
    /// Client's original KeyMaster-facing encrypted payload (for symmetric service).
    pub ct: String,
    /// Classical ephemeral public key (base64url).
    pub eph_pub: String,
    /// Classical KEM algorithm: "x25519" or "x448".
    pub eph_algo: String,
    /// ChaCha20-Poly1305 nonce (base64url, 16 chars for 12 bytes).
    pub nonce: String,
    /// Hybrid-only: base64url ML-KEM ciphertext.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_pub: Option<String>,
    /// Hybrid-only: "mlkem-512" | "mlkem-768" | "mlkem-1024".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_algo: Option<String>,
    /// CA-generated: identifies which backup key was used (§6.2.6).
    /// Derived from backup key's public key: `base64url(first 16 bytes of BLAKE2s-256(pubKey))`.
    pub backup_key_id: String,
    /// CA-generated: backup-key-wrapped payload (stored in `ca_cles.ct`).
    pub backup_ct: String,
    /// Sender's domain (extracted from validated certificate, §6.2.2).
    #[serde(default)]
    pub sender_idmg: String,
    /// Sender's Ed25519 public key (extracted from validated certificate, §6.2.2).
    #[serde(default)]
    pub sender_ed_pub: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DocumentCleRechiffrage {
    #[serde(rename="type")]
    pub type_: String,
    pub instance_id: String,
    pub fingerprint: Option<String>,
    pub cle: String,

    /// Hybrid Ksym storage (D-017.6): ML-KEM encapsulated payload for defense-in-depth.
    /// When present, `cle_ed25519` must also be present (dual-path decryption).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cle_hybride: Option<DocumentCleRechiffrageHybride>,
}

/// Hybrid Ksym storage document — Ed25519/X25519 + ML-KEM dual-path encryption (D-017.6).
///
/// The serialized Ksym key is protected by two independent paths:
/// 1. Classical: encrypted with Ed25519 (CA) or X25519 (local) public key
/// 2. PQC: encapsulated with ML-KEM-1024 public key
///
/// Both paths must recover the same plaintext for integrity verification.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DocumentCleRechiffrageHybride {
    /// Classical path: serialized Ksym encrypted with Ed25519 or X25519 public key.
    /// Same format as the legacy `cle` field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cle_ed25519: Option<String>,

    /// PQC path: ML-KEM-1024 encapsulation ciphertext (1568 bytes, base64-encoded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cle_mlkem_ct: Option<String>,

    /// PQC path: ML-KEM-1024 encapsulation shared secret (32 bytes, base64-encoded).
    /// Used for integrity verification: decapsulated shared secret must match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cle_mlkem_ss: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SymmetricKeyDecryptionRequest {
    pub cle_symmetrique_ca: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UndecipherableKeyCountResponse {
    pub compte: usize,
}

#[derive(Serialize)]
pub struct ReponseClesNonDechiffrables {
    pub cles: Vec<RecupererCleCa>,
    #[serde(default, skip_serializing_if="Option::is_none", with="optionepochseconds")]
    pub date_creation_max: Option<DateTime<Utc>>,
    pub idx: u64,
}

/// V2 key retrieval request — client asks CA for a key by `keyId`.
/// The CA returns the backup-wrapped `ct` which the client forwards
/// to the symmetric service for decryption (§6.2).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequeteRecupererCleV2 {
    /// Key identifier — the Ed25519 signature base64url (86 chars).
    pub key_id: String,
}

/// V2 key retrieval response — returns all V2 key entry fields
/// stored in `ca_cles` (backup-wrapped `ct`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecupererCleV2 {
    /// Key identifier (§4.5).
    pub key_id: String,
    /// Domains the key grants access to.
    pub domaines: Vec<String>,
    /// Backup-wrapped payload (stored in `ca_cles.ct`). The client
    /// forwards this to the symmetric service for decryption.
    pub ct: String,
    /// Classical ephemeral public key (base64url).
    pub eph_pub: String,
    /// Classical KEM algorithm: "x25519" or "x448".
    pub eph_algo: String,
    /// ChaCha20-Poly1305 nonce (base64url, 16 chars for 12 bytes).
    pub nonce: String,
    /// Hybrid-only: base64url ML-KEM ciphertext.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_pub: Option<String>,
    /// Hybrid-only: "mlkem-512" | "mlkem-768" | "mlkem-1024".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_algo: Option<String>,
    /// Backup key identifier (§6.2.6).
    pub backup_key_id: String,
    /// Sender's domain (from certificate).
    pub sender_idmg: String,
    /// Sender's Ed25519 public key (from certificate).
    pub sender_ed_pub: String,
}

#[derive(Clone, Deserialize)]
pub struct RowClePartitionRef<'a> {
    // Identite
    pub cle_id: &'a str,
    pub signature: SignatureDomainesRef<'a>,

    // Cle chiffree
    //pub cle_symmetrique: Option<&'a str>,
    //pub nonce_symmetrique: Option<&'a str>,

    // Information de dechiffrage contenu (utilise avec signature version 0)
    #[serde(default, skip_serializing_if = "Option::is_none", with = "optionformatchiffragestr")]
    pub format: Option<FormatChiffrage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iv: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<&'a str>,

    #[serde(rename(deserialize="_mg-creation"),
    serialize_with="epochseconds::serialize")] //,
    // deserialize_with="bson::serde_helpers::chrono_datetime_as_bson_datetime::deserialize")]
    #[allow(unused)]
    pub date_creation: DateTime<Utc>,
}

/// Command to set the symmetric key (Ksym) from an admin-managed encrypted version.
///
/// Supports both legacy (32-byte flat key) and hybrid (X448+ML-KEM-1024) formats:
/// - Legacy: `cle` field contains the Ed25519-asymmetrically-encrypted 32-byte key
/// - Hybrid: `cle_hybride` field contains the full MongoDB config entry with dual-path
///   encryption (Ed25519/X25519 + ML-KEM-1024). The `cle` field may still be present
///   for backward compatibility.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandeCleSymmetrique {
    pub cle: String,
    pub fingerprint: String,

    /// Hybrid Ksym config entry (D-017.6). When present, the handler uses the hybrid
    /// path to load and set the key. When absent, falls back to legacy format.
    /// This is the full config entry (type_, instance_id, fingerprint + nested hybrid struct).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cle_hybride: Option<DocumentCleRechiffrage>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandeRechiffrerBatchChiffree {
    pub cles: EncryptedDocument
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandeRechiffrerBatchDechiffree {
    pub cles: HashMap<String, CleSecreteRechiffrage>
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CleSecreteRechiffrage {
    pub signature: SignatureDomaines,
    pub cle_secrete: String,
    pub format: Option<String>,
    pub header: Option<String>,
}

impl CleSecreteRechiffrage {

    pub fn get_cle_secrete(&self) -> Result<CleSecreteX25519, Error> {
        let cle_secrete: Vec<u8> = base64_nopad.decode(&self.cle_secrete)?;
        let mut cle_secrete_dechiffree = CleSecrete([0u8; 32]);
        cle_secrete_dechiffree.0.copy_from_slice(&cle_secrete[..]);
        Ok(cle_secrete_dechiffree)
    }

    /// Rechiffre la cle secrete dechiffree.
    pub fn rechiffrer_cle(&self, handler_rechiffrage: &SymmetricEncryptionHandler) -> Result<(String, CleInterneChiffree), Error> {
        let cle_secrete = self.get_cle_secrete()?;

        // Verifier la signature de la cle. Lance une exception si invalide
        self.signature.verifier_derivee(&cle_secrete.0)?;

        // Recuperer l'identificateur unique de cle.
        let cle_id = self.signature.get_cle_ref()?.to_string();

        // Rechiffrer cle
        let cle_rechiffree = handler_rechiffrage.encrypt(&cle_secrete.0[..])?;
        Ok((cle_id, cle_rechiffree))
    }

}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandCertificateRotation {
    pub certificat: Vec<String>,
}
