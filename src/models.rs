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
use millegrilles_common_rust::{bson, chrono, multibase};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Debug;

/// Adapter serde pour les champs stockes en **BinData** (DB doc §2.2/§5.2,
/// A2 — materiel cle en octets bruts, jamais en string encodée).
///
/// bson mappe nativement `serialize_bytes` -> `Bson::Binary(Generic)` et
/// `Bson::Binary(Generic)` -> `visit_byte_buf` (via `deserialize_bytes`),
/// donc ce module ne fait que router vers ces primitives — aucun encodage de
/// cote applicatif (contrairement aux adaptateurs base64/hex de serde_with,
/// qui produiraient des strings). Strict: tout format inattendu echoue — la
/// migration startup (flow/migration.rs) garantit que toute ligne lue est
/// deja en BinData.
pub mod bin_data {
    use serde::de::Visitor;
    use serde::{Deserializer, Serialize, Serializer};

    pub fn serialize<S>(bytes: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where S: Serializer {
        match bytes {
            Some(bytes) => serializer.serialize_some(&BytesRef(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where D: Deserializer<'de> {
        deserializer.deserialize_option(BytesOptionVisitor)
    }

    /// Variante pour les champs **requis** (`Vec<u8>` non Option) — sous-module
    /// pour que `#[serde(with = "bin_data::required")]` resolvable (serialize +
    /// deserialize).
    pub mod required {
        use super::BytesVisitor;
        use serde::{Deserializer, Serializer};

        pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
        where S: Serializer {
            serializer.serialize_bytes(bytes)
        }

        pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
        where D: Deserializer<'de> {
            deserializer.deserialize_bytes(BytesVisitor)
        }
    }

    /// Newtype pour router les octets vers `serialize_bytes` (-> BinData).
    struct BytesRef<'a>(&'a [u8]);

    impl<'a> Serialize for BytesRef<'a> {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where S: Serializer {
            serializer.serialize_bytes(self.0)
        }
    }

    struct BytesOptionVisitor;

    impl<'de> Visitor<'de> for BytesOptionVisitor {
        type Value = Option<Vec<u8>>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("BinData optionnel")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where E: serde::de::Error {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where E: serde::de::Error {
            Ok(None)
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where D: Deserializer<'de> {
            deserializer.deserialize_bytes(BytesVisitor).map(Some)
        }
    }

    struct BytesVisitor;

    impl<'de> Visitor<'de> for BytesVisitor {
        type Value = Vec<u8>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("BinData (octets bruts)")
        }

        fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
        where E: serde::de::Error {
            Ok(v.to_vec())
        }

        fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
        where E: serde::de::Error {
            Ok(v)
        }
    }
}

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

impl<'a> TryFrom<RowCleCaRef<'a>> for RecupererCleCa {
    type Error = Error;
    fn try_from(value: RowCleCaRef<'a>) -> Result<Self, Self::Error> {
        Ok(Self {
            signature: value.signature.try_into()?,
            cle_id: value.key_id.to_string(),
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
                Some(nonce) => Ok(bin_data_vers_chiffree(cle, nonce)),
                None => Err(Error::Str("TryFrom<RowClePartition> cle_symmetrique manquante"))
            },
            None => Err(Error::Str("TryFrom<RowClePartition> nonce manquant"))
        }
    }
}

/// V1 row of `MaitreDesCles/cles` (symmetric partition keys).
///
/// structfix (D-033, DB doc §5): single identifier `keyId` (V1 rows keep their
/// legacy `cle_id` *value* — A1, disjoint formats), explicit top-level
/// `version` (copy-up of `signature.version`, 0 = very old NonSigne keys),
/// and `cle_symmetrique`/`nonce_symmetrique` stored as **BinData** (internal
/// key material, no string encoding). The legacy `signature` block and the
/// deprecated content-decryption fields stay for V1 decryption (D-026).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RowClePartition {
    // Identite — champ `keyId` (valeur legacy `cle_id` conservee pour V1, A1)
    #[serde(rename = "keyId")]
    pub key_id: String,
    /// Version du format d'entree (0 = NonSigne, 1 = Ed25519 — copy-up de
    /// `signature.version`; remplace le sniffage par presence de cle, DB doc §5.3).
    #[serde(default)]
    pub version: i32,
    pub signature: SignatureDomaines,

    /// Cle symmetrique chiffree avec Ksym — BinData (octets bruts, DB doc §5.2).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "bin_data")]
    pub cle_symmetrique: Option<Vec<u8>>,
    /// Nonce Ksym — BinData.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "bin_data")]
    pub nonce_symmetrique: Option<Vec<u8>>,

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
                Some(nonce) => Ok(bin_data_vers_chiffree(cle, nonce)),
                None => Err(Error::Str("to_cle_secrete_serializee cle_symmetrique manquante"))
            },
            None => Err(Error::Str("to_cle_secrete_serializee nonce manquant"))
        }?;

        let cle_secrete = rechiffrage_handler.decrypt(cle_interne)?;

        let key_id = self.key_id.clone();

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

        Ok(CleSecreteSerialisee::from_cle_secrete(cle_secrete, Some(key_id), self.format, nonce, verification)?)
    }

}

/// Version numerique d'une [`SignatureDomainesVersion`] — copy-up vers le champ
/// top-level `version` des lignes V1 (DB doc §2.1/§5).
pub fn signature_version_vers_i32(version: &SignatureDomainesVersion) -> i32 {
    match version {
        SignatureDomainesVersion::NonSigne => 0,
        SignatureDomainesVersion::Version1 => 1,
    }
}

/// Convertit les octets BinData `cle_symmetrique`/`nonce_symmetrique` en
/// strings multibase attendues par [`SymmetricEncryptionHandler::decrypt`].
pub fn bin_data_vers_chiffree(cle: &[u8], nonce: &[u8]) -> CleInterneChiffree {
    CleInterneChiffree {
        cle: multibase::encode(multibase::Base::Base64, cle),
        nonce: multibase::encode(multibase::Base::Base64, nonce),
    }
}

/// Convertit les strings multibase produites par
/// [`SymmetricEncryptionHandler::encrypt`] en octets BinData pour l'entrepot.
pub fn chiffree_vers_bin_data(cle: &str, nonce: &str) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let cle_bytes = multibase::decode(cle)?.1;
    let nonce_bytes = multibase::decode(nonce)?.1;
    Ok((cle_bytes, nonce_bytes))
}

/// Emballe des octets bruts en `Bson::Binary` (subtype Generic) — necessaire
/// pour les `doc!`/updates manuels (le macro `doc!` ne convertit pas
/// `Vec<u8>` automatiquement).
pub fn binaires_vers_bson(bytes: Vec<u8>) -> bson::Bson {
    bson::Bson::Binary(bson::Binary {
        subtype: bson::spec::BinarySubtype::Generic,
        bytes,
    })
}

#[derive(Serialize, Deserialize)]
pub struct RowCleCaRef<'a> {
    /// Champ `keyId` (structfix D-033, DB doc §2.2/§2.3) — pour les lignes V1,
    /// la valeur legacy `cle_id` est conservee (A1: formats disjoints).
    #[serde(rename = "keyId")]
    pub key_id: &'a str,
    /// Copy-up de `signature.version` (DB doc §2.1) — discriminateur explicite
    /// V1/V2, remplace le sniffage par presence de cle.
    pub version: i32,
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
    /// Champ `keyId` (structfix D-033) — valeur legacy `cle_id` pour les V1 (A1).
    #[serde(rename = "keyId")]
    pub key_id: String,
    /// Copy-up de `signature.version` (DB doc §2.1).
    #[serde(default)]
    pub version: i32,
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
            // Contrats wire admin (Coup d'oeil) inchanges: le champ `cle_id` de
            // RecupererCleCa porte la valeur `keyId` (DB doc §2.2/A1).
            cle_id: value.key_id,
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
/// This is the **long-term persistence record** (redo-log / backup files), so
/// it carries **only backup-key-wrapped material** — never the client's
/// KeyMaster-facing `ct` nor the client's ephemeral fields. The client's
/// X25519-wrapped `ct` is consumed at dispatch (decrypted in-memory, then
/// re-wrapped); persisting it would create a permanent dependency on the
/// KeyMaster's X25519 key, which is ephemeral and will be rotated.
///
/// **Backup fields are created by the CA server-side.** The client has NO access
/// to backup keys (not even the public component) — this is backend need-to-know.
/// During V2 dispatch, the CA:
/// 1. Derives `backupKeyId` from its own backup key's public key
///    (BLAKE2s-256 → 16 bytes → base64url)
/// 2. Encrypts the symmetric key with the backup key → produces the backup wrap
///    fields (self-contained: ephemeral X448 pub, ML-KEM encapsulation, nonce)
/// 3. Stores both in the transaction and `ca_cles`
///
/// **structfix (D-033, DB doc §3.1)**: le wrap de backup n'est plus serialise
/// en JSON dans une string (`backup_ct`) — les champs sont **unwrapped** et
/// typés (`encPub`/`encAlgo`/`pqcEncPub`/`pqcEncAlgo`/`nonce`/`ct`). En JSON
/// (redo-log), les champs binaires sont des strings base64url (convention
/// existante `keyId`/`senderEdPub`); la conversion vers BinData happen a
/// l'ecriture de la ligne `CA/cles` ([`RowCleCaV2`]). `senderIdmg` est supprime
/// (A3 — le CN du certificat, jamais consomme; l'IDMG n'est pas un input du
/// keyId per D-003); `senderEdPub` est conserve (verification independante du
/// keyId).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransactionCleV3 {
    /// Key identifier — base64url(Ed25519 sig, 86 chars) (§4.5).
    #[serde(rename = "keyId")]
    pub key_id: String,
    /// Domains the key grants access to.
    pub domaines: Vec<String>,
    /// CA-generated: identifies which backup key was used (§6.2.6).
    /// Derived from backup key's public key: `base64url(first 16 bytes of BLAKE2s-256(pubKey))`.
    #[serde(rename = "backupKeyId")]
    pub backup_key_id: String,

    // Backup wrap unwrapped (structfix D-033) — strings base64url en JSON.
    /// Ephemeral X448 public key (base64url).
    #[serde(rename = "encPub")]
    pub enc_pub: String,
    /// Classical KEM algorithm identifier (`x448`).
    #[serde(rename = "encAlgo")]
    pub enc_algo: String,
    /// ML-KEM encapsulation ciphertext (base64url) — absent for classical-only wraps.
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "pqcEncPub")]
    pub pqc_enc_pub: Option<String>,
    /// PQC algorithm identifier (e.g. `mlkem-1024`).
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "pqcEncAlgo")]
    pub pqc_enc_algo: Option<String>,
    /// ChaCha20-Poly1305 nonce (base64url, 12 bytes).
    pub nonce: String,
    /// ChaCha20-Poly1305 ciphertext + tag of the 32-byte secret (base64url).
    pub ct: String,

    /// Sender's Ed25519 public key (base64url, extracted from validated certificate, §6.2.2).
    #[serde(default, rename = "senderEdPub")]
    pub sender_ed_pub: String,
}

impl TransactionCleV3 {
    /// Construit la transaction a partir du wrap de backup genere par la CA
    /// (structfix: plus de `vers_json()` — les champs sont copies tels quels).
    pub fn depuis_entree_backup(
        key_id: String,
        domaines: Vec<String>,
        backup_key_id: String,
        entree: &millegrilles_common_rust::millegrilles_cryptographie::cle_entree::EntreeBackupV1,
        sender_ed_pub: String,
    ) -> Self {
        Self {
            key_id,
            domaines,
            backup_key_id,
            enc_pub: entree.encPub.clone(),
            enc_algo: entree.encAlgo.clone(),
            pqc_enc_pub: Some(entree.pqcEncPub.clone()),
            pqc_enc_algo: Some(entree.pqcEncAlgo.clone()),
            nonce: entree.nonce.clone(),
            ct: entree.ct.clone(),
            sender_ed_pub,
        }
    }
}

/// V2 row of `MaitreDesCles/CA/cles` (structfix D-033, DB doc §2.2) — typed
/// read/write model shared by the write path (`save_new_key_v3`) and the read
/// paths (refill, batch skips). Discriminator: `version: 2`.
///
/// - Single business key `keyId` (**String**, base64url — DB doc §2.2/A1:
///   debuggability); the legacy `cle_id` mirror is gone.
/// - Backup wrap **unwrapped** to top-level fields; binary fields (`encPub`,
///   `pqcEncPub`, `nonce`, `ct`, `senderEdPub`) stored as **BinData** (A2).
/// - `senderIdmg` removed (A3); `senderEdPub` kept (independent keyId
///   verification).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RowCleCaV2 {
    /// base64url(Ed25519 sig, 86 chars) — identifiant metier unique (unique index).
    #[serde(rename = "keyId")]
    pub key_id: String,
    /// Format marker — 2 pour les entrees V2.
    pub version: i32,
    /// Domains the key grants access to (part of the signed payload).
    pub domaines: Vec<String>,

    // Backup wrap unwrapped — BinData (A2).
    /// Ephemeral X448 public key (raw bytes).
    #[serde(rename = "encPub", with = "bin_data::required")]
    pub enc_pub: Vec<u8>,
    /// Classical KEM algorithm identifier (`x448`).
    #[serde(rename = "encAlgo")]
    pub enc_algo: String,
    /// ML-KEM encapsulation ciphertext (raw bytes) — absent for classical-only wraps.
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "pqcEncPub", with = "bin_data")]
    pub pqc_enc_pub: Option<Vec<u8>>,
    /// PQC algorithm identifier (e.g. `mlkem-1024`).
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "pqcEncAlgo")]
    pub pqc_enc_algo: Option<String>,
    /// ChaCha20-Poly1305 nonce (raw bytes, 12).
    #[serde(with = "bin_data::required")]
    pub nonce: Vec<u8>,
    /// ChaCha20-Poly1305 ciphertext + tag of the 32-byte secret (raw bytes).
    #[serde(with = "bin_data::required")]
    pub ct: Vec<u8>,

    /// CA-derived backup key identifier (§6.2.6).
    #[serde(rename = "backupKeyId")]
    pub backup_key_id: String,
    /// Sender's raw 32-byte Ed25519 public key (verifies the keyId signature).
    #[serde(rename = "senderEdPub", with = "bin_data::required")]
    pub sender_ed_pub: Vec<u8>,
    /// Always `true` for V2 (CA-side key is restorable by construction; DB doc §2.2).
    pub symmetric_ready: bool,
    #[serde(with = "FromChrono04DateTime")]
    pub date_creation: DateTime<Utc>,
}

impl RowCleCaV2 {
    /// Reconstitue l'entree de backup typree a partir des champs unwraps
    /// (BinData → strings base64url, format attendu par
    /// `cle_entree::dechiffrer_cle_secrete_backup`).
    ///
    /// Le wrap de backup est toujours hybride (X448 + ML-KEM —
    /// `chiffrer_cle_secrete_backup encapsule toujours) : les champs PQC
    /// manquants sont une erreur de donnees, pas un wrap classique.
    pub fn vers_entree_backup(&self) -> Result<millegrilles_common_rust::millegrilles_cryptographie::cle_entree::EntreeBackupV1, millegrilles_common_rust::error::Error> {
        use millegrilles_common_rust::millegrilles_cryptographie::cle_entree::{EntreeBackupV1, b64url_encode};
        let pqc_enc_pub = self.pqc_enc_pub.as_ref()
            .map(|bytes| b64url_encode(bytes))
            .ok_or_else(|| millegrilles_common_rust::error::Error::String(
                format!("RowCleCaV2.vers_entree_backup: pqcEncPub manquant (keyId {})", self.key_id)))?;
        let pqc_enc_algo = self.pqc_enc_algo.clone()
            .ok_or_else(|| millegrilles_common_rust::error::Error::String(
                format!("RowCleCaV2.vers_entree_backup: pqcEncAlgo manquant (keyId {})", self.key_id)))?;
        Ok(EntreeBackupV1 {
            encPub: b64url_encode(&self.enc_pub),
            encAlgo: self.enc_algo.clone(),
            pqcEncPub: pqc_enc_pub,
            pqcEncAlgo: pqc_enc_algo,
            nonce: b64url_encode(&self.nonce),
            ct: b64url_encode(&self.ct),
        })
    }

    /// Construit la ligne `CA/cles` a partir d'une transaction V3.
    /// Les champs binaires de la transaction (strings base64url) sont decodes
    /// en BinData (A2).
    pub fn depuis_transaction(
        transaction: &TransactionCleV3,
        date_creation: DateTime<Utc>,
    ) -> Result<Self, millegrilles_common_rust::error::Error> {
        use millegrilles_common_rust::millegrilles_cryptographie::cle_entree::b64url_decode;
        Ok(Self {
            key_id: transaction.key_id.clone(),
            version: 2,
            domaines: transaction.domaines.clone(),
            enc_pub: b64url_decode(&transaction.enc_pub)?,
            enc_algo: transaction.enc_algo.clone(),
            pqc_enc_pub: match transaction.pqc_enc_pub.as_ref() {
                Some(s) => Some(b64url_decode(s)?),
                None => None,
            },
            pqc_enc_algo: transaction.pqc_enc_algo.clone(),
            nonce: b64url_decode(&transaction.nonce)?,
            ct: b64url_decode(&transaction.ct)?,
            backup_key_id: transaction.backup_key_id.clone(),
            sender_ed_pub: b64url_decode(&transaction.sender_ed_pub)?,
            symmetric_ready: true,
            date_creation,
        })
    }
}

/// Document `MaitreDesCles/ksym` (DB doc §1.2, issue 9) — format
/// plat, matériel binaire en **BinData** (aucun encodage string). Deux types
/// d'entrées, discriminés par `version`:
///
/// - **local** (version 2): wrap classique vers la cle X de l'instance
///   (`enc_key` / `enc_algo`, blob `[eph_pub][nonce: 24][ct+tag]`,
///   `chiffrer_asymmetrique_x_large`) + liaison d'intégrité PQC
///   (`pqc_key.ct` / `pqc_key.ss`, encapsulation pour la cle ML-KEM du Ksym
///   lui-même — warn-only).
/// - **backup** (version 3, D-037; anciennement etiquete `CA`): wrap
///   **hybride véritable** vers la cle de backup système —
///   `data_key = BLAKE2s-256(shared_x448 || shared_mlkem)`,
///   le déchiffrement requiert **les deux** clefs privées de backup
///   (fail-closed par construction). Blob `enc_key` au format
///   `[eph_pub_x448][nonce: 12][ct+tag]`, `pqc_key` ne porte que `ct` (le
///   secret partagé est re-dérivé à la décapsulation et lié au KDF), et
///   `backup_key_id` est présent pour le recoupement à la restauration.
///
/// Les champs legacy `cle` (wrap Ed25519 — dual-use banni) et `cle_hybride`
/// sont supprimés; rien à migrer (rupture propre, dev1 reconstruit d'zero).
/// Le champ `version` explicite remplace `KeyGenerationVersion` (en mémoire)
/// et le sniffage par présence de `cle_hybride` (DB doc §1.4).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DocumentCleRechiffrage {
    #[serde(rename="type")]
    pub type_: String,
    pub instance_id: String,
    pub fingerprint: Option<String>,
    /// Marqueur de format — `2` (locale, DB doc §1.4), `3` (backup hybride, D-037).
    pub version: i32,
    /// Wrap du Ksym sérialisé — BinData. Format compacté selon la version:
    /// v2 `[eph_pub][nonce: 24][ct+tag]` (`chiffrer_asymmetrique_x_large`),
    /// v3 `[eph_pub_x448][nonce: 12][ct+tag]` (`chiffrer_payload_backup`).
    #[serde(with = "bin_data::required")]
    pub enc_key: Vec<u8>,
    /// Identifiant de l'algorithme classique — estampillé depuis la cle du
    /// destinataire (`"x25519"` entrée locale X-Key, `"x448"` cle de backup
    /// système pour l'entrée backup). Swappable (DB doc §1.2).
    pub enc_algo: String,
    /// Matériel PQC — encapsulation ML-KEM. v2 (locale): `ct` + `ss`
    /// (liaison d'intégrité). v3 (CA, D-037): `ct` seulement.
    #[serde(rename = "pqc_key")]
    pub pqc_key: PqcKsymWrap,
    /// Identifiant de l'algorithme PQC (p.ex. `"mlkem-1024"`).
    pub pqc_algo: String,
    /// `backupKeyId` de la cle de backup système (entrées CA version 3,
    /// D-037) — recoupé contre les cles privées fournies à la restauration
    /// (fail-closed, même convention que les lignes V2 `ca_cles`). Absent
    /// pour les entrées locales.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_key_id: Option<String>,
}

/// Matériel du chemin PQC (DB doc §1.2) — encapsulation ML-KEM.
///
/// v2 (entrée locale): liaison d'intégrité — le secret partagé est vérifié au
/// déchiffrement contre le résultat de décapsulation (la cle privée ML-KEM
/// voyage à l'intérieur du blob Ksym chiffré par le chemin classique).
///
/// v3 (entrée backup, D-037): `ct` seul — le secret partagé est re-dérivé à la
/// décapsulation avec la cle privée ML-KEM de backup et lié au KDF hybride;
/// aucune vérification séparée n'est nécessaire (l'AEAD échoue si le KDF
/// diffère).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PqcKsymWrap {
    /// Ciphertext d'encapsulation ML-KEM — BinData (1568 octets pour ML-KEM-1024).
    #[serde(with = "bin_data::required")]
    pub ct: Vec<u8>,
    /// Secret partagé d'encapsulation ML-KEM — BinData (32 octets).
    ///
    /// Présent uniquement en version 2 (liaison d'intégrité, entrée locale).
    /// Absent en version 3 (entrée backup, D-037): re-dérivé à la décapsulation.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "bin_data")]
    pub ss: Option<Vec<u8>>,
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

/// V2 row of `MaitreDesCles/cles` (structfix D-033, DB doc §5.2) — typed
/// model shared by the write path (`process_newkeys_v2`), the read path
/// (`get_symmetric_keys`) and the restore refill.
///
/// - Single identifier `keyId` (**String**, base64url) — the `cle_id` mirror
///   is gone; unique index moved to `keyId`.
/// - Explicit `version: 2` — replaces key-presence sniffing.
/// - `cle_symmetrique`/`nonce_symmetrique` stored as **BinData** (internal
///   key material, DB doc §5.2/§7 item 13).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SymCleV2Entry {
    /// base64url key id (86 chars) — identifiant metier unique.
    #[serde(rename = "keyId")]
    pub key_id: String,
    /// Format marker — 2 pour les entrees V2.
    pub version: i32,
    /// Cle symmetrique chiffree avec Ksym — BinData.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "bin_data")]
    pub cle_symmetrique: Option<Vec<u8>>,
    /// Nonce Ksym — BinData.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "bin_data")]
    pub nonce_symmetrique: Option<Vec<u8>>,
    /// Domains the key grants access to (remplace `signature.domaines`).
    #[serde(default)]
    pub domaines: Vec<String>,
}

impl SymCleV2Entry {
    /// Vers la reponse dechiffragee: dechiffre le secret avec Ksym et le
    /// serialise ([`CleSecreteSerialisee`]).
    pub fn to_cle_secrete_serialisee(self, decryption: &SymmetricEncryptionHandler)
                                     -> Result<CleSecreteSerialisee, Error>
    {
        let cle_interne = match (self.cle_symmetrique.as_ref(), self.nonce_symmetrique.as_ref()) {
            (Some(cle), Some(nonce)) => Ok(bin_data_vers_chiffree(cle, nonce)),
            _ => Err(Error::Str("SymCleV2Entry missing cle_symmetrique or nonce_symmetrique"))
        }?;

        let cle_secrete = decryption.decrypt(cle_interne)?;
        Ok(CleSecreteSerialisee::from_cle_secrete(cle_secrete, Some(self.key_id), None::<FormatChiffrage>, None::<String>, None::<String>)?)
    }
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

#[cfg(test)]
mod tests_bin_data {
    use super::*;

    /// Le adapter `bin_data` doit produire du `Bson::Binary` (subtype Generic)
    /// et round-triper via bson (DB doc §2.2/§5.2, A2).
    #[test]
    fn bin_data_round_trip_option() {
        let entry = SymCleV2Entry {
            key_id: "abc123".to_string(),
            version: 2,
            cle_symmetrique: Some(vec![1, 2, 3, 250, 255]),
            nonce_symmetrique: Some(vec![9, 8, 7]),
            domaines: vec!["domaine1".to_string()],
        };

        let doc = bson::serialize_to_document(&entry).expect("serialize");

        // Les champs binaires sont du BinData, pas des strings/tableaux.
        match doc.get("cle_symmetrique").expect("champ cle_symmetrique") {
            bson::Bson::Binary(bin) => {
                assert_eq!(bin.subtype, bson::spec::BinarySubtype::Generic);
                assert_eq!(bin.bytes, vec![1, 2, 3, 250, 255]);
            },
            autre => panic!("cle_symmetrique devrait etre BinData, trouve: {:?}", autre),
        }
        match doc.get("nonce_symmetrique").expect("champ nonce_symmetrique") {
            bson::Bson::Binary(bin) => assert_eq!(bin.bytes, vec![9, 8, 7]),
            autre => panic!("nonce_symmetrique devrait etre BinData, trouve: {:?}", autre),
        }
        // Le keyId reste une String (A1).
        assert_eq!(doc.get_str("keyId").expect("keyId"), "abc123");
        assert_eq!(doc.get_i32("version").expect("version"), 2);

        let round_tripe: SymCleV2Entry = bson::deserialize_from_document(doc).expect("deserialize");
        assert_eq!(round_tripe.key_id, entry.key_id);
        assert_eq!(round_tripe.cle_symmetrique, entry.cle_symmetrique);
        assert_eq!(round_tripe.nonce_symmetrique, entry.nonce_symmetrique);
        assert_eq!(round_tripe.domaines, entry.domaines);
    }

    /// OptionNone: le champ est omis a la serialisation et revient a None.
    #[test]
    fn bin_data_option_none() {
        let entry = SymCleV2Entry {
            key_id: "k".to_string(),
            version: 2,
            cle_symmetrique: None,
            nonce_symmetrique: None,
            domaines: vec![],
        };
        let doc = bson::serialize_to_document(&entry).expect("serialize");
        assert!(!doc.contains_key("cle_symmetrique"));

        let round_tripe: SymCleV2Entry = bson::deserialize_from_document(doc).expect("deserialize");
        assert_eq!(round_tripe.cle_symmetrique, None);
        assert_eq!(round_tripe.nonce_symmetrique, None);
    }

    /// RowCleCaV2: champs binaires requis (encPub/nonce/ct/senderEdPub) en
    /// BinData, pqcEncPub optionnel, round-trip complet.
    #[test]
    fn row_cle_ca_v2_round_trip() {
        use millegrilles_common_rust::chrono::{Utc, TimeZone};
        let date = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();

        let row = RowCleCaV2 {
            key_id: "keyid86chars".to_string(),
            version: 2,
            domaines: vec!["d1".to_string(), "d2".to_string()],
            enc_pub: vec![0xAA; 56],
            enc_algo: "x448".to_string(),
            pqc_enc_pub: Some(vec![0xBB; 1568]),
            pqc_enc_algo: Some("mlkem-1024".to_string()),
            nonce: vec![0xCC; 12],
            ct: vec![0xDD; 48],
            backup_key_id: "bkid".to_string(),
            sender_ed_pub: vec![0xEE; 32],
            symmetric_ready: true,
            date_creation: date,
        };

        let doc = bson::serialize_to_document(&row).expect("serialize");
        for champ in ["encPub", "nonce", "ct", "senderEdPub", "pqcEncPub"] {
            match doc.get(champ) {
                Some(bson::Bson::Binary(_)) => {},
                autre => panic!("{} devrait etre BinData, trouve: {:?}", champ, autre),
            }
        }
        assert_eq!(doc.get_str("keyId").expect("keyId"), "keyid86chars");
        assert_eq!(doc.get_i32("version").expect("version"), 2);
        assert!(doc.get_bool("symmetric_ready").expect("symmetric_ready"));

        let round_tripe: RowCleCaV2 = bson::deserialize_from_document(doc).expect("deserialize");
        assert_eq!(round_tripe.enc_pub, row.enc_pub);
        assert_eq!(round_tripe.pqc_enc_pub, row.pqc_enc_pub);
        assert_eq!(round_tripe.pqc_enc_algo, row.pqc_enc_algo);
        assert_eq!(round_tripe.nonce, row.nonce);
        assert_eq!(round_tripe.ct, row.ct);
        assert_eq!(round_tripe.sender_ed_pub, row.sender_ed_pub);
        assert_eq!(round_tripe.date_creation, date);

        // vers_entree_backup: BinData -> strings base64url (format
        // EntreeBackupV1).
        let entree = row.vers_entree_backup().expect("vers_entree_backup");
        use millegrilles_common_rust::millegrilles_cryptographie::cle_entree::{b64url_encode, b64url_decode};
        assert_eq!(b64url_decode(&entree.encPub).expect("encPub"), row.enc_pub);
        assert_eq!(b64url_decode(&entree.nonce).expect("nonce"), row.nonce);
        assert_eq!(b64url_decode(&entree.ct).expect("ct"), row.ct);
        assert_eq!(b64url_decode(&entree.pqcEncPub).expect("pqcEncPub"), row.pqc_enc_pub.unwrap());
        assert_eq!(entree.encAlgo, "x448");
        assert_eq!(entree.pqcEncAlgo, "mlkem-1024");
        let _ = b64url_encode(&[]); // sanity import
    }

    /// RowClePartition V1: cle/nonce BinData + keyId String + version.
    #[test]
    fn row_cle_partition_bin_data() {
        let signature = SignatureDomaines::non_signe(&vec!["domaine1".to_string()], "reference").expect("non_signe");
        let row = RowClePartition {
            key_id: "legacy cle id".to_string(),
            version: 1,
            signature,
            cle_symmetrique: Some(vec![7; 60]),
            nonce_symmetrique: Some(vec![8; 12]),
            format: None,
            iv: None,
            tag: None,
            header: None,
        };

        let doc = bson::serialize_to_document(&row).expect("serialize");
        assert!(matches!(doc.get("cle_symmetrique"), Some(bson::Bson::Binary(_))));
        assert!(matches!(doc.get("nonce_symmetrique"), Some(bson::Bson::Binary(_))));

        let round_tripe: RowClePartition = bson::deserialize_from_document(doc).expect("deserialize");
        assert_eq!(round_tripe.key_id, row.key_id);
        assert_eq!(round_tripe.version, 1);
        assert_eq!(round_tripe.cle_symmetrique, row.cle_symmetrique);
        assert_eq!(round_tripe.nonce_symmetrique, row.nonce_symmetrique);
    }

    /// DocumentCleRechiffrage (DB doc §1.2, issue 9): format plat version 2
    /// (entrée locale) — enc_key/pqc_key.ct/pqc_key.ss en BinData,
    /// algorithms en strings, round-trip BSON complet.
    #[test]
    fn document_cle_rechiffrage_v2_round_trip() {
        let doc_row = DocumentCleRechiffrage {
            type_: "local".to_string(),
            instance_id: "instance-1".to_string(),
            fingerprint: Some("fp1".to_string()),
            version: 2,
            enc_key: vec![0x11; 32 + 24 + 64],
            enc_algo: "x25519".to_string(),
            pqc_key: PqcKsymWrap {
                ct: vec![0x22; 1568],
                ss: Some(vec![0x33; 32]),
            },
            pqc_algo: "mlkem-1024".to_string(),
            backup_key_id: None,
        };

        let doc = bson::serialize_to_document(&doc_row).expect("serialize");
        match doc.get("enc_key") {
            Some(bson::Bson::Binary(bin)) => assert_eq!(bin.bytes.len(), 32 + 24 + 64),
            autre => panic!("enc_key devrait etre BinData, trouve: {:?}", autre),
        }
        match doc.get("pqc_key").and_then(|v| v.as_document()) {
            Some(sub) => {
                assert!(matches!(sub.get("ct"), Some(bson::Bson::Binary(_))));
                assert!(matches!(sub.get("ss"), Some(bson::Bson::Binary(_))));
            },
            None => panic!("pqc_key absent ou non-subdocument"),
        }
        assert_eq!(doc.get_i32("version").expect("version"), 2);
        assert_eq!(doc.get_str("enc_algo").expect("enc_algo"), "x25519");
        assert_eq!(doc.get_str("pqc_algo").expect("pqc_algo"), "mlkem-1024");

        // backup_key_id absent (None) -> champ omis.
        assert!(doc.get("backup_key_id").is_none());

        let round_tripe: DocumentCleRechiffrage = bson::deserialize_from_document(doc).expect("deserialize");
        assert_eq!(round_tripe.type_, "local");
        assert_eq!(round_tripe.version, 2);
        assert_eq!(round_tripe.enc_key, doc_row.enc_key);
        assert_eq!(round_tripe.enc_algo, "x25519");
        assert_eq!(round_tripe.pqc_key.ct, doc_row.pqc_key.ct);
        assert_eq!(round_tripe.pqc_key.ss, doc_row.pqc_key.ss);
        assert_eq!(round_tripe.pqc_algo, "mlkem-1024");
        assert_eq!(round_tripe.backup_key_id, None);
    }

    /// DocumentCleRechiffrage version 3 (entrée backup, D-037): `pqc_key.ss`
    /// absent, `backup_key_id` présent, round-trip BSON complet (fingerprint
    /// None -> Bson::Null, sémantique index unique existante).
    #[test]
    fn document_cle_rechiffrage_v3_backup_round_trip() {
        let doc_row = DocumentCleRechiffrage {
            type_: "backup".to_string(),
            instance_id: "backup".to_string(),
            fingerprint: None,
            version: 3,
            // [eph_pub_x448: 56][nonce: 12][ct+tag: var]
            enc_key: vec![0x11; 56 + 12 + 64],
            enc_algo: "x448".to_string(),
            pqc_key: PqcKsymWrap {
                ct: vec![0x22; 1568],
                ss: None, // D-037: re-dérivé à la décapsulation, jamais stocké
            },
            pqc_algo: "mlkem-1024".to_string(),
            backup_key_id: Some("AbCdEfGhIjKlMnOpQrStUv".to_string()),
        };

        let doc = bson::serialize_to_document(&doc_row).expect("serialize");
        match doc.get("enc_key") {
            Some(bson::Bson::Binary(bin)) => assert_eq!(bin.bytes.len(), 56 + 12 + 64),
            autre => panic!("enc_key devrait etre BinData, trouve: {:?}", autre),
        }
        match doc.get("pqc_key").and_then(|v| v.as_document()) {
            Some(sub) => {
                assert!(matches!(sub.get("ct"), Some(bson::Bson::Binary(_))));
                // D-037: ss absent du document v3.
                assert!(sub.get("ss").is_none(), "pqc_key.ss devrait etre absent en v3");
            },
            None => panic!("pqc_key absent ou non-subdocument"),
        }
        assert_eq!(doc.get_i32("version").expect("version"), 3);
        assert_eq!(doc.get_str("backup_key_id").expect("backup_key_id"), "AbCdEfGhIjKlMnOpQrStUv");
        // fingerprint None -> Bson::Null (sémantique index unique existante).
        assert!(matches!(doc.get("fingerprint"), Some(bson::Bson::Null)));

        let round_tripe: DocumentCleRechiffrage = bson::deserialize_from_document(doc).expect("deserialize");
        assert_eq!(round_tripe.type_, "backup");
        assert_eq!(round_tripe.version, 3);
        assert_eq!(round_tripe.enc_key, doc_row.enc_key);
        assert_eq!(round_tripe.enc_algo, "x448");
        assert_eq!(round_tripe.pqc_key.ct, doc_row.pqc_key.ct);
        assert_eq!(round_tripe.pqc_key.ss, None);
        assert_eq!(round_tripe.backup_key_id.as_deref(), Some("AbCdEfGhIjKlMnOpQrStUv"));
    }
}
