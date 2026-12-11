//! structfix (D-033) — migration startup des lignes existantes vers le schema
//! structure (`docs/keymaster_db_data_structures.md` §2/§5, decisions A1-A3).
//!
//! Executed once at startup, **before index creation** (the unique `keyId`
//! index requires every row to carry `keyId`) and before any key-collection
//! access. Idempotent: rows still in the old format are those carrying the
//! `cle_id` mirror — the migration removes it, so subsequent runs are no-ops.
//!
//! Transformations:
//!
//! - `CA/cles` V1 rows: `cle_id` value → `keyId` (A1), `signature.version`
//!   copy-up → top-level `version` (DB doc §2.1).
//! - `CA/cles` V2 rows: `keyId` BinData → String (base64url); `ct` JSON string
//!   (EntreeBackupV1, old `eph_*`/`pqc_*` field names) unwrapped to top-level
//!   typed fields with binary material as BinData (A2); `cle_id` mirror and
//!   `senderIdmg` removed (A3 / DB doc §2.2).
//! - `cles` (symmetric) rows: `cle_id` value → `keyId` (A1), explicit
//!   `version` (0/1 copy-up for V1, 2 for V2), `cle_symmetrique` /
//!   `nonce_symmetrique` multibase strings → BinData (DB doc §5.2).
//!
//! Fail-loud: any row that cannot be migrated aborts the startup — leaving
//! half-migrated rows behind would mean the new read paths skip key material
//! with no visible cause.
//!
//! **Not covered** (separate phase): `MaitreDesCles/ksym` Ksym
//! flattening (DB doc §1.2 — already flat since D-037; the `CA` → `backup`
//! entry-type rename IS covered here, see [`migrer_configuration_backup`]).
//! The collection itself was renamed `configuration` → `ksym`
//! ([`renommer_collection_ksym`], 2026-12-11).

use crate::constants::{CHAMP_CLE_ID, CHAMP_KEY_ID, NOM_COLLECTION_CA_CLES, NOM_COLLECTION_KSYM, NOM_COLLECTION_SYMMETRIQUE_CLES};
use millegrilles_common_rust::bson::{self, doc, Bson, Document};
use millegrilles_common_rust::error::Error as CommonError;
use millegrilles_common_rust::millegrilles_cryptographie::cle_entree::{b64url_decode, b64url_encode};
use millegrilles_common_rust::mongo_dao::MongoDao;
use millegrilles_common_rust::mongodb::options::{UpdateOneModel, WriteModel};
use millegrilles_common_rust::multibase;
use millegrilles_common_rust::serde_json;
use millegrilles_common_rust::tracing::info;

/// Run all structfix migrations. Called at startup before index creation.
pub async fn migrer_structfix(mongo: &dyn MongoDao) -> Result<(), CommonError> {
    // 1. Rename physique de la collection Ksym (configuration → ksym) — doit
    //    preceder toutes les migrations qui operent sur son contenu.
    let collection_renommee = renommer_collection_ksym(mongo).await?;

    let ca_count = migrer_ca_cles(mongo).await?;
    let sym_count = migrer_symmetric_cles(mongo).await?;
    let config_count = migrer_configuration_backup(mongo).await?;

    if collection_renommee || ca_count > 0 || sym_count > 0 || config_count > 0 {
        info!("migrer_structfix Migration terminee: collection Ksym renamee={}, {} lignes CA/cles, {} lignes cles, {} entrees configuration reecrites", collection_renommee, ca_count, sym_count, config_count);
    } else {
        info!("migrer_structfix Aucune ligne a migrer (schema deja structure)");
    }

    Ok(())
}

/// `MaitreDesCles/configuration` → `MaitreDesCles/ksym` — rename physique
/// (commande `renameCollection`) de la collection portant les entrees Ksym.
///
/// Vocabulaire: la collection ne contient que la cle symétrique wrappée et
/// ses entrees de protection (`local` / `backup`) — le nom generique
/// `configuration` ne decrivait rien et entrait en collision avec les
/// notions de configuration d'instance. Les index (dont l'index unique `pk`
/// sur type/instance_id/fingerprint) suivent la collection renommees.
///
/// Idempotent: sans effet si l'ancienne collection n'existe plus (rename
/// deja effectue) ou si le systeme est vierge. **Erreur** si les DEUX
/// existent — resolution manuelle requise plutot que suppression
/// silencieuse de donnees.
async fn renommer_collection_ksym(mongo: &dyn MongoDao) -> Result<bool, CommonError> {
    const ANCIENNE: &str = "MaitreDesCles/configuration";

    if !collection_existe(mongo, ANCIENNE).await? {
        return Ok(false); // deja renommee, ou systeme vierge
    }
    if collection_existe(mongo, NOM_COLLECTION_KSYM).await? {
        return Err(CommonError::String(format!(
            "renommer_collection_ksym: les collections '{}' et '{}' existent toutes les deux — resolution manuelle requise (fusionner puis supprimer l'ancienne)",
            ANCIENNE, NOM_COLLECTION_KSYM)));
    }

    mongo.rename_collection(ANCIENNE, NOM_COLLECTION_KSYM, false).await?;
    info!("renommer_collection_ksym Collection '{}' renamee en '{}'", ANCIENNE, NOM_COLLECTION_KSYM);
    Ok(true)
}

/// presence d'une collection (listCollections filtre — ne cote pas les
/// collections inexistantes, contrairement a un simple count).
async fn collection_existe(mongo: &dyn MongoDao, nom: &str) -> Result<bool, CommonError> {
    let database = mongo.get_database()?;
    let resultat = database.run_command(doc! {
        "listCollections": 1,
        "nameOnly": true,
        "filter": doc! { "name": nom },
    }).await?;
    let premier_lot = resultat
        .get_document("cursor")
        .map_err(|_| CommonError::Str("collection_existe: reponse inattendue (cursor absent)"))?
        .get_array("firstBatch")
        .map_err(|_| CommonError::Str("collection_existe: reponse inattendue (firstBatch absent)"))?;
    Ok(!premier_lot.is_empty())
}

/// `MaitreDesCles/ksym` — rename de l'entree de recuperation Ksym
/// `type: "CA"` → `type: "backup"` (+ `instance_id: "backup"`).
///
/// Artefact historique: l'entree est nee comme « Ksym chiffré pour la cle
/// Ed25519 de la **CA racine** » (récupération via la CA — la médiation
/// «Coup D'Oeil» supprimée). Depuis D-035/D-037 elle est chiffrée pour la
/// **cle de backup systeme** (X448 + ML-KEM-1024) et n'a plus rien à voir
/// avec le certificat CA racine — et «CA» entre en collision avec le *rôle
/// registry* du KeyMaster (`MaitreDesClesCAServiceImpl`,
/// `MaitreDesCles/CA/cles`). Voir `docs/ksym_cert_driven_protection.md` §5.
///
/// Changement d'**etiquette seul**: le materiel de wrap est intact —
/// supprimer ou regenerer l'entree orphelinerait le Ksym vivant (200k+
/// lignes `cles` indéchiffrables sans restauration complete).
///
/// Idempotent: une seconde execution ne matche rien. Compatibilite avec
/// l'index unique `pk` (type, instance_id, fingerprint): la ligne backup
/// porte `fingerprint: null` et ne peut pas entrer en collision avec les
/// lignes locales.
async fn migrer_configuration_backup(mongo: &dyn MongoDao) -> Result<usize, CommonError> {
    let collection = mongo.get_collection(NOM_COLLECTION_KSYM)?;
    let resultat = collection.update_many(
        doc! { "type": "CA" },
        doc! { "$set": { "type": "backup", "instance_id": "backup" } },
    ).await?;
    let modifiees = resultat.modified_count as usize;
    if modifiees > 0 {
        info!("migrer_configuration_backup {} entree(s) Ksym renommees 'CA' -> 'backup'", modifiees);
    }
    Ok(modifiees)
}

/// `MaitreDesCles/CA/cles` — V1 copy-up (keyId + version) et V2 unwrapping
/// (keyId String, champs binaires BinData, suppression `cle_id`/`senderIdmg`).
async fn migrer_ca_cles(mongo: &dyn MongoDao) -> Result<usize, CommonError> {
    let collection = mongo.get_collection(NOM_COLLECTION_CA_CLES)?;

    // Lignes en ancien format: le miroir `cle_id` est present (supprime par la
    // migration — idempotence).
    let filtre = doc! { CHAMP_CLE_ID: { "$exists": true } };
    let mut curseur = collection.find(filtre).await?;

    // Seconde passe pour le champ `ct` BinData: l'ancienne string JSON `ct`
    // entre en conflit ($set/$unset sur le meme chemin) avec le nouveau champ
    // binaire — elle est d'abord $unsettee en passe 1, puis le BinData est
    // ecrit en passe 2 (filtre sur `keyId`).
    let mut passe2_ct: Vec<(String, Vec<u8>)> = Vec::new();

    let mut models: Vec<WriteModel> = Vec::new();
    let mut count: usize = 0;

    while curseur.advance().await? {
        let doc_row: Document = curseur.deserialize_current()?;
        let cle_id = doc_row.get_str(CHAMP_CLE_ID)
            .map_err(|_| CommonError::Str("migrer_ca_cles: ligne sans cle_id string"))?
            .to_string();

        if doc_row.contains_key("signature") {
            // ── Ligne V1: copy-up cle_id → keyId, signature.version → version ──
            // (DB doc §2.1 — les tres vieilles cles default a 0.)
            let version = doc_row.get("signature")
                .and_then(|v| v.as_document())
                .and_then(|s| s.get_i32("version").ok())
                .unwrap_or(0);

            let update = doc! {
                "$set": { CHAMP_KEY_ID: cle_id.clone(), "version": version as i32 },
                "$unset": [CHAMP_CLE_ID],
            };
            models.push(update_model(&collection, doc! { CHAMP_CLE_ID: cle_id.clone() }, update));
        } else {
            // ── Ligne V2: keyId (BinData ou String) → String base64url; ct JSON
            // unwrapped en champs types BinData (A2); cle_id + senderIdmg removed. ──
            let key_id = bson_vers_key_id_string(doc_row.get("keyId"), &cle_id)?;

            let ct_json = doc_row.get_str("ct")
                .map_err(|_| CommonError::String(format!(
                    "migrer_ca_cles: ligne V2 sans ct (keyId {})", key_id)))?;
            let wrap = parse_backup_wrap_json(ct_json, &key_id)?;

            let mut set = doc! {
                CHAMP_KEY_ID: key_id.clone(),
                "version": 2,
                "encPub": wrap.enc_pub,
                "encAlgo": wrap.enc_algo,
                "nonce": wrap.nonce,
            };
            if let Some(pqc_enc_pub) = wrap.pqc_enc_pub {
                set.insert("pqcEncPub", pqc_enc_pub);
            }
            if let Some(pqc_enc_algo) = wrap.pqc_enc_algo {
                set.insert("pqcEncAlgo", Bson::String(pqc_enc_algo));
            }

            let update = doc! {
                "$set": set,
                "$unset": [CHAMP_CLE_ID, "senderIdmg", "ct"],
            };
            models.push(update_model(&collection, doc! { CHAMP_CLE_ID: cle_id.clone() }, update));
            passe2_ct.push((key_id, wrap.ct));
        }

        count += 1;
    }

    if ! models.is_empty() {
        mongo.bulk_write(models, None, false).await?;
    }

    // Passe 2: champ `ct` BinData.
    if ! passe2_ct.is_empty() {
        let mut models2: Vec<WriteModel> = Vec::with_capacity(passe2_ct.len());
        for (key_id, ct) in passe2_ct {
            let update = doc! {
                "$set": { "ct": bson_binaires(ct) },
            };
            models2.push(update_model(&collection, doc! { CHAMP_KEY_ID: key_id }, update));
        }
        mongo.bulk_write(models2, None, false).await?;
    }

    Ok(count)
}

/// `MaitreDesCles/cles` — copy-up `cle_id` → `keyId` (A1), `version` explicite,
/// `cle_symmetrique`/`nonce_symmetrique` multibase strings → BinData (DB doc §5.2).
async fn migrer_symmetric_cles(mongo: &dyn MongoDao) -> Result<usize, CommonError> {
    let collection = mongo.get_collection(NOM_COLLECTION_SYMMETRIQUE_CLES)?;

    let filtre = doc! { CHAMP_CLE_ID: { "$exists": true } };
    let mut curseur = collection.find(filtre).await?;

    let mut models: Vec<WriteModel> = Vec::new();
    let mut count: usize = 0;

    while curseur.advance().await? {
        let doc_row: Document = curseur.deserialize_current()?;
        let cle_id = doc_row.get_str(CHAMP_CLE_ID)
            .map_err(|_| CommonError::Str("migrer_symmetric_cles: ligne sans cle_id string"))?
            .to_string();

        let cle_bytes = multibase_vers_binaires(doc_row.get("cle_symmetrique"), "cle_symmetrique", &cle_id)?;
        let nonce_bytes = multibase_vers_binaires(doc_row.get("nonce_symmetrique"), "nonce_symmetrique", &cle_id)?;

        // Discriminateur: presence de `signature` → V1 (version copy-up),
        // sinon V2 (keyId String dejà present, version 2).
        let version = if doc_row.contains_key("signature") {
            doc_row.get("signature")
                .and_then(|v| v.as_document())
                .and_then(|s| s.get_i32("version").ok())
                .unwrap_or(0)
        } else {
            2
        };

        let update = doc! {
            "$set": {
                CHAMP_KEY_ID: cle_id.clone(),
                "version": version as i32,
                "cle_symmetrique": cle_bytes,
                "nonce_symmetrique": nonce_bytes,
            },
            "$unset": [CHAMP_CLE_ID],
        };
        models.push(update_model(&collection, doc! { CHAMP_CLE_ID: cle_id.clone() }, update));

        count += 1;
    }

    if ! models.is_empty() {
        mongo.bulk_write(models, None, false).await?;
    }

    Ok(count)
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

fn update_model(
    collection: &millegrilles_common_rust::mongodb::Collection<Document>,
    filter: Document,
    update: Document,
) -> WriteModel {
    WriteModel::UpdateOne(
        UpdateOneModel::builder()
            .namespace(collection.namespace())
            .filter(filter)
            .update(update)
            .build()
    )
}

fn bson_binaires(bytes: Vec<u8>) -> Bson {
    Bson::Binary(bson::Binary {
        subtype: bson::spec::BinarySubtype::Generic,
        bytes,
    })
}

/// `keyId` des lignes V2 historiques: BinData (signature brute, §6.5 ancien
/// format) ou String (miroir `cle_id`). Retourne la forme String base64url —
/// identifiant metier unique des le schema structfix (DB doc §2.2).
fn bson_vers_key_id_string(value: Option<&Bson>, cle_id: &str) -> Result<String, CommonError> {
    match value {
        Some(Bson::String(s)) => Ok(s.clone()),
        Some(Bson::Binary(bin)) => Ok(b64url_encode(&bin.bytes)),
        _ => Err(CommonError::String(format!(
            "migrer_ca_cles: keyId absent ou de type inattendu (cle_id {})", cle_id))),
    }
}

/// Wrap de backup extrait de l'ancienne string JSON `ct` (EntreeBackupV1).
/// Accepte les deux vocabulaires de champs: anciens (`eph_pub`/`eph_algo`/
/// `pqc_pub`/`pqc_algo` — ecrits par le binaire avant structfix) et nouveaux
/// (`encPub`/`encAlgo`/`pqcEncPub`/`pqcEncAlgo`).
struct BackupWrapMigre {
    enc_pub: Bson,
    enc_algo: String,
    pqc_enc_pub: Option<Bson>,
    pqc_enc_algo: Option<String>,
    nonce: Bson,
    ct: Vec<u8>,
}

fn parse_backup_wrap_json(ct_json: &str, key_id: &str) -> Result<BackupWrapMigre, CommonError> {
    let value: serde_json::Value = serde_json::from_str(ct_json).map_err(|e| CommonError::String(format!(
        "migrer_ca_cles: ct JSON invalide (keyId {}): {:?}", key_id, e)))?;

    // Cherche un champ sous son nom nouveau ou anciens noms.
    let champ = |noms: &[&str]| -> Option<&serde_json::Value> {
        for nom in noms {
            if let Some(v) = value.get(nom) {
                return Some(v)
            }
        }
        None
    };

    let b64url_champ = |noms: &[&str]| -> Result<Vec<u8>, CommonError> {
        let v = champ(noms).ok_or_else(|| CommonError::String(format!(
            "migrer_ca_cles: champ {:?} absent du wrap ct (keyId {})", noms, key_id)))?;
        let s = v.as_str().ok_or_else(|| CommonError::String(format!(
            "migrer_ca_cles: champ {:?} non-string dans le wrap ct (keyId {})", noms, key_id)))?;
        b64url_decode(s).map_err(|e| CommonError::String(format!(
            "migrer_ca_cles: base64url invalide pour {:?} (keyId {}): {:?}", noms, key_id, e)))
    };

    let enc_algo = champ(&["encAlgo", "eph_algo"])
        .and_then(|v| v.as_str())
        .ok_or_else(|| CommonError::String(format!(
            "migrer_ca_cles: encAlgo absent du wrap ct (keyId {})", key_id)))?
        .to_string();

    let pqc_enc_pub = match b64url_champ(&["pqcEncPub", "pqc_pub"]) {
        Ok(bytes) => Some(bson_binaires(bytes)),
        Err(_) => None,   // wrap classique seul — tolere
    };
    let pqc_enc_algo = champ(&["pqcEncAlgo", "pqc_algo"])
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    Ok(BackupWrapMigre {
        enc_pub: bson_binaires(b64url_champ(&["encPub", "eph_pub"])?),
        enc_algo,
        pqc_enc_pub,
        pqc_enc_algo,
        nonce: bson_binaires(b64url_champ(&["nonce"])?),
        ct: b64url_champ(&["ct"])?,
    })
}

/// String multibase (`m` + base64) → BinData (octets bruts).
fn multibase_vers_binaires(value: Option<&Bson>, nom_champ: &str, cle_id: &str) -> Result<Bson, CommonError> {
    let s = value.and_then(|v| v.as_str())
        .ok_or_else(|| CommonError::String(format!(
            "migrer_symmetric_cles: {} absent (cle {})", nom_champ, cle_id)))?;
    let bytes = multibase::decode(s).map_err(|e| CommonError::String(format!(
        "migrer_symmetric_cles: {} multibase invalide (cle {}): {:?}", nom_champ, cle_id, e)))?
        .1;
    Ok(bson_binaires(bytes))
}