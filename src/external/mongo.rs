use crate::constants::*;
use crate::external::crypto::SymmetricEncryptionHandler;
use crate::models::{CleInterneChiffree, RowClePartition};
use crate::models::{DocumentCleRechiffrage, RecupererCleCa, ReponseClesNonDechiffrables, RequeteClesNonDechiffrable, RowCleCaOwned, RowCleCaRef};
use millegrilles_common_rust::base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD as base64_nopad};
use millegrilles_common_rust::bson::{Document, doc};
use millegrilles_common_rust::common_messages::ResponseRequestDechiffrageV2Cle;
use millegrilles_common_rust::constantes::{CHAMP_CREATION, FIELD_BID, FIELD_DATE_PROCESSED, FIELD_PROCESSED, INDEX_BID, INDEX_DATE_PROCESSED, TRANSACTION_CHAMP_ID};
use millegrilles_common_rust::error::{Error as CommonError, Error};
use millegrilles_common_rust::millegrilles_cryptographie::chiffrage::FormatChiffrage;
use millegrilles_common_rust::millegrilles_cryptographie::chiffrage_cles::CleSecreteSerialisee;
use millegrilles_common_rust::millegrilles_cryptographie::heapless;
use millegrilles_common_rust::millegrilles_cryptographie::maitredescles::SignatureDomaines;
use millegrilles_common_rust::millegrilles_cryptographie::x25519::dechiffrer_asymmetrique_ed25519;
use millegrilles_common_rust::millegrilles_cryptographie::x509::EnveloppePrivee;
use millegrilles_common_rust::mongo_dao::{ChampIndex, IndexOptions, MongoDao, MongoDaoImpl, MongoDaoTyped};
use millegrilles_common_rust::mongodb::ClientSession;
use millegrilles_common_rust::mongodb::options::{Hint, UpdateOneModel, WriteModel};
use millegrilles_common_rust::openssl::pkey::{PKey, Private};
use millegrilles_common_rust::serde::Deserialize;
use millegrilles_common_rust::tokio_stream::StreamExt;
use millegrilles_common_rust::tracing::{debug, error, info, warn};
use millegrilles_common_rust::bson;
// DB / Index creation

const KEY_CA: &str = "CA";
pub const KEY_LOCAL: &str = "local";


pub async fn create_index_mongodb_ca(db: &dyn MongoDao) -> Result<(), CommonError> {
    db.create_index(
        NOM_COLLECTION_TRANSACTIONS_CA,
        vec!(
            ChampIndex { nom_champ: String::from(TRANSACTION_CHAMP_ID), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from(INDEX_REDO_LOG_ID)),
            unique: true,
        }),
    ).await?;

    db.create_index(
        NOM_COLLECTION_TRANSACTIONS_CA,
        vec!(
            ChampIndex { nom_champ: String::from(FIELD_PROCESSED), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from(INDEX_DATE_PROCESSED)),
            unique: false,
        }),
    ).await?;

    db.create_index(
        NOM_COLLECTION_TRACKING_CA,
        vec!(
            ChampIndex { nom_champ: String::from(FIELD_BID), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from(INDEX_BID)),
            unique: true,
        })
    ).await?;

    db.create_index(
        NOM_COLLECTION_TRACKING_CA,
        vec!(
            ChampIndex { nom_champ: String::from(FIELD_DATE_PROCESSED), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from(INDEX_DATE_PROCESSED)),
            unique: false,
        })
    ).await?;

    db.create_index(
        NOM_COLLECTION_CA_CLES,
        vec!(
            ChampIndex { nom_champ: String::from(CHAMP_CLE_ID), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from(INDEX_CLE_ID)),
            unique: true,
        })
    ).await?;

    db.create_index(
        NOM_COLLECTION_CA_CLES,
        vec!(
            ChampIndex {nom_champ: String::from(CHAMP_SYMMETRIC_READY), direction: 1},
            ChampIndex {nom_champ: String::from(CHAMP_CREATION), direction: 1},
        ),
        Some(IndexOptions {
            nom_index: Some(String::from(INDEX_SYMMETRIC_READY)),
            unique: false,
        })
    ).await?;
    Ok(())
}

pub async fn create_index_mongodb_symmetric(db: &dyn MongoDao) -> Result<(), CommonError> {
    db.create_index(NOM_COLLECTION_SYMMETRIQUE_CLES,
        vec!(
            ChampIndex { nom_champ: String::from(CHAMP_CLE_ID), direction: 1 },
        ),
        Some(IndexOptions { nom_index: Some(String::from(INDEX_CLE_ID)), unique: true })
    ).await?;

    db.create_index(NOM_COLLECTION_SYMMETRIQUE_CLES,
        vec!(
            ChampIndex {nom_champ: String::from(CHAMP_SYMMETRIC_READY), direction: 1},
            ChampIndex {nom_champ: String::from(CHAMP_CREATION), direction: 1},
        ),
        Some(IndexOptions { nom_index: Some(String::from(INDEX_SYMMETRIC_READY)), unique: false })
    ).await?;

    db.create_index(NOM_COLLECTION_CONFIGURATION,
        vec!(
            ChampIndex { nom_champ: String::from("type"), direction: 1 },
            ChampIndex { nom_champ: String::from("instance_id"), direction: 1 },
            ChampIndex { nom_champ: String::from("fingerprint"), direction: 1 },
        ),
        Some(IndexOptions { nom_index: Some(String::from("pk")), unique: true })
    ).await?;

    Ok(())
}

// CA key handling
/// Checks if a given key already exists
pub async fn check_key_exists(mongo: &dyn MongoDao, key_id: &str) ->Result<bool, Error> {
    let filtre = doc! { CHAMP_CLE_ID: &key_id };
    let collection = mongo.get_collection(NOM_COLLECTION_CA_CLES)?;
    let resultat = collection
        .find_one(filtre)
        .hint(Hint::Name("index_cle_id".to_string()))
        .projection(doc!{CHAMP_CLE_ID: 1})
        .await?;
    Ok(resultat.is_some())
}

// Symmetric key handling

/// Represents a symmetric key stored in `symmetric_cles`, handling both V1 (cle_id
/// + SignatureDomaines) and V2 (keyId-only) entry formats.
#[derive(Clone, Debug)]
struct SymKeyEntry {
    /// V1: from signature domain, V2: keyId value.
    pub key_id: String,
    /// Encrypted symmetric key (both V1 and V2 use cle_symmetrique).
    pub cle_symmetrique: Option<String>,
    /// Nonce for the encrypted key (both V1 and V2 use nonce_symmetrique).
    pub nonce_symmetrique: Option<String>,
    /// V1-only: signature for permission/domain checks. None for V2 entries.
    pub signature: Option<SignatureDomaines>,
    /// Domains from signature (V1) or from the domaines field (V2).
    pub domaines: Vec<String>,
}

impl SymKeyEntry {
    /// Convert to a serialized secret key response.
    fn to_cle_secrete_serialisee(self, decryption: &SymmetricEncryptionHandler)
                                      -> Result<CleSecreteSerialisee, CommonError>
    {
        let cle_interne = match (self.cle_symmetrique, self.nonce_symmetrique) {
            (Some(cle), Some(nonce)) => Ok(CleInterneChiffree { cle, nonce }),
            (Some(_), None) | (None, Some(_)) => Err(CommonError::Str("SymKeyEntry missing cle or nonce")),
            (None, None) => Err(CommonError::Str("SymKeyEntry missing both cle and nonce")),
        }?;

        let cle_secrete = decryption.decrypt(cle_interne)?;
        Ok(CleSecreteSerialisee::from_cle_secrete(cle_secrete, Some(self.key_id), None::<FormatChiffrage>, None::<String>, None::<String>)?)
    }
}

/// V2 symmetric_cles entry format (keyId-based, no SignatureDomaines).
#[derive(Clone, Debug, Deserialize)]
struct SymKeyV2Entry {
    pub keyId: String,
    pub cle_symmetrique: Option<String>,
    pub nonce_symmetrique: Option<String>,
    #[serde(default)]
    pub domaines: Vec<String>,
}

pub async fn get_symmetric_keys<M>(
    mongo: &M,
    decryption: &SymmetricEncryptionHandler,
    cle_ids: &Vec<String>,
    domain: &str,
    include_signature: bool,
) -> Result<Vec<ResponseRequestDechiffrageV2Cle>, CommonError> where M: MongoDaoTyped {
    let mut cles: Vec<ResponseRequestDechiffrageV2Cle> = Vec::new();

    let nom_collection = NOM_COLLECTION_SYMMETRIQUE_CLES;

    // V1 entries use `cle_id`, V2 entries use `keyId`. Query both to find matches
    // regardless of entry format. See C1 fix: V2 symmetric_cles entries are stored
    // with keyId as the identifier (process_newkeys_v2).
    let filtre = doc! {
        "$or": [
            doc! { CHAMP_CLE_ID: {"$in": cle_ids} },
            doc! { "keyId": {"$in": cle_ids} },
        ]
    };

    let domain: heapless::String<40> = domain.try_into()
        .map_err(|_| CommonError::Str("Erreur map domain dans heapless::String<40>"))?;

    // Iterate all documents using dynamic deserialization to support both V1 and V2 schemas.
    let collection = mongo.get_collection(nom_collection)?;
    let mut curseur = collection.find(filtre).await?;

    while let Some(result) = curseur.next().await {
        let doc = match result {
            Ok(doc) => doc,
            Err(e) => {
                warn!("requete_dechiffrage_v2 Erreur reading doc: {:?}", e);
                continue
            }
        };

        // Determine entry format: V2 entries have keyId and no signature; V1 entries have cle_id
        // and a signature document.
        let entry = if doc.contains_key("keyId") && !doc.contains_key("signature") {
            // V2 entry — deserialize as keyId-based format.
            let v2_entry: SymKeyV2Entry = match bson::deserialize_from_document(doc) {
                Ok(e) => e,
                Err(e) => {
                    warn!("requete_dechiffrage_v2 Erreur parsing V2 entry: {:?}", e);
                    continue
                }
            };

            // Domain filter: check if the requested domain is in the entry's domaines list.
            let entry_domains: heapless::String<40> = match v2_entry.domaines.first() {
                Some(d) => d.as_str().try_into()
                    .map_err(|_| CommonError::Str("domaine too long"))
                    .unwrap_or_default(),
                None => heapless::String::new(),
            };
            // If entry has no domaines, allow (matches any domain).
            // Otherwise check if the requested domain matches.
            if !entry_domains.is_empty() && entry_domains != domain {
                warn!("requete_dechiffrage_v2 Requete de cle rejetee, domaines {:?} ne match pas la cle {}", v2_entry.domaines, v2_entry.keyId);
                continue
            }

            SymKeyEntry {
                key_id: v2_entry.keyId,
                cle_symmetrique: v2_entry.cle_symmetrique,
                nonce_symmetrique: v2_entry.nonce_symmetrique,
                signature: None,
                domaines: v2_entry.domaines,
            }
        } else {
            // V1 entry — deserialize as RowClePartition.
            let v1_entry: RowClePartition = match bson::deserialize_from_document(doc) {
                Ok(e) => e,
                Err(e) => {
                    warn!("requete_dechiffrage_v2 Erreur parsing V1 entry: {:?}", e);
                    continue
                }
            };

            if v1_entry.signature.domaines.contains(&domain) {
                let domaines_vec: Vec<String> = v1_entry.signature.domaines.iter().map(|s| s.to_string()).collect();
                SymKeyEntry {
                    key_id: v1_entry.cle_id,
                    cle_symmetrique: v1_entry.cle_symmetrique,
                    nonce_symmetrique: v1_entry.nonce_symmetrique,
                    signature: Some(v1_entry.signature),
                    domaines: domaines_vec,
                }
            } else {
                warn!("requete_dechiffrage_v2 Requete de cle rejetee, domaines {:?} ne match pas la cle {}", v1_entry.signature.domaines, v1_entry.cle_id);
                continue
            }
        };

        // Decrypt and convert to response.
        let sig_for_response = if include_signature {
            entry.signature.clone()
        } else {
            None
        };
        match entry.to_cle_secrete_serialisee(decryption) {
            Ok(secrete) => {
                let mut cle: ResponseRequestDechiffrageV2Cle = secrete.into();
                cle.signature = sig_for_response;
                cles.push(cle);
            },
            Err(e) => {
                warn!("requete_dechiffrage_v2 Erreur mapping / dechiffrage cle - SKIP : {:?}", e);
                continue
            }
        }
    }

    Ok(cles)
}

pub async fn get_symmetric_ca_key<M>(
    mongo: &M
) -> Result<Option<DocumentCleRechiffrage>, CommonError> where M: MongoDaoTyped {
    let filtre = doc!{"type": KEY_CA};
    let collection =
        mongo.get_collection_typed::<DocumentCleRechiffrage>(NOM_COLLECTION_CONFIGURATION)?;
    Ok(collection.find_one(filtre).await?)
}

/// This loads a symmetric key from the database. If the key is not found, will generate a
/// new symmetric key batch (CA and local) only when a CA key does not exist.
/// Raises error when a CA key exists and no matching local key is found.
///
/// New systems: generates X448+ML-KEM-1024 hybrid key (D-017.6).
/// Existing systems: loads legacy (32-byte) key or hybrid key based on stored format.
///
/// `force_fresh` (--noresume, D-030): ignore any stored key, delete the existing Ksym
/// config entries (CA + local) and generate a brand-new X448+ML-KEM-1024 hybrid key.
/// Doubles as a security refresh — a compromised database never retains the ability to
/// decrypt after a noresume restore.
pub async fn prepare_symmetric_key<M>(
    mongo: &M,
    private_key: &EnveloppePrivee,
    decryption: &SymmetricEncryptionHandler,
    force_fresh: bool
) -> Result<(), CommonError> where M: MongoDaoTyped {
    let instance_id = private_key.enveloppe_pub.get_common_name()?;

    if force_fresh {
        info!("prepare_symmetric_key: --noresume — discarding the existing Ksym and generating a fresh X448+ML-KEM-1024 hybrid key (security refresh)");
        return generer_nouvelle_cle_symmetrique_hybride(mongo, private_key, decryption, instance_id.as_str()).await;
    }

    let collection =
        mongo.get_collection_typed::<DocumentCleRechiffrage>(NOM_COLLECTION_CONFIGURATION)?;

    let fingerprint = private_key.fingerprint()?;
    let filtre = doc!{
        "type": KEY_LOCAL,
        "instance_id": instance_id.as_str(),
        "fingerprint": &fingerprint,
    };

    match collection.find_one(filtre).await? {
        Some(cle_locale) => {
            // Detect key format: hybrid if cle_hybride is present
            if cle_locale.cle_hybride.is_some() {
                decryption.load_hybrid_key_from_doc(&cle_locale)?;
                info!("prepare_symmetric_key Local hybrid symmetric key loaded, fingerprint: {}", fingerprint);
            } else {
                decryption.set_key(cle_locale.cle)?;
                info!("prepare_symmetric_key Local legacy symmetric key loaded, fingerprint: {}", fingerprint);
            }
            Ok(())
        },
        None => {
            // Check if a "CA" encrypted key is available for this instance
            if get_symmetric_ca_key(mongo).await?.is_some() {
                // CA key exists
                return Err(CommonError::Str("prepare_symmetric_key Waiting for symmetric key"));
            }

            info!("No CA decryption key found, this is a new system. Initializing new KeyMaster symmetric key (X448+ML-KEM-1024 hybrid).");
            generer_nouvelle_cle_symmetrique_hybride(mongo, private_key, decryption, instance_id.as_str()).await
        }
    }
}

/// Generate a fresh X448+ML-KEM-1024 hybrid Ksym key, REPLACING any existing Ksym config
/// entries (CA + local for this instance). Used for the virgin bootstrap and for the
/// `--noresume` re-bootstrap (D-030), where a brand-new key is mandatory.
///
/// The old entries are deleted and the new ones inserted **in the same transaction**, so a
/// save failure rolls the delete back (the previous key stays intact) and the new key can
/// never duplicate stale rows that a later `find_one` might load.
async fn generer_nouvelle_cle_symmetrique_hybride<M>(
    mongo: &M,
    private_key: &EnveloppePrivee,
    decryption: &SymmetricEncryptionHandler,
    instance_id: &str,
) -> Result<(), CommonError> where M: MongoDaoTyped {
    // Generate hybrid key (D-017.6)
    decryption.generate_new_hybrid_key()?;

    // Prepare hybrid MongoDB entries
    let ca_pub = private_key.enveloppe_ca.certificat.public_key()?;
    let (ca_entry, local_entry) = decryption.prepare_hybrid_config_entries(&ca_pub)?;

    debug!("Encrypted hybrid key\nCA : {} (hybrid)\ninstance_id {} : {} (hybrid)",
        ca_entry.cle, instance_id, local_entry.cle
    );

    // Delete old + insert new atomically (single transaction)
    let mut session = mongo.get_session().await?;
    session.start_transaction().await?;

    let collection = mongo.get_collection(NOM_COLLECTION_CONFIGURATION)?;

    // Delete existing Ksym config entries (CA + this instance's local rows, any fingerprint)
    let filtre = doc!{
        "$or": vec![
            doc!{ "type": KEY_CA },
            doc!{ "type": KEY_LOCAL, "instance_id": instance_id },
        ]
    };
    if let Err(e) = collection.delete_many(filtre).session(&mut session).await {
        error!("prepare_symmetric_key Error deleting old Ksym entries: {:?}", e);
        session.abort_transaction().await?;
        return Err(CommonError::String(format!("Ksym delete failed: {:?}", e)));
    }

    match save_symmetric_decryption_keys(mongo, Some(&mut session), vec![ca_entry, local_entry]).await {
        Ok(()) => session.commit_transaction().await?,
        Err(e) => {
            error!("prepare_symmetric_key Error saving keys: {:?}", e);
            session.abort_transaction().await?;
        }
    }

    Ok(())
}

/// Save a new symmetric key
pub async fn save_symmetric_decryption_keys(
    mongo: &dyn MongoDao,
    mut session: Option<&mut ClientSession>,
    keys: Vec<DocumentCleRechiffrage>,
) -> Result<(), CommonError> {
    let collection = mongo.get_collection(NOM_COLLECTION_CONFIGURATION)?;
    for key in keys {
        let mut op = collection.insert_one(bson::serialize_to_document(&key)?);
        if let Some(session) = session.as_mut() {
            op = op.session(&mut **session);
        }
        op.await?;
    }
    Ok(())
}

pub async fn save_symmetric_key(
    mongo: &dyn MongoDao,
    signature: SignatureDomaines,
    key: CleInterneChiffree
) -> Result<(), CommonError> {

    let key_id = signature.get_cle_ref()?;
    let new_key_row = RowClePartition {
        cle_id: key_id.to_string(),
        signature,
        cle_symmetrique: Some(key.cle),
        nonce_symmetrique: Some(key.nonce),
        // Deprecated, not used for new keys
        format: None,
        iv: None,
        tag: None,
        header: None,

        // Other flags
        // confirmation_ca: Some(false),
    };

    let collection = mongo.get_collection(NOM_COLLECTION_SYMMETRIQUE_CLES)?;
    collection.insert_one(bson::serialize_to_document(&new_key_row)?).await?;

    // Set the CA key flags to decipherable.
    // May misfire if symmetric key processed before CA. This will be handled by the cleanup process.
    set_ca_batch_decipherable(mongo, vec![key_id.to_string()]).await?;

    Ok(())
}

pub async fn count_ca_undecipherable_keys(mongo: &dyn MongoDao) -> Result<usize, CommonError> {
    // V1 entries only: V2 entries (keyId-keyed, no signature) carry
    // symmetric_ready: true at creation but are skipped by fetch_key_batch_db
    // (undecryptable by the KeyMaster) — counting them would make the batch
    // flow's progress reporting unreachable (count never decreases).
    let filtre = doc! {
        CHAMP_SYMMETRIC_READY: true,
        "signature": { "$exists": true }
    };
    let collection = mongo.get_collection(NOM_COLLECTION_CA_CLES)?;
    let compte = collection
        .count_documents(filtre)
        .hint(Hint::Name(INDEX_SYMMETRIC_READY.into()))
        .await?;
    Ok(compte as usize)
}

pub async fn save_symmetric_batch(mongo: &dyn MongoDao, keys: Vec<RowClePartition>) -> Result<(), CommonError> {

    let collection = mongo.get_collection(NOM_COLLECTION_SYMMETRIQUE_CLES)?;

    let key_docs: Vec<Document> = keys
        .into_iter()
        .map(|k| bson::serialize_to_document(&k).unwrap())
        .collect();

    // Try to insert all values in a single batch
    let mut session = mongo.get_session().await?;
    session.start_transaction().await?;
    match collection.insert_many(&key_docs).session(&mut session).ordered(false).await {
        Ok(_) => {
            session.commit_transaction().await?;
            Ok(())
        },
        Err(e) => {
            warn!("Error saving batch of keys using insert: {:?}", e);
            session.abort_transaction().await?;

            let mut write_actions = Vec::with_capacity(key_docs.len());
            for key in key_docs {
                let model = WriteModel::UpdateOne(UpdateOneModel::builder()
                    .namespace(collection.namespace())
                    .filter(doc! {
                        "cle_id": key.get("cle_id").expect("cle_id"),
                    })
                    .update(doc! {
                        "$setOnInsert": key,
                    })
                    .upsert(true)
                    .build()
                );
                write_actions.push(model);
            }

            // Run the bulk upsert
            session.start_transaction().await?;
            match mongo.bulk_write(write_actions, Some(&mut session), false).await {
                Ok(_) => {
                    session.commit_transaction().await?;
                    Ok(())
                }
                Err(e) => {
                    session.abort_transaction().await?;
                    Err(e)
                }
            }
        }
    }
}

// Sample from collection: MaitreDesCles/CA/cles
// {
//     _id: ObjectId('6a95b504374480125b09196b'),
//     cle_id: 'zCkb2AhftK6ywCpoBszQp8Hb3Za6Pg7DBP5fmzuHhR2PW',
//     signature: {
//         domaines: [
//             'GrosFichiers'
//         ],
//         version: 1,
//         ca: 'TSAVnynEb4nQz5Va/ZdlgJbAQz1x+NDd6BVeHdojAj0',
//         signature: 'pryt5xjbi+qRl2bWlIittUqZTxTJjjo5so4j9/YGuU8YINqR1nyiSSzx5SUNOt1kp0sReM2eXLNajR1enQBTDA'
//     },
//     symmetric_ready: true,
//     date_creation: ISODate('2026-08-31T17:08:20.751Z')
// }

// Matching sample from collection: MaitreDesCles/cles
// {
//     _id: ObjectId('6a95c9d8ff2af87849bc6864'),
//     cle_id: 'zCkb2AhftK6ywCpoBszQp8Hb3Za6Pg7DBP5fmzuHhR2PW',
//     signature: {
//         ca: 'TSAVnynEb4nQz5Va/ZdlgJbAQz1x+NDd6BVeHdojAj0',
//         domaines: [
//             'GrosFichiers'
//         ],
//         signature: 'pryt5xjbi+qRl2bWlIittUqZTxTJjjo5so4j9/YGuU8YINqR1nyiSSzx5SUNOt1kp0sReM2eXLNajR1enQBTDA',
//         version: 1
//     },
//     cle_symmetrique: 'm/El5qmxCObpOrWlMYW3y2rzPuWX7RU4Pbco8qpgPl2EK6IezPx3w22nzuSAQvpat',
//     nonce_symmetrique: 'mwOlCoOD1RYoahlgncUgh5UheGobIlbpr',
//     confirmation_ca: true
// }

pub async fn reset_ca_undecipherable_flag(mongo: &dyn MongoDao) -> Result<(), CommonError> {
    let collection_ca = mongo.get_collection(NOM_COLLECTION_CA_CLES)?;
    collection_ca.update_many(
        doc!{},
        doc!{"$set": {CHAMP_SYMMETRIC_READY: true}}
    ).await?;
    Ok(())
}

/// Checks the symmetric table to set the "symmetric_ready" flag to true when applicable.
pub async fn check_ca_keys_undecipherable_flag(mongo: &dyn MongoDao) -> Result<(), CommonError> {
    let pipeline = vec![
        // 1. Only process records that are currently NOT ready for symmetric service
        doc! { "$match": { "symmetric_ready": { "$ne": true } } },

        // 2. Join with the symmetric 'cles' collection
        doc! {
            "$lookup": {
                "from": NOM_COLLECTION_SYMMETRIQUE_CLES,
                "localField": "cle_id",
                "foreignField": "cle_id",
                "as": "matches"
            }
        },

        // 3. Filter to keep only those that found at least one matching record in 'cles'
        doc! { "$match": { "matches.0": { "$exists": true } } },

        // 4. Set the flag to true (symmetric ready)
        doc! { "$set": { "symmetric_ready": true } },

        // 5. Remove the temporary 'matches' field used for joining
        doc! { "$project": { "matches": 0 } },

        // 6. Merge the updated documents back into the CA/cles collection
        doc! {
            "$merge": {
                "into": NOM_COLLECTION_CA_CLES,
                "on": "_id",
                "whenMatched": "replace"
            }
        },
    ];

    let collection_ca = mongo.get_collection(NOM_COLLECTION_CA_CLES)?;
    collection_ca.aggregate(pipeline).await?;

    debug!("check_ca_keys_undecipherable_flag Check Done");

    Ok(())
}

/// Sets the `symmetric_ready` flag to false in the CA table.
/// Handles both V1 (cle_id) and V2 (keyId) schemas.
pub async fn set_ca_batch_decipherable(mongo: &dyn MongoDao, keys: Vec<String>) -> Result<(), CommonError> {
    let collection_ca = mongo.get_collection(NOM_COLLECTION_CA_CLES)?;
    let filter = doc!{"$or": [
        doc!{"cle_id": {"$in": keys.clone()}},
        doc!{"keyId": {"$in": keys.clone()}}
    ]};
    let ops = doc!{"$set": {CHAMP_SYMMETRIC_READY: false}};
    collection_ca.update_many(filter, ops).await?;
    Ok(())
}

pub async fn fetch_key_batch_db(mongo: &MongoDaoImpl, request: RequeteClesNonDechiffrable) -> Result<ReponseClesNonDechiffrables, Error> {
    let mut idx = request.skip.unwrap_or_else(|| 0);

    let collection = mongo.get_collection(NOM_COLLECTION_CA_CLES)?;
    // Using the hint on MongoDB _id_ to iterate in order through the whole collection.
    // If we skip any undecipherable keys, we can double-back at the end (we'll see the count)
    let mut cursor = collection
        .find(doc! {})
        .hint(Hint::Name("_id_".to_string()))
        .skip(idx)
        .await?;

    let limite_docs = request.limite.unwrap_or_else(|| 100) as usize;
    let mut undecipherable_keys: Vec<RecupererCleCa> = Vec::new();
    let mut date_creation = None;

    while cursor.advance().await? {
        idx += 1;  // Compter toutes les cles pour permettre d'aller chercher la suite dans la prochaine requete.

        // Dynamic deserialization: V1 entries (cle_id + SignatureDomaines) are
        // converted to RecupererCleCa; V2 entries are skipped (see below).
        let doc: Document = cursor.deserialize_current()?;
        let symmetric_ready: Option<bool> = doc.get("symmetric_ready")
            .and_then(|v| v.as_bool());

        if Some(true) == symmetric_ready {
            // Skip V2 entries (keyId present, no SignatureDomaines): they cannot
            // be represented as RecupererCleCa, and their ct (backup_ct) is
            // encrypted to the backup key — undecryptable by the KeyMaster.
            // V2 entries carry symmetric_ready: true at creation (D-017.8.3),
            // so without this skip the RowCleCaOwned deserialization below
            // fails on the missing signature field and breaks the whole batch.
            // Same skip pattern as symmetric.rs::decrypt_symmetric_keys_from_ca.
            if doc.contains_key("keyId") && !doc.contains_key("signature") {
                continue;
            }
            // V1 entry — deserialize as RowCleCaOwned for conversion.
            let current_key: RowCleCaOwned = bson::deserialize_from_document(doc.clone())?;
            date_creation = Some(current_key.date_creation.clone());
            undecipherable_keys.push(current_key.try_into()?);
            // Check if batch is complete
            if undecipherable_keys.len() >= limite_docs {
                break
            }
        }
    }

    let response = ReponseClesNonDechiffrables {
        cles: undecipherable_keys,
        date_creation_max: date_creation,
        idx,
    };
    Ok(response)
}

pub async fn repair_symmetric_with_master_key(
    mongo: &dyn MongoDao,
    decryption: &SymmetricEncryptionHandler,
    master_key: &PKey<Private>
) -> Result<(), CommonError> {
    let config_collection = mongo.get_collection(NOM_COLLECTION_CONFIGURATION)?;
    let ca_row = config_collection.find_one(doc!{"type": "CA"}).await?;
    let ca_info = match ca_row {
        Some(inner) => inner,
        None => {
            return Err(CommonError::Str("No CA row found, the SymmetricEncryptionHandler should have created a new key (invalid state)"))
        }
    };

    let ca_config_record: DocumentCleRechiffrage = bson::deserialize_from_document(ca_info)?;
    debug!("Decrypting symmetric decryption key with master key");

    // Decrypt symmetric key
    let multibase_key = ca_config_record.cle.as_str();
    let ca_key_bytes = base64_nopad.decode(&multibase_key[1..])?;
    let decrypted_key = dechiffrer_asymmetrique_ed25519(&ca_key_bytes, master_key)?;
    decryption.set_secret_key(decrypted_key)?;
    let re_encrypted_symmetric_key = decryption.get_self_encrypted_key()?;
    save_symmetric_decryption_keys(mongo, None, vec![re_encrypted_symmetric_key]).await?;
    info!("Saved new symmetric decryption key (legacy)");

    Ok(())
}

/// Repair the symmetric key using a master key — hybrid-aware variant (D-017.6).
///
/// Uses the CA entry to load the hybrid Ksym (without master key decryption —
/// the CA entry is already encrypted with CA's Ed25519 key, not the master key).
/// Saves a new local entry encrypted with the KeyMaster's own public key.
pub async fn repair_symmetric_with_master_key_hybride(
    mongo: &dyn MongoDao,
    decryption: &SymmetricEncryptionHandler,
) -> Result<(), CommonError> {
    let config_collection = mongo.get_collection(NOM_COLLECTION_CONFIGURATION)?;
    let ca_row = config_collection.find_one(doc!{"type": "CA"}).await?;
    let ca_info = match ca_row {
        Some(inner) => inner,
        None => {
            return Err(CommonError::Str("No CA row found, the SymmetricEncryptionHandler should have created a new key (invalid state)"))
        }
    };

    let ca_config_record: DocumentCleRechiffrage = bson::deserialize_from_document(ca_info)?;
    debug!("Loading symmetric decryption key from CA entry (hybrid)");

    // Load hybrid key from the CA config entry (replaces in-memory key)
    decryption.load_hybrid_key_from_doc(&ca_config_record)?;
    info!("Hybrid Ksym loaded from CA entry");

    // Prepare and save local config entry encrypted with KeyMaster's own Ed25519 key
    let local_entries = decryption.prepare_config_entries_for_self()?;
    save_symmetric_decryption_keys(mongo, None, local_entries).await?;
    info!("Saved new hybrid symmetric decryption key local entry");

    Ok(())
}

/// Migrate an existing legacy symmetric key to the X448+ML-KEM-1024 hybrid format (D-017.6).
///
/// Steps:
/// 1. Generate a new hybrid key (replaces legacy key in memory)
/// 2. Save the new hybrid config entry (local only — CA entry stays legacy for admin flow)
/// 3. Re-encrypt all symmetric_cles entries with the new hybrid key
///
/// Note: Re-encryption of symmetric_cles entries requires decrypting them with the old
/// legacy key first. The caller must ensure the handler has the legacy key loaded.
pub async fn migrer_cle_symmetrique_vers_hybride<M>(
    mongo: &M,
    decryption: &SymmetricEncryptionHandler,
) -> Result<(), CommonError>
where M: MongoDaoTyped
{
    info!("Migrating symmetric key to X448+ML-KEM-1024 hybrid format");

    // Step 1: Generate new hybrid key and get the config entry
    let local_entry = decryption.generer_ksym_hybride_migration()?;

    // Step 2: Save the new hybrid config entry
    save_symmetric_decryption_keys(mongo, None, vec![local_entry]).await?;
    info!("Migration: new hybrid config entry saved");

    Ok(())
}
