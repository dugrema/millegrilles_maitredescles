use crate::constants::*;
use crate::external::crypto::SymmetricEncryptionHandler;
use crate::external::ksym_storage;
use crate::models::{CleInterneChiffree, RowClePartition, SymCleV2Entry, chiffree_vers_bin_data, signature_version_vers_i32};
use crate::models::{DocumentCleRechiffrage, RecupererCleCa, ReponseClesNonDechiffrables, RequeteClesNonDechiffrable, RowCleCaOwned};
use millegrilles_common_rust::bson::{Document, doc};
use millegrilles_common_rust::constantes::{FIELD_BID, FIELD_PROCESSED, INDEX_BID, INDEX_DATE_PROCESSED, TRANSACTION_CHAMP_ID};
use millegrilles_common_rust::error::{Error as CommonError, Error};
use millegrilles_common_rust::millegrilles_cryptographie::chiffrage_cles::CleSecreteSerialisee;
use millegrilles_common_rust::millegrilles_cryptographie::heapless;
use millegrilles_common_rust::millegrilles_cryptographie::maitredescles::SignatureDomaines;
use millegrilles_common_rust::millegrilles_cryptographie::x509::EnveloppePrivee;
use millegrilles_common_rust::mongo_dao::{ChampIndex, IndexOptions, MongoDao, MongoDaoImpl, MongoDaoTyped};
use millegrilles_common_rust::mongodb::ClientSession;
use millegrilles_common_rust::mongodb::options::{Hint, UpdateOneModel, WriteModel};
use millegrilles_common_rust::tokio_stream::StreamExt;
use millegrilles_common_rust::tracing::{debug, error, info, warn};
use millegrilles_common_rust::v3::facades::message_outbound::MessageOutboundFacade;
use millegrilles_common_rust::v3::models::BackupPrivateKeys;
use millegrilles_common_rust::bson;
// DB / Index creation

/// Type d'entrée de configuration pour l'artefact de récupération Ksym wrappé
/// pour la **cle de backup système** (X448 + ML-KEM-1024). Anciennement nommé
/// `"CA"` (« Ksym chiffré pour la cle Ed25519 de la CA racine ») — sans rapport
/// depuis D-035/D-037 avec le certificat CA racine, et en collision avec le
/// *rôle registry* du KeyMaster (`MaitreDesClesCAServiceImpl`,
/// `MaitreDesCles/CA/cles`). Le rename est effectué par la migration startup
/// (`flow/migration.rs::migrer_configuration_backup`).
pub const KEY_BACKUP: &str = "backup";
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

    // structfix (D-033, DB doc §4): l'index date porte sur `processed` (champ
    // reel des documents) — l'ancien index pointait sur `date_traitement`
    // (champ inexistant).
    drop_index_if_exists(db, NOM_COLLECTION_TRACKING_CA, INDEX_DATE_PROCESSED).await?;
    db.create_index(
        NOM_COLLECTION_TRACKING_CA,
        vec!(
            ChampIndex { nom_champ: String::from(FIELD_PROCESSED), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from(INDEX_DATE_PROCESSED)),
            unique: false,
        })
    ).await?;

    // structfix (D-033, DB doc §2.2/§2.4): identifiant metier unique `keyId`
    // (String) — remplace l'index unique `cle_id` (le miroir `cle_id` est
    // supprime; la migration startup reecrit les lignes avant cette etape).
    drop_index_if_exists(db, NOM_COLLECTION_CA_CLES, INDEX_CLE_ID).await?;
    db.create_index(
        NOM_COLLECTION_CA_CLES,
        vec!(
            ChampIndex { nom_champ: String::from(CHAMP_KEY_ID), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from(INDEX_KEY_ID)),
            unique: true,
        })
    ).await?;

    // DB doc §2.4: le second terme de l'index pointait sur `_mg-creation`
    // (champ inexistant — NULL pour toutes les lignes); utilise `date_creation`.
    drop_index_if_exists(db, NOM_COLLECTION_CA_CLES, INDEX_SYMMETRIC_READY).await?;
    db.create_index(
        NOM_COLLECTION_CA_CLES,
        vec!(
            ChampIndex {nom_champ: String::from(CHAMP_SYMMETRIC_READY), direction: 1},
            ChampIndex {nom_champ: String::from(CHAMP_DATE_CREATION), direction: 1},
        ),
        Some(IndexOptions {
            nom_index: Some(String::from(INDEX_SYMMETRIC_READY)),
            unique: false,
        })
    ).await?;
    Ok(())
}

pub async fn create_index_mongodb_symmetric(db: &dyn MongoDao) -> Result<(), CommonError> {
    // structfix (D-033, DB doc §5.3/§5.4): index unique sur `keyId` (remplace
    // `cle_id`); index date sur `date_creation`.
    drop_index_if_exists(db, NOM_COLLECTION_SYMMETRIQUE_CLES, INDEX_CLE_ID).await?;
    db.create_index(NOM_COLLECTION_SYMMETRIQUE_CLES,
        vec!(
            ChampIndex { nom_champ: String::from(CHAMP_KEY_ID), direction: 1 },
        ),
        Some(IndexOptions { nom_index: Some(String::from(INDEX_KEY_ID)), unique: true })
    ).await?;

    drop_index_if_exists(db, NOM_COLLECTION_SYMMETRIQUE_CLES, INDEX_SYMMETRIC_READY).await?;
    db.create_index(NOM_COLLECTION_SYMMETRIQUE_CLES,
        vec!(
            ChampIndex {nom_champ: String::from(CHAMP_SYMMETRIC_READY), direction: 1},
            ChampIndex {nom_champ: String::from(CHAMP_DATE_CREATION), direction: 1},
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

/// Supprime un index s'il existe (best effort — les index sont recrees juste
/// apres par les appelants). Utilise par la restructuration structfix (D-033)
/// pour remplacer `index_cle_id` par `index_key_id` et corriger les champs des
/// index date (DB doc §2.4/§4/§5.4).
async fn drop_index_if_exists(db: &dyn MongoDao, collection: &str, index_name: &str) -> Result<(), CommonError> {
    let coll = db.get_collection(collection)?;
    match coll.drop_index(index_name).await {
        Ok(_) => info!("drop_index_if_exists Dropped index {} on {}", index_name, collection),
        Err(e) => {
            // Index absent = etat normal (premier demarrage apres structfix ou
            // installation neuve). Tout autre erreur est loggee mais non
            // bloquante: la creation qui suit echouera explicitement si le
            // conflit d'index est reel.
            if ! e.to_string().contains("index not found") {
                warn!("drop_index_if_exists Erreur dropping index {} on {}: {}", index_name, collection, e);
            }
        }
    }
    Ok(())
}

// CA key handling
/// Checks if a given key already exists
pub async fn check_key_exists(mongo: &dyn MongoDao, key_id: &str) ->Result<bool, Error> {
    // structfix (D-033, DB doc §2.2): identifiant unique `keyId` (plus de
    // miroir `cle_id`).
    let filtre = doc! { CHAMP_KEY_ID: key_id };
    let collection = mongo.get_collection(NOM_COLLECTION_CA_CLES)?;
    let resultat = collection
        .find_one(filtre)
        .hint(Hint::Name(INDEX_KEY_ID.to_string()))
        .projection(doc!{CHAMP_KEY_ID: 1})
        .await?;
    Ok(resultat.is_some())
}

// Symmetric key handling

/// Recupere et dechiffre les cles symetriques demandees (commande dechiffrageV2).
///
/// structfix (D-033): reponse convergee sur [`CleSecreteSerialisee`]
/// (`secret_base64`/`keyId`, pas de `signature` — champ supprime, obsolete).
///
/// DB doc §5.3: lookup sur l'identifiant unique `keyId` (plus de `$or`
/// `cle_id`/`keyId`); discrimination V1/V2 par le champ `version` explicite
/// (plus de sniffage par presence de cle); verif de domaine alignee sur la
/// semantique V1 `contains` (§7 item 6); materiel Ksym en BinData.
pub async fn get_symmetric_keys<M>(
    mongo: &M,
    decryption: &SymmetricEncryptionHandler,
    key_ids: &Vec<String>,
    domain: &str,
) -> Result<Vec<CleSecreteSerialisee>, CommonError> where M: MongoDaoTyped {
    let mut cles: Vec<CleSecreteSerialisee> = Vec::new();

    let nom_collection = NOM_COLLECTION_SYMMETRIQUE_CLES;

    // Identifiant unique `keyId` — les cles V1 legacy envoient leurs anciennes
    // valeurs `cle_id` sous `keyIds` (A1, formats disjoints).
    let filtre = doc! { CHAMP_KEY_ID: {"$in": key_ids} };

    let domain_v1: heapless::String<40> = domain.try_into()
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

        // Discriminateur explicite (DB doc §2.3/§5.3): `version: 2` = entree V2.
        let version = doc.get_i32("version").ok().unwrap_or(-1);

        let cle_secrete = if version == 2 {
            // V2 entry — typed model (keyId String, cle/nonce BinData, domaines).
            let v2_entry: SymCleV2Entry = match bson::deserialize_from_document(doc) {
                Ok(e) => e,
                Err(e) => {
                    warn!("requete_dechiffrage_v2 Erreur parsing V2 entry: {:?}", e);
                    continue
                }
            };

            // Domain filter — alignee sur la semantique V1 (`contains`, DB doc
            // §7 item 6): une liste vide ne correspond a aucun domaine
            // (fail closed). Auparavant: seul domaines[0] etait verifie et une
            // liste vide autorisait tout.
            if ! v2_entry.domaines.iter().any(|d| d.as_str() == domain) {
                warn!("requete_dechiffrage_v2 Requete de cle rejetee, domaines {:?} ne match pas la cle {}", v2_entry.domaines, v2_entry.key_id);
                continue
            }

            match v2_entry.to_cle_secrete_serialisee(decryption) {
                Ok(secrete) => secrete,
                Err(e) => {
                    warn!("requete_dechiffrage_v2 Erreur mapping / dechiffrage cle - SKIP : {:?}", e);
                    continue
                }
            }
        } else {
            // V1 entry — deserialize as RowClePartition (keyId + version +
            // signature + cle/nonce BinData).
            let v1_entry: RowClePartition = match bson::deserialize_from_document(doc) {
                Ok(e) => e,
                Err(e) => {
                    warn!("requete_dechiffrage_v2 Erreur parsing V1 entry: {:?}", e);
                    continue
                }
            };

            if ! v1_entry.signature.domaines.contains(&domain_v1) {
                warn!("requete_dechiffrage_v2 Requete de cle rejetee, domaines {:?} ne match pas la cle {}", v1_entry.signature.domaines, v1_entry.key_id);
                continue
            }

            match v1_entry.to_cle_secrete_serialisee(decryption) {
                Ok(secrete) => secrete,
                Err(e) => {
                    warn!("requete_dechiffrage_v2 Erreur mapping / dechiffrage cle - SKIP : {:?}", e);
                    continue
                }
            }
        };

        cles.push(cle_secrete);
    }

    Ok(cles)
}

pub async fn get_symmetric_backup_key<M>(
    mongo: &M
) -> Result<Option<DocumentCleRechiffrage>, CommonError> where M: MongoDaoTyped {
    let filtre = doc!{"type": KEY_BACKUP};
    let collection =
        mongo.get_collection_typed::<DocumentCleRechiffrage>(NOM_COLLECTION_CONFIGURATION)?;
    Ok(collection.find_one(filtre).await?)
}

/// This loads a symmetric key from the database. If the key is not found, will generate a
/// new symmetric key batch (backup and local) only when a backup entry does not exist.
/// Raises error when a backup entry exists and no matching local key is found.
///
/// DB doc §1.2 / D-037: format plat, aucune variante legacy. L'entrée locale
/// (version 2) se déchiffre avec la cle X de l'instance
/// (`private_encryption_key`); l'entrée backup (version 3) est un wrap
/// **hybride véritable** pour les cles de backup système (X448 + ML-KEM-1024 —
/// le déchiffrement requiert les deux clefs privées, récupération hors-ligne
/// uniquement, D-022/D-037).
///
/// `force_fresh` (--noresume, D-030): ignore any stored key, delete the existing Ksym
/// config entries (backup + local) and generate a brand-new X448+ML-KEM-1024 hybrid key.
/// Doubles as a security refresh — a compromised database never retains the ability to
/// decrypt after a noresume restore.
pub async fn prepare_symmetric_key<M>(
    mongo: &M,
    outbound: &MessageOutboundFacade,
    private_key: &EnveloppePrivee,
    decryption: &SymmetricEncryptionHandler,
    force_fresh: bool
) -> Result<(), CommonError> where M: MongoDaoTyped {
    let instance_id = private_key.enveloppe_pub.get_common_name()?;

    if force_fresh {
        info!("prepare_symmetric_key: --noresume — discarding the existing Ksym and generating a fresh X448+ML-KEM-1024 hybrid key (security refresh)");
        return generer_nouvelle_cle_symmetrique(mongo, outbound, decryption, instance_id.as_str()).await;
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
            // Format plat version 2 — le check de version est fait dans
            // `dechiffrer_entree_configuration` (fail-loud, rien à migrer).
            decryption.charger_ksym(&cle_locale)?;
            info!("prepare_symmetric_key Local symmetric key loaded, fingerprint: {}", fingerprint);
            Ok(())
        },
        None => {
            // Check if a backup-encrypted entry is available
            if get_symmetric_backup_key(mongo).await?.is_some() {
                // Backup entry exists — l'entrée backup est wrappée pour la cle
                // de backup système (X448 + ML-KEM, hors-ligne): le runtime ne
                // peut pas la déchiffrer. La réparation passe par le flux de
                // restauration avec les cles privées de backup (D-022).
                return Err(CommonError::Str("prepare_symmetric_key Waiting for symmetric key — restore with the system backup private keys (D-022)"));
            }

            info!("No backup entry found, this is a new system. Initializing new KeyMaster symmetric key (X448+ML-KEM-1024 hybrid).");
            generer_nouvelle_cle_symmetrique(mongo, outbound, decryption, instance_id.as_str()).await
        }
    }
}

/// Generate a fresh X448+ML-KEM-1024 hybrid Ksym key, REPLACING any existing Ksym config
/// entries (backup + local for this instance). Used for the virgin bootstrap and for the
/// `--noresume` re-bootstrap (D-030), where a brand-new key is mandatory.
///
/// The backup entry is wrapped for the system backup public key (X448 + ML-KEM-1024 —
/// fetched from CoreTopologie, fail closed D-021); the local entry for this instance's
/// X-Key.
///
/// The old entries are deleted and the new ones inserted **in the same transaction**, so a
/// save failure rolls the delete back (the previous key stays intact) and the new key can
/// never duplicate stale rows that a later `find_one` might load.
async fn generer_nouvelle_cle_symmetrique<M>(
    mongo: &M,
    outbound: &MessageOutboundFacade,
    decryption: &SymmetricEncryptionHandler,
    instance_id: &str,
) -> Result<(), CommonError> where M: MongoDaoTyped {
    // Generate hybrid key (D-017.6)
    decryption.generer_nouvelle_cle()?;

    // Prepare flat configuration entries (DB doc §1.2): backup (system backup
    // key X448 + ML-KEM) + local (instance X-Key)
    let (backup_entry, local_entry) = decryption.prepare_config_entries(outbound).await?;

    debug!("Encrypted hybrid key\nbackup : enc_algo {} (system backup key)\ninstance_id {} : enc_algo {} (X-Key)",
        backup_entry.enc_algo, instance_id, local_entry.enc_algo
    );

    // Delete old + insert new atomically (single transaction)
    let mut session = mongo.get_session().await?;
    session.start_transaction().await?;

    let collection = mongo.get_collection(NOM_COLLECTION_CONFIGURATION)?;

    // Delete existing Ksym config entries (backup entry + this instance's local
    // rows, any fingerprint)
    let filtre = doc!{
        "$or": vec![
            doc!{ "type": KEY_BACKUP },
            doc!{ "type": KEY_LOCAL, "instance_id": instance_id },
        ]
    };
    if let Err(e) = collection.delete_many(filtre).session(&mut session).await {
        error!("prepare_symmetric_key Error deleting old Ksym entries: {:?}", e);
        session.abort_transaction().await?;
        return Err(CommonError::String(format!("Ksym delete failed: {:?}", e)));
    }

    // F1 (review 2026-12-09): propagate the save error — the previous code
    // logged + aborted but fell through to Ok(()), leaving the runtime with a
    // freshly generated Ksym that was never persisted (the delete rolled
    // back too): any key encrypted with it this session would become
    // undecryptable after restart. On failure, destroy the unpersisted
    // in-memory Ksym so the system fails closed instead of serving keys under
    // a key the database cannot reproduce.
    if let Err(e) = save_symmetric_decryption_keys(mongo, Some(&mut session), vec![backup_entry, local_entry]).await {
        error!("prepare_symmetric_key Error saving keys: {:?}", e);
        session.abort_transaction().await?;
        decryption.detruire_ksym();
        return Err(CommonError::String(format!("Ksym save failed: {:?}", e)));
    }
    session.commit_transaction().await?;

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

    let key_id = signature.get_cle_ref()?.to_string();
    // structfix (D-033, DB doc §5): keyId + version explicite + cle/nonce BinData.
    let version = signature_version_vers_i32(&signature.version);
    let (cle_bytes, nonce_bytes) = chiffree_vers_bin_data(&key.cle, &key.nonce)?;

    let new_key_row = RowClePartition {
        key_id,
        version,
        signature,
        cle_symmetrique: Some(cle_bytes),
        nonce_symmetrique: Some(nonce_bytes),
        // Deprecated, not used for new keys
        format: None,
        iv: None,
        tag: None,
        header: None,
    };

    let collection = mongo.get_collection(NOM_COLLECTION_SYMMETRIQUE_CLES)?;
    collection.insert_one(bson::serialize_to_document(&new_key_row)?).await?;

    // Set the CA key flags to decipherable.
    // May misfire if symmetric key processed before CA. This will be handled by the cleanup process.
    set_ca_batch_decipherable(mongo, vec![new_key_row.key_id]).await?;

    Ok(())
}

pub async fn count_ca_undecipherable_keys(mongo: &dyn MongoDao) -> Result<usize, CommonError> {
    // V1 entries only (discriminateur `version`, DB doc §2.3): V2 entries carry
    // symmetric_ready: true at creation but are skipped by fetch_key_batch_db
    // (undecryptable by the KeyMaster) — counting them would make the batch
    // flow's progress reporting unreachable (count never decreases).
    let filtre = doc! {
        CHAMP_SYMMETRIC_READY: true,
        "version": { "$ne": 2 }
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
                        CHAMP_KEY_ID: key.get(CHAMP_KEY_ID).expect("keyId"),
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

        // 2. Join with the symmetric 'cles' collection — identifiant unique
        // `keyId` des deux cotes (structfix D-033, DB doc §2.3).
        doc! {
            "$lookup": {
                "from": NOM_COLLECTION_SYMMETRIQUE_CLES,
                "localField": CHAMP_KEY_ID,
                "foreignField": CHAMP_KEY_ID,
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
/// Identifiant unique `keyId` (structfix D-033 — plus de miroir `cle_id`).
pub async fn set_ca_batch_decipherable(mongo: &dyn MongoDao, keys: Vec<String>) -> Result<(), CommonError> {
    let collection_ca = mongo.get_collection(NOM_COLLECTION_CA_CLES)?;
    let filter = doc!{CHAMP_KEY_ID: {"$in": keys}};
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
            // Skip V2 entries (discriminateur `version: 2`, DB doc §2.3): they
            // cannot be represented as RecupererCleCa, and their backup wrap
            // is encrypted to the backup key — undecryptable by the KeyMaster.
            // V2 entries carry symmetric_ready: true at creation (D-017.8.3),
            // so without this skip the RowCleCaOwned deserialization below
            // fails on the missing signature field and breaks the whole batch.
            // Same skip pattern as symmetric.rs::decrypt_symmetric_keys_from_ca.
            if doc.get_i32("version").ok() == Some(2) {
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

/// Repair the symmetric key (Ksym) from the backup configuration entry using
/// the **system backup private keys** (D-022).
///
/// D-037: l'entrée backup est un wrap **hybride véritable** (version 3) —
/// `data_key = BLAKE2s-256(shared_x448 || shared_mlkem)`; le déchiffrement
/// requiert **les deux** clefs privées de backup (X448 + ML-KEM-1024),
/// fail-closed par construction. Le `backupKeyId` de l'entrée est recoupé
/// contre les clefs privées fournies avant toute tentative de déchiffrement
/// (même convention que les lignes V2 `ca_cles`). Le chemin legacy « master
/// key » (Ed25519) est supprimé (Ed25519 n'est plus dual-use).
///
/// After loading the Ksym, saves a new local entry wrapped for the KeyMaster's
/// own X-Key (runtime-decryptable). F2 (review 2026-12-09): any existing local
/// row is deleted first (delete + insert in one transaction) — the collection
/// is not truncated on restore, so a blind insert would hit the unique `pk`
/// index on re-repair. H3: the delete covers **every** local row of the
/// instance (any fingerprint) — rows from previous certificates are inert but
/// would otherwise accumulate.
pub async fn reparer_ksym_depuis_entre_cle_backup(
    mongo: &dyn MongoDao,
    decryption: &SymmetricEncryptionHandler,
    backup_keys: &BackupPrivateKeys,
) -> Result<(), CommonError> {
    let config_collection = mongo.get_collection(NOM_COLLECTION_CONFIGURATION)?;
    let backup_row = config_collection.find_one(doc!{"type": KEY_BACKUP}).await?;
    let backup_info = match backup_row {
        Some(inner) => inner,
        None => {
            return Err(CommonError::Str("No backup row found, the SymmetricEncryptionHandler should have created a new key (invalid state)"))
        }
    };

    let backup_config_record: DocumentCleRechiffrage = bson::deserialize_from_document(backup_info)?;

    // Cross-check the backup key id against the provided private keys before
    // any decryption attempt (fail closed, same convention as the V2 rows).
    let backup_key_id_fourni = backup_keys.key_id()?;
    match backup_config_record.backup_key_id.as_deref() {
        Some(id_stampe) if id_stampe == backup_key_id_fourni => {},
        autre => {
            return Err(CommonError::String(format!(
                "reparer_ksym_depuis_entre_cle_backup: backupKeyId divergent (entree backup {:?}, cles fournies {}) — verifiez le coffret de restauration",
                autre, backup_key_id_fourni)));
        }
    }

    debug!("Loading symmetric decryption key from backup entry (hybrid wrap — both backup private keys required, D-037)");

    // True hybrid decryption (version 3): the X448 ECDH and the ML-KEM
    // decapsulation both feed the KDF — a missing or wrong key on either side
    // fails the AEAD tag. No classical-only fallback exists.
    let ksym = ksym_storage::dechiffrer_entree_configuration_backup(
        &backup_config_record,
        &backup_keys.x448_priv,
        backup_keys.mlkem_priv.as_ref(),
    )?;
    decryption.set_ksym(ksym)?;
    info!("Hybrid Ksym loaded from backup entry (backup keys)");

    // Save a new local entry wrapped for the KeyMaster's own X-Key.
    let local_entry = decryption.preparer_entree_locale()?;

    // F2 + H3: delete stale local rows first — every local row of the instance
    // (any fingerprint: rows from previous certificates are inert, the lookup
    // is fingerprint-exact, but they would accumulate; the unique pk index
    // (type, instance_id, fingerprint) would also reject a blind insert on
    // re-repair — the configuration collection is not truncated on restore).
    // Delete + insert in one transaction.
    let filtre_local = doc!{
        "type": KEY_LOCAL,
        "instance_id": local_entry.instance_id.as_str(),
    };
    let mut session = mongo.get_session().await?;
    session.start_transaction().await?;

    let local_doc = bson::serialize_to_document(&local_entry)?;
    if let Err(e) = config_collection.delete_many(filtre_local).session(&mut session).await {
        error!("reparer_ksym: Error deleting stale local Ksym entries: {:?}", e);
        session.abort_transaction().await?;
        return Err(CommonError::String(format!("Ksym repair delete failed: {:?}", e)));
    }
    if let Err(e) = config_collection.insert_one(local_doc).session(&mut session).await {
        error!("reparer_ksym: Error saving local Ksym entry: {:?}", e);
        session.abort_transaction().await?;
        return Err(CommonError::String(format!("Ksym repair save failed: {:?}", e)));
    }
    session.commit_transaction().await?;
    info!("Saved new symmetric decryption key local entry");

    Ok(())
}
