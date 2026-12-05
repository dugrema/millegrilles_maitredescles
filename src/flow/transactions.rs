use crate::constants::{NOM_COLLECTION_CA_CLES, NOM_COLLECTION_TRACKING_CA, NOM_COLLECTION_TRANSACTIONS_CA, TRANSACTION_CLE, TRANSACTION_CLE_V2, TRANSACTION_CLE_V3};
use crate::legacy::legacy_transaction_cle;
use crate::models::{RowCleCaRef, TransactionCleV2, TransactionCleV3};
use millegrilles_common_rust::async_trait::async_trait;
use millegrilles_common_rust::bson;
use millegrilles_common_rust::bson::Bson;
use millegrilles_common_rust::error::{Error as CommonError, Error};
use millegrilles_common_rust::mongo_dao::MongoDao;
use millegrilles_common_rust::serde_json::Value;
use millegrilles_common_rust::v3::impls::transaction_service::TransactionServiceImpl;
use millegrilles_common_rust::v3::models::{BatchInsertions, TransactionOperationAggregator, TransactionWrapper};
use millegrilles_common_rust::v3::{ConfigService, FormatService, TransactionRouter, TransactionService};
use std::sync::Arc;
use millegrilles_common_rust::bson::doc;
use millegrilles_common_rust::bson::Binary;
use millegrilles_common_rust::mongodb::options::{UpdateOneModel, WriteModel};
use millegrilles_common_rust::base64::Engine;
use millegrilles_common_rust::base64::engine::general_purpose::URL_SAFE_NO_PAD as base64url_nopad;

pub struct KeyMasterTransactionService {
    pub ca: Arc<dyn TransactionService>,
}

impl KeyMasterTransactionService {
    pub fn new(
        config: Arc<dyn ConfigService>,
        format: Arc<dyn FormatService>,
        mongo: Arc<dyn MongoDao>,
        restoring: bool,
    ) -> Self {
        let ca_router = CaTransactionRouter { mongo: mongo.clone(), ignore_duplicates: restoring };
        let ca_service =  TransactionServiceImpl::new(
            config,
            format,
            mongo,
            NOM_COLLECTION_TRANSACTIONS_CA.to_string(),
            NOM_COLLECTION_TRACKING_CA.to_string(),
            Box::new(ca_router)
        );

        Self {
            ca: Arc::new(ca_service),
        }
    }

    pub async fn process_value(&self, domain: &str, action: &str, value: Value) -> Result<String, Error> {
        self.ca.process_value(domain, action, value, None).await
    }
}

struct CaTransactionRouter {
    mongo: Arc<dyn MongoDao>,
    ignore_duplicates: bool,
}

#[async_trait]
impl TransactionRouter for CaTransactionRouter {
    async fn route(
        &self,
        action: String,
        wrapper: TransactionWrapper
    ) -> Result<TransactionOperationAggregator, CommonError> {
        match action.as_str() {
            TRANSACTION_CLE => legacy_transaction_cle(self.mongo.as_ref(), wrapper).await,
            TRANSACTION_CLE_V2 => save_new_key(self.mongo.as_ref(), wrapper, self.ignore_duplicates).await,
            TRANSACTION_CLE_V3 => save_new_key_v3(self.mongo.as_ref(), wrapper, self.ignore_duplicates).await,
            _ => Err(CommonError::Str("Unknown transaction action"))
        }
    }
}

async fn save_new_key(
    mongo: &dyn MongoDao,
    wrapper: TransactionWrapper,
    ignore_duplicates: bool,
) -> Result<TransactionOperationAggregator, CommonError> {
    let mut aggregator = TransactionOperationAggregator::new();
    let transaction: TransactionCleV2 = wrapper.message.deserialize()?;

    let signature = transaction.signature;
    let cle_id = signature.get_cle_ref()?.to_string();

    let insert_doc = RowCleCaRef {
        cle_id: cle_id.as_str(),
        signature: (&signature).into(),
        symmetric_ready: Some(false),
        date_creation: wrapper.message.estampille,
        // Deprecated fields
        format: None,
        iv: None,
        tag: None,
        header: None,
    };

    if ignore_duplicates {
        // Slow workaround for restoration - some duplicates made it to the backups.
        let collection = mongo.get_collection(NOM_COLLECTION_CA_CLES)?;
        let ops = doc! {
            "$setOnInsert": bson::serialize_to_document(&insert_doc)?,
        };
        let update_model = WriteModel::UpdateOne(
            UpdateOneModel::builder()
                .upsert(true)
                .namespace(collection.namespace())
                .filter(doc! {"cle_id": &cle_id})
                .update(ops)
                .build()
        );
        aggregator.unordered = Some(vec![update_model]);
    } else {
        // Fast method for normal transaction procesing
        let batch_insertions = BatchInsertions::new(
            NOM_COLLECTION_CA_CLES,
            vec![bson::serialize_to_document(&insert_doc)?],
        );
        aggregator.batch_insertion(batch_insertions)?;
    }

    Ok(aggregator)
}

/// V2 key-entry transaction handler (D-017.1).
///
/// Deserializes a `TransactionCleV3` document and writes it to `ca_cles`.
/// The `ca_cles` entry uses `key_id` as the primary key and stores all flat V2
/// fields per the design (§6.3).
async fn save_new_key_v3(
    mongo: &dyn MongoDao,
    wrapper: TransactionWrapper,
    ignore_duplicates: bool,
) -> Result<TransactionOperationAggregator, CommonError> {
    let mut aggregator = TransactionOperationAggregator::new();
    let transaction: TransactionCleV3 = wrapper.message.deserialize()?;

    // Build the ca_cles entry per design §6.3 and §6.5.
    // New V3 entries store base64url fields as binary (BinData) to avoid
    // base64 decode/encode overhead on the critical path.
    let mut doc = bson::Document::new();
    doc.insert("keyId", bytes_to_bson_binary(&b64url_to_bytes(&transaction.key_id)));
    // The CA collection has a unique index on cle_id (legacy V1 rows store the
    // key reference there). V2 entries have no SignatureDomaines, so use the
    // keyId as cle_id — otherwise every V2 insert collides on the null value.
    doc.insert("cle_id", Bson::String(transaction.key_id.clone()));
    doc.insert("version", Bson::Int32(2));
    doc.insert("domaines", Bson::Array(
        transaction.domaines.iter().map(|d| Bson::String(d.clone())).collect()
    ));
    doc.insert("ephPub", bytes_to_bson_binary(&b64url_to_bytes(&transaction.eph_pub)));
    doc.insert("ephAlgo", Bson::String(transaction.eph_algo.clone()));
    doc.insert("nonce", bytes_to_bson_binary(&b64url_to_bytes(&transaction.nonce)));
    // ca_cles stores the backup-wrapped payload (backup_ct), not the client's
    // original ct which goes to the symmetric service only (§6.2.6).
    // backup_ct is the JSON serialization of EntreeBackupV1 — stored as a
    // string (self-describing), not as base64url binary.
    doc.insert("ct", Bson::String(transaction.backup_ct.clone()));
    if let Some(ref pqc_pub) = transaction.pqc_pub {
        doc.insert("pqcPub", bytes_to_bson_binary(&b64url_to_bytes(pqc_pub)));
    }
    if let Some(ref pqc_algo) = transaction.pqc_algo {
        doc.insert("pqcAlgo", Bson::String(pqc_algo.clone()));
    }
    doc.insert("backupKeyId", Bson::String(transaction.backup_key_id.clone()));
    doc.insert("senderIdmg", Bson::String(transaction.sender_idmg.clone()));
    doc.insert("senderEdPub", bytes_to_bson_binary(&b64url_to_bytes(&transaction.sender_ed_pub)));
    doc.insert("symmetric_ready", Bson::Boolean(true));
    doc.insert("date_creation", wrapper.message.estampille);

    if ignore_duplicates {
        // Slow workaround for restoration - some duplicates made it to the backups.
        let collection = mongo.get_collection(NOM_COLLECTION_CA_CLES)?;
        let ops = doc! {
            "$setOnInsert": doc,
        };
        // Filter by binary keyId (§6.5)
        let key_bytes = b64url_to_bytes(&transaction.key_id);
        let filter = bson::Document::from_iter(vec![
            (String::from("keyId"), bytes_to_bson_binary(&key_bytes)),
        ]);
        let update_model = WriteModel::UpdateOne(
            UpdateOneModel::builder()
                .upsert(true)
                .namespace(collection.namespace())
                .filter(filter)
                .update(ops)
                .build()
        );
        aggregator.unordered = Some(vec![update_model]);
    } else {
        // Fast method for normal transaction processing.
        let batch_insertions = BatchInsertions::new(
            NOM_COLLECTION_CA_CLES,
            vec![doc],
        );
        aggregator.batch_insertion(batch_insertions)?;
    }

    Ok(aggregator)
}

/// Convert a base64url string to raw bytes.
/// Used for §6.5 binary storage conversion.
fn b64url_to_bytes(s: &str) -> Vec<u8> {
    base64url_nopad.decode(s).unwrap_or_default()
}

/// Convert raw bytes to a BSON Binary field value for §6.5 storage.
fn bytes_to_bson_binary(bytes: &[u8]) -> Bson {
    // `Binary::from_base64` expects standard base64 (with padding) — not
    // base64url. Encode with the STANDARD engine for the round-trip.
    use millegrilles_common_rust::base64::engine::general_purpose::STANDARD as base64_std;
    let b64 = base64_std.encode(bytes);
    Bson::Binary(bson::Binary::from_base64(&b64, None).expect("valid base64"))
}
