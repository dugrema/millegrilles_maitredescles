use crate::constants::{NOM_COLLECTION_CA_CLES, NOM_COLLECTION_TRACKING_CA, NOM_COLLECTION_TRANSACTIONS_CA, TRANSACTION_CLE, TRANSACTION_CLE_V2, TRANSACTION_CLE_V3};
use crate::legacy::legacy_transaction_cle;
use crate::models::{RowCleCaRef, RowCleCaV2, TransactionCleV2, TransactionCleV3, signature_version_vers_i32};
use millegrilles_common_rust::async_trait::async_trait;
use millegrilles_common_rust::bson;
use millegrilles_common_rust::error::{Error as CommonError, Error};
use millegrilles_common_rust::mongo_dao::MongoDao;
use millegrilles_common_rust::serde_json::Value;
use millegrilles_common_rust::v3::impls::transaction_service::TransactionServiceImpl;
use millegrilles_common_rust::v3::models::{BatchInsertions, TransactionOperationAggregator, TransactionWrapper};
use millegrilles_common_rust::v3::{ConfigService, FormatService, TransactionRouter, TransactionService};
use std::sync::Arc;
use millegrilles_common_rust::bson::doc;
use millegrilles_common_rust::mongodb::options::{UpdateOneModel, WriteModel};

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
    let key_id = signature.get_cle_ref()?.to_string();
    // structfix (D-033, DB doc §2.1): copy-up de signature.version vers le
    // champ top-level `version` — discriminateur explicite V1/V2.
    let version = signature_version_vers_i32(&signature.version);

    let insert_doc = RowCleCaRef {
        key_id: key_id.as_str(),
        version,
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
                .filter(doc! {"keyId": &key_id})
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

/// V2 key-entry transaction handler (D-017.1, structfix D-033).
///
/// Deserializes a `TransactionCleV3` document and writes it to `ca_cles` via
/// the typed [`RowCleCaV2`] model (DB doc §2.2): single `keyId` String
/// identifier (no `cle_id` mirror), backup wrap unwrapped to top-level fields
/// with binary material as BinData (A2), `senderIdmg` removed (A3), explicit
/// `version: 2`. The `ca_cles` entry stores the backup-wrapped payload only
/// (§6.3) — no client-side ephemeral material.
async fn save_new_key_v3(
    mongo: &dyn MongoDao,
    wrapper: TransactionWrapper,
    ignore_duplicates: bool,
) -> Result<TransactionOperationAggregator, CommonError> {
    let mut aggregator = TransactionOperationAggregator::new();
    let transaction: TransactionCleV3 = wrapper.message.deserialize()?;

    // Typed row model — base64url → BinData conversion happens here (A2).
    let row = RowCleCaV2::depuis_transaction(&transaction, wrapper.message.estampille)
        .map_err(|e| CommonError::String(format!("save_new_key_v3 mapping RowCleCaV2: {:?}", e)))?;
    let doc = bson::serialize_to_document(&row)?;

    if ignore_duplicates {
        // Slow workaround for restoration - some duplicates made it to the backups.
        let collection = mongo.get_collection(NOM_COLLECTION_CA_CLES)?;
        let ops = doc! {
            "$setOnInsert": doc,
        };
        // Filter by the String keyId (DB doc §2.2 — single business key).
        let filter = doc! { "keyId": transaction.key_id.as_str() };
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
