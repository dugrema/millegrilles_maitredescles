use crate::constants::*;
use crate::external::backup_key::{ClePubliqueBackup, recuperer_cle_publique_backup};
use crate::external::mongo::{check_ca_keys_undecipherable_flag, check_key_exists, count_ca_undecipherable_keys, create_index_mongodb_ca, fetch_cle_v2_by_key_id, fetch_key_batch_db, reset_ca_undecipherable_flag};
use crate::external::mq::{QUEUE_CA_BACKUP, QUEUE_CA_NEWKEYS, QUEUE_CA_REQUESTS, QUEUE_CA_TICKER, init_ca_queues};
use crate::flow::maintenance::validate_ticker;
use crate::flow::transactions::KeyMasterTransactionService;
use crate::models::{RecupererCleV2, RequeteClesNonDechiffrable, RequeteRecupererCleV2, TransactionCleV2, TransactionCleV3, UndecipherableKeyCountResponse};
use millegrilles_common_rust::certificats::VerificateurPermissions;
use millegrilles_common_rust::chiffrage_cle::CommandeAjouterCleDomaine;
use millegrilles_common_rust::chrono::{Datelike, Timelike, Utc, Weekday};
use millegrilles_common_rust::constantes::*;
use millegrilles_common_rust::error::Error as CommonError;
use millegrilles_common_rust::futures::StreamExt;
use millegrilles_common_rust::hex;
use millegrilles_common_rust::messages_generiques::MessageCedule;
use millegrilles_common_rust::millegrilles_cryptographie::cle_entree;
use millegrilles_common_rust::millegrilles_cryptographie::cle_entree::{CleEntreeV2, TAILLE_CLE_SECRETE};
use millegrilles_common_rust::millegrilles_cryptographie::messages_structs::MessageKind;
use millegrilles_common_rust::millegrilles_cryptographie::x509::EnveloppePrivee;
use millegrilles_common_rust::millegrilles_cryptographie::ed25519_dalek::VerifyingKey;
use millegrilles_common_rust::mongo_dao::{MongoDao, MongoDaoImpl, MongoDaoTyped};
use millegrilles_common_rust::openssl::pkey::{PKey, Private};
use millegrilles_common_rust::tokio::task::JoinSet;
use millegrilles_common_rust::tracing::{debug, error, info, warn};
use millegrilles_common_rust::v3::facades::message_inbound::{MessageInboundValidator, MessageValidated};
use millegrilles_common_rust::v3::facades::message_outbound::MessageOutboundFacade;
use millegrilles_common_rust::v3::impls::backup_restorer::RestorationState;
use millegrilles_common_rust::v3::impls::messaging_service::MessagingServiceImpl;
use millegrilles_common_rust::v3::{BackupService, PresenceService};
use millegrilles_common_rust::{bson, serde_json, tokio};
use millegrilles_common_rust::base64::engine::general_purpose::URL_SAFE_NO_PAD as base64url_nopad;
use millegrilles_common_rust::base64::Engine;
use millegrilles_common_rust::common_messages::BackupEvent;
use millegrilles_common_rust::v3::models::{BackupPrivateKeys, ErrorMessage};
use std::sync::Arc;

pub struct MaitreDesClesCAServiceImpl {
    // config: Arc<dyn ConfigService>,
    outbound: Arc<MessageOutboundFacade>,
    transaction: Arc<KeyMasterTransactionService>,
    mongo: Arc<MongoDaoImpl>,
    // format: Arc<dyn FormatService>,
    backup: Arc<dyn BackupService>,
    /// Private key envelope — provides the KeyMaster decryption key for V2 dispatch.
    /// (The backup wrap key comes from CoreTopologie, not from this envelope — D-020/D-021.)
    enveloppe_privee: Arc<EnveloppePrivee>,
}

impl MaitreDesClesCAServiceImpl {
    pub fn new(
        // config: Arc<dyn ConfigService>,
        outbound: Arc<MessageOutboundFacade>,
        transaction: Arc<KeyMasterTransactionService>,
        mongo: Arc<MongoDaoImpl>,
        // format: Arc<dyn FormatService>
        backup: Arc<dyn BackupService>,
        enveloppe_privee: Arc<EnveloppePrivee>,
    ) -> Self {
        Self {
            // config,
            outbound,
            transaction,
            mongo,
            // format,
            backup,
            enveloppe_privee,
        }
    }

    pub async fn configure(&self, mq: &MessagingServiceImpl) -> Result<(), CommonError> {
        init_ca_queues(mq)?;
        create_index_mongodb_ca(self.mongo.as_ref()).await?;
        Ok(())
    }

    /// Call to spawn the consumer threads
    pub fn start(self: Arc<Self>, join_set: &mut JoinSet<()>, incoming: Arc<MessageInboundValidator>) -> Result<(), CommonError> {

        // Spawn queue consuming tasks

        // Ticker jobs
        let self_clone = self.clone();
        let incoming_clone = incoming.clone();
        join_set.spawn(async move {self_clone.process_ticker_thread(incoming_clone).await});

        // Backup queue
        let self_clone = self.clone();
        let incoming_clone = incoming.clone();
        join_set.spawn(async move {self_clone.process_backup_thread(incoming_clone).await});

        // Key processing for CA
        let self_clone = self.clone();
        let incoming_clone = incoming.clone();
        join_set.spawn(async move {self_clone.process_newkeys_thread(incoming_clone).await});

        let self_clone = self.clone();
        let incoming_clone = incoming.clone();
        join_set.spawn(async move {self_clone.process_requests_thread(incoming_clone).await});

        Ok(())
    }

    async fn process_ticker_thread(&self, incoming: Arc<MessageInboundValidator>) {
        let streamer = incoming.consume_named_queue(
            format!("{}/{}", DOMAINE_NOM, QUEUE_CA_TICKER).as_str(),
        ).expect("Consumer streaming init failed");
        tokio::pin!(streamer);
        while let Some(result) = streamer.next().await {
            match result {
                Ok(message) => {
                    if let Err(e) = ticker_job_ca(
                        self.mongo.as_ref(),
                        self.backup.as_ref(),
                        self.outbound.as_ref(),
                        message
                    ).await {
                        error!("Ticker job ca failed: {}", e);
                    }
                }
                Err(e) => {
                    error!("Error processing ticker message: {}", e);
                }
            }
        }
        debug!("process_ticker_thread Closed");
    }

    async fn process_backup_thread(&self, incoming: Arc<MessageInboundValidator>) {
        let streamer = incoming.consume_named_queue(
            format!("{}/{}", DOMAINE_NOM, QUEUE_CA_BACKUP).as_str()
        ).expect("Consumer streaming init failed");
        tokio::pin!(streamer);
        while let Some(result) = streamer.next().await {
            match result {
                Ok(message) => {
                    if let Err(e) = process_backup_messages(self.outbound.as_ref(), self.backup.as_ref(), message).await {
                        error!("Error processing backup message: {}", e);
                    }
                },
                Err(e) => {
                    error!("Backup job ca message parsing failed: {}", e);
                }
            }
        }
        debug!("process_backup_thread Closed");
    }

    async fn process_newkeys_thread(&self, incoming: Arc<MessageInboundValidator>) {
        let streamer = incoming.consume_named_queue(
            format!("{}/{}", DOMAINE_NOM, QUEUE_CA_NEWKEYS).as_str()
        ).expect("Consumer streaming init failed");
        tokio::pin!(streamer);
        while let Some(result) = streamer.next().await {
            match result {
                Ok(message) => {
                    let delivery_info = message.delivery_info.clone();  // Clone for error response
                    if let Err(e) = process_newkeys(
                        self.outbound.as_ref(),
                        self.transaction.as_ref(),
                        self.mongo.as_ref(),
                        self.enveloppe_privee.as_ref(),
                        message
                    ).await {
                        error!("process_newkeys_thread Saving key failed: {}", e);
                        // Attempt to reply with an error message
                        self.outbound.respond(
                            delivery_info,
                            ErrorMessage {
                                ok: false,
                                code: Some(1),
                                err: Some("Error saving key".to_string()),
                            }
                        ).await.ok();
                    }
                }
                Err(e) => {
                    error!("Backup job ca message parsing failed: {}", e);
                }
            }
        }
        debug!("process_backup_thread Closed");
    }

    async fn process_requests_thread(&self, incoming: Arc<MessageInboundValidator>) {
        let streamer = incoming.consume_named_queue(
            format!("{}/{}", DOMAINE_NOM, QUEUE_CA_REQUESTS).as_str()
        ).expect("Consumer streaming init failed");
        tokio::pin!(streamer);
        while let Some(result) = streamer.next().await {
            match result {
                Ok(message) => {
                    let delivery_info = message.delivery_info.clone();  // Clone for error response
                    if let Err(e) = process_requests(
                        self.outbound.as_ref(),
                        self.mongo.as_ref(),
                        message
                    ).await {
                        error!("process_newkeys_thread Saving key failed: {}", e);
                        // Attempt to reply with an error message
                        self.outbound.respond(
                            delivery_info,
                            ErrorMessage {
                                ok: false,
                                code: Some(1),
                                err: Some("Error processing request".to_string()),
                            }
                        ).await.ok();
                    }
                }
                Err(e) => {
                    error!("Backup job ca message parsing failed: {}", e);
                }
            }
        }
        debug!("process_backup_thread Closed");
    }

    /// Restore transactions in database
    pub async fn restore(
        &self,
        master_key: Option<&PKey<Private>>,
        backup_keys: Option<&BackupPrivateKeys>,
        resume: bool,
        version: Option<String>,
    ) -> Result<RestorationState, CommonError> {
        // Wait for reply q (certificate queries)
        self.outbound.wait_ready(Some(20_000)).await?;

        let start_time = Utc::now();
        let result = self.backup.restore_domain(
            DOMAINE_NOM,
            NOM_COLLECTION_TRANSACTIONS_CA,
            NOM_COLLECTION_TRACKING_CA,
            resume,
            false,
            version,
            master_key,
            backup_keys,
        ).await?;
        let duration = Utc::now() - start_time;
        info!("restore_domain duration: {} ms", duration.num_milliseconds());

        Ok(result)
    }

    pub async fn reset_ca_undecipherable_flag(&self) -> Result<(), CommonError> {
        reset_ca_undecipherable_flag(self.mongo.as_ref()).await
    }

}

async fn ticker_job_ca<M>(
    mongo: &M,
    backup: &dyn BackupService,
    presence: &dyn PresenceService,
    trigger: MessageValidated
) -> Result<(), CommonError> where M: MongoDaoTyped {
    // Ensure this is an authorized module
    if let Err(e) = validate_ticker(&trigger).await {
        error!("Invalid ticker message, rejecting: {}", e);
        return Ok(());
    }

    let trigger_value: MessageCedule = trigger.message.deserialize()?;

    let hour = trigger_value.get_date().hour();
    let minute = trigger_value.get_date().minute();
    let day = trigger_value.get_date().weekday();

    debug!("ticker_job_ca for h:{} m:{}",hour,minute);

    // Emit domain presence
    if let Err(e) = presence.emit_domain_presence(DOMAINE_NOM, None).await {
        warn!("Error emitting domain presence: {}", e);
    }

    if hour % 3 == 0 && minute == 39 {
        if let Err(e) = check_ca_keys_undecipherable_flag(mongo).await {
            error!("Error processing check_ca_keys_undecipherable_flag: {}", e);
        }
    }

    if minute % 30 == 4 {
    // {
        // Run complete backup once a week on Sunday at 7:04 UTC.
        // This concatenates all incremental files and rotates backup files. May produce final file.
        let complete = minute == 4 && hour == 7 && day == Weekday::Sun;
        // let complete = true;

        match backup.backup_domain(
            DOMAINE_NOM,
            NOM_COLLECTION_TRANSACTIONS_CA,
            ! complete,  // Invert, the bool is for incremental backups (true == incremental)
        ).await {
            Ok(result) => {
                info!("Backup task completed");
                match backup.transfer_backup_files_to_filehost(DOMAINE_NOM).await {
                    Ok(()) => {
                        info!("Backup files uploaded to filehost");
                        // Emit the backup done event. This tells the filecontroler to sync backup files
                        // across all filehosts.
                        let version = match result { Some(result) => result.version, None => None };
                        presence.emit_backup_event(BackupEvent::new_done(DOMAINE_NOM, version)).await.ok();
                    },
                    Err(e) => error!("Error uploading backup files to filehost: {}", e)
                }
            },
            Err(e) => {
                error!("Error backing up domain: {}", e);
            }
        }
    }

    // Additional file upload task in case backups keep failing.
    if minute == 13 && hour % 8 == 1 {
    // {
        if let Err(e) = backup.transfer_backup_files_to_filehost(DOMAINE_NOM).await {
            error!("Error uploading backup files to filehost: {}", e);
        }
    }

    Ok(())
}

/// Process new key commands — handles both V1 (legacy) and V2 (flat JSON) formats.
///
/// **V1 (`CommandeAjouterCleDomaine`):** extracts signature → creates `TransactionCleV2` →
/// stores via `TRANSACTION_CLE_V2` (legacy blob-based).
///
/// **V2 (`CommandeAjouterCleDomaineV2`):** validates keyId → generates backup-wrapped
/// payload using backup key → creates `TransactionCleV3` → stores via `TRANSACTION_CLE_V3`.
/// Backup-wrapped payload is created server-side (client has no backup key access).
async fn process_newkeys<M>(
    outbound: &MessageOutboundFacade,
    transaction: &KeyMasterTransactionService,
    mongo: &M,
    enveloppe_privee: &EnveloppePrivee,
    wrapper: MessageValidated
) -> Result<(), CommonError> where M: MongoDaoTyped {
    let delivery_info = wrapper.delivery_info.clone();

    // Determine command version by action field
    let action = wrapper.get_routing_action();

    match action {
        Some(COMMANDE_AJOUTER_CLE_DOMAINES_V2) => {
            process_newkeys_v2(
                outbound,
                transaction,
                mongo,
                enveloppe_privee,
                wrapper,
            ).await
        }
        _ => {
            // V1 legacy path
            let command: CommandeAjouterCleDomaine = wrapper.message.deserialize()?;
            let signature = command.signature;

            // Check if the key already exists.
            let key_id = signature.get_cle_ref()?.to_string();

            if ! check_key_exists(mongo, key_id.as_str()).await? {
                debug!("save_new_ca_key (V1) Saving new key with id {}", key_id);

                // Generate a new transaction document
                let value = serde_json::to_value(TransactionCleV2 { signature: signature.into_owned() })?;
                transaction.process_value(DOMAINE_NOM, TRANSACTION_CLE_V2, value).await?;
            }

            outbound.respond(delivery_info, ErrorMessage::ok()).await
        }
    }
}

/// V2 new key dispatch: validate keyId, generate backup_ct, store in ca_cles.
async fn process_newkeys_v2<M>(
    outbound: &MessageOutboundFacade,
    transaction: &KeyMasterTransactionService,
    mongo: &M,
    enveloppe_privee: &EnveloppePrivee,
    wrapper: MessageValidated
) -> Result<(), CommonError> where M: MongoDaoTyped {
    let delivery_info = wrapper.delivery_info.clone();

    // Deserialize V2 command
    let command: millegrilles_common_rust::v3::models::CommandeAjouterCleDomaineV2 = wrapper.message.deserialize()?;

    // Validate keyId signature against sender's certificate Ed25519 public key.
    // `pubkey()` returns the raw 32-byte Ed25519 public key.
    let sender_ed_pub_raw = wrapper.certificate.pubkey()?;
    // Stored as base64url (§6.5 — ca_cles.senderEdPub is binary, decoded from
    // base64url by the transaction service).
    let sender_ed_pub_b64 = cle_entree::b64url_encode(&sender_ed_pub_raw);
    let sender_ed_verifying = {
        let pubkey_arr: &[u8; 32] = sender_ed_pub_raw.as_slice().try_into()
            .map_err(|_| CommonError::String(format!(
                "Invalid sender pubkey length: {}", sender_ed_pub_raw.len())))?;
        VerifyingKey::from_bytes(pubkey_arr)
            .map_err(|e| CommonError::String(format!("Invalid sender pubkey: {}", e)))?
    };

    cle_entree::verifier_keyid(
        &sender_ed_verifying,
        &command.key_id,
        &command.domaines,
        &cle_entree::b64url_decode(&command.eph_pub)?,
    ).map_err(|e| CommonError::String(format!("V2 keyId verification failed: {}", e)))?;

    // Check if key already exists
    let key_id = command.key_id.as_str();
    if check_key_exists(mongo, key_id).await? {
        debug!("V2 key already exists: {}", key_id);
        return outbound.respond(delivery_info, ErrorMessage::ok()).await;
    }

    // Decrypt the client ct with the canonical primitives (D-001). Hybrid
    // entries require the ML-KEM private key (MLKEMKEYFILE); classical
    // entries use the KeyMaster's X25519/X448 key only.
    let entry = command.construire_entree();
    let cle_secrete = dechiffrer_entree_v2(&entry, enveloppe_privee, &sender_ed_verifying)?;

    // Fetch the active system backup public key from CoreTopologie and wrap
    // the secret with it (CA server-side, client has no backup key access).
    // Fails closed when no backup key is registered (D-021).
    let backup = recuperer_cle_publique_backup(outbound).await?;
    let (backup_ct, backup_key_id) = generer_backup_ct(&cle_secrete, &backup)?;

    // Build TransactionCleV3
    let transaction_v3 = TransactionCleV3 {
        key_id: command.key_id.clone(),
        domaines: command.domaines.clone(),
        ct: command.ct.clone(),
        eph_pub: command.eph_pub.clone(),
        eph_algo: command.eph_algo.clone(),
        nonce: command.nonce.clone(),
        pqc_pub: command.pqc_pub.clone(),
        pqc_algo: command.pqc_algo.clone(),
        backup_key_id,
        backup_ct,
        sender_idmg: wrapper.certificate.get_common_name()
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_default(),
        sender_ed_pub: sender_ed_pub_b64,
    };

    let value = serde_json::to_value(&transaction_v3)?;
    transaction.process_value(DOMAINE_NOM, TRANSACTION_CLE_V3, value).await?;

    debug!("V2 key saved to ca_cles: keyId={}", command.key_id);
    outbound.respond(delivery_info, ErrorMessage::ok()).await
}

/// Decrypt a V2 key entry with the KeyMaster's private key, verifying the
/// keyId signature (canonical primitives, D-001). Hybrid entries require the
/// ML-KEM private key (`MLKEMKEYFILE`); classical entries use the KeyMaster's
/// X25519/X448 key only.
fn dechiffrer_entree_v2(
    entry: &CleEntreeV2,
    enveloppe_privee: &EnveloppePrivee,
    sender_ed_verifying: &VerifyingKey,
) -> Result<[u8; TAILLE_CLE_SECRETE], CommonError> {
    if entry.est_hybride() {
        let pq = enveloppe_privee.private_post_quantum_encryption_key.as_ref()
            .ok_or_else(|| CommonError::Str(
                "V2 entry is hybrid but no ML-KEM private key is configured (MLKEMKEYFILE)"))?;
        cle_entree::dechiffrer_cle_secrete_v2_hybride(
            entry,
            &enveloppe_privee.private_encryption_key.key,
            pq.key.as_ref(),
            sender_ed_verifying,
        ).map_err(|e| CommonError::String(format!("V2 hybrid decryption failed: {}", e)))
    } else {
        cle_entree::dechiffrer_cle_secrete_v2(
            entry,
            &enveloppe_privee.private_encryption_key.key,
            sender_ed_verifying,
        ).map_err(|e| CommonError::String(format!("V2 decryption failed: {}", e)))
    }
}

/// Generate backup-wrapped ct and backup_key_id for V2 dispatch (D-020/D-021).
///
/// The secret is encrypted to the **system backup key** (X448 ECDH + ML-KEM,
/// §11.3) via `cle_entree::chiffrer_cle_secrete_backup` — never with the
/// KeyMaster's own key. `backup_key_id` is the one fetched from CoreTopologie
/// (cross-checked against `calculer_backup_key_id` in the fetch step).
fn generer_backup_ct(
    cle_secrete: &[u8; TAILLE_CLE_SECRETE],
    backup: &ClePubliqueBackup,
) -> Result<(String, String), CommonError> {
    let backup_x_pub = PKey::public_key_from_raw_bytes(
        &backup.pub_key_classical_raw,
        millegrilles_common_rust::openssl::pkey::Id::X448,
    ).map_err(|e| CommonError::String(format!("backup classical pub key error: {}", e)))?;

    let entree = cle_entree::chiffrer_cle_secrete_backup(
        cle_secrete,
        &backup_x_pub,
        &backup.pub_key_pq_raw,
        &backup.algo_pq,
    ).map_err(|e| CommonError::String(format!("backup wrap error: {}", e)))?;

    Ok((entree.vers_json()?, backup.backup_key_id.clone()))
}

async fn process_requests(
    outbound: &MessageOutboundFacade,
    mongo: &MongoDaoImpl,
    wrapper: MessageValidated
) -> Result<(), CommonError> {
    let action = match wrapper.message.routage.as_ref() {
        Some(routage) => match routage.action.as_ref() {
            Some(action) => action.clone(),
            None => {
                // Bad message, no action
                return Err(CommonError::Str("Bad message, no action was found"))
            }
        },
        None => {
            // Bad message, no routing
            return Err(CommonError::Str("Bad message, no routing information was found"))
        }
    };

    match action.as_str() {
        REQUETE_COMPTER_CLES_NON_DECHIFFRABLES => request_count_undecipherable_keys(outbound, mongo, wrapper).await,
        REQUETE_CLES_NON_DECHIFFRABLES_V2 => request_fetch_key_batch(outbound, mongo, wrapper).await,
        REQUETEROUPTE_CLE_V2 => request_recuperer_cle_v2(outbound, mongo, wrapper).await,
        _ => {
            warn!("process_requests (CA) Unsupported action type: {}", action);
            Err(CommonError::Str("Bad message, unsupported action type"))
        }
    }
}

async fn request_count_undecipherable_keys(
    outbound: &MessageOutboundFacade,
    mongo: &dyn MongoDao,
    wrapper: MessageValidated,
) -> Result<(), CommonError> {
    if ! wrapper.certificate.verifier_delegation_globale(DELEGATION_GLOBALE_PROPRIETAIRE)? {
        return Err(CommonError::Str("Access denied, must be admin"))
    }

    let value = count_ca_undecipherable_keys(mongo).await?;
    let response = UndecipherableKeyCountResponse { compte: value };

    outbound.respond(wrapper.delivery_info, serde_json::to_value(&response)?).await
}

async fn request_fetch_key_batch(
    outbound: &MessageOutboundFacade,
    mongo: &MongoDaoImpl,
    wrapper: MessageValidated,
) -> Result<(), CommonError> {
    if ! wrapper.certificate.verifier_delegation_globale(DELEGATION_GLOBALE_PROPRIETAIRE)? {
        return Err(CommonError::Str("Access denied, must be admin"))
    }
    let request: RequeteClesNonDechiffrable = wrapper.message.deserialize()?;
    let response = fetch_key_batch_db(mongo, request).await?;
    outbound.respond(wrapper.delivery_info, serde_json::to_value(response)?).await
}

async fn process_backup_messages(
    outbound: &MessageOutboundFacade,
    backup: &dyn BackupService,
    wrapper: MessageValidated
) -> Result<(), CommonError> {
    let action = match wrapper.message.routage.as_ref() {
        Some(routage) => match routage.action.as_ref() {
            Some(action) => action.clone(),
            None => {
                // Bad message, no action
                return Err(CommonError::Str("Bad message, no action was found"))
            }
        },
        None => {
            // Bad message, no routing
            return Err(CommonError::Str("Bad message, no routing information was found"))
        }
    };

    match wrapper.message.kind {
        MessageKind::Commande => {
            match action.as_str() {
                COMMANDE_DECLENCHER_BACKUP => trigger_complete_backup(outbound, backup, wrapper).await,
                COMMANDE_REGENERER => {
                    let response = ErrorMessage {
                        ok: false,
                        code: Some(1),
                        err: Some("Unsupported command through web interface. Use the CLI (provided script).".to_string())
                    };
                    outbound.respond(wrapper.delivery_info, response).await
                }
                _ => {
                    warn!("process_backup_messages (CA) Unsupported command type: {}", action);
                    let response = ErrorMessage { ok: false, code: Some(404), err: Some("Unsupported command".to_string()) };
                    outbound.respond(wrapper.delivery_info, response).await.ok();
                    Err(CommonError::Str("Bad message, unsupported action type"))
                }
            }
        },
        _ => Err(CommonError::Str("Bad message, unsupported message kind"))
    }
}

async fn trigger_complete_backup(
    outbound: &MessageOutboundFacade,
    backup: &dyn BackupService,
    wrapper: MessageValidated
) -> Result<(), CommonError> {
    // Verify authorization: global owner (proprietaire delegation) or the
    // instance manager (role "instance"). The integration harness signs with
    // manager.pem, which carries the instance role but no delegation_globale
    // extension.
    let admin = wrapper.certificate.verifier_delegation_globale(DELEGATION_GLOBALE_PROPRIETAIRE)?
        || wrapper.certificate.verifier_roles(vec![RolesCertificats::Instance])?;
    if ! admin {
        let response = ErrorMessage { ok: false, code: Some(401), err: Some("Must be admin to trigger".to_string()) };
        outbound.respond(wrapper.delivery_info, response).await.ok();
        return Err(CommonError::Str("Access denied, must be admin"))
    } else {
        let admin_username = wrapper.certificate.get_common_name().unwrap_or("NA".to_string());
        let admin_user_id = wrapper.certificate.get_user_id()?.unwrap_or("NA".to_string());
        info!("Backup triggered by command from {} (user_id {})", admin_username, admin_user_id);
    }

    match backup.backup_domain(DOMAINE_NOM, NOM_COLLECTION_TRANSACTIONS_CA, false).await {
        Ok(result) => {
            let version = match result {
                Some(result) => {
                    debug!("Backup done, version: {:?}", result.version);
                    result.version
                }
                None => {
                    debug!("Backup done, no results");
                    None
                }
            };
            outbound.respond(wrapper.delivery_info, ErrorMessage::ok()).await.ok();

            // Try to sync files
            match backup.transfer_backup_files_to_filehost(DOMAINE_NOM).await {
                Ok(()) => {
                    // Emit the backup done event. This tells the filecontroler to sync backup files
                    // across all filehosts.
                    debug!("File transfer ok, indicating backup {:?} done via broadcast", version);
                    outbound.emit_backup_event(BackupEvent::new_done(DOMAINE_NOM, version)).await.ok();
                },
                Err(e) => error!("Error uploading backup files to filehost after manual backup: {}", e)
            }

            Ok(())
        },
        Err(e) => {
            let response = ErrorMessage { ok: false, code: Some(500), err: Some(e.to_string()) };
            outbound.respond(wrapper.delivery_info, response).await.ok();
            Err(e)
        }
    }
}

/// V2 key retrieval handler — client asks CA for a key by `keyId`.
///
/// Returns the V2 key entry fields stored in `ca_cles`, including the
/// backup-wrapped `ct` that the client forwards to the symmetric service.
async fn request_recuperer_cle_v2(
    outbound: &MessageOutboundFacade,
    mongo: &MongoDaoImpl,
    wrapper: MessageValidated,
) -> Result<(), CommonError> {
    let request: RequeteRecupererCleV2 = wrapper.message.deserialize()?;

    // Fetch the V2 entry by keyId from ca_cles
    let doc = fetch_cle_v2_by_key_id(mongo, &request.key_id).await?;
    let entry = match doc {
        Some(d) => d,
        None => {
            warn!("Key not found: keyId={}", request.key_id);
            let response = ErrorMessage {
                ok: false, code: Some(404),
                err: Some(format!("Key not found: {}", request.key_id)),
            };
            return outbound.respond(wrapper.delivery_info, response).await;
        }
    };

    // Manually extract fields from the document, handling both string (legacy V2)
    // and binary (V3 §6.5) storage formats.
    let response = extract_cle_v2_response(&entry);

    outbound.respond(wrapper.delivery_info, serde_json::to_value(&response)?).await
}

/// Extract a `RecupererCleV2` response from a MongoDB document.
///
/// Handles both legacy string fields and new V3 binary (BinData) fields (§6.5).
fn extract_cle_v2_response(doc: &bson::Document) -> RecupererCleV2 {
    use millegrilles_common_rust::bson::Bson;

    let key_id = doc.get("keyId")
        .and_then(|v| match v {
            Bson::Binary(b) => Some(base64url_nopad.encode(&b.bytes)),
            Bson::String(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default();

    let domaines = doc.get("domaines")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();

    let ct = doc.get("ct")
        .and_then(|v| match v {
            Bson::Binary(b) => Some(base64url_nopad.encode(&b.bytes)),
            Bson::String(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default();

    let eph_pub = doc.get("ephPub")
        .and_then(|v| match v {
            Bson::Binary(b) => Some(base64url_nopad.encode(&b.bytes)),
            Bson::String(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default();

    let eph_algo = doc.get("ephAlgo")
        .and_then(|v| v.as_str())
        .unwrap_or("x25519")
        .to_string();

    let nonce = doc.get("nonce")
        .and_then(|v| match v {
            Bson::Binary(b) => Some(base64url_nopad.encode(&b.bytes)),
            Bson::String(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default();

    let pqc_pub = doc.get("pqcPub")
        .and_then(|v| match v {
            Bson::Binary(b) => Some(base64url_nopad.encode(&b.bytes)),
            Bson::String(s) => Some(s.clone()),
            _ => None,
        });

    let pqc_algo = doc.get("pqcAlgo")
        .and_then(|v| v.as_str())
        .map(String::from);

    let backup_key_id = doc.get("backupKeyId")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    // senderIdmg is always a string
    let sender_idmg = doc.get("senderIdmg")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    // senderEdPub may be string (legacy) or binary (V3 §6.5)
    let sender_ed_pub = doc.get("senderEdPub")
        .and_then(|v| match v {
            Bson::Binary(b) => Some(base64url_nopad.encode(&b.bytes)),
            Bson::String(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default();

    RecupererCleV2 {
        key_id,
        domaines,
        ct,
        eph_pub,
        eph_algo,
        nonce,
        pqc_pub,
        pqc_algo,
        backup_key_id,
        sender_idmg,
        sender_ed_pub,
    }
}
