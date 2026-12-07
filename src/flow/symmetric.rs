use crate::constants::*;
use crate::errors::{ErreurPermissionRechiffrage, ErrorPermissionRefusee};
use crate::external::crypto::{KeyGenerationVersion, SymmetricEncryptionHandler};
use crate::external::mongo::*;
use crate::external::mq::*;
use crate::flow::maintenance::validate_ticker;
use crate::models::{CommandCertificateRotation, CommandeRechiffrerBatchDechiffree, RowCleCaOwned, RowCleCaV2, SymCleV2Entry, binaires_vers_bson, chiffree_vers_bin_data, signature_version_vers_i32};
use crate::models::{CommandeCleSymmetrique, CommandeRechiffrerBatchChiffree, DocumentCleRechiffrage, KeyDecryptionRefused, RowClePartition};
use millegrilles_common_rust::base64::{engine::general_purpose::STANDARD_NO_PAD as base64_nopad, Engine as _};
use millegrilles_common_rust::certificats::VerificateurPermissions;
use millegrilles_common_rust::chiffrage_cle::CommandeAjouterCleDomaine;
use millegrilles_common_rust::chrono::{Duration, Timelike, Utc};
use millegrilles_common_rust::common_messages::{ReponseRequeteDechiffrageV2, RequeteDechiffrage};
use millegrilles_common_rust::millegrilles_cryptographie::chiffrage_cles::CleSecreteSerialisee;
use millegrilles_common_rust::constantes::{COMMANDE_AJOUTER_CLE_DOMAINES_V2, DELEGATION_GLOBALE_PROPRIETAIRE, REQUETE_CERT_MAITREDESCLES, Securite};
use millegrilles_common_rust::error::Error as CommonError;
use millegrilles_common_rust::messages_generiques::MessageCedule;
use millegrilles_common_rust::millegrilles_cryptographie::chiffrage::FormatChiffrage;
use millegrilles_common_rust::millegrilles_cryptographie::maitredescles::SignatureDomainesVersion;
use millegrilles_common_rust::millegrilles_cryptographie::messages_structs::MessageKind;
use millegrilles_common_rust::millegrilles_cryptographie::x509::EnveloppeCertificat;
use millegrilles_common_rust::millegrilles_cryptographie::cle_entree;
use millegrilles_common_rust::mongo_dao::{MongoDao, MongoDaoImpl, MongoDaoTyped};
use millegrilles_common_rust::tokio::task::JoinSet;
use millegrilles_common_rust::tracing::{debug, error, info, warn};
use millegrilles_common_rust::v3::facades::message_inbound::{MessageInboundValidator, MessageValidated};
use millegrilles_common_rust::v3::facades::message_outbound::MessageOutboundFacade;
use millegrilles_common_rust::v3::impls::config_service::ConfigServiceDbImpl;
use millegrilles_common_rust::v3::impls::messaging_service::MessagingServiceImpl;
use millegrilles_common_rust::v3::impls::rabbitmq_consumer::DeliveryInfo;
use millegrilles_common_rust::v3::{ChiffrageService, ConfigService, PkiService};
use millegrilles_common_rust::{bson, serde_json, tokio};
use std::sync::Arc;
use millegrilles_common_rust::bson::{doc, Document};
use millegrilles_common_rust::millegrilles_cryptographie::x25519::dechiffrer_asymmetrique_ed25519;
use millegrilles_common_rust::openssl::pkey::{PKey, Private};
use millegrilles_common_rust::tokio_stream::StreamExt;
use millegrilles_common_rust::mongodb::options::{UpdateOneModel, WriteModel};
use millegrilles_common_rust::v3::models::{BackupPrivateKeys, ErrorMessage};
// #[async_trait]
// pub trait MaitreDesClesSymmetricService {}

pub struct MaitreDesClesSymmetricServiceImpl {
    config: Arc<dyn ConfigService>,
    outbound: Arc<MessageOutboundFacade>,
    pki: Arc<dyn PkiService>,
    chiffrage: Arc<dyn ChiffrageService>,
    mongo: Arc<MongoDaoImpl>,
    decryption: Arc<SymmetricEncryptionHandler>,
}

impl MaitreDesClesSymmetricServiceImpl {
    pub fn new(
        config: Arc<dyn ConfigService>,
        outbound: Arc<MessageOutboundFacade>,
        pki: Arc<dyn PkiService>,
        chiffrage: Arc<dyn ChiffrageService>,
        mongo: Arc<MongoDaoImpl>,
        decryption: Arc<SymmetricEncryptionHandler>,
    ) -> Self {
        Self { config: config, outbound, pki, chiffrage, mongo, decryption }
    }

    pub async fn configure(&self, mq: &MessagingServiceImpl, config: &ConfigServiceDbImpl) -> Result<(), CommonError> {
        init_symmetric_queues(config, mq)?;
        create_index_mongodb_symmetric(self.mongo.as_ref()).await?;
        Ok(())
    }

    pub fn start(self: Arc<Self>, join_set: &mut JoinSet<()>, incoming: Arc<MessageInboundValidator>) -> Result<(), CommonError> {

        // Ticker jobs
        let self_clone = self.clone();
        let incoming_clone = incoming.clone();
        join_set.spawn(async move {self_clone.process_ticker_thread(incoming_clone).await});

        // Symmetric queues

        // Get keys queue
        let self_clone = self.clone();
        let incoming_clone = incoming.clone();
        join_set.spawn(async move {self_clone.process_getkeys_thread(incoming_clone).await});

        // Certificate reply queue
        let self_clone = self.clone();
        let incoming_clone = incoming.clone();
        join_set.spawn(async move {self_clone.process_certificate_thread(incoming_clone).await});

        // Save new key queue
        let self_clone = self.clone();
        let incoming_clone = incoming.clone();
        join_set.spawn(async move {self_clone.process_newkeys_thread(incoming_clone).await});

        let self_clone = self.clone();
        let incoming_clone = incoming.clone();
        join_set.spawn(async move {self_clone.process_instance_commands_thread(incoming_clone).await});

        Ok(())
    }

    async fn process_ticker_thread(&self, incoming: Arc<MessageInboundValidator>) {
        let streamer = incoming.consume_named_queue(
            format!("{}/{}", DOMAINE_NOM, QUEUE_SYMMETRIC_JOB_TICKER).as_str()
        ).expect("Consumer streaming init failed");
        tokio::pin!(streamer);
        while let Some(result) = streamer.next().await {
            match result {
                Ok(message) => {
                    if let Err(e) = ticker_job_symmetric(
                        self.config.as_ref(),
                        self.mongo.as_ref(),
                        self.outbound.as_ref(),
                        self.decryption.as_ref(),
                        message
                    ).await {
                        error!("Ticker job symmetric failed: {}", e);
                    }
                }
                Err(e) => {
                    warn!("Error processing ticker message: {}", e);
                }
            }
        }
    }

    async fn process_getkeys_thread(&self, incoming: Arc<MessageInboundValidator>) {
        let streamer = incoming.consume_named_queue(
            format!("{}/{}", DOMAINE_NOM, QUEUE_SYMMETRIC_GETKEYS).as_str()
        ).expect("Consumer streaming init failed");
        tokio::pin!(streamer);
        while let Some(result) = streamer.next().await {
            match result {
                Ok(message) => {
                    if let Err(e) = get_keys(
                        self.pki.as_ref(),
                        self.outbound.as_ref(),
                        self.decryption.as_ref(),
                        self.mongo.as_ref(),
                        message
                    ).await {
                        error!("process_getkeys_thread failed: {}", e);
                    }
                }
                Err(e) => {
                    warn!("process_getkeys_thread Error processing  message: {}", e);
                }
            }
        }
    }

    async fn process_certificate_thread(&self, incoming: Arc<MessageInboundValidator>) {
        let streamer = incoming.consume_named_queue(
            format!("{}/{}", DOMAINE_NOM, QUEUE_SYMMETRIC_CERTIFICATES).as_str()
        ).expect("Consumer streaming init failed");
        tokio::pin!(streamer);
        while let Some(result) = streamer.next().await {
            match result {
                Ok(message) => {
                    if let Err(e) = process_certificate_message(self.outbound.as_ref(), message).await
                    {
                        error!("Error processing certificate message: {}", e);
                    }
                }
                Err(e) => {
                    warn!("process_getkeys_thread Error processing  message: {}", e);
                }
            }
        }
    }

    async fn process_newkeys_thread(&self, incoming: Arc<MessageInboundValidator>) {
        let streamer = incoming.consume_named_queue(
            format!("{}/{}", DOMAINE_NOM, QUEUE_SYMMETRIC_NEWKEYS).as_str()
        ).expect("Consumer streaming init failed");
        tokio::pin!(streamer);
        while let Some(result) = streamer.next().await {
            match result {
                Ok(message) => {
                    if let Err(e) = process_newkeys(
                        self.config.as_ref(),
                        self.decryption.as_ref(),
                        self.mongo.as_ref(),
                        message
                    ).await {
                        error!("process_newkeys_thread (sym) Saving key failed: {}", e);
                        // No reply - the CA is the authority to decide if the key is saved or not
                    }
                }
                Err(e) => {
                    error!("process_newkeys_thread (sym) message parsing failed: {}", e);
                }
            }
        }
        debug!("process_newkeys_thread (sym) Closed");
    }

    async fn process_instance_commands_thread(&self, incoming: Arc<MessageInboundValidator>) {
        let fingerprint = self.config.get_configuration_pki()
            .get_enveloppe_privee()
            .fingerprint()
            .expect("fingerprint");
        let streamer = incoming.consume_named_queue(
            format!("{}/{}/{}", DOMAINE_NOM, QUEUE_SYMMETRIC_COMMANDS, fingerprint).as_str()
        ).expect("Consumer streaming init failed");

        tokio::pin!(streamer);

        while let Some(result) = streamer.next().await {
            match result {
                Ok(message) => {
                    route_instance_command(
                        self.config.as_ref(),
                        self.outbound.as_ref(),
                        self.mongo.as_ref(),
                        self.chiffrage.as_ref(),
                        self.decryption.as_ref(),
                        message
                    ).await;
                }
                Err(e) => {
                    error!("process_newkeys_thread (sym) message parsing failed: {}", e);
                }
            }
        }
        debug!("process_newkeys_thread (sym) Closed");
    }

    pub async fn repair_with_master_key(&self, master_key: &PKey<Private>) -> Result<(), CommonError> {
        if ! self.decryption.is_ready() {
            // Hybrid-aware repair (D-017.6): use the appropriate variant based on key version
            match self.decryption.key_version() {
                KeyGenerationVersion::Hybrid => {
                    repair_symmetric_with_master_key_hybride(self.mongo.as_ref(), self.decryption.as_ref()).await?;
                },
                KeyGenerationVersion::Legacy => {
                    repair_symmetric_with_master_key(self.mongo.as_ref(), self.decryption.as_ref(), master_key).await?;
                },
            }
        }

        // Re-encrypt remaining undecipherable keys
        decrypt_symmetric_keys_from_ca(self.mongo.as_ref(), self.decryption.as_ref(), master_key).await?;

        // Since this may be a complete CA restoration, check all known symmetric keys and mark
        // them as OK against the CA table. This must run AFTER decrypt_symmetric_keys_from_ca:
        // that function leaves the repaired entries at symmetric_ready: false
        // (set_ca_batch_decipherable), and on a rebuild the reconciliation would be a no-op
        // before the repair (symmetric_cles was truncated and is still empty). Running it here
        // sets the rebuilt V1 keys to true immediately instead of waiting for the first
        // 3-hourly ticker reconciliation (ticker_job_ca) — the restore process exits before
        // any ticker fires.
        check_ca_keys_undecipherable_flag(self.mongo.as_ref()).await?;

        Ok(())
    }

    /// Rebuild V2 `symmetric_cles` entries from the backup-wrapped `ca_cles`
    /// material using the system backup private keys (D-025).
    ///
    /// Restore-time operation (D-022): reads each V2 entry's self-contained
    /// `EntreeBackupV1` blob, decrypts it with the backup keys, re-encrypts
    /// with the current Ksym and upserts the minimal V2 symmetric document.
    /// Requires neither the CA master key nor the (ephemeral) KeyMaster X25519
    /// key. Ksym must already be loaded (`is_ready`).
    pub async fn refill_v2_from_backup_keys(&self, backup_keys: &BackupPrivateKeys) -> Result<usize, CommonError> {
        if ! self.decryption.is_ready() {
            return Err(CommonError::Str(
                "refill_v2_from_backup_keys: symmetric key (Ksym) not loaded — cannot re-encrypt"));
        }
        refill_symmetric_from_backup_cles(self.mongo.as_ref(), self.decryption.as_ref(), backup_keys).await
    }
}

// impl MaitreDesClesSymmetricService for MaitreDesClesSymmetricServiceImpl {}

async fn ticker_job_symmetric(
    config: &dyn ConfigService,
    mongo: &MongoDaoImpl,
    outbound: &MessageOutboundFacade,
    decryption: &SymmetricEncryptionHandler,
    trigger: MessageValidated,
) -> Result<(), CommonError> {
    // Ensure this is an authorized module
    if let Err(e) = validate_ticker(&trigger).await {
        error!("Invalid ticker message, rejecting: {}", e);
        return Ok(());
    }

    let trigger_value: MessageCedule = trigger.message.deserialize()?;

    let hour = trigger_value.get_date().hour();
    let minute = trigger_value.get_date().minute();

    debug!("ticker_job_symmetric for h:{} m:{}",hour,minute);

    if ! decryption.is_ready() {
        // Emit request to decrypt symmetric key (admin with master key) every minute
        emit_ca_symmetric_key(config, mongo, outbound).await;
    }

    if minute % 2 == 0 {
        if let Err(e) = emit_certificate(outbound, decryption).await {
            error!("Failed to emit certificate: {}", e);
        }
    }

    Ok(())
}

async fn get_keys<M>(
    pki: &dyn PkiService,
    outbound: &MessageOutboundFacade,
    decryption: &SymmetricEncryptionHandler,
    mongo: &M,
    message: MessageValidated
) -> Result<(), CommonError> where M: MongoDaoTyped {
    let request: RequeteDechiffrage = match message.message.deserialize() {
        Ok(inner) => inner,
        Err(e) => {
            warn!("get_keys Error mapping to RequeteDechiffrage : {:?}", e);
            outbound.respond(
                message.delivery_info,
                ErrorMessage::err_code(400, "Invalid message format")
            ).await?;
            return Ok(());
        }
    };

    let (cles, certificate) = match decrypt_keys_v2(
        pki,
        outbound,
        mongo,
        decryption,
        request,
        message.delivery_info.clone(),
        message.certificate.clone(),
    ).await {
        Ok(keys) => keys,
        Err(e) => {
            error!("Error in get_keys: {:?}", e);
            let error_response = ErrorMessage::err_code(500, "Server error");
            outbound.respond(message.delivery_info, error_response).await?;
            return Ok(());
        }
    };

    let response = match cles {
        Some(cles) => {
            ReponseRequeteDechiffrageV2 { ok: true, code: 1, cles: Some(cles), err: None }
        },
        None => {
            ReponseRequeteDechiffrageV2 { ok: false, code: 4, cles: None, err: Some("Unknown keys".to_string()) }
        }
    };
    outbound.respond_encrypted(message.delivery_info, response, certificate.as_ref()).await
}

async fn decrypt_keys_v2<M>(
    pki: &dyn PkiService,
    outbound: &MessageOutboundFacade,
    mongo: &M,
    decryption: &SymmetricEncryptionHandler,
    requete: RequeteDechiffrage,
    delivery_info: DeliveryInfo,
    certificate: Arc<EnveloppeCertificat>
) -> Result<(Option<Vec<CleSecreteSerialisee>>, Arc<EnveloppeCertificat>), CommonError> where M: MongoDaoTyped {
    // Verifier que la requete est autorisee
    let certificat = match check_key_decryption_request(pki, &requete, certificate.clone()).await {
        Ok((certificate, _)) => certificate,
        Err(ErreurPermissionRechiffrage::Refuse(e)) => {
            let error_message = format!("Access denied: {:?}", e);
            let access_denied = KeyDecryptionRefused { ok: false, code: Some(e.code), err: Some(e.err), acces: None };
            outbound.respond(delivery_info, access_denied).await?;
            return Err(CommonError::String(error_message));
        },
        Err(ErreurPermissionRechiffrage::Error(e)) => return Err(e)
    };

    // D-029: in V2-only mode the encrypted reply must use the X-Key path. When the
    // re-encryption certificate carries no X-Key extension (OID 1.2.3.4.7), refuse with
    // 401 instead of falling back to the legacy Ed→X wrap (D-026). The fallback stays
    // available for other domains until they cut over; this gate is KeyMaster-local.
    if v2_only_mode() && certificat.get_x_key()?.is_none() {
        warn!("decrypt_keys_v2: refusing dechiffrage — re-encryption certificate has no X-Key (V2-only mode)");
        let access_denied = KeyDecryptionRefused { ok: false, code: Some(401), err: Some("Access denied: X-Key required".to_string()), acces: None };
        outbound.respond(delivery_info, access_denied).await?;
        return Err(CommonError::Str("Access denied: re-encryption certificate has no X-Key (V2-only mode)"));
    }

    // structfix (D-033, message doc §2.1): `cle_ids` → `keyIds` — renommage
    // cassant atomique, plus de fallback `liste_hachage_bytes` (champ supprime,
    // A5). Les cles V1 legacy envoient leurs anciennes valeurs `cle_id` sous
    // `keyIds` (A1 — formats disjoints, aucune collision).
    let requested_key_ids = match requete.key_ids {
        Some(inner) => inner,
        None => {
            return Err(CommonError::Str("requete_dechiffrage_v2 requete sans keyIds"));
        }
    };

    // structfix (D-033): reponse convergee sur `CleSecreteSerialisee` — plus de
    // champ `signature` (inclure_signature supprime, obsolete).
    let keys = get_symmetric_keys(
        mongo,
        decryption,
        &requested_key_ids,
        requete.domaine.as_str(),
    ).await?;

    if keys.is_empty() {
        Ok((None, certificat))
    } else {
        Ok((Some(keys), certificat))
    }
}

/// Checks all rules to ensure the key decryption certificate is appropriate
async fn check_key_decryption_request(
    pki: &dyn PkiService,
    requete: &RequeteDechiffrage,
    enveloppe: Arc<EnveloppeCertificat>,
) -> Result<(Arc<EnveloppeCertificat>, bool), ErreurPermissionRechiffrage> {
    debug!("check_key_decryption_request : {:?}", requete);
    let extensions = enveloppe.extensions()?;
    let allowed_domains = extensions.domaines;

    // Find certificate for re-encryption (response)
    let certificate = match requete.certificat_rechiffrage.as_ref() {
        Some(cr) => {
            debug!("check_key_decryption_request Using provided certificate");
            let chain_string = cr.join("\n");
            // Validate provided certificate for current system/now
            pki.validate_pem(chain_string.as_str(), None, None)?
        },
        None => enveloppe.clone()   // Already validated message certificate
    };

    // Verifier si on a une autorisation de dechiffrage global
    let is_admin = if certificate.verifier_delegation_globale(DELEGATION_GLOBALE_PROPRIETAIRE)? {
        debug!("check_key_decryption_request Admin user certificate - allowed to fetch any keys");
        true
    } else {
        false
    };

    // Reject if not admin and no domains specified
    if !is_admin && allowed_domains.is_none() {
        debug!("check_key_decryption_request Decryption request for {:?} refused", requete.key_ids);
        return Err(ErreurPermissionRechiffrage::Refuse(ErrorPermissionRefusee { code: 0, err: "Autorisation refusee - permission manquante".to_string() }) );
    }

    if let Some(allowed_domains) = allowed_domains {
        // Ensure the that requested domain is in the allowed list
        let mut allowed = false;
        for domain in allowed_domains {
            if requete.domaine.as_str() == domain.as_str() {
                allowed = true;
                break;
            }
        }
        if allowed == false {
            debug!("check_key_decryption_request Decryption request refused, domain is not in the authorised list");
            return Err(ErreurPermissionRechiffrage::Refuse(ErrorPermissionRefusee { code: 0, err: "Autorisation refusee - domaine non autorise".to_string() }) );
        }
    }

    Ok((certificate, is_admin))
}

/// Tasks to run once on initialisation
///
/// `force_fresh_ksym` (--restore --noresume, D-030): generate a brand-new hybrid Ksym key
/// instead of loading the stored one (security refresh + guarantees the hybrid key).
pub async fn symmetric_init_tasks(
    config: &dyn ConfigService,
    mongo: &MongoDaoImpl,
    outbound: &MessageOutboundFacade,
    decryption: &SymmetricEncryptionHandler,
    force_fresh_ksym: bool
) {
    // Try to load decryption key from mongo
    let enveloppe_privee = config.get_configuration_pki().get_enveloppe_privee();

    match prepare_symmetric_key(mongo, enveloppe_privee.as_ref(), decryption, force_fresh_ksym).await {
        Ok(()) => {
            if let Err(e) = emit_certificate(&outbound, &decryption).await {
                error!("Error on initial emission of certificate : {:?}", e);
            }
        },
        Err(e) => {
            // An error here usually means there is no symmetric key available for the certificate
            debug!("Error loading symmetric key : {}", e);
            // Emit request to decrypt symmetric key (admin with master key)
            emit_ca_symmetric_key(config, mongo, outbound).await;
        }
    }
}

async fn emit_ca_symmetric_key(config: &dyn ConfigService, mongo: &MongoDaoImpl, outbound: &MessageOutboundFacade) {
    // Fetch the symmetric key to have the CA decrypt it (admin in Coup D'Oeil)
    match get_symmetric_ca_key(mongo).await {
        Ok(Some(ca_key)) => {
            if let Err(e) = emit_local_symmetric_key_decryption_request(
                config,
                outbound,
                ca_key.cle.as_str(),
            ).await {
                error!("Error on emit_local_symmetric_key_decryption_request: {:?}", e);
            }
        },
        Ok(None) => {
            // This must not happen, logic flaw in prepare_symmetric_key
            panic!("prepare_symmetric_key No CA encrypted symmetric key found");
        },
        Err(e) => {
            error!("Error in get_symmetric_ca_key symmetric key : {}", e);
        }
    }
}

async fn process_certificate_message(outbound: &MessageOutboundFacade, message: MessageValidated) -> Result<(), CommonError> {
    let routage = match message.message.routage {
        Some(routage) => routage,
        None => return Err(CommonError::Str("Routing information absent from message"))
    };
    let action = match routage.action.as_ref() {
        Some(action) => action.as_str(),
        None => return Err(CommonError::Str("Routing action absent from message"))
    };

    match message.message.kind {
        MessageKind::Evenement => {
            match action {
                REQUETE_CERT_MAITREDESCLES => {
                    let certificate = message.certificate;
                    if certificate.verifier_exchanges(
                        vec![Securite::L4Secure])? &&
                        certificate.verifier_domaines(vec![DOMAINE_NOM.to_string()])?
                    {
                        // A valide KeyMaster certificate that is published. Ignore it for now.
                        debug!("Reception of KeyMaster certificate");
                    } else {
                        debug!("Reception of invalid KeyMaster certificate (bad role or security)");
                    }
                    Ok(())
                },
                _ => Err(CommonError::String(format!("Unsupported event action: {}", action)))
            }
        },
        MessageKind::Requete => {
            match action {
                REQUETE_CERT_MAITREDESCLES => {
                    // This is about getting a KeyMaster certificate (any will do).
                    // We can just reply. The current certificate will be attached, it fits the job.
                    debug!("Replying with KeyMaster certificate");
                    outbound.respond(
                        message.delivery_info,
                        ErrorMessage { ok: true, code: None, err: None }
                    ).await
                },
                _ => Err(CommonError::String(format!("Unsupported request action: {}", action)))
            }
        },
        _ => Err(CommonError::Str("Unsupported message type"))
    }
}

/// Process new key commands — handles both V1 (legacy) and V2 (flat JSON) formats.
///
/// **V1 (`CommandeAjouterCleDomaine`):** decrypts with X25519 key, re-encrypts with Ksym.
/// **V2 (`CommandeAjouterCleDomaineV2`):** validates keyId, decrypts with X25519 key,
/// re-encrypts with Ksym, stores using V2 key_id.
async fn process_newkeys(
    config: &dyn ConfigService,
    handler_rechiffrage: &SymmetricEncryptionHandler,
    mongo: &dyn MongoDao,
    wrapper: MessageValidated
) -> Result<(), CommonError> {
    let action = wrapper.get_routing_action();

    match action {
        Some(COMMANDE_AJOUTER_CLE_DOMAINES_V2) => {
            process_newkeys_v2(config, handler_rechiffrage, mongo, wrapper).await
        }
        _ => {
            // V1 legacy path
            if v2_only_mode() {
                // D-028: V1 keys are not stored in V2-only mode. The CA service rejects the
                // registration with 410 (this service does not reply — "the CA handles the
                // reply"), so we simply skip storing to keep both stores consistent.
                warn!("process_newkeys (sym): ignoring V1 key registration (V2-only mode)");
                return Ok(());
            }
            let command: CommandeAjouterCleDomaine = wrapper.message.deserialize()?;
            let enveloppe_signature = config.get_configuration_pki().get_enveloppe_privee();
            let cle_secrete = command.get_cle_secrete(enveloppe_signature.as_ref())?;
            let cle_rechiffree = handler_rechiffrage.encrypt(&cle_secrete.0)?;
            save_symmetric_key(mongo, command.signature.into_owned(), cle_rechiffree).await?;
            Ok(())
        }
    }
}

/// V2 new key dispatch for the symmetric service.
/// Decrypts the V2 entry with KeyMaster's classical encryption key,
/// re-encrypts with Ksym, and stores in symmetric_cles.
async fn process_newkeys_v2(
    config: &dyn ConfigService,
    handler_rechiffrage: &SymmetricEncryptionHandler,
    mongo: &dyn MongoDao,
    wrapper: MessageValidated
) -> Result<(), CommonError> {
    use millegrilles_common_rust::v3::models::CommandeAjouterCleDomaineV2;
    use millegrilles_common_rust::millegrilles_cryptographie::ed25519_dalek::VerifyingKey;

    // Deserialize V2 command
    let command: CommandeAjouterCleDomaineV2 = wrapper.message.deserialize()?;

    // Build CleEntreeV2 for decryption
    let entry = command.construire_entree();

    // Sender's Ed25519 public key (from the message certificate) — required by
    // the canonical primitives for keyId verification (D-001). `pubkey()`
    // returns the raw 32-byte Ed25519 public key.
    let sender_ed_pub_raw = wrapper.certificate.pubkey()?;
    let sender_ed_verifying = {
        let pubkey_arr: &[u8; 32] = sender_ed_pub_raw.as_slice().try_into()
            .map_err(|_| CommonError::String(format!(
                "Invalid sender pubkey length: {}", sender_ed_pub_raw.len())))?;
        VerifyingKey::from_bytes(pubkey_arr)
            .map_err(|e| CommonError::String(format!("Invalid sender pubkey: {}", e)))?
    };

    // Get KeyMaster's private encryption key
    let enveloppe = config.get_configuration_pki().get_enveloppe_privee();

    // Decrypt with the canonical primitives (D-001). Hybrid entries require
    // the ML-KEM private key (MLKEMKEYFILE); classical entries use the
    // KeyMaster's X25519/X448 key only.
    let cle_secrete = if entry.est_hybride() {
        let pq = enveloppe.private_post_quantum_encryption_key.as_ref()
            .ok_or_else(|| CommonError::Str(
                "V2 entry is hybrid but no ML-KEM private key is configured (MLKEMKEYFILE)"))?;
        cle_entree::dechiffrer_cle_secrete_v2_hybride(
            &entry,
            &enveloppe.private_encryption_key.key,
            pq.key.as_ref(),
            &sender_ed_verifying,
        ).map_err(|e| CommonError::String(format!("V2 hybrid decryption failed: {}", e)))?
    } else {
        cle_entree::dechiffrer_cle_secrete_v2(
            &entry,
            &enveloppe.private_encryption_key.key,
            &sender_ed_verifying,
        ).map_err(|e| CommonError::String(format!("V2 decryption failed: {}", e)))?
    };

    // Re-encrypt with Ksym
    let cle_rechiffree = handler_rechiffrage.encrypt(&cle_secrete)?;

    // Save the key using V2 key_id — typed V2 document (structfix D-033,
    // DB doc §5.2): single `keyId` String identifier (no `cle_id` mirror),
    // explicit `version: 2`, Ksym material as BinData. No SignatureDomaines
    // wrapper, no deprecated fields.
    // Note: backupKeyId is not included — the symmetric service doesn't have access
    // to backup keys; it only receives the client-provided command fields.
    let key_id = command.get_cle_id().to_string();
    let domaines = command.domaines.clone();
    let (cle_bytes, nonce_bytes) = chiffree_vers_bin_data(&cle_rechiffree.cle, &cle_rechiffree.nonce)?;
    let row = SymCleV2Entry {
        key_id,
        version: 2,
        cle_symmetrique: Some(cle_bytes),
        nonce_symmetrique: Some(nonce_bytes),
        domaines,
    };
    let collection = mongo.get_collection(NOM_COLLECTION_SYMMETRIQUE_CLES)?;
    collection.insert_one(bson::serialize_to_document(&row)?).await?;

    debug!("V2 symmetric key saved: keyId={}", row.key_id);

    // Do not send response - the CA handles the reply
    Ok(())
}

async fn route_instance_command(
    config: &dyn ConfigService,
    outbound: &MessageOutboundFacade,
    mongo: &MongoDaoImpl,
    chiffrage: &dyn ChiffrageService,
    decryption: &SymmetricEncryptionHandler,
    message: MessageValidated
) {
    let action = match message.message.routage.as_ref() {
        Some(routage) => match routage.action.as_ref() {
            Some(action) => action.clone(),
            None => {
                // Bad message, no action
                return
            }
        },
        None => {
            // Bad message, no routing
            return
        }
    };

    let delivery_info = message.delivery_info.clone();
    let result = match action.as_str() {
        COMMANDE_CLE_SYMMETRIQUE => repair_symmetric_key(config, outbound, decryption, mongo, message).await,
        COMMANDE_RECHIFFRER_BATCH => save_key_batch(chiffrage, decryption, outbound, mongo, message).await,
        COMMAND_CERTIFICATE_ROTATION => certificate_rotation(decryption, outbound, mongo, message).await,
        COMMANDE_MIGRER_CLE_SYMMETRIQUE_VERS_HYBRIDE => migrer_symmetric_key_to_hybrid(outbound, mongo, decryption).await,
        _ => {
            warn!("process_newkeys_thread Unsupported action type: {}", action);
            outbound.respond(delivery_info, ErrorMessage::err_code(404, "Unknown action")).await.ok();
            return
        }
    };

    if let Err(e) = result {
        error!("process_newkeys_thread Error: {:?}", e);
        outbound.respond(delivery_info, ErrorMessage::err_code(500, "Server error")).await.ok();
    }
}

/// This uses a command from Coup D'Oeil to set the symmetric key from a CA re-encrypted version.
///
/// Hybrid-aware (D-017.6): checks if `cle_hybride` is present in the command.
/// - If present: loads the hybrid config entry via `load_hybrid_key_from_doc`
/// - If absent: falls back to legacy `set_key` path
async fn repair_symmetric_key(
    config: &dyn ConfigService,
    outbound: &MessageOutboundFacade,
    decryption: &SymmetricEncryptionHandler,
    mongo: &dyn MongoDao,
    wrapper: MessageValidated,
) -> Result<(), CommonError> {
    let private_key = config.get_configuration_pki().get_enveloppe_privee();
    let local_fingerprint = private_key.fingerprint()?;
    let instance_id = private_key.enveloppe_pub.get_common_name()?;

    let command: CommandeCleSymmetrique = wrapper.message.deserialize()?;

    if command.fingerprint != local_fingerprint {
        warn!("repair_symmetric_key Fingerprint mismatch, key rejected");
        outbound.respond(wrapper.delivery_info, ErrorMessage {
            ok: false,
            code: Some(1),
            err: Some("Fingerprint mismatch, key rejected".to_string())
        }).await?;
        return Ok(());
    }

    // Hybrid-aware: check if cle_hybride is present
    if let Some(ref hybride_doc) = command.cle_hybride {
        // Load hybrid key from the config entry
        match decryption.load_hybrid_key_from_doc(hybride_doc) {
            Ok(()) => {
                info!("repair_symmetric_key Hybrid key loaded successfully");
            },
            Err(e) => {
                warn!("repair_symmetric_key Hybrid key rejected by decryption engine: {:?}", e);
                outbound.respond(wrapper.delivery_info, ErrorMessage {
                    ok: false,
                    code: Some(2),
                    err: Some("key mismatch, rejected by decryption engine".to_string())
                }).await?;
                return Ok(())
            }
        }

        // Save the hybrid config entry directly (it's already a full config entry with type_, instance_id, fingerprint)
        let hybrid_entry = hybride_doc.clone();
        if let Err(e) = save_symmetric_decryption_keys(mongo, None, vec![hybrid_entry]).await {
            error!("repair_symmetric_key Error saving hybrid key: {:?}", e);
            outbound.respond(wrapper.delivery_info, ErrorMessage {
                ok: false,
                code: Some(500),
                err: Some(format!("Generic error: {:?}", e))
            }).await?;
            return Ok(())
        }
    } else {
        // Legacy path: decrypt and set the key from base64 string
        if let Err(e) = decryption.set_key(command.cle.as_str()) {
            warn!("repair_symmetric_key Key rejected by decryption engine : {:?}", e);
            outbound.respond(wrapper.delivery_info, ErrorMessage {
                ok: false,
                code: Some(2),
                err: Some("key mismatch, rejected by decryption engine".to_string())
            }).await?;
            return Ok(())
        }

        // Save the legacy config entry
        let mut keys = Vec::new();
        keys.push(DocumentCleRechiffrage {
            type_: KEY_LOCAL.to_string(),
            instance_id: instance_id.to_string(),
            fingerprint: Some(local_fingerprint.clone()),
            cle: command.cle,
            ..Default::default()
        });

        if let Err(e) = save_symmetric_decryption_keys(mongo, None, keys).await {
            error!("repair_symmetric_key Error saving key: {:?}", e);
            outbound.respond(wrapper.delivery_info, ErrorMessage {
                ok: false,
                code: Some(500),
                err: Some(format!("Generic error: {:?}", e))
            }).await?;
            return Ok(())
        }
    }

    // Respond ok
    outbound.respond(wrapper.delivery_info, ErrorMessage::ok()).await?;

    Ok(())
}

async fn save_key_batch(
    chiffrage: &dyn ChiffrageService,
    decryption: &SymmetricEncryptionHandler,
    outbound: &MessageOutboundFacade,
    mongo: &dyn MongoDao,
    wrapper: MessageValidated,
) -> Result<(), CommonError> {
    let command: CommandeRechiffrerBatchChiffree = wrapper.message.deserialize()?;
    let decrypted_batch: CommandeRechiffrerBatchDechiffree = serde_json::from_value(
        chiffrage.decrypt_document(command.cles)?
    )?;

    // Map keys to database struct
    let mut key_ids = Vec::with_capacity(decrypted_batch.cles.len());
    let mut keys = Vec::with_capacity(decrypted_batch.cles.len());
    for (_key_id, key) in decrypted_batch.cles {
        // Encrypt key
        let (key_id, cle_rechiffree) = key.rechiffrer_cle(decryption)?;

        key_ids.push(key_id.clone());

        // structfix (D-033, DB doc §5): keyId + version explicite + cle/nonce
        // en BinData.
        let (cle_bytes, nonce_bytes) = chiffree_vers_bin_data(&cle_rechiffree.cle, &cle_rechiffree.nonce)?;
        let version = signature_version_vers_i32(&key.signature.version);

        let mut row = RowClePartition {
            key_id,
            version,
            signature: key.signature.clone(),
            cle_symmetrique: Some(cle_bytes),
            nonce_symmetrique: Some(nonce_bytes),
            // Deprecated fields
            format: None,
            iv: None,
            tag: None,
            header: None,
            // The batch was decrypted from the CA list of keys
            // confirmation_ca: Some(true),
        };

        // Copy deprecated values when applicable
        match key.signature.version {
            SignatureDomainesVersion::NonSigne => {
                // set_on_insert.insert(CHAMP_HACHAGE_BYTES, cle.signature.signature.as_str());
                if let Some(format) = key.format {
                    if let Ok(value) = FormatChiffrage::try_from(format.as_str()) {
                        row.format = Some(value);
                    }
                }
                if let Some(header) = key.header {
                    row.header = Some(header);
                }
            },
            _ => ()
        }

        keys.push(row);
    }

    // Save the keys
    save_symmetric_batch(mongo, keys).await?;
    // Set the key flags to decipherable
    set_ca_batch_decipherable(mongo, key_ids).await?;

    // let routage_event = RoutageMessageAction::builder(
    //     DOMAINE_NOM, EVENEMENT_CLE_RECUE_PARTITION, vec![Securite::L4Secure]
    // ).build();
    //     middleware.emettre_evenement(routage_event, &event_contenu).await?;

    outbound.respond(wrapper.delivery_info, ErrorMessage::ok()).await
}

async fn certificate_rotation(
    decryption: &SymmetricEncryptionHandler,
    outbound: &MessageOutboundFacade,
    mongo: &dyn MongoDao,
    wrapper: MessageValidated,
) -> Result<(), CommonError> {
    let command: CommandCertificateRotation = wrapper.message.deserialize()?;
    let cert_string = command.certificat.join("\n");
    let enveloppe = EnveloppeCertificat::try_from(cert_string.as_str())?;

    // Get information from new certificate
    let instance_id = enveloppe.get_common_name()?;
    let fingerprint = enveloppe.fingerprint()?;

    // Encrypt the key for the new certificate (hybrid-aware, D-017.6)
    let keys = decryption.get_encrypted_key_variant(&enveloppe.certificat.public_key()?)?;

    // Update each key entry with the new certificate info
    let mut updated_keys = Vec::new();
    for mut key in keys {
        key.type_ = KEY_LOCAL.to_string();
        key.instance_id = instance_id.to_string();
        key.fingerprint = Some(fingerprint.clone());
        updated_keys.push(key);
    }

    // Save key for new certificate
    if let Err(e) = save_symmetric_decryption_keys(mongo, None, updated_keys).await {
        error!("certificate_rotation Error saving key: {:?}", e);
        outbound.respond(wrapper.delivery_info, ErrorMessage {
            ok: false,
            code: Some(500),
            err: Some(format!("Generic error: {:?}", e))
        }).await?;
        return Ok(())
    }

    outbound.respond(wrapper.delivery_info, ErrorMessage::ok()).await?;

    Ok(())
}

/// Migrate the current symmetric key to the X448+ML-KEM-1024 hybrid format (D-017.6).
///
/// This command is typically called by an admin through the management interface.
/// Steps:
/// 1. Generate a new hybrid key (replaces the current legacy or hybrid key)
/// 2. Save the new hybrid config entries (CA + local)
/// 3. The handler is now using the hybrid key — existing symmetric_cles entries
///    will need to be re-encrypted separately (via rekey/rechiffrer batch)
async fn migrer_symmetric_key_to_hybrid(
    outbound: &MessageOutboundFacade,
    mongo: &dyn MongoDao,
    decryption: &SymmetricEncryptionHandler,
) -> Result<(), CommonError> {
    info!("Command: migrating symmetric key to X448+ML-KEM-1024 hybrid format");

    // Step 1: Generate new hybrid key
    decryption.generate_new_hybrid_key()?;

    // Step 2: Prepare and save hybrid config entries
    let ca_pub = decryption.get_ca_public_key()?;
    let (ca_entry, local_entry) = decryption.prepare_hybrid_config_entries(&ca_pub)?;

    let mut keys = Vec::new();
    keys.push(ca_entry);
    keys.push(local_entry);

    save_symmetric_decryption_keys(mongo, None, keys).await?;

    info!("Migration to hybrid format complete — new key is now active");
    Ok(())
}

/// Go through all CA keys where the symmetric service already has a copy.
/// Decrypts with CA key → re-encrypts with master key → saves to symmetric_cles.
/// Skips V2 entries (keyId-only, no signature) — those use the process_newkeys_v2 path.
async fn decrypt_symmetric_keys_from_ca(
    mongo: &MongoDaoImpl,
    encryption_handler: &SymmetricEncryptionHandler,
    master_key: &PKey<Private>
) -> Result<(), CommonError> {
    let start = Utc::now();
    let mut current_count: usize = 0;

    // Use dynamic document deserialization to handle both V1 (RowCleCaRef) and V2 (flat keyId-keyed)
    // schemas. V2 entries lack the signature.ca field required for master-key decryption and are
    // skipped with a warning. Filter: symmetric_ready == true (symmetric service has the key).
    let collection_ca = mongo.get_collection(NOM_COLLECTION_CA_CLES)?;
    let collection_keys = mongo.get_collection(NOM_COLLECTION_SYMMETRIQUE_CLES)?;
    let filter = doc!{ CHAMP_SYMMETRIC_READY: true };
    let total_count = collection_ca.count_documents(filter.clone()).await?;
    let mut cursor = collection_ca
        .find(filter)
        .await?;

    let mut log_last_update = Utc::now();
    let log_interval = Duration::seconds(1);

    const BATCH_SIZE: usize = 50;
    let mut keys: Vec<Document> = Vec::with_capacity(BATCH_SIZE);
    let mut key_ids = Vec::with_capacity(BATCH_SIZE);
    while cursor.advance().await? {
        // Use dynamic document deserialization to handle both V1 and V2 schemas.
        let doc: Document = cursor.deserialize_current()?;

        // structfix (D-033, DB doc §2.3): discriminateur explicite `version` —
        // plus de sniffage par presence de cle. V2 entries are processed via
        // process_newkeys_v2 at arrival time, not through this V1 backup-restore
        // path. Skip with warning.
        if doc.get_i32("version").ok() == Some(2) {
            let key_id = doc.get_str("keyId").unwrap_or("unknown");
            warn!("decrypt_symmetric_keys_from_ca: Skipping V2 entry (keyId={}), use process_newkeys_v2 path instead", key_id);
            continue;
        }

        // V1 entry — deserialize as RowCleCaOwned for processing
        let key: RowCleCaOwned = bson::deserialize_from_document(doc.clone())?;

        // Decrypt key with master key
        let decrypted_key = match key.signature.ca.clone() {
            Some(ca_key_str) => {
                let ca_key_bytes = base64_nopad.decode(ca_key_str)?;
                dechiffrer_asymmetrique_ed25519(&ca_key_bytes, master_key)?
            },
            None => {
                warn!("No CA key information present for key_id {}, skipping", key.key_id);
                continue
            }
        };

        // Re-encrypt for symmetric manager
        let re_encrypted_key = encryption_handler.encrypt(&decrypted_key.0)?;

        // structfix (D-033): cle/nonce en BinData + version copy-up depuis la
        // ligne CA (RowCleCaOwned.version).
        let (cle_bytes, nonce_bytes) = chiffree_vers_bin_data(&re_encrypted_key.cle, &re_encrypted_key.nonce)
            .map_err(|e| CommonError::String(format!("decrypt_symmetric_keys_from_ca conversion BinData: {:?}", e)))?;
        let new_key_row = RowClePartition {
            key_id: key.key_id.to_string(),
            version: key.version,
            signature: key.signature.into(),
            cle_symmetrique: Some(cle_bytes),
            nonce_symmetrique: Some(nonce_bytes),
            format: key.format,
            iv: match key.iv { Some(val) => Some(val.to_string()), None => None },
            tag: match key.tag { Some(val) => Some(val.to_string()), None => None },
            header: match key.header { Some(val) => Some(val.to_string()), None => None },
        };
        let new_key_doc = bson::serialize_to_document(&new_key_row)?;
        keys.push(new_key_doc);
        key_ids.push(key.key_id.to_string());
        current_count += 1;

        if current_count % 200 == 0 {
            if log_last_update < Utc::now() - log_interval {
                log_last_update = Utc::now();
                let pct = 100f64 * current_count as f64 / total_count as f64;
                info!("Repaired keys count: {}/{} ({}%)", current_count, total_count, pct.round());
            }
            // Save the keys
            collection_keys.insert_many(&keys).await?;
            keys.clear();

            // Set the CA key flags to decipherable.
            set_ca_batch_decipherable(mongo, key_ids).await?;
            key_ids = Vec::with_capacity(BATCH_SIZE);
        }
    }

    // Process the last batch
    if ! keys.is_empty() {
        set_ca_batch_decipherable(mongo, key_ids).await?;
        collection_keys.insert_many(&keys).await?;
    }

    let duration = Utc::now().signed_duration_since(start);
    info!("Re-encrypted {} keys in {} seconds", current_count, duration.num_seconds());

    Ok(())
}

/// Rebuild `symmetric_cles` entries for V2 keys from the backup-wrapped
/// material (D-025).
///
/// For every V2 `ca_cles` entry (`keyId` present, `signature` absent — same
/// detection pattern as `decrypt_symmetric_keys_from_ca` and
/// `fetch_key_batch_db`, D-024), reads the self-contained backup wrap
/// (`ct` = `EntreeBackupV1` JSON), decrypts it with the system backup private
/// keys, re-encrypts with the current Ksym and upserts the minimal V2
/// symmetric document (design §6.3). Used during restoration when
/// `symmetric_cles` may be empty or hold ciphertext encrypted with a stale
/// Ksym. Requires neither the CA master key nor the KeyMaster X25519 key.
///
/// Fail-closed (D-022 policy): a `backupKeyId` mismatch or any decryption
/// error aborts the whole refill.
///
/// Returns the number of keys refilled.
async fn refill_symmetric_from_backup_cles(
    mongo: &MongoDaoImpl,
    decryption: &SymmetricEncryptionHandler,
    backup_keys: &BackupPrivateKeys,
) -> Result<usize, CommonError> {
    let start = Utc::now();

    // Identifier of the provided backup keys, for the per-entry cross-check.
    let expected_backup_key_id = backup_keys.key_id()?;

    let collection_ca = mongo.get_collection(NOM_COLLECTION_CA_CLES)?;
    let collection_keys = mongo.get_collection(NOM_COLLECTION_SYMMETRIQUE_CLES)?;

    // V2 entries only — discriminateur explicite `version` (structfix D-033,
    // DB doc §2.3; plus de sniffage par presence de cle).
    let filter = doc! { "version": 2 };
    let total_count = collection_ca.count_documents(filter.clone()).await? as usize;
    let mut cursor = collection_ca.find(filter).await?;

    const BATCH_SIZE: usize = 200;
    let mut models: Vec<WriteModel> = Vec::with_capacity(BATCH_SIZE);
    let mut count: usize = 0;
    let mut log_last_update = Utc::now();
    let log_interval = Duration::seconds(1);

    while cursor.advance().await? {
        let doc_ca: Document = cursor.deserialize_current()?;

        // structfix (D-033, DB doc §2.2): typed V2 row — `keyId` String,
        // backup wrap unwrapped (champs BinData). Aucun parsing JSON, plus de
        // miroir `cle_id`.
        let row: RowCleCaV2 = bson::deserialize_from_document(doc_ca)
            .map_err(|e| CommonError::String(format!("refill_v2: invalid V2 ca_cles row: {:?}", e)))?;

        // Fail-closed backup key cross-check (D-022 policy, same as the
        // restore-header check).
        if row.backup_key_id != expected_backup_key_id {
            return Err(CommonError::String(format!(
                "refill_v2: backupKeyId mismatch for keyId {} (document: {}, provided keys: {}) — refusing to decrypt",
                row.key_id, row.backup_key_id, expected_backup_key_id)));
        }

        // Decrypt the self-contained backup wrap with the backup private keys
        // (BinData → base64url pour la primitive structuree).
        let entree = row.vers_entree_backup()
            .map_err(|e| CommonError::String(format!(
                "refill_v2: invalid backup wrap for keyId {}: {:?}", row.key_id, e)))?;
        let cle_secrete = cle_entree::dechiffrer_cle_secrete_backup(
            &entree,
            &backup_keys.x448_priv,
            backup_keys.mlkem_priv.as_ref(),
        ).map_err(|e| CommonError::String(format!(
            "refill_v2: backup decryption failed for keyId {}: {:?}", row.key_id, e)))?;

        // Re-encrypt with the current Ksym (BinData storage, DB doc §5.2).
        let re_chiffree = decryption.encrypt(&cle_secrete)?;
        let (cle_bytes, nonce_bytes) = chiffree_vers_bin_data(&re_chiffree.cle, &re_chiffree.nonce)?;

        // Upsert the minimal V2 symmetric document (design §6.3, DB doc §5.2).
        // Unlike the V1 path (insert_many), symmetric_cles is NOT truncated on
        // restore, so rows may already exist: $set refreshes the secret
        // material (e.g. after a Ksym rotation), $setOnInsert preserves the
        // identity fields on first creation.
        models.push(WriteModel::UpdateOne(UpdateOneModel::builder()
            .namespace(collection_keys.namespace())
            .filter(doc! { "keyId": row.key_id.as_str() })
            .update(doc! {
                "$set": {
                    "cle_symmetrique": binaires_vers_bson(cle_bytes),
                    "nonce_symmetrique": binaires_vers_bson(nonce_bytes),
                },
                "$setOnInsert": {
                    "version": 2,
                    "domaines": row.domaines.clone(),
                },
            })
            .upsert(true)
            .build()
        ));
        count += 1;

        if models.len() >= BATCH_SIZE {
            mongo.bulk_write(std::mem::take(&mut models), None, false).await?;
            if log_last_update < Utc::now() - log_interval {
                log_last_update = Utc::now();
                let pct = 100f64 * count as f64 / total_count.max(1) as f64;
                info!("V2 refill progress: {}/{} ({}%)", count, total_count, pct.round());
            }
        }
    }

    // Final batch
    if ! models.is_empty() {
        mongo.bulk_write(models, None, false).await?;
    }

    let duration = Utc::now().signed_duration_since(start);
    info!("V2 refill from backup keys: {} keys re-encrypted in {} seconds", count, duration.num_seconds());

    Ok(count)
}
