use crate::constants::*;
use crate::errors::{ErreurPermissionRechiffrage, ErrorPermissionRefusee};
use crate::external::crypto::{KeyGenerationVersion, SymmetricEncryptionHandler};
use crate::external::mongo::*;
use crate::external::mq::*;
use crate::flow::maintenance::validate_ticker;
use crate::models::{CommandCertificateRotation, CommandeRechiffrerBatchDechiffree, RowCleCaOwned};
use crate::models::{CommandeCleSymmetrique, CommandeRechiffrerBatchChiffree, DocumentCleRechiffrage, KeyDecryptionRefused, RowClePartition};
use millegrilles_common_rust::base64::{engine::general_purpose::STANDARD_NO_PAD as base64_nopad, Engine as _};
use millegrilles_common_rust::certificats::VerificateurPermissions;
use millegrilles_common_rust::chiffrage_cle::CommandeAjouterCleDomaine;
use millegrilles_common_rust::chrono::{Duration, Timelike, Utc};
use millegrilles_common_rust::common_messages::{ReponseRequeteDechiffrageV2, RequeteDechiffrage, ResponseRequestDechiffrageV2Cle};
use millegrilles_common_rust::constantes::{DELEGATION_GLOBALE_PROPRIETAIRE, REQUETE_CERT_MAITREDESCLES, Securite};
use millegrilles_common_rust::error::Error as CommonError;
use millegrilles_common_rust::messages_generiques::MessageCedule;
use millegrilles_common_rust::millegrilles_cryptographie::chiffrage::FormatChiffrage;
use millegrilles_common_rust::millegrilles_cryptographie::maitredescles::{SignatureDomaines, SignatureDomainesVersion};
use millegrilles_common_rust::millegrilles_cryptographie::messages_structs::MessageKind;
use millegrilles_common_rust::millegrilles_cryptographie::x509::{AlgoCleX, EnveloppeCertificat, PrivateKeyEncryptionKey};
use millegrilles_common_rust::millegrilles_cryptographie::cle_entree;
use millegrilles_common_rust::millegrilles_cryptographie::chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::Aead};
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
use millegrilles_common_rust::openssl::derive::Deriver;
use millegrilles_common_rust::tokio_stream::StreamExt;
use millegrilles_common_rust::v3::models::ErrorMessage;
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

        // Since this may be a complete CA restoration, check all known symmetric keys and mark
        // them as OK against the CA table.
        check_ca_keys_undecipherable_flag(self.mongo.as_ref()).await?;

        // Re-encrypt remaining undecipherable keys
        decrypt_symmetric_keys_from_ca(self.mongo.as_ref(), self.decryption.as_ref(), master_key).await?;

        Ok(())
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
) -> Result<(Option<Vec<ResponseRequestDechiffrageV2Cle>>, Arc<EnveloppeCertificat>), CommonError> where M: MongoDaoTyped {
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

    // Support old key request format to recover key_ids
    let requested_key_ids = match requete.cle_ids {
        Some(inner) => inner,
        None => match requete.liste_hachage_bytes {
            Some(inner) => inner,
            None => {
                return Err(CommonError::Str("requete_dechiffrage_v2 requete sans cle_ids ni liste_hachage_bytes"));
            }
        }
    };

    let keys = get_symmetric_keys(
        mongo,
        decryption,
        &requested_key_ids,
        requete.domaine.as_str(),
        Some(true) == requete.inclure_signature,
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
        debug!("check_key_decryption_request Decryption request for {:?} refused", requete.liste_hachage_bytes);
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
pub async fn symmetric_init_tasks(
    config: &dyn ConfigService,
    mongo: &MongoDaoImpl,
    outbound: &MessageOutboundFacade,
    decryption: &SymmetricEncryptionHandler
) {
    // Try to load decryption key from mongo
    let enveloppe_privee = config.get_configuration_pki().get_enveloppe_privee();

    match prepare_symmetric_key(mongo, enveloppe_privee.as_ref(), decryption).await {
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
    use millegrilles_common_rust::millegrilles_cryptographie::x509::PrivateKeyEncryptionKey;
    use millegrilles_common_rust::base64::Engine;

    // Deserialize V2 command
    let command: CommandeAjouterCleDomaineV2 = wrapper.message.deserialize()?;

    // Build CleEntreeV2 for decryption
    let entry = command.construire_entree();

    // Get KeyMaster's X25519 private key
    let enveloppe = config.get_configuration_pki().get_enveloppe_privee();
    let x25519_priv_key = &enveloppe.private_encryption_key;

    // Decrypt the symmetric key using classical ECDH
    let cle_secrete = decrypt_v2_entry_with_private_key(&entry, x25519_priv_key)?;

    // Re-encrypt with Ksym
    let cle_rechiffree = handler_rechiffrage.encrypt(&cle_secrete)?;

    // Save the key using V2 key_id — store as minimal V2 document per design §6.3.
    // V2 symmetric_cles entries contain only: keyId, cle_symmetrique, nonce_symmetrique,
    // domaines. No SignatureDomaines wrapper, no deprecated fields.
    // Note: backupKeyId is not included — the symmetric service doesn't have access
    // to backup keys; it only receives the client-provided command fields.
    let key_id = command.get_cle_id();
    let domaines = command.domaines.clone();
    let collection = mongo.get_collection(NOM_COLLECTION_SYMMETRIQUE_CLES)?;
    let v2_doc = bson::doc! {
        "keyId": key_id,
        "cle_symmetrique": cle_rechiffree.cle,
        "nonce_symmetrique": cle_rechiffree.nonce,
        "domaines": domaines,
    };
    collection.insert_one(v2_doc).await?;

    debug!("V2 symmetric key saved: keyId={}", key_id);

    // Do not send response - the CA handles the reply
    Ok(())
}

/// Decrypt a V2 CleEntreeV2 entry using a classical (X25519/X448) private key.
fn decrypt_v2_entry_with_private_key(
    entry: &cle_entree::CleEntreeV2,
    priv_key: &PrivateKeyEncryptionKey,
) -> Result<[u8; 32], CommonError> {
    use millegrilles_common_rust::openssl::pkey::Public;
    use millegrilles_common_rust::millegrilles_cryptographie::hachages::{HachageCode, hacher_bytes_into};

    // Decode fields
    let ct = cle_entree::b64url_decode(&entry.ct)?;
    let eph_pub_raw = cle_entree::b64url_decode(&entry.ephPub)?;
    let nonce = cle_entree::b64url_decode(&entry.nonce)?;

    if nonce.len() != cle_entree::TAILLE_NONCE {
        return Err(CommonError::Str("V2 symmetric: invalid nonce length"));
    }

    // Convert ephAlgo to openssl Id
    let eph_id = match entry.ephAlgo.as_str() {
        "x25519" => millegrilles_common_rust::openssl::pkey::Id::X25519,
        "x448" => millegrilles_common_rust::openssl::pkey::Id::X448,
        _ => return Err(CommonError::Str("V2 symmetric: unsupported ephAlgo")),
    };

    // Reconstruct ephemeral public key
    let eph_pub = PKey::public_key_from_raw_bytes(&eph_pub_raw, eph_id)
        .map_err(|e| CommonError::String(format!("Invalid ephPub: {}", e)))?;

    // ECDH: derive shared secret
    let mut deriver = Deriver::new(&priv_key.key)
        .map_err(|e| CommonError::String(format!("ECDH derive: {}", e)))?;
    deriver.set_peer(&eph_pub)
        .map_err(|e| CommonError::String(format!("ECDH set_peer: {}", e)))?;
    let mut shared = vec![0u8; eph_pub.size()];
    deriver.derive(&mut shared)
        .map_err(|e| CommonError::String(format!("ECDH derive: {}", e)))?;
    shared.truncate(eph_pub.size());

    // Classical KDF: blake2s-256(shared || ephPub) -> chacha_key (nonce is random, D-004).
    let mut kdf_input = Vec::with_capacity(shared.len() + eph_pub_raw.len());
    kdf_input.extend_from_slice(&shared);
    kdf_input.extend_from_slice(&eph_pub_raw);
    let mut hash = [0u8; 32];
    hacher_bytes_into(&kdf_input, HachageCode::Blake2s256, &mut hash);

    // Decrypt — nonce is read from entry and used directly (no verification against KDF, D-004).
    let aead = ChaCha20Poly1305::new_from_slice(&hash)
        .map_err(|e| CommonError::String(format!("ChaCha20 init: {}", e)))?;
    let nonce_arr = millegrilles_common_rust::chacha20poly1305::aead::Nonce::<ChaCha20Poly1305>::try_from(nonce.as_slice())
        .map_err(|_| CommonError::Str("invalid nonce size"))?;
    let plaintext = aead.decrypt(&nonce_arr, ct.as_ref())
        .map_err(|e| CommonError::String(format!("ChaCha20 decrypt: {}", e)))?;

    if plaintext.len() != cle_entree::TAILLE_CLE_SECRETE {
        return Err(CommonError::Str("V2 symmetric: decrypted key wrong length"));
    }

    let mut out = [0u8; cle_entree::TAILLE_CLE_SECRETE];
    out.copy_from_slice(&plaintext);
    Ok(out)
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

        let mut row = RowClePartition {
            cle_id: key_id,
            signature: key.signature.clone(),
            cle_symmetrique: Some(cle_rechiffree.cle),
            nonce_symmetrique: Some(cle_rechiffree.nonce),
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

        // Detect V2 entries: they use keyId as primary key (no signature field).
        // V2 entries are processed via process_newkeys_v2 at arrival time, not
        // through this V1 backup-restore path. Skip with warning.
        if doc.contains_key("keyId") && !doc.contains_key("signature") {
            let key_id = doc.get("keyId")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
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
                warn!("No CA key information present for key_id {}, skipping", key.cle_id);
                continue
            }
        };

        // Re-encrypt for symmetric manager
        let re_encrypted_key = encryption_handler.encrypt(&decrypted_key.0)?;

        let new_key_row = RowClePartition {
            cle_id: key.cle_id.to_string(),
            signature: key.signature.into(),
            cle_symmetrique: Some(re_encrypted_key.cle),
            nonce_symmetrique: Some(re_encrypted_key.nonce),
            format: key.format,
            iv: match key.iv { Some(val) => Some(val.to_string()), None => None },
            tag: match key.tag { Some(val) => Some(val.to_string()), None => None },
            header: match key.header { Some(val) => Some(val.to_string()), None => None },
        };
        let new_key_doc = bson::serialize_to_document(&new_key_row)?;
        keys.push(new_key_doc);
        key_ids.push(key.cle_id.to_string());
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
