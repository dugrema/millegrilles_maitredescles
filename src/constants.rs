#![allow(unused)]
use millegrilles_common_rust::constantes::COMMANDE_CERT_MAITREDESCLES;
use std::sync::OnceLock;

pub const QUEUE_TTL_DEFAULT: u32 = 300_000;

/// V2-only mode flag (D-028 / D-029), read once from the `MG_MAITREDESCLES_V2_ONLY`
/// environment variable. Default: **on** — V2-only is the target state, so disabling
/// it must be explicit: only the value `"0"` turns the mode off (migration-window
/// escape hatch; audit finding F11, 2026-12-09 — previously the default was off,
/// which silently kept the V1 classical registration path open if the env var was
/// forgotten at prod cutover).
///
/// This is the single all-or-nothing switch for the V2 clean break in prod:
/// - V1 `ajouterCleDomaines` registration is rejected with `410 Obsolete` (D-028).
/// - KeyMaster encrypted replies require the requester's X-Key extension
///   (OID 1.2.3.4.7); a certificate without it gets `401 access denied` (D-029).
static V2_ONLY: OnceLock<bool> = OnceLock::new();

pub fn v2_only_mode() -> bool {
    *V2_ONLY.get_or_init(|| {
        match std::env::var("MG_MAITREDESCLES_V2_ONLY") {
            Ok(v) => v != "0",
            Err(_) => true,
        }
    })
}

pub const DOMAINE_NOM: &str = "MaitreDesCles";
/// Collection portant les entrées Ksym (clé symétrique wrappée) — entrée
/// `local` (wrap X-Key de l'instance) et entrée `backup` (wrap hybride pour
/// la cle de backup système). Anciennement `MaitreDesCles/configuration`
/// (rename migration: `flow/migration.rs::renommer_collection_ksym`).
pub const NOM_COLLECTION_KSYM: &str = "MaitreDesCles/ksym";
pub const INDEX_CLES_HACHAGE_BYTES: &str = "index_hachage_bytes";
pub const INDEX_CLE_ID: &str = "index_cle_id";
/// structfix (D-033, DB doc §2.2/§5.3): identifiant metier unique `keyId` —
/// remplace l'index unique `cle_id` (les deux collections de cles).
pub const INDEX_KEY_ID: &str = "index_key_id";
pub const CHAMP_KEY_ID: &str = "keyId";
//pub const INDEX_CLES_HACHAGE_BYTES_DOMAINES: &str = "index_hachage_bytes_domaines";
pub const INDEX_SYMMETRIC_READY: &str = "index_symmetric_ready";
pub const INDEX_REDO_LOG_ID: &str = "redo_log_id";
pub const NOM_Q_DECHIFFRAGE: &str = "MaitreDesCles/dechiffrage";
pub const REQUETE_SYNCHRONISER_CLES: &str = "synchroniserCles";
pub const REQUETE_DECHIFFRAGE: &str = "dechiffrage";
pub const REQUETE_DECHIFFRAGE_V2: &str = "dechiffrageV2";
pub const REQUETE_VERIFIER_PREUVE: &str = "verifierPreuve";
pub const REQUETE_TRANSFERT_CLES: &str = "transfertCles";
pub const REQUEST_KEYS_FOR_CA: &str = "requestKeysForCa";

// pub const COMMANDE_SAUVEGARDER_CLE: &str = "sauvegarderCle";
pub const COMMANDE_CONFIRMER_CLES_SUR_CA: &str = "confirmerClesSurCa";
// COMMANDE_CLE_SYMMETRIQUE ("cleSymmetrique") supprimé — structfix issue 9:
// médiation Coup D'Oeil cryptographiquement impossible (entrée backup wrappée
// pour la cle de backup système, DB doc §1.2, D-035).
pub const COMMAND_CERTIFICATE_ROTATION: &str = "rotationCertificat";

pub const TRANSACTION_CLE: &str = "cle";
pub const TRANSACTION_CLE_V2: &str = "cleV2";
pub const TRANSACTION_CLE_V3: &str = "cleV3";
pub const CHAMP_CLE_SYMMETRIQUE: &str = "cle_symmetrique";
pub const CHAMP_NONCE_SYMMETRIQUE: &str = "nonce_symmetrique";
// pub const EVENEMENT_RESET_CLES_NON_DECHIFFRABLES: &str = "resetClesNonDechiffrables";
pub const EVENEMENT_CLES_MANQUANTES_PARTITION: &str = "clesManquantesPartition";
pub const EVENEMENT_CLE_RECUE_PARTITION: &str = "cleRecuePartition";
// EVENEMENT_DEMANDE_CLE_SYMMETRIQUE supprimé — structfix issue 9 (D-035).
pub const COMMANDE_VERIFIER_CLE_SYMMETRIQUE: &str = "verifierCleSymmetrique";
pub const CHAMP_HACHAGE_BYTES: &str = "hachage_bytes";
pub const CHAMP_DOMAINE: &str = "domaine";
pub const CHAMP_LISTE_HACHAGE_BYTES: &str = "liste_hachage_bytes";
// pub const CHAMP_LISTE_FINGERPRINTS: &str = "liste_fingerprints";
pub const CHAMP_LISTE_CLE_REF: &str = "liste_cle_ref";
pub const CHAMP_LISTE_CLE_ID: &str = "liste_cle_id";
pub const CHAMP_SYMMETRIC_READY: &str = "symmetric_ready";
/// Champ date de creation des lignes (structfix D-033, DB doc §2.4 — remplace
/// la reference `_mg-creation` des index).
pub const CHAMP_DATE_CREATION: &str = "date_creation";
pub const CHAMP_DERNIERE_PRESENCE: &str = "derniere_presence";
// pub const CHAMP_FINGERPRINT_PK: &str = "fingerprint_pk";
pub const CHAMP_CLE_ID: &str = "cle_id";
// pub const CHAMP_CLE_REF: &str = "cle_ref";
pub const CHAMP_CLES: &str = "cles";
pub const CHAMP_LISTE_CLES: &str = "liste_cles";
// pub const CHAMP_ACCES: &str = "acces";
pub const CHAMP_ACCES_REFUSE: &str = "0.refuse";
pub const CHAMP_ACCES_PERMIS: &str = "1.permis";
// pub const CHAMP_ACCES_ERREUR: &str = "2.erreur";
// pub const CHAMP_ACCES_CLE_INDECHIFFRABLE: &str = "3.indechiffrable";
pub const CHAMP_ACCES_CLE_INCONNUE: &str = "4.inconnue";

pub const REQUETE_CERTIFICAT_MAITREDESCLES: &str = COMMANDE_CERT_MAITREDESCLES;

pub const COMMAND_QUERY_REPAIR_SYMMETRIC_KEY: &str = "querySymmetricKeyRepair";

pub const COMMAND_REPAIR_SYMMETRIC_KEY: &str = "repairSymmetricKey";

pub const COMMANDE_RECHIFFRER_BATCH: &str = "rechiffrerBatch";

// COMMANDE_MIGRER_CLE_SYMMETRIQUE_VERS_HYBRIDE supprimé — structfix issue 9:
// le Ksym est toujours hybride (D-017.6), rien à migrer (D-035).

pub const INDEX_RECHIFFRAGE_PK: &str = "fingerprint_pk";
pub const INDEX_CONFIRMATION_CA: &str = "confirmation_ca";

pub const CHAMP_FINGERPRINT_PK: &str = "fingerprint_pk";
pub const CHAMP_CONFIRMATION_CA: &str = "confirmation_ca";


pub const NOM_Q_CA_TRANSACTIONS: &str = "MaitreDesCles/CA/transactions";
pub const NOM_Q_CA_VOLATILS: &str = "MaitreDesCles/CA/volatils";
pub const NOM_Q_CA_TRIGGERS: &str = "MaitreDesCles/CA/triggers";


pub const REQUETE_CLES_NON_DECHIFFRABLES: &str = "clesNonDechiffrables";
pub const REQUETE_CLES_NON_DECHIFFRABLES_V2: &str = "clesNonDechiffrablesV2";
pub const REQUETE_COMPTER_CLES_NON_DECHIFFRABLES: &str = "compterClesNonDechiffrables";
pub const COMMANDE_RESET_NON_DECHIFFRABLE: &str = "resetNonDechiffrable";

pub const NOM_COLLECTION_TRANSACTIONS_CA: &str = "MaitreDesCles/CA/redolog";
pub const NOM_COLLECTION_TRACKING_CA: &str = "MaitreDesCles/CA/tracking";
pub const NOM_COLLECTION_CA_CLES: &str = "MaitreDesCles/CA/cles";
pub const NOM_COLLECTION_CA_TEMP_KEYSYNC: &str = "MaitreDesCles/CA/temp_keysync";
pub const NOM_COLLECTION_CA_TEMP_KEYSYNC_DONE: &str = "MaitreDesCles/CA/temp_keysync_done";
pub const NOM_COLLECTION_CA_MISSING: &str = "MaitreDesCles/CA/keys_missing";
pub const NOM_COLLECTION_SYMMETRIQUE_CLES: &str = "MaitreDesCles/cles";

pub const ROLE_TICKER: &str = "ceduleur";
