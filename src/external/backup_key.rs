//! Backup public key distribution client (D-008, D-020, D-021).
//!
//! The canonical implementation lives in `millegrilles_common_rust` so the
//! backup producer (domain side) and the CA (Feature A `backup_ct` path) share
//! the exact same fetch + validation logic. This module re-exports it for the
//! CA flow. Fails closed when no backup key is registered (D-021).

pub use millegrilles_common_rust::v3::impls::backup_key::{
    ClePubliqueBackup,
    recuperer_cle_publique_backup,
};