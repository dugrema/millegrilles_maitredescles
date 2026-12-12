use crate::flow::ca::MaitreDesClesCAServiceImpl;
use crate::flow::symmetric::MaitreDesClesSymmetricServiceImpl;
use millegrilles_common_rust::error::Error as CommonError;
use millegrilles_common_rust::openssl::pkey::{PKey, Private};
use millegrilles_common_rust::tokio::time::sleep;
use millegrilles_common_rust::tokio_util::sync::CancellationToken;
use millegrilles_common_rust::tracing::{error, info};
use millegrilles_common_rust::v3::models::BackupPrivateKeys;
use std::sync::Arc;

/// Restoration entry point (D-022).
///
/// At least one decryption material must be provided: the CA master key
/// (`--capath`, legacy path) and/or the system backup private keys
/// (`--backup-x448-path` + `--backup-pqckey-path`, V2 re-derivation path).
pub async fn restore_from_backup(
    ca_service: Arc<MaitreDesClesCAServiceImpl>,
    symmetric_service: Arc<MaitreDesClesSymmetricServiceImpl>,
    master_key: Option<&PKey<Private>>,
    backup_keys: Option<&BackupPrivateKeys>,
    shutdown_token: CancellationToken,
    noresume: bool,
) {
    let return_code = match restore(ca_service.as_ref(), symmetric_service.as_ref(), master_key, backup_keys, !noresume).await {
        Ok(()) => {
            info!("Restoration process complete - shutting down");
            0
        },
        Err(e) => {
            error!("Error during restoration: {:?}", e);
            shutdown_token.cancel();
            2
        }
    };

    // Stop all processes - restoration complete
    shutdown_token.cancel();

    sleep(std::time::Duration::from_secs(2)).await;
    std::process::exit(return_code);
}

async fn restore(
    ca_service: &MaitreDesClesCAServiceImpl,
    symmetric_service: &MaitreDesClesSymmetricServiceImpl,
    master_key: Option<&PKey<Private>>,
    backup_keys: Option<&BackupPrivateKeys>,
    resume: bool
) -> Result<(), CommonError> {
    info!("Beginning database restoration");
    let result = ca_service.restore(
        master_key,
        backup_keys,
        resume,
        None,
    ).await?;

    // Produce final restoration report
    info!(
        "Transactions processed {} transactions ({} skipped then {} resumed)",
        result.transaction_count,
        result.initially_skipped,
        result.transaction_count - result.initially_skipped,
    );

    // Repair keys — structfix issue 9 (DB doc §1.2): la réparation du Ksym
    // passe par l'entrée backup wrappée pour la cle de backup système (X448);
    // les cles privées de backup sont requises (D-022). Le master key (CA
    // Ed25519) ne subsiste que pour la réparation des lignes V1 ca_cles
    // (D-026). Au moins un matériau est fourni (garanti par state.rs).
    ca_service.reset_ca_undecipherable_flag().await?;
    symmetric_service.reparer_cles(master_key, backup_keys).await?;

    // V2 refill from backup keys (D-025): rebuild the V2 symmetric_cles
    // entries from the self-contained backup wraps in ca_cles. Independent of
    // the V1 master-key repair above — runs whenever backup keys were given.
    if let Some(backup_keys) = backup_keys {
        let count = symmetric_service.refill_v2_from_backup_keys(backup_keys).await?;
        info!("V2 symmetric keys refilled from backup material: {}", count);
    }
    info!("All keys have been restored and are ready");

    Ok(())
}
