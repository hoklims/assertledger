//! Live witness import runner (`src/engine/witness-import.ts:importWitness`).

#![forbid(unsafe_code)]

use crate::verify::{VerifyCampaignOptions, verify_campaign};
use engine_rs::witness_import::{WitnessImportOptions, import_witness_with};
use serde_json::Value;

pub async fn import_witness(
    witness: &Value,
    options: &WitnessImportOptions,
) -> Result<Value, String> {
    import_witness_with(witness, options, |req, cmd, transport| async move {
        verify_campaign(
            req,
            &VerifyCampaignOptions {
                container_runtime_command: cmd,
                container_transport: transport,
                vitest_dependency_root: None,
            },
        )
        .await
    })
    .await
}
