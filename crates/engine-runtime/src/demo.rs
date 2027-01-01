//! Live shipped-fixture demo runner (`src/engine/demo.ts`).

use crate::verify::{VerifyCampaignOptions, verify_campaign};
use assertledger_engine::demo::{FixtureDemoResult, run_fixture_demo_with};

pub async fn run_fixture_demo(
    requested_cli_entry: Option<&str>,
    allow_unsafe_execution: bool,
) -> Result<FixtureDemoResult, String> {
    run_fixture_demo_with(
        requested_cli_entry,
        allow_unsafe_execution,
        |req| async move { verify_campaign(req, &VerifyCampaignOptions::default()).await },
    )
    .await
}
