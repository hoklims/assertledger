//! Bun preflight refusal diagnostics (`src/engine/bun-preflight.ts`).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BunPreflightRefusal {
    pub profile: String,
    pub probe: String,
    pub failure: String,
    pub expected: Value,
    pub observed: Value,
    pub process: Option<Value>,
    pub detail: Option<Value>,
}

/// Port of `renderBunPreflightRefusal(diagnostic)` (`src/engine/bun-preflight.ts:14`).
pub fn render_bun_preflight_refusal(diagnostic: &BunPreflightRefusal) -> Result<String, String> {
    let expected = serde_json::to_string(&diagnostic.expected).map_err(|e| e.to_string())?;
    let observed = serde_json::to_string(&diagnostic.observed).map_err(|e| e.to_string())?;
    let mut lines = vec![
        format!(
            "Bun preflight: profile={}, probe={}, failure={}",
            diagnostic.profile, diagnostic.probe, diagnostic.failure
        ),
        format!("Expected: {expected}"),
        format!("Observed: {observed}"),
    ];
    if let Some(process) = &diagnostic.process {
        let p = serde_json::to_string(process).map_err(|e| e.to_string())?;
        lines.push(format!("Process: {p}"));
    }
    if let Some(detail) = &diagnostic.detail {
        let d = serde_json::to_string(detail).map_err(|e| e.to_string())?;
        lines.push(format!("Detail: {d}"));
    }
    Ok(lines.join("\n"))
}
