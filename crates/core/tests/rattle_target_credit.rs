#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "Integration test fixture helpers"
)]

use assertledger_core::evidence::{decide_evidence, replay_evidence_manifest};
use serde_json::{Value, json};

#[path = "../../../experiments/rattle/src/cases.rs"]
mod cases;

const FIXTURE: &str = include_str!("fixtures/replay-corpus/documents/evidence-v1.manifest.json");
const TARGET: &str = "target-parity-inversion";

fn credit(first: u8, second: u8, attr1: bool, attr2: bool, seen1: bool, seen2: bool) -> bool {
    let mut input: Value = serde_json::from_str(FIXTURE).unwrap();
    let attempts = [(first, attr1, seen1), (second, attr2, seen2)];
    let mut edits = [0, 0];
    for row in input["observations"].as_array_mut().unwrap() {
        if row["candidateId"] == "strong" && row["worldId"] == TARGET {
            let index = row["attempt"].as_u64().unwrap() as usize - 1;
            let (tag, attributed, discovered) = attempts[index];
            row["outcome"] = json!(cases::OUTCOMES[usize::from(tag)]);
            row["attributed"] = json!(attributed);
            row["candidateTestsDiscovered"] = json!(u8::from(discovered));
            edits[index] += 1;
        }
    }
    assert_eq!(edits, [1, 1]);

    let manifest = decide_evidence(&input);
    let candidates = manifest["candidates"].as_array().unwrap();
    let candidate = |id: &str| candidates.iter().find(|c| c["id"] == id).unwrap();
    assert_eq!(candidate("weak")["status"], "WEAK_ORACLE");
    let strong = candidate("strong");
    let credited = strong["killedTargetIds"] == json!([TARGET]);
    if !credited {
        assert_eq!(strong["killedTargetIds"], json!([]), "{attempts:?}");
    }
    assert_eq!(
        strong["targetWeightKilled"],
        u8::from(credited),
        "{attempts:?}"
    );
    assert_eq!(strong["status"] == "ELIGIBLE", credited, "{attempts:?}");
    assert_eq!(
        manifest["decision"]["status"] == "VERIFIED",
        credited,
        "{attempts:?}"
    );
    assert!(replay_evidence_manifest(&manifest).valid, "{attempts:?}");
    credited
}

#[test]
fn two_attempt_target_credit_matches_shared_cases() {
    cases::check();
}
