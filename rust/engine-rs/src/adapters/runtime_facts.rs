//! Pure fail-closed runtime-fact normalizer (`src/engine/adapters/runtime-facts.ts`).

#![forbid(unsafe_code)]

use crate::common::is_safe_integer;
use serde::{Deserialize, Serialize};

pub const RUNTIME_FACTS_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum RuntimeOutcome {
    #[serde(rename = "PASS")]
    Pass,
    #[serde(rename = "ASSERTION_FAILURE")]
    AssertionFailure,
    #[serde(rename = "COLLECTION_FAILURE")]
    CollectionFailure,
    #[serde(rename = "COMPILE_FAILURE")]
    CompileFailure,
    #[serde(rename = "PROCESS_CRASH")]
    ProcessCrash,
    #[serde(rename = "INFRA_ERROR")]
    InfraError,
    #[serde(rename = "NO_TEST_DISCOVERED")]
    NoTestDiscovered,
}

impl RuntimeOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::AssertionFailure => "ASSERTION_FAILURE",
            Self::CollectionFailure => "COLLECTION_FAILURE",
            Self::CompileFailure => "COMPILE_FAILURE",
            Self::ProcessCrash => "PROCESS_CRASH",
            Self::InfraError => "INFRA_ERROR",
            Self::NoTestDiscovered => "NO_TEST_DISCOVERED",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeFacts {
    pub facts_version: String,
    pub report_valid: bool,
    pub has_candidate: bool,
    pub process_exited_zero: bool,
    pub candidate_tests_discovered: f64,
    pub non_candidate_failure_count: f64,
    pub candidate_collection_failure_count: f64,
    pub candidate_compile_failure_count: f64,
    pub candidate_failure_count: f64,
    pub candidate_failures_all_assertions: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedRuntimeOutcome {
    pub outcome: RuntimeOutcome,
    pub attributed: bool,
}

fn non_negative_safe_integer(value: f64) -> bool {
    is_safe_integer(value) && value >= 0.0
}

/// Fail-closed priority: infrastructure/invalid report, collection, compilation,
/// crash/non-assertion/non-candidate, pure candidate assertion, no test discovered, pass.
/// TIMEOUT is engine-authoritative and is never produced here.
pub fn normalize_runtime_facts(facts: &RuntimeFacts) -> Result<NormalizedRuntimeOutcome, String> {
    if facts.facts_version != RUNTIME_FACTS_VERSION {
        return Err(format!(
            "TypeError: Unsupported runtime facts version: {}",
            facts.facts_version
        ));
    }

    if !facts.report_valid {
        return Ok(NormalizedRuntimeOutcome {
            outcome: RuntimeOutcome::InfraError,
            attributed: false,
        });
    }

    let counts = [
        facts.candidate_tests_discovered,
        facts.non_candidate_failure_count,
        facts.candidate_collection_failure_count,
        facts.candidate_compile_failure_count,
        facts.candidate_failure_count,
    ];
    if !counts.iter().copied().all(non_negative_safe_integer) {
        return Ok(NormalizedRuntimeOutcome {
            outcome: RuntimeOutcome::InfraError,
            attributed: false,
        });
    }

    let candidate_failure_facts = facts.candidate_collection_failure_count
        + facts.candidate_compile_failure_count
        + facts.candidate_failure_count;
    if (!facts.has_candidate
        && (facts.candidate_tests_discovered > 0.0 || candidate_failure_facts > 0.0))
        || (facts.process_exited_zero
            && (candidate_failure_facts > 0.0 || facts.non_candidate_failure_count > 0.0))
    {
        return Ok(NormalizedRuntimeOutcome {
            outcome: RuntimeOutcome::InfraError,
            attributed: false,
        });
    }

    if !facts.has_candidate {
        let control_clean = facts.process_exited_zero && facts.non_candidate_failure_count == 0.0;
        return Ok(NormalizedRuntimeOutcome {
            outcome: if control_clean {
                RuntimeOutcome::Pass
            } else {
                RuntimeOutcome::ProcessCrash
            },
            attributed: false,
        });
    }

    if facts.candidate_tests_discovered == 0.0 {
        if facts.candidate_collection_failure_count > 0.0 {
            return Ok(NormalizedRuntimeOutcome {
                outcome: RuntimeOutcome::CollectionFailure,
                attributed: false,
            });
        }
        if facts.candidate_compile_failure_count > 0.0 {
            return Ok(NormalizedRuntimeOutcome {
                outcome: RuntimeOutcome::CompileFailure,
                attributed: false,
            });
        }
        let crash_like = facts.candidate_failure_count > 0.0
            || facts.non_candidate_failure_count > 0.0
            || !facts.process_exited_zero;
        return Ok(NormalizedRuntimeOutcome {
            outcome: if crash_like {
                RuntimeOutcome::ProcessCrash
            } else {
                RuntimeOutcome::NoTestDiscovered
            },
            attributed: false,
        });
    }

    if facts.candidate_collection_failure_count > 0.0 {
        return Ok(NormalizedRuntimeOutcome {
            outcome: RuntimeOutcome::CollectionFailure,
            attributed: false,
        });
    }
    if facts.candidate_compile_failure_count > 0.0 {
        return Ok(NormalizedRuntimeOutcome {
            outcome: RuntimeOutcome::CompileFailure,
            attributed: false,
        });
    }
    if facts.non_candidate_failure_count > 0.0 {
        return Ok(NormalizedRuntimeOutcome {
            outcome: RuntimeOutcome::ProcessCrash,
            attributed: false,
        });
    }
    if facts.candidate_failure_count > 0.0 {
        let assertion_only = facts.candidate_failures_all_assertions;
        return Ok(NormalizedRuntimeOutcome {
            outcome: if assertion_only {
                RuntimeOutcome::AssertionFailure
            } else {
                RuntimeOutcome::ProcessCrash
            },
            attributed: assertion_only,
        });
    }
    Ok(NormalizedRuntimeOutcome {
        outcome: if facts.process_exited_zero {
            RuntimeOutcome::Pass
        } else {
            RuntimeOutcome::ProcessCrash
        },
        attributed: facts.process_exited_zero,
    })
}
