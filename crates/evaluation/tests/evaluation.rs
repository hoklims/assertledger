//! Comprehensive integration tests for `assertledger-evaluation` covering H1–H4 evaluation,
//! readiness gates, holdout anti-leakage, split physical separation, dual-signed Ed25519
//! provenance replay, and externally anchored allocation commitment signature verification.

#![forbid(unsafe_code)]
#![expect(
    clippy::panic_in_result_fn,
    reason = "Integration tests use Result ergonomics with assertions"
)]
#![allow(clippy::cognitive_complexity)]

use assertledger_evaluation::canonical::{
    canonicalize, canonicalize_serializable, sha256_bytes, sha256_canonical,
    sha256_canonical_serializable,
};
use assertledger_evaluation::contracts::{
    AgenticCorpusAllocationCommitment, AgenticCorpusAllocationCommitmentCase,
    AgenticCorpusAllocationCommitmentSigner, AgenticCorpusAllocationCommitmentStratum,
    AgenticCorpusProvenance, AgenticCorpusProvenanceExecution, AgenticCorpusProvenanceSignature,
    AgenticCorpusProvenanceSource, AgenticCorpusRole, AgenticCorpusTrustKey,
    AgenticCorpusTrustPolicy, AgenticCorpusTrustPolicyUnsigned, AgenticCorpusTrustPublicKey,
    AgenticCorpusTrustSource, agentic_corpus_allocation_commitment_signing_bytes,
    parse_agentic_corpus_trust_policy,
};
use assertledger_evaluation::corpus::{
    AgenticCorpusTrustOptions, CorpusStatusKind, HoldoutEvaluationOutcome, Outcome,
    PublicEvaluationOutcome, ReadinessGate, agentic_corpus_provenance_digest,
    agentic_corpus_provenance_signing_bytes, agentic_corpus_trust_policy_digest,
    evaluate_agentic_corpus_holdout, evaluate_agentic_corpus_public, inspect_agentic_corpus,
    parse_agentic_corpus_case, replay_agentic_corpus_provenance,
    verify_agentic_corpus_allocation_commitment_signatures,
    verify_agentic_corpus_allocation_commitment_signatures_value,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::pkcs8::EncodePublicKey;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, String> {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("public")).map_err(|e| e.to_string())?;
        fs::create_dir_all(path.join("private")).map_err(|e| e.to_string())?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn repeat_digest(ch: char) -> String {
    format!("sha256:{}", std::iter::repeat_n(ch, 64).collect::<String>())
}

fn case_fixture(index: usize, source_id: Option<&str>) -> Value {
    let digit = char::from_digit((index % 10) as u32, 10).unwrap_or('0');
    let src = source_id
        .map(str::to_string)
        .unwrap_or_else(|| format!("source-{}", index % 3));
    json!({
        "schemaVersion": "1.0.0",
        "caseId": format!("case-{index}"),
        "sourceId": src,
        "sourceRevision": repeat_digest(digit),
        "h1": {
            "equalTargetStrength": true,
            "baselineWarmP95Us": 101,
            "profileWarmP95Us": 100
        },
        "h2": {
            "baselineNeutralSurvived": 1,
            "baselineNeutralTotal": 3,
            "profileNeutralSurvived": 2,
            "profileNeutralTotal": 5
        },
        "h3": {
            "equalBudget": true,
            "baselineHeldOutFaultsDetected": 1,
            "baselineHeldOutFaultsTotal": 3,
            "profileHeldOutFaultsDetected": 2,
            "profileHeldOutFaultsTotal": 5
        },
        "h4": {
            "reviewedReduction": true,
            "baselineHistoricalFaultsDetected": 1,
            "baselineHistoricalFaultsTotal": 2,
            "profileHistoricalFaultsDetected": 2,
            "profileHistoricalFaultsTotal": 4,
            "baselineCostUs": 101,
            "profileCostUs": 100,
            "baselineMutantCount": 11,
            "profileMutantCount": 10
        }
    })
}

struct TrustFixture {
    policy: AgenticCorpusTrustPolicy,
    policy_value: Value,
    expected_policy_digest: String,
    author_key: SigningKey,
    reviewer_key: SigningKey,
    author_record: AgenticCorpusTrustKey,
    reviewer_record: AgenticCorpusTrustKey,
}

impl TrustFixture {
    fn new(shared_source_identity: bool) -> Result<Self, String> {
        let author_key = SigningKey::from_bytes(&[0x11u8; 32]);
        let reviewer_key = SigningKey::from_bytes(&[0x22u8; 32]);

        let make_record = |key: &SigningKey,
                           subject_id: &str,
                           role: AgenticCorpusRole|
         -> Result<AgenticCorpusTrustKey, String> {
            let spki = key
                .verifying_key()
                .to_public_key_der()
                .map_err(|e| e.to_string())?;
            let der = spki.as_bytes();
            Ok(AgenticCorpusTrustKey {
                key_id: sha256_bytes(der),
                subject_id: subject_id.to_string(),
                roles: vec![role],
                public_key: AgenticCorpusTrustPublicKey {
                    algorithm: "Ed25519".to_string(),
                    format: "SPKI_DER_BASE64URL".to_string(),
                    data: URL_SAFE_NO_PAD.encode(der),
                },
            })
        };

        let author_record = make_record(&author_key, "author-subject", AgenticCorpusRole::Author)?;
        let reviewer_record = make_record(
            &reviewer_key,
            "reviewer-subject",
            AgenticCorpusRole::Reviewer,
        )?;

        let sources = (0..3)
            .map(|idx| {
                let ch = if shared_source_identity {
                    'e'
                } else {
                    char::from_digit((idx + 4) as u32, 10).unwrap_or('4')
                };
                AgenticCorpusTrustSource {
                    source_id: format!("source-{idx}"),
                    source_identity_digest: repeat_digest(ch),
                    authorized_author_subject_ids: vec![author_record.subject_id.clone()],
                    authorized_reviewer_subject_ids: vec![reviewer_record.subject_id.clone()],
                }
            })
            .collect();

        let unsigned = AgenticCorpusTrustPolicyUnsigned {
            schema_version: "1.0.0".to_string(),
            policy_id: "conformance-policy".to_string(),
            keys: vec![author_record.clone(), reviewer_record.clone()],
            sources,
        };
        let policy_digest = agentic_corpus_trust_policy_digest(&unsigned)?;
        let policy = AgenticCorpusTrustPolicy {
            schema_version: unsigned.schema_version,
            policy_id: unsigned.policy_id,
            keys: unsigned.keys,
            sources: unsigned.sources,
            policy_digest: policy_digest.clone(),
        };
        let policy_value = serde_json::to_value(&policy).map_err(|e| e.to_string())?;
        Ok(Self {
            policy,
            policy_value,
            expected_policy_digest: policy_digest,
            author_key,
            reviewer_key,
            author_record,
            reviewer_record,
        })
    }

    fn options(&self) -> AgenticCorpusTrustOptions {
        AgenticCorpusTrustOptions {
            policy: self.policy_value.clone(),
            expected_policy_digest: self.expected_policy_digest.clone(),
        }
    }

    fn seal_provenance(
        &self,
        mut unsigned: AgenticCorpusProvenance,
    ) -> Result<AgenticCorpusProvenance, String> {
        let bytes = agentic_corpus_provenance_signing_bytes(&unsigned)?;
        let author_sig = self.author_key.sign(&bytes);
        let reviewer_sig = self.reviewer_key.sign(&bytes);
        unsigned.author.signature = URL_SAFE_NO_PAD.encode(author_sig.to_bytes());
        unsigned.reviewer.signature = URL_SAFE_NO_PAD.encode(reviewer_sig.to_bytes());
        unsigned.provenance_digest = agentic_corpus_provenance_digest(&unsigned)?;
        Ok(unsigned)
    }

    fn provenance_for(&self, case_value: &Value) -> Result<AgenticCorpusProvenance, String> {
        let parsed = parse_agentic_corpus_case(case_value).map_err(|e| e.code)?;
        let source = self
            .policy
            .sources
            .iter()
            .find(|s| s.source_id == parsed.source_id)
            .ok_or_else(|| "source not found in fixture".to_string())?;
        let evidence_digests = vec![repeat_digest('f')];
        let receipt_digest = sha256_canonical(&json!({
            "protocolId": "conformance-protocol",
            "evidenceDigests": evidence_digests,
        }))?;
        let unsigned = AgenticCorpusProvenance {
            schema_version: "1.0.0".to_string(),
            domain: "TESTFORGE_AGENTIC_CORPUS_CASE_V1".to_string(),
            trust_policy_digest: self.policy.policy_digest.clone(),
            case_id: parsed.case_id.clone(),
            case_digest: sha256_canonical_serializable(&parsed)?,
            source: AgenticCorpusProvenanceSource {
                source_id: parsed.source_id,
                source_revision: parsed.source_revision,
                source_identity_digest: source.source_identity_digest.clone(),
            },
            execution: AgenticCorpusProvenanceExecution {
                status: "EXECUTED".to_string(),
                protocol_id: "conformance-protocol".to_string(),
                evidence_digests,
                receipt_digest,
            },
            author: AgenticCorpusProvenanceSignature {
                key_id: self.author_record.key_id.clone(),
                signature: "pending".to_string(),
            },
            reviewer: AgenticCorpusProvenanceSignature {
                key_id: self.reviewer_record.key_id.clone(),
                signature: "pending".to_string(),
            },
            provenance_digest: repeat_digest('0'),
        };
        self.seal_provenance(unsigned)
    }
}

fn write_case(root: &Path, split: &str, value: &Value) -> Result<(), String> {
    let case_id = value
        .get("caseId")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing caseId".to_string())?;
    let text = serde_json::to_string(value).map_err(|e| e.to_string())?;
    fs::write(
        root.join(split).join(format!("{case_id}.case.json")),
        format!("{text}\n"),
    )
    .map_err(|e| e.to_string())
}

fn write_signed_case(
    root: &Path,
    split: &str,
    value: &Value,
    trust: &TrustFixture,
) -> Result<AgenticCorpusProvenance, String> {
    write_case(root, split, value)?;
    let case_id = value
        .get("caseId")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing caseId".to_string())?;
    let provenance = trust.provenance_for(value)?;
    let canonical = canonicalize_serializable(&provenance)?;
    fs::write(
        root.join(split).join(format!("{case_id}.provenance.json")),
        format!("{canonical}\n"),
    )
    .map_err(|e| e.to_string())?;
    Ok(provenance)
}

fn ready_corpus(shared_source_identity: bool) -> Result<(TempDirGuard, TrustFixture), String> {
    let dir = TempDirGuard::new("eval-rs-ready")?;
    let trust = TrustFixture::new(shared_source_identity)?;
    for idx in 0..19 {
        write_signed_case(dir.path(), "public", &case_fixture(idx, None), &trust)?;
    }
    write_signed_case(dir.path(), "private", &case_fixture(19, None), &trust)?;
    Ok((dir, trust))
}

#[test]
fn parses_valid_case_and_rejects_invalid_identifiers_digests_counts_and_unknown_fields()
-> Result<(), String> {
    let valid = case_fixture(0, None);
    let parsed = parse_agentic_corpus_case(&valid).map_err(|e| e.code)?;
    assert_eq!(parsed.case_id, "case-0");

    // Optional h1..h4 may be omitted or {"$undefined": true}.
    let minimal = json!({
        "schemaVersion": "1.0.0",
        "caseId": "minimal-0",
        "sourceId": "source-0",
        "sourceRevision": repeat_digest('a'),
        "h1": {"$undefined": true}
    });
    let parsed_min = parse_agentic_corpus_case(&minimal).map_err(|e| e.code)?;
    assert!(parsed_min.h1.is_none());

    let mut bad_case_id = valid.clone();
    bad_case_id["caseId"] = json!("bad/id");
    let mut bad_rev = valid.clone();
    bad_rev["sourceRevision"] = json!("main");
    let mut extra_top = valid.clone();
    extra_top["extra"] = json!(true);
    let mut zero_total = valid.clone();
    zero_total["h2"]["baselineNeutralTotal"] = json!(0);
    let mut detected_gt_total = valid.clone();
    detected_gt_total["h3"]["profileHeldOutFaultsDetected"] = json!(6);
    let mut extra_h4 = valid.clone();
    extra_h4["h4"]["extra"] = json!(true);
    let mut null_h1 = valid.clone();
    null_h1["h1"] = Value::Null;
    let mut neg_p95 = valid.clone();
    neg_p95["h1"]["profileWarmP95Us"] = json!(-1);

    for invalid in [
        bad_case_id,
        bad_rev,
        extra_top,
        zero_total,
        detected_gt_total,
        extra_h4,
        null_h1,
        neg_p95,
    ] {
        let err = parse_agentic_corpus_case(&invalid).err();
        assert_eq!(
            err.map(|e| e.code).as_deref(),
            Some("AGENTIC_CORPUS_CASE_INVALID")
        );
    }
    Ok(())
}

#[test]
fn rejects_duplicate_and_case_folded_case_ids_across_splits() -> Result<(), String> {
    let dir = TempDirGuard::new("eval-rs-dup")?;
    let trust = TrustFixture::new(false)?;
    write_signed_case(dir.path(), "public", &case_fixture(1, None), &trust)?;
    write_signed_case(dir.path(), "private", &case_fixture(1, None), &trust)?;
    let err = inspect_agentic_corpus(dir.path(), Some(&trust.options())).err();
    assert_eq!(err.map(|e| e.code).as_deref(), Some("DUPLICATE_CASE_ID"));

    let dir2 = TempDirGuard::new("eval-rs-fold")?;
    let mut upper = case_fixture(1, None);
    upper["caseId"] = json!("Case-1");
    let mut lower = case_fixture(1, None);
    lower["caseId"] = json!("case-1");
    write_signed_case(dir2.path(), "public", &upper, &trust)?;
    write_signed_case(dir2.path(), "private", &lower, &trust)?;
    let err2 = inspect_agentic_corpus(dir2.path(), Some(&trust.options())).err();
    assert_eq!(
        err2.map(|e| e.code).as_deref(),
        Some("PORTABLE_CASE_ID_COLLISION")
    );
    Ok(())
}

#[test]
fn compares_rational_rates_with_exact_cross_multiplication() -> Result<(), String> {
    let (dir, trust) = ready_corpus(false)?;
    let mut exact = case_fixture(0, None);
    exact["h2"] = json!({
        "baselineNeutralSurvived": 1,
        "baselineNeutralTotal": 3,
        "profileNeutralSurvived": 333_333_334u64,
        "profileNeutralTotal": 1_000_000_000u64
    });
    write_signed_case(dir.path(), "public", &exact, &trust)?;

    let report =
        evaluate_agentic_corpus_public(dir.path(), Some(&trust.options())).map_err(|e| e.code)?;
    let PublicEvaluationOutcome::Evaluated(eval) = report else {
        return Err("expected EVALUATED".to_string());
    };
    let item = eval
        .cases
        .iter()
        .find(|c| c.case_id == "case-0")
        .ok_or_else(|| "missing case-0".to_string())?;
    assert_eq!(item.hypotheses.h2.outcome, Outcome::Support);
    assert_eq!(
        item.hypotheses.h2.reason_codes,
        vec!["PROFILE_NEUTRAL_SURVIVAL_HIGHER"]
    );
    Ok(())
}

#[test]
fn enforces_readiness_gates_and_never_treats_unsigned_corpus_as_ready() -> Result<(), String> {
    let (dir, trust) = ready_corpus(false)?;

    let unsigned = inspect_agentic_corpus(dir.path(), None).map_err(|e| e.code)?;
    assert_eq!(unsigned.status, CorpusStatusKind::NotReady);
    assert_eq!(
        unsigned.failed_gates,
        vec![ReadinessGate::ProvenancePolicyRequired]
    );

    let ready = inspect_agentic_corpus(dir.path(), Some(&trust.options())).map_err(|e| e.code)?;
    assert_eq!(ready.status, CorpusStatusKind::Ready);
    assert!(ready.failed_gates.is_empty());
    assert_eq!(ready.counts.total_cases, 20);
    assert_eq!(ready.counts.public_cases, 19);
    assert_eq!(ready.counts.holdout_cases, 1);
    assert_eq!(ready.counts.distinct_sources, 3);
    assert_eq!(ready.counts.evaluable.h1, 20);
    assert_eq!(ready.counts.evaluable.h2, 20);
    assert_eq!(ready.counts.evaluable.h3, 20);
    assert_eq!(ready.counts.evaluable.h4, 20);

    let empty = TempDirGuard::new("eval-rs-empty")?;
    let empty_status =
        inspect_agentic_corpus(empty.path(), Some(&trust.options())).map_err(|e| e.code)?;
    assert_eq!(empty_status.status, CorpusStatusKind::NotReady);
    assert_eq!(
        empty_status.failed_gates,
        vec![
            ReadinessGate::MinimumCasesNotMet,
            ReadinessGate::MinimumSourcesNotMet,
            ReadinessGate::PublicSplitEmpty,
            ReadinessGate::HoldoutSplitEmpty,
            ReadinessGate::H1EvidenceMissing,
            ReadinessGate::H2EvidenceMissing,
            ReadinessGate::H3EvidenceMissing,
            ReadinessGate::H4EvidenceMissing,
        ]
    );
    Ok(())
}

#[test]
fn public_evaluation_reports_scores_without_compensating_insufficiency_or_leaking_principals()
-> Result<(), String> {
    let (dir, trust) = ready_corpus(false)?;
    let mut opposed = case_fixture(0, None);
    opposed["h1"]["equalTargetStrength"] = json!(false);
    opposed["h3"]["profileHeldOutFaultsDetected"] = json!(1);
    opposed["h3"]["profileHeldOutFaultsTotal"] = json!(5);
    opposed["h4"]["profileCostUs"] = json!(102);
    opposed["h4"]["profileMutantCount"] = json!(12);
    write_signed_case(dir.path(), "public", &opposed, &trust)?;

    let report =
        evaluate_agentic_corpus_public(dir.path(), Some(&trust.options())).map_err(|e| e.code)?;
    let PublicEvaluationOutcome::Evaluated(eval) = report else {
        return Err("expected EVALUATED".to_string());
    };
    let result = eval
        .cases
        .iter()
        .find(|c| c.case_id == "case-0")
        .ok_or_else(|| "missing case-0".to_string())?;
    let serialized = serde_json::to_string(result)
        .map_err(|e| e.to_string())?
        .to_lowercase();
    for forbidden in ["author", "reviewer", "subject", "keyid"] {
        assert!(!serialized.contains(forbidden));
    }
    assert_eq!(result.hypotheses.h1.outcome, Outcome::Insufficient);
    assert_eq!(
        result.hypotheses.h1.reason_codes,
        vec!["TARGET_STRENGTH_NOT_EQUAL"]
    );
    assert_eq!(result.hypotheses.h3.outcome, Outcome::Opposition);
    assert_eq!(
        result.hypotheses.h3.reason_codes,
        vec!["PROFILE_HELD_OUT_RECALL_INFERIOR"]
    );
    assert_eq!(result.hypotheses.h4.outcome, Outcome::Opposition);
    assert_eq!(
        result.hypotheses.h4.reason_codes,
        vec!["PROFILE_COST_NOT_LOWER", "PROFILE_MUTANT_COUNT_NOT_LOWER"]
    );
    assert_eq!(result.score.numerator, 1);
    assert_eq!(result.score.denominator, 3);
    Ok(())
}

#[test]
fn holdout_evaluation_enforces_strict_anti_leakage_across_all_states() -> Result<(), String> {
    let (dir, trust) = ready_corpus(false)?;

    let evaluated = evaluate_agentic_corpus_holdout(dir.path(), Some(&trust.options()));
    let eval_json = serde_json::to_value(&evaluated).map_err(|e| e.to_string())?;
    assert_eq!(
        eval_json,
        json!({
            "schemaVersion": "1.0.0",
            "status": "EVALUATED",
            "split": "HOLDOUT",
            "hypotheses": {
                "H1": { "support": 1, "opposition": 0, "insufficient": 0 },
                "H2": { "support": 1, "opposition": 0, "insufficient": 0 },
                "H3": { "support": 1, "opposition": 0, "insufficient": 0 },
                "H4": { "support": 1, "opposition": 0, "insufficient": 0 }
            }
        })
    );
    let eval_str = eval_json.to_string().to_lowercase();
    for forbidden in [
        "case-19", "source-", "warmp95", "faults", "costus", "mutant",
    ] {
        assert!(!eval_str.contains(forbidden));
    }

    // Without options: NOT_READY with zero count/hypothesis leakage.
    let no_policy = evaluate_agentic_corpus_holdout(dir.path(), None);
    assert_eq!(
        serde_json::to_value(&no_policy).map_err(|e| e.to_string())?,
        json!({
            "schemaVersion": "1.0.0",
            "status": "NOT_READY",
            "failedGates": ["CORPUS_NOT_READY"]
        })
    );

    // Non-canonical sidecar in private split: INVALID_CORPUS with zero leakage.
    let sidecar_path = dir.path().join("private").join("case-19.provenance.json");
    let parsed: Value =
        serde_json::from_str(&fs::read_to_string(&sidecar_path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let pretty = serde_json::to_string_pretty(&parsed).map_err(|e| e.to_string())?;
    fs::write(&sidecar_path, format!("{pretty}\n")).map_err(|e| e.to_string())?;

    let invalid = evaluate_agentic_corpus_holdout(dir.path(), Some(&trust.options()));
    assert_eq!(
        invalid,
        HoldoutEvaluationOutcome::InvalidCorpus {
            schema_version: "1.0.0".to_string(),
            status: "INVALID_CORPUS".to_string(),
            reason_codes: vec!["CORPUS_INVALID".to_string()],
        }
    );
    Ok(())
}

#[test]
fn replays_dual_signed_provenance_and_rejects_post_signature_tampering_and_trust_attacks()
-> Result<(), String> {
    let trust = TrustFixture::new(false)?;
    let corpus_case = case_fixture(0, None);
    let provenance = trust.provenance_for(&corpus_case)?;
    let prov_val = serde_json::to_value(&provenance).map_err(|e| e.to_string())?;

    let ok = replay_agentic_corpus_provenance(
        &corpus_case,
        &prov_val,
        &trust.policy_value,
        &trust.expected_policy_digest,
    );
    assert!(ok.valid);
    assert!(ok.schema_valid);
    assert!(ok.canonical_case_digest_valid);
    assert!(ok.policy_digest_valid);
    assert!(ok.source_registered);
    assert!(ok.source_binding_valid);
    assert!(ok.execution_receipt_digest_valid);
    assert!(ok.author_trusted);
    assert!(ok.reviewer_trusted);
    assert!(ok.principals_distinct);
    assert!(ok.author_signature_valid);
    assert!(ok.reviewer_signature_valid);
    assert!(ok.provenance_digest_valid);

    // Mutate sourceRevision, redigest provenance -> provenanceDigestValid=true, signatures fail.
    let mut mutated = provenance.clone();
    mutated.source.source_revision = repeat_digest('8');
    mutated.provenance_digest = agentic_corpus_provenance_digest(&mutated)?;
    let mutated_val = serde_json::to_value(&mutated).map_err(|e| e.to_string())?;
    let rep = replay_agentic_corpus_provenance(
        &corpus_case,
        &mutated_val,
        &trust.policy_value,
        &trust.expected_policy_digest,
    );
    assert!(!rep.valid);
    assert!(rep.provenance_digest_valid);
    assert!(!rep.author_signature_valid);
    assert!(!rep.reviewer_signature_valid);

    // Mutate case metric -> canonicalCaseDigestValid=false.
    let mut changed_case = corpus_case.clone();
    changed_case["h1"]["profileWarmP95Us"] = json!(101);
    let rep_case = replay_agentic_corpus_provenance(
        &changed_case,
        &prov_val,
        &trust.policy_value,
        &trust.expected_policy_digest,
    );
    assert!(!rep_case.canonical_case_digest_valid);
    assert!(!rep_case.valid);

    // Same subject with two distinct keys -> principalsDistinct=false.
    let mut same_subject = trust.policy.clone();
    let author_subj = same_subject.keys[0].subject_id.clone();
    same_subject.keys[1].subject_id = author_subj.clone();
    for src in &mut same_subject.sources {
        src.authorized_reviewer_subject_ids = vec![author_subj.clone()];
    }
    same_subject.policy_digest =
        agentic_corpus_trust_policy_digest(&same_subject.unsigned_projection())?;
    let same_subject_val = serde_json::to_value(&same_subject).map_err(|e| e.to_string())?;
    assert!(parse_agentic_corpus_trust_policy(&same_subject_val).is_ok());
    let mut same_subj_prov = provenance.clone();
    same_subj_prov.trust_policy_digest = same_subject.policy_digest.clone();
    let same_subj_prov = trust.seal_provenance(same_subj_prov)?;
    let same_subj_prov_val = serde_json::to_value(&same_subj_prov).map_err(|e| e.to_string())?;
    let rep_same = replay_agentic_corpus_provenance(
        &corpus_case,
        &same_subj_prov_val,
        &same_subject_val,
        &same_subject.policy_digest,
    );
    assert!(rep_same.schema_valid);
    assert!(rep_same.author_trusted);
    assert!(rep_same.reviewer_trusted);
    assert!(!rep_same.principals_distinct);
    assert!(!rep_same.valid);

    // Hostile suffixed SPKI DER bytes -> rejected.
    let canonical_key = trust.policy.keys[0].clone();
    let canonical_der = URL_SAFE_NO_PAD
        .decode(canonical_key.public_key.data.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut suffixed_der = canonical_der.clone();
    suffixed_der.push(0);
    let suffixed_key = AgenticCorpusTrustKey {
        key_id: sha256_bytes(&suffixed_der),
        subject_id: "suffix-reviewer".to_string(),
        roles: vec![AgenticCorpusRole::Reviewer],
        public_key: AgenticCorpusTrustPublicKey {
            algorithm: "Ed25519".to_string(),
            format: "SPKI_DER_BASE64URL".to_string(),
            data: URL_SAFE_NO_PAD.encode(&suffixed_der),
        },
    };
    let unsigned_hostile = AgenticCorpusTrustPolicyUnsigned {
        schema_version: "1.0.0".to_string(),
        policy_id: "spki-suffix-hostile".to_string(),
        keys: vec![canonical_key.clone(), suffixed_key.clone()],
        sources: vec![AgenticCorpusTrustSource {
            source_id: "source-0".to_string(),
            source_identity_digest: repeat_digest('4'),
            authorized_author_subject_ids: vec![canonical_key.subject_id],
            authorized_reviewer_subject_ids: vec![suffixed_key.subject_id],
        }],
    };
    let hostile_digest = agentic_corpus_trust_policy_digest(&unsigned_hostile)?;
    let hostile_policy = AgenticCorpusTrustPolicy {
        schema_version: unsigned_hostile.schema_version,
        policy_id: unsigned_hostile.policy_id,
        keys: unsigned_hostile.keys,
        sources: unsigned_hostile.sources,
        policy_digest: hostile_digest.clone(),
    };
    let mut hostile_prov = provenance;
    hostile_prov.trust_policy_digest = hostile_digest.clone();
    hostile_prov.reviewer.key_id = suffixed_key.key_id;
    let hostile_bytes = agentic_corpus_provenance_signing_bytes(&hostile_prov)?;
    let sig = URL_SAFE_NO_PAD.encode(trust.author_key.sign(&hostile_bytes).to_bytes());
    hostile_prov.author.signature = sig.clone();
    hostile_prov.reviewer.signature = sig;
    hostile_prov.provenance_digest = agentic_corpus_provenance_digest(&hostile_prov)?;

    let rep_hostile = replay_agentic_corpus_provenance(
        &corpus_case,
        &serde_json::to_value(&hostile_prov).map_err(|e| e.to_string())?,
        &serde_json::to_value(&hostile_policy).map_err(|e| e.to_string())?,
        &hostile_digest,
    );
    assert!(!rep_hostile.valid);
    assert!(!rep_hostile.policy_digest_valid);
    Ok(())
}

#[test]
fn rejects_noncanonical_duplicate_key_and_public_precedes_private_errors() -> Result<(), String> {
    let dir = TempDirGuard::new("eval-rs-noncanon")?;
    let trust = TrustFixture::new(false)?;
    let valid_case = case_fixture(0, None);
    let prov = trust.provenance_for(&valid_case)?;
    write_case(dir.path(), "public", &valid_case)?;
    write_signed_case(dir.path(), "private", &case_fixture(19, None), &trust)?;

    let canonical = canonicalize_serializable(&prov)?;
    let dup = canonical.replacen(
        "\"schemaVersion\":\"1.0.0\"",
        "\"schemaVersion\":\"1.0.0\",\"schemaVersion\":\"1.0.0\"",
        1,
    );
    fs::write(
        dir.path().join("public").join("case-0.provenance.json"),
        format!("{dup}\n"),
    )
    .map_err(|e| e.to_string())?;
    let err = inspect_agentic_corpus(dir.path(), Some(&trust.options())).err();
    assert_eq!(
        err.map(|e| e.code).as_deref(),
        Some("PROVENANCE_JSON_NONCANONICAL")
    );

    // Public invalidity precedes private invalidity deterministically.
    let dir2 = TempDirGuard::new("eval-rs-order")?;
    fs::write(
        dir2.path().join("public").join("broken.case.json"),
        "{broken\n",
    )
    .map_err(|e| e.to_string())?;
    write_case(dir2.path(), "private", &case_fixture(19, None))?;
    let err2 = inspect_agentic_corpus(dir2.path(), Some(&trust.options())).err();
    assert_eq!(err2.map(|e| e.code).as_deref(), Some("CASE_JSON_INVALID"));

    // Shared source identity digest rejected as PROVENANCE_POLICY_INVALID.
    let (dir3, shared_trust) = ready_corpus(true)?;
    let err3 = inspect_agentic_corpus(dir3.path(), Some(&shared_trust.options())).err();
    assert_eq!(
        err3.map(|e| e.code).as_deref(),
        Some("PROVENANCE_POLICY_INVALID")
    );
    Ok(())
}

#[test]
fn verifies_externally_anchored_allocation_commitment_ed25519_signatures() -> Result<(), String> {
    let trust = TrustFixture::new(false)?;
    let c0 = case_fixture(0, Some("source-0"));
    let p0 = trust.provenance_for(&c0)?;
    let c1 = case_fixture(1, Some("source-1"));
    let p1 = trust.provenance_for(&c1)?;

    let mut commitment = AgenticCorpusAllocationCommitment {
        schema_version: "1.0.0".to_string(),
        commitment_version: "1.0.0".to_string(),
        commitment_id: "synthetic-two-party-commitment".to_string(),
        allocation_id: "synthetic-private-allocation".to_string(),
        trust_policy_digest: trust.policy.policy_digest.clone(),
        case_set: vec![
            AgenticCorpusAllocationCommitmentCase {
                case_id: "case-0".to_string(),
                case_digest: p0.case_digest,
                provenance_digest: p0.provenance_digest,
                source_id: "source-0".to_string(),
                source_identity_digest: repeat_digest('4'),
            },
            AgenticCorpusAllocationCommitmentCase {
                case_id: "case-1".to_string(),
                case_digest: p1.case_digest,
                provenance_digest: p1.provenance_digest,
                source_id: "source-1".to_string(),
                source_identity_digest: repeat_digest('5'),
            },
        ],
        strata: vec![
            AgenticCorpusAllocationCommitmentStratum {
                source_id: "source-0".to_string(),
                source_identity_digest: repeat_digest('4'),
                calibration_count: 1,
            },
            AgenticCorpusAllocationCommitmentStratum {
                source_id: "source-1".to_string(),
                source_identity_digest: repeat_digest('5'),
                calibration_count: 1,
            },
        ],
        signers: vec![
            AgenticCorpusAllocationCommitmentSigner {
                key_id: trust.author_record.key_id.clone(),
                role: AgenticCorpusRole::Author,
                share_commitment_digest: repeat_digest('a'),
                signature: "AA".to_string(),
            },
            AgenticCorpusAllocationCommitmentSigner {
                key_id: trust.reviewer_record.key_id.clone(),
                role: AgenticCorpusRole::Reviewer,
                share_commitment_digest: repeat_digest('b'),
                signature: "AA".to_string(),
            },
        ],
        commitment_digest: repeat_digest('0'),
    };

    let signing_bytes = agentic_corpus_allocation_commitment_signing_bytes(&commitment)?;
    commitment.signers[0].signature =
        URL_SAFE_NO_PAD.encode(trust.author_key.sign(&signing_bytes).to_bytes());
    commitment.signers[1].signature =
        URL_SAFE_NO_PAD.encode(trust.reviewer_key.sign(&signing_bytes).to_bytes());
    let mut comm_val = serde_json::to_value(&commitment).map_err(|e| e.to_string())?;
    if let Some(obj) = comm_val.as_object_mut() {
        obj.shift_remove("commitmentDigest");
    }
    commitment.commitment_digest = sha256_canonical(&comm_val)?;

    let ok = verify_agentic_corpus_allocation_commitment_signatures(
        &commitment,
        &trust.policy,
        &trust.expected_policy_digest,
    );
    assert!(ok.valid);
    assert!(ok.principals_distinct);

    let full_val = serde_json::to_value(&commitment).map_err(|e| e.to_string())?;
    let ok_val = verify_agentic_corpus_allocation_commitment_signatures_value(
        &full_val,
        &trust.policy_value,
        &trust.expected_policy_digest,
    );
    assert_eq!(ok_val, ok);

    // Mutate calibrationCount after signing -> signature invalid!
    let mut tampered = commitment.clone();
    tampered.strata[0].calibration_count = 2;
    let bad = verify_agentic_corpus_allocation_commitment_signatures(
        &tampered,
        &trust.policy,
        &trust.expected_policy_digest,
    );
    assert!(!bad.valid);
    assert!(bad.principals_distinct);

    // Wrong expected policy digest -> invalid!
    let bad_pin = verify_agentic_corpus_allocation_commitment_signatures(
        &commitment,
        &trust.policy,
        &repeat_digest('0'),
    );
    assert!(!bad_pin.valid);

    // Sanity check canonicalize round-trip.
    let ctext = canonicalize(&full_val)?;
    assert!(ctext.contains("\"commitmentId\":\"synthetic-two-party-commitment\""));
    Ok(())
}
