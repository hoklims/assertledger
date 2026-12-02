//! Parsers and validators for Agentic Profile (v1..v2), Agentic Benchmark (+ Acquisition),
//! Agentic Corpus (TrustPolicy, Provenance, Allocation, Commitment, Reveal, Experiment),
//! EvidenceProviderManifest, and EvidenceExport contracts (`src/contracts/index.ts`).

#![forbid(unsafe_code)]

use crate::error::ContractError;
use crate::parsers::manifest::{assert_manifest_v1_consistent, validate_evidence_manifest_v1_at};
use crate::parsers::verification::{
    assert_unique_identifiers, parse_verification_request, validate_verification_request_v1_at,
};
use crate::types::ObservationOutcome;
use crate::validate::*;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use unicode_normalization::UnicodeNormalization;

fn portable_key_nfc_lower(s: &str) -> String {
    s.nfc().collect::<String>().to_lowercase()
}

fn assert_portable_identifier_collection<'a>(
    values: impl IntoIterator<Item = &'a str>,
    code: &str,
) -> Result<(), ContractError> {
    let mut seen = HashSet::new();
    for v in values {
        if !seen.insert(portable_key_nfc_lower(v)) {
            return Err(ContractError::code_only(code));
        }
    }
    Ok(())
}

fn assert_unique_strings<'a>(
    values: impl IntoIterator<Item = &'a str>,
    code: &str,
) -> Result<(), ContractError> {
    let mut seen = HashSet::new();
    for v in values {
        if !seen.insert(v) {
            return Err(ContractError::code_only(code));
        }
    }
    Ok(())
}

// ============================================================================
// Agentic Corpus: TrustPolicy, Provenance, Allocation, Commitment, Reveal
// ============================================================================

/// Pure Zod schema validation for `AgenticCorpusTrustPolicySchema` (`src/contracts/index.ts:1583`).
pub fn validate_agentic_corpus_trust_policy_schema(value: &Value) -> Result<(), String> {
    let mut obj = StrictObj::new(value, "agenticCorpusTrustPolicy")?;
    parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
    parse_identifier(obj.req("policyId")?, "policyId")?;
    parse_array(obj.req("keys")?, Some(2), None, "keys", |item, p| {
        let mut k = StrictObj::new(item, p)?;
        parse_sha256_digest(k.req("keyId")?, &k.field_path("keyId"))?;
        parse_identifier(k.req("subjectId")?, &k.field_path("subjectId"))?;
        parse_array(
            k.req("roles")?,
            Some(1),
            Some(2),
            &k.field_path("roles"),
            |rv, rp| parse_enum_str(rv, &["AUTHOR", "REVIEWER"], rp),
        )?;
        let mut pk = StrictObj::new(k.req("publicKey")?, &k.field_path("publicKey"))?;
        parse_literal_str(pk.req("algorithm")?, "Ed25519", &pk.field_path("algorithm"))?;
        parse_literal_str(
            pk.req("format")?,
            "SPKI_DER_BASE64URL",
            &pk.field_path("format"),
        )?;
        parse_base64url(pk.req("data")?, None, &pk.field_path("data"))?;
        pk.finish()?;
        k.finish()?;
        Ok(())
    })?;
    parse_array(obj.req("sources")?, Some(1), None, "sources", |item, p| {
        let mut s = StrictObj::new(item, p)?;
        parse_identifier(s.req("sourceId")?, &s.field_path("sourceId"))?;
        parse_sha256_digest(
            s.req("sourceIdentityDigest")?,
            &s.field_path("sourceIdentityDigest"),
        )?;
        parse_array(
            s.req("authorizedAuthorSubjectIds")?,
            Some(1),
            None,
            &s.field_path("authorizedAuthorSubjectIds"),
            parse_identifier,
        )?;
        parse_array(
            s.req("authorizedReviewerSubjectIds")?,
            Some(1),
            None,
            &s.field_path("authorizedReviewerSubjectIds"),
            parse_identifier,
        )?;
        s.finish()?;
        Ok(())
    })?;
    parse_sha256_digest(obj.req("policyDigest")?, "policyDigest")?;
    obj.finish()?;
    Ok(())
}

/// Port of `parseAgenticCorpusTrustPolicy` (`src/contracts/index.ts:4138`).
pub fn parse_agentic_corpus_trust_policy(value: &Value) -> Result<Value, ContractError> {
    validate_agentic_corpus_trust_policy_schema(value)
        .map_err(|err| ContractError::with_detail("AGENTIC_CORPUS_TRUST_POLICY_INVALID", err))?;
    let keys = value["keys"].as_array().unwrap();
    let sources = value["sources"].as_array().unwrap();
    assert_unique_strings(
        keys.iter().map(|k| k["keyId"].as_str().unwrap()),
        "AGENTIC_CORPUS_TRUST_POLICY_INVALID",
    )?;
    assert_unique_strings(
        sources.iter().map(|s| s["sourceId"].as_str().unwrap()),
        "AGENTIC_CORPUS_TRUST_POLICY_INVALID",
    )?;
    assert_unique_strings(
        sources
            .iter()
            .map(|s| s["sourceIdentityDigest"].as_str().unwrap()),
        "AGENTIC_CORPUS_TRUST_POLICY_INVALID",
    )?;
    for k in keys {
        let roles = k["roles"].as_array().unwrap();
        assert_unique_strings(
            roles.iter().map(|r| r.as_str().unwrap()),
            "AGENTIC_CORPUS_TRUST_POLICY_INVALID",
        )?;
    }
    for s in sources {
        let authors = s["authorizedAuthorSubjectIds"].as_array().unwrap();
        let reviewers = s["authorizedReviewerSubjectIds"].as_array().unwrap();
        assert_unique_strings(
            authors.iter().map(|a| a.as_str().unwrap()),
            "AGENTIC_CORPUS_TRUST_POLICY_INVALID",
        )?;
        assert_unique_strings(
            reviewers.iter().map(|r| r.as_str().unwrap()),
            "AGENTIC_CORPUS_TRUST_POLICY_INVALID",
        )?;
    }
    Ok(value.clone())
}

pub fn validate_agentic_corpus_provenance_schema(value: &Value) -> Result<(), String> {
    let mut obj = StrictObj::new(value, "agenticCorpusProvenance")?;
    parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
    parse_literal_str(
        obj.req("domain")?,
        "TESTFORGE_AGENTIC_CORPUS_CASE_V1",
        "domain",
    )?;
    parse_sha256_digest(obj.req("trustPolicyDigest")?, "trustPolicyDigest")?;
    parse_identifier(obj.req("caseId")?, "caseId")?;
    parse_sha256_digest(obj.req("caseDigest")?, "caseDigest")?;
    {
        let mut s = StrictObj::new(obj.req("source")?, "source")?;
        parse_identifier(s.req("sourceId")?, "source.sourceId")?;
        parse_sha256_digest(s.req("sourceRevision")?, "source.sourceRevision")?;
        parse_sha256_digest(
            s.req("sourceIdentityDigest")?,
            "source.sourceIdentityDigest",
        )?;
        s.finish()?;
    }
    {
        let mut ex = StrictObj::new(obj.req("execution")?, "execution")?;
        parse_literal_str(ex.req("status")?, "EXECUTED", "execution.status")?;
        parse_identifier(ex.req("protocolId")?, "execution.protocolId")?;
        parse_array(
            ex.req("evidenceDigests")?,
            Some(1),
            None,
            "execution.evidenceDigests",
            parse_sha256_digest,
        )?;
        parse_sha256_digest(ex.req("receiptDigest")?, "execution.receiptDigest")?;
        ex.finish()?;
    }
    for field in ["author", "reviewer"] {
        let mut sig = StrictObj::new(obj.req(field)?, field)?;
        parse_sha256_digest(sig.req("keyId")?, &sig.field_path("keyId"))?;
        parse_base64url(sig.req("signature")?, None, &sig.field_path("signature"))?;
        sig.finish()?;
    }
    parse_sha256_digest(obj.req("provenanceDigest")?, "provenanceDigest")?;
    obj.finish()?;
    Ok(())
}

pub fn parse_agentic_corpus_provenance(value: &Value) -> Result<Value, ContractError> {
    validate_agentic_corpus_provenance_schema(value)
        .map_err(|err| ContractError::with_detail("AGENTIC_CORPUS_PROVENANCE_INVALID", err))?;
    let digests = value["execution"]["evidenceDigests"].as_array().unwrap();
    assert_unique_strings(
        digests.iter().map(|d| d.as_str().unwrap()),
        "AGENTIC_CORPUS_PROVENANCE_INVALID",
    )?;
    Ok(value.clone())
}

/// Pure Zod schema validation for `AgenticCorpusAllocationRequestSchema` (`src/contracts/index.ts:1663`).
pub fn validate_agentic_corpus_allocation_request_schema(value: &Value) -> Result<(), String> {
    let mut obj = StrictObj::new(value, "agenticCorpusAllocationRequest")?;
    parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
    parse_identifier(obj.req("allocationId")?, "allocationId")?;
    parse_sha256_digest(obj.req("seedDigest")?, "seedDigest")?;
    parse_array(
        obj.req("strata")?,
        Some(1),
        Some(100_000),
        "strata",
        |item, p| {
            let mut s = StrictObj::new(item, p)?;
            parse_identifier(s.req("sourceId")?, &s.field_path("sourceId"))?;
            parse_sha256_digest(
                s.req("sourceIdentityDigest")?,
                &s.field_path("sourceIdentityDigest"),
            )?;
            parse_int_range(
                s.req("calibrationCount")?,
                1,
                99_999,
                &s.field_path("calibrationCount"),
            )?;
            parse_array(
                s.req("caseIds")?,
                Some(2),
                Some(100_000),
                &s.field_path("caseIds"),
                parse_identifier,
            )?;
            s.finish()?;
            Ok(())
        },
    )?;
    obj.finish()?;
    Ok(())
}

/// Port of `parseAgenticCorpusAllocationRequest` (`src/contracts/index.ts:4185`).
pub fn parse_agentic_corpus_allocation_request(value: &Value) -> Result<Value, ContractError> {
    validate_agentic_corpus_allocation_request_schema(value).map_err(|err| {
        ContractError::with_detail("AGENTIC_CORPUS_ALLOCATION_REQUEST_INVALID", err)
    })?;
    let strata = value["strata"].as_array().unwrap();
    assert_portable_identifier_collection(
        strata.iter().map(|s| s["sourceId"].as_str().unwrap()),
        "AGENTIC_CORPUS_ALLOCATION_REQUEST_INVALID",
    )?;
    assert_unique_strings(
        strata
            .iter()
            .map(|s| s["sourceIdentityDigest"].as_str().unwrap()),
        "AGENTIC_CORPUS_ALLOCATION_REQUEST_INVALID",
    )?;
    let all_case_ids: Vec<&str> = strata
        .iter()
        .flat_map(|s| {
            s["caseIds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap())
        })
        .collect();
    assert_portable_identifier_collection(
        all_case_ids,
        "AGENTIC_CORPUS_ALLOCATION_REQUEST_INVALID",
    )?;
    for s in strata {
        let cal_count = parse_js_safe_int(&s["calibrationCount"]).unwrap();
        let case_len = s["caseIds"].as_array().unwrap().len() as i64;
        if cal_count >= case_len {
            return Err(ContractError::code_only(
                "AGENTIC_CORPUS_ALLOCATION_REQUEST_INVALID",
            ));
        }
    }
    Ok(value.clone())
}

pub fn validate_agentic_corpus_allocation_schema(value: &Value) -> Result<(), String> {
    let mut obj = StrictObj::new(value, "agenticCorpusAllocation")?;
    parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
    parse_identifier(obj.req("allocationId")?, "allocationId")?;
    parse_literal_str(
        obj.req("algorithm")?,
        "SHA256_ASCENDING_SPLIT_V1",
        "algorithm",
    )?;
    parse_sha256_digest(obj.req("seedDigest")?, "seedDigest")?;
    parse_int_range(obj.req("calibrationCount")?, 1, 99_999, "calibrationCount")?;
    parse_array(
        obj.req("sourceCaseIds")?,
        Some(2),
        Some(100_000),
        "sourceCaseIds",
        parse_identifier,
    )?;
    parse_array(
        obj.req("strata")?,
        Some(1),
        Some(100_000),
        "strata",
        |item, p| {
            let mut s = StrictObj::new(item, p)?;
            parse_identifier(s.req("sourceId")?, &s.field_path("sourceId"))?;
            parse_sha256_digest(
                s.req("sourceIdentityDigest")?,
                &s.field_path("sourceIdentityDigest"),
            )?;
            parse_int_range(
                s.req("calibrationCount")?,
                1,
                99_999,
                &s.field_path("calibrationCount"),
            )?;
            parse_array(
                s.req("sourceCaseIds")?,
                Some(2),
                Some(100_000),
                &s.field_path("sourceCaseIds"),
                parse_identifier,
            )?;
            parse_array(
                s.req("calibrationCaseIds")?,
                Some(1),
                Some(99_999),
                &s.field_path("calibrationCaseIds"),
                parse_identifier,
            )?;
            parse_array(
                s.req("holdoutCaseIds")?,
                Some(1),
                Some(99_999),
                &s.field_path("holdoutCaseIds"),
                parse_identifier,
            )?;
            s.finish()?;
            Ok(())
        },
    )?;
    parse_array(
        obj.req("calibrationCaseIds")?,
        Some(1),
        Some(99_999),
        "calibrationCaseIds",
        parse_identifier,
    )?;
    parse_array(
        obj.req("holdoutCaseIds")?,
        Some(1),
        Some(99_999),
        "holdoutCaseIds",
        parse_identifier,
    )?;
    parse_array(
        obj.req("assignments")?,
        Some(2),
        Some(100_000),
        "assignments",
        |item, p| {
            let mut a = StrictObj::new(item, p)?;
            parse_identifier(a.req("caseId")?, &a.field_path("caseId"))?;
            parse_identifier(a.req("sourceId")?, &a.field_path("sourceId"))?;
            parse_sha256_digest(
                a.req("sourceIdentityDigest")?,
                &a.field_path("sourceIdentityDigest"),
            )?;
            parse_sha256_digest(a.req("scoreDigest")?, &a.field_path("scoreDigest"))?;
            parse_enum_str(
                a.req("partition")?,
                &["CALIBRATION", "HOLDOUT"],
                &a.field_path("partition"),
            )?;
            a.finish()?;
            Ok(())
        },
    )?;
    parse_sha256_digest(obj.req("allocationDigest")?, "allocationDigest")?;
    obj.finish()?;
    Ok(())
}

pub fn parse_agentic_corpus_allocation(value: &Value) -> Result<Value, ContractError> {
    validate_agentic_corpus_allocation_schema(value)
        .map_err(|err| ContractError::with_detail("AGENTIC_CORPUS_ALLOCATION_INVALID", err))?;
    let code = "AGENTIC_CORPUS_ALLOCATION_INVALID";
    let cal_count = parse_js_safe_int(&value["calibrationCount"]).unwrap();
    let src_ids = value["sourceCaseIds"].as_array().unwrap();
    let cal_ids = value["calibrationCaseIds"].as_array().unwrap();
    let hold_ids = value["holdoutCaseIds"].as_array().unwrap();
    let assignments = value["assignments"].as_array().unwrap();
    let strata = value["strata"].as_array().unwrap();
    let stratum_cal_sum: i64 = strata
        .iter()
        .map(|s| parse_js_safe_int(&s["calibrationCount"]).unwrap())
        .sum();
    let stratum_src: Vec<&str> = strata
        .iter()
        .flat_map(|s| {
            s["sourceCaseIds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap())
        })
        .collect();
    let stratum_cal: Vec<&str> = strata
        .iter()
        .flat_map(|s| {
            s["calibrationCaseIds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap())
        })
        .collect();
    let stratum_hold: Vec<&str> = strata
        .iter()
        .flat_map(|s| {
            s["holdoutCaseIds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap())
        })
        .collect();
    let bad = cal_count != stratum_cal_sum
        || cal_ids.len() as i64 != cal_count
        || hold_ids.len() as i64 != (src_ids.len() as i64) - cal_count
        || assignments.len() != src_ids.len()
        || strata.iter().any(|s| {
            let sc = parse_js_safe_int(&s["calibrationCount"]).unwrap();
            let ss = s["sourceCaseIds"].as_array().unwrap().len() as i64;
            let scal = s["calibrationCaseIds"].as_array().unwrap().len() as i64;
            let shold = s["holdoutCaseIds"].as_array().unwrap().len() as i64;
            sc >= ss || scal != sc || shold != ss - sc
        });
    if bad {
        return Err(ContractError::code_only(code));
    }
    assert_unique_strings(strata.iter().map(|s| s["sourceId"].as_str().unwrap()), code)?;
    assert_unique_strings(
        strata
            .iter()
            .map(|s| s["sourceIdentityDigest"].as_str().unwrap()),
        code,
    )?;
    assert_unique_strings(stratum_src, code)?;
    assert_unique_strings(stratum_cal, code)?;
    assert_unique_strings(stratum_hold, code)?;
    assert_portable_identifier_collection(src_ids.iter().map(|v| v.as_str().unwrap()), code)?;
    assert_portable_identifier_collection(
        cal_ids
            .iter()
            .chain(hold_ids.iter())
            .map(|v| v.as_str().unwrap()),
        code,
    )?;
    assert_portable_identifier_collection(
        assignments.iter().map(|a| a["caseId"].as_str().unwrap()),
        code,
    )?;
    Ok(value.clone())
}

fn parse_conjunctive_bool_object(
    value: &Value,
    rails: &[&'static str],
    invalid_code: &str,
    inconsistent_code: &str,
    path: &str,
) -> Result<Value, ContractError> {
    let parse_schema = || -> Result<(bool, bool), String> {
        let mut obj = StrictObj::new(value, path)?;
        let valid = parse_bool(obj.req("valid")?, "valid")?;
        let mut all_true = true;
        for &rail in rails {
            if !parse_bool(obj.req(rail)?, rail)? {
                all_true = false;
            }
        }
        obj.finish()?;
        Ok((valid, all_true))
    };
    let (valid, all_true) =
        parse_schema().map_err(|err| ContractError::with_detail(invalid_code, err))?;
    if valid != all_true {
        return Err(ContractError::code_only(inconsistent_code));
    }
    Ok(value.clone())
}

pub fn parse_agentic_corpus_allocation_replay_result(
    value: &Value,
) -> Result<Value, ContractError> {
    parse_conjunctive_bool_object(
        value,
        &[
            "schemaValid",
            "allocationDigestValid",
            "sourceCaseIdsValid",
            "assignmentScoresValid",
            "partitionSemanticsValid",
        ],
        "AGENTIC_CORPUS_ALLOCATION_REPLAY_RESULT_INVALID",
        "AGENTIC_CORPUS_ALLOCATION_REPLAY_RESULT_INCONSISTENT",
        "agenticCorpusAllocationReplayResult",
    )
}

fn validate_case_identity(value: &Value, path: &str) -> Result<(), String> {
    let mut obj = StrictObj::new(value, path)?;
    parse_identifier(obj.req("caseId")?, &obj.field_path("caseId"))?;
    parse_sha256_digest(obj.req("caseDigest")?, &obj.field_path("caseDigest"))?;
    parse_sha256_digest(
        obj.req("provenanceDigest")?,
        &obj.field_path("provenanceDigest"),
    )?;
    parse_identifier(obj.req("sourceId")?, &obj.field_path("sourceId"))?;
    parse_sha256_digest(
        obj.req("sourceIdentityDigest")?,
        &obj.field_path("sourceIdentityDigest"),
    )?;
    obj.finish()?;
    Ok(())
}

pub fn parse_agentic_corpus_allocation_commitment(value: &Value) -> Result<Value, ContractError> {
    let code = "AGENTIC_CORPUS_ALLOCATION_COMMITMENT_INVALID";
    let validate = || -> Result<(), String> {
        let mut obj = StrictObj::new(value, "agenticCorpusAllocationCommitment")?;
        parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
        parse_literal_str(obj.req("commitmentVersion")?, "1.0.0", "commitmentVersion")?;
        parse_identifier(obj.req("commitmentId")?, "commitmentId")?;
        parse_identifier(obj.req("allocationId")?, "allocationId")?;
        parse_sha256_digest(obj.req("trustPolicyDigest")?, "trustPolicyDigest")?;
        parse_array(
            obj.req("caseSet")?,
            Some(2),
            Some(100_000),
            "caseSet",
            validate_case_identity,
        )?;
        parse_array(
            obj.req("strata")?,
            Some(1),
            Some(100_000),
            "strata",
            |item, p| {
                let mut s = StrictObj::new(item, p)?;
                parse_identifier(s.req("sourceId")?, &s.field_path("sourceId"))?;
                parse_sha256_digest(
                    s.req("sourceIdentityDigest")?,
                    &s.field_path("sourceIdentityDigest"),
                )?;
                parse_int_range(
                    s.req("calibrationCount")?,
                    1,
                    99_999,
                    &s.field_path("calibrationCount"),
                )?;
                s.finish()?;
                Ok(())
            },
        )?;
        parse_array(
            obj.req("signers")?,
            Some(2),
            Some(2),
            "signers",
            |item, p| {
                let mut sg = StrictObj::new(item, p)?;
                parse_sha256_digest(sg.req("keyId")?, &sg.field_path("keyId"))?;
                parse_enum_str(
                    sg.req("role")?,
                    &["AUTHOR", "REVIEWER"],
                    &sg.field_path("role"),
                )?;
                parse_sha256_digest(
                    sg.req("shareCommitmentDigest")?,
                    &sg.field_path("shareCommitmentDigest"),
                )?;
                parse_base64url(sg.req("signature")?, Some(512), &sg.field_path("signature"))?;
                sg.finish()?;
                Ok(())
            },
        )?;
        parse_sha256_digest(obj.req("commitmentDigest")?, "commitmentDigest")?;
        obj.finish()?;
        Ok(())
    };
    validate().map_err(|err| ContractError::with_detail(code, err))?;
    let case_set = value["caseSet"].as_array().unwrap();
    let signers = value["signers"].as_array().unwrap();
    let strata = value["strata"].as_array().unwrap();
    assert_portable_identifier_collection(
        case_set.iter().map(|c| c["caseId"].as_str().unwrap()),
        code,
    )?;
    assert_unique_strings(signers.iter().map(|s| s["keyId"].as_str().unwrap()), code)?;
    assert_unique_strings(signers.iter().map(|s| s["role"].as_str().unwrap()), code)?;
    assert_portable_identifier_collection(
        strata.iter().map(|s| s["sourceId"].as_str().unwrap()),
        code,
    )?;
    assert_unique_strings(
        strata
            .iter()
            .map(|s| s["sourceIdentityDigest"].as_str().unwrap()),
        code,
    )?;
    let mut counts: HashMap<String, i64> = HashMap::new();
    for item in case_set {
        let key = format!(
            "{}\0{}",
            item["sourceId"].as_str().unwrap(),
            item["sourceIdentityDigest"].as_str().unwrap()
        );
        *counts.entry(key).or_insert(0) += 1;
    }
    if strata.len() != counts.len()
        || strata.iter().any(|s| {
            let key = format!(
                "{}\0{}",
                s["sourceId"].as_str().unwrap(),
                s["sourceIdentityDigest"].as_str().unwrap()
            );
            let count = counts.get(&key).copied().unwrap_or(0);
            let cal = parse_js_safe_int(&s["calibrationCount"]).unwrap();
            count < 2 || cal >= count
        })
    {
        return Err(ContractError::code_only(code));
    }
    Ok(value.clone())
}

pub fn parse_agentic_corpus_allocation_reveal(value: &Value) -> Result<Value, ContractError> {
    let code = "AGENTIC_CORPUS_ALLOCATION_REVEAL_INVALID";
    let validate = || -> Result<(), String> {
        let mut obj = StrictObj::new(value, "agenticCorpusAllocationReveal")?;
        parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
        parse_literal_str(obj.req("revealVersion")?, "1.0.0", "revealVersion")?;
        parse_sha256_digest(obj.req("commitmentDigest")?, "commitmentDigest")?;
        parse_array(obj.req("shares")?, Some(2), Some(2), "shares", |item, p| {
            let mut sh = StrictObj::new(item, p)?;
            parse_sha256_digest(sh.req("keyId")?, &sh.field_path("keyId"))?;
            parse_secret_share(sh.req("secret")?, &sh.field_path("secret"))?;
            sh.finish()?;
            Ok(())
        })?;
        parse_sha256_digest(obj.req("revealDigest")?, "revealDigest")?;
        obj.finish()?;
        Ok(())
    };
    validate().map_err(|err| ContractError::with_detail(code, err))?;
    let shares = value["shares"].as_array().unwrap();
    assert_unique_strings(shares.iter().map(|s| s["keyId"].as_str().unwrap()), code)?;
    Ok(value.clone())
}

pub fn parse_agentic_corpus_allocation_commitment_replay_result(
    value: &Value,
) -> Result<Value, ContractError> {
    parse_conjunctive_bool_object(
        value,
        &[
            "schemaValid",
            "externalTrustAnchorValid",
            "externalCommitmentAnchorValid",
            "commitmentDigestValid",
            "caseSetValid",
            "commitmentSignaturesValid",
            "principalsDistinct",
            "revealValid",
            "finalSeedDigestValid",
            "allocationReplayValid",
            "allocationBindingValid",
        ],
        "AGENTIC_CORPUS_ALLOCATION_COMMITMENT_REPLAY_RESULT_INVALID",
        "AGENTIC_CORPUS_ALLOCATION_COMMITMENT_REPLAY_RESULT_INVALID_INCONSISTENT",
        "agenticCorpusAllocationCommitmentReplayResult",
    )
}

// ============================================================================
// Agentic Profile v1 & v2
// ============================================================================

fn validate_agentic_profile_policy_v1(
    value: &Value,
    path: &str,
) -> Result<Vec<(String, i64)>, String> {
    let mut obj = StrictObj::new(value, path)?;
    parse_literal_str(
        obj.req("profileVersion")?,
        "1.0.0",
        &obj.field_path("profileVersion"),
    )?;
    parse_string_bounds(
        obj.req("profileId")?,
        Some(1),
        Some(256),
        &obj.field_path("profileId"),
    )?;
    parse_literal_str(obj.req("mode")?, "HARDENING", &obj.field_path("mode"))?;
    parse_int_range(
        obj.req("minimumTimingSamples")?,
        1,
        1_000,
        &obj.field_path("minimumTimingSamples"),
    )?;
    let lanes = parse_array(
        obj.req("lanes")?,
        Some(1),
        Some(100),
        &obj.field_path("lanes"),
        |item, p| {
            let mut l = StrictObj::new(item, p)?;
            let id = parse_identifier(l.req("id")?, &l.field_path("id"))?;
            let max_p95 = parse_int_range(
                l.req("maximumReferenceP95Ms")?,
                1,
                86_400_000,
                &l.field_path("maximumReferenceP95Ms"),
            )?;
            l.finish()?;
            Ok((id, max_p95))
        },
    )?;
    obj.finish()?;
    Ok(lanes)
}

fn check_increasing_lanes(lanes: &[(String, i64)], code: &str) -> Result<(), ContractError> {
    let mut seen = HashSet::new();
    let mut prev = 0;
    for (id, max_val) in lanes {
        if !seen.insert(id.as_str()) || *max_val <= prev {
            return Err(ContractError::code_only(code));
        }
        prev = *max_val;
    }
    Ok(())
}

pub fn parse_agentic_profile_request(value: &Value) -> Result<Value, ContractError> {
    let validate = || -> Result<(crate::types::EvidenceManifest, Vec<(String, i64)>), String> {
        let mut obj = StrictObj::new(value, "agenticProfileRequest")?;
        parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
        let manifest = validate_evidence_manifest_v1_at(obj.req("manifest")?, "manifest")?;
        let lanes = validate_agentic_profile_policy_v1(obj.req("policy")?, "policy")?;
        obj.finish()?;
        Ok((manifest, lanes))
    };
    let (manifest, lanes) = validate()
        .map_err(|err| ContractError::with_detail("AGENTIC_PROFILE_REQUEST_INVALID", err))?;
    assert_manifest_v1_consistent(&manifest)?;
    check_increasing_lanes(&lanes, "AGENTIC_PROFILE_POLICY_INVALID")?;
    Ok(value.clone())
}

pub fn parse_agentic_profile_report(value: &Value) -> Result<Value, ContractError> {
    let validate = || -> Result<(crate::types::EvidenceManifest, Vec<(String, i64)>), String> {
        let mut obj = StrictObj::new(value, "agenticProfileReport")?;
        parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
        let manifest =
            validate_evidence_manifest_v1_at(obj.req("sourceManifest")?, "sourceManifest")?;
        parse_sha256_digest(obj.req("sourceArtifactDigest")?, "sourceArtifactDigest")?;
        let lanes = validate_agentic_profile_policy_v1(obj.req("policy")?, "policy")?;
        parse_sha256_digest(obj.req("policyDigest")?, "policyDigest")?;
        parse_enum_str(
            obj.req("status")?,
            &[
                "QUALIFIED",
                "BUDGET_MISSED",
                "INSUFFICIENT_TIMING_EVIDENCE",
                "NOT_QUALIFIED",
            ],
            "status",
        )?;
        parse_array(
            obj.req("candidates")?,
            None,
            None,
            "candidates",
            |item, p| {
                let mut c = StrictObj::new(item, p)?;
                parse_identifier(c.req("id")?, &c.field_path("id"))?;
                parse_enum_str(
                    c.req("evidenceStatus")?,
                    &[
                        "ELIGIBLE",
                        "UNSTABLE",
                        "INCONCLUSIVE",
                        "INVALID",
                        "WEAK_ORACLE",
                    ],
                    &c.field_path("evidenceStatus"),
                )?;
                parse_enum_str(
                    c.req("classification")?,
                    &[
                        "QUALIFIED",
                        "BUDGET_MISSED",
                        "INSUFFICIENT_TIMING_EVIDENCE",
                        "NOT_QUALIFIED",
                    ],
                    &c.field_path("classification"),
                )?;
                parse_array(
                    c.req("satisfiedLaneIds")?,
                    None,
                    None,
                    &c.field_path("satisfiedLaneIds"),
                    parse_identifier,
                )?;
                if let Some(v) = c.req_nullable("bestLaneId")? {
                    parse_identifier(v, &c.field_path("bestLaneId"))?;
                }
                parse_int_range(
                    c.req("targetWeightKilled")?,
                    0,
                    MAX_SAFE_INTEGER,
                    &c.field_path("targetWeightKilled"),
                )?;
                parse_int_range(
                    c.req("totalTargetWeight")?,
                    0,
                    MAX_SAFE_INTEGER,
                    &c.field_path("totalTargetWeight"),
                )?;
                parse_int_range(
                    c.req("targetWeightPermille")?,
                    0,
                    1_000,
                    &c.field_path("targetWeightPermille"),
                )?;
                parse_int_range(
                    c.req("requiredTargetsKilled")?,
                    0,
                    MAX_SAFE_INTEGER,
                    &c.field_path("requiredTargetsKilled"),
                )?;
                parse_int_range(
                    c.req("requiredTargetsTotal")?,
                    0,
                    MAX_SAFE_INTEGER,
                    &c.field_path("requiredTargetsTotal"),
                )?;
                parse_array(
                    c.req("killedTargetIds")?,
                    None,
                    None,
                    &c.field_path("killedTargetIds"),
                    parse_identifier,
                )?;
                parse_int_range(
                    c.req("marginalTargetWeight")?,
                    0,
                    MAX_SAFE_INTEGER,
                    &c.field_path("marginalTargetWeight"),
                )?;
                {
                    let mut con =
                        StrictObj::new(c.req("consistency")?, &c.field_path("consistency"))?;
                    parse_enum_str(
                        con.req("claim")?,
                        &["OBSERVED_CONSISTENT", "OBSERVED_INCONSISTENT"],
                        &con.field_path("claim"),
                    )?;
                    parse_int_range(
                        con.req("attempts")?,
                        0,
                        MAX_SAFE_INTEGER,
                        &con.field_path("attempts"),
                    )?;
                    con.finish()?;
                }
                {
                    let mut lat = StrictObj::new(c.req("latency")?, &c.field_path("latency"))?;
                    parse_literal_str(
                        lat.req("kind")?,
                        "RECORDED_REFERENCE_WALL_TIME",
                        &lat.field_path("kind"),
                    )?;
                    parse_int_range(
                        lat.req("samples")?,
                        0,
                        MAX_SAFE_INTEGER,
                        &lat.field_path("samples"),
                    )?;
                    for nf in ["minimumMs", "p50Ms", "p95Ms", "maximumMs"] {
                        if let Some(v) = lat.req_nullable(nf)? {
                            parse_finite_nonneg_f64(v).ok_or_else(|| {
                                format!(
                                    "{}: expected finite non-negative number",
                                    lat.field_path(nf)
                                )
                            })?;
                        }
                    }
                    parse_finite_nonneg_f64(lat.req("totalCandidateDurationMs")?).ok_or_else(
                        || {
                            format!(
                                "{}: expected finite non-negative number",
                                lat.field_path("totalCandidateDurationMs")
                            )
                        },
                    )?;
                    lat.finish()?;
                }
                parse_bool(c.req("paretoFrontier")?, &c.field_path("paretoFrontier"))?;
                c.finish()?;
                Ok(())
            },
        )?;
        parse_array(
            obj.req("portfolios")?,
            None,
            None,
            "portfolios",
            |item, p| {
                let mut pf = StrictObj::new(item, p)?;
                parse_identifier(pf.req("laneId")?, &pf.field_path("laneId"))?;
                parse_int_range(
                    pf.req("budgetMs")?,
                    1,
                    86_400_000,
                    &pf.field_path("budgetMs"),
                )?;
                parse_array(
                    pf.req("selectedCandidateIds")?,
                    None,
                    None,
                    &pf.field_path("selectedCandidateIds"),
                    parse_identifier,
                )?;
                parse_finite_nonneg_f64(pf.req("totalReferenceP95Ms")?).ok_or_else(|| {
                    format!(
                        "{}: expected finite non-negative number",
                        pf.field_path("totalReferenceP95Ms")
                    )
                })?;
                parse_int_range(
                    pf.req("targetWeight")?,
                    0,
                    MAX_SAFE_INTEGER,
                    &pf.field_path("targetWeight"),
                )?;
                parse_int_range(
                    pf.req("targetWeightPermille")?,
                    0,
                    1_000,
                    &pf.field_path("targetWeightPermille"),
                )?;
                parse_int_range(
                    pf.req("requiredTargetsKilled")?,
                    0,
                    MAX_SAFE_INTEGER,
                    &pf.field_path("requiredTargetsKilled"),
                )?;
                parse_int_range(
                    pf.req("requiredTargetsTotal")?,
                    0,
                    MAX_SAFE_INTEGER,
                    &pf.field_path("requiredTargetsTotal"),
                )?;
                pf.finish()?;
                Ok(())
            },
        )?;
        parse_array(
            obj.req("qualifiedCandidateIds")?,
            None,
            None,
            "qualifiedCandidateIds",
            parse_identifier,
        )?;
        parse_array(
            obj.req("limitations")?,
            None,
            None,
            "limitations",
            |v, p| parse_string_bounds(v, Some(1), Some(2_048), p),
        )?;
        parse_sha256_digest(obj.req("reportDigest")?, "reportDigest")?;
        obj.finish()?;
        Ok((manifest, lanes))
    };
    let (manifest, lanes) = validate()
        .map_err(|err| ContractError::with_detail("AGENTIC_PROFILE_REPORT_INVALID", err))?;
    assert_manifest_v1_consistent(&manifest)?;
    check_increasing_lanes(&lanes, "AGENTIC_PROFILE_POLICY_INVALID")?;
    let cands = value["candidates"].as_array().unwrap();
    let cand_ids: HashSet<&str> = cands.iter().map(|c| c["id"].as_str().unwrap()).collect();
    let qual = value["qualifiedCandidateIds"].as_array().unwrap();
    if cand_ids.len() != cands.len() || qual.iter().any(|q| !cand_ids.contains(q.as_str().unwrap()))
    {
        return Err(ContractError::code_only(
            "AGENTIC_PROFILE_REPORT_INCONSISTENT",
        ));
    }
    Ok(value.clone())
}

pub fn parse_agentic_profile_replay_result(value: &Value) -> Result<Value, ContractError> {
    parse_conjunctive_bool_object(
        value,
        &[
            "schemaValid",
            "sourceManifestValid",
            "policyDigestValid",
            "reportDigestValid",
            "semanticsValid",
        ],
        "AGENTIC_PROFILE_REPLAY_RESULT_INVALID",
        "AGENTIC_PROFILE_REPLAY_RESULT_INCONSISTENT",
        "agenticProfileReplayResult",
    )
}

// ============================================================================
// Agentic Benchmark (+ Acquisition) & Profile v2
// ============================================================================

const BENCHMARK_PHASES: &[&str] = &[
    "PREPARATION",
    "STARTUP",
    "COMPILE_OR_COLLECTION",
    "EXECUTION",
];

fn validate_benchmark_policy(value: &Value, path: &str) -> Result<(), String> {
    let mut obj = StrictObj::new(value, path)?;
    parse_literal_str(
        obj.req("benchmarkVersion")?,
        "1.0.0",
        &obj.field_path("benchmarkVersion"),
    )?;
    parse_int_range(
        obj.req("minimumMeasuredSamplesPerRegime")?,
        1,
        1_000,
        &obj.field_path("minimumMeasuredSamplesPerRegime"),
    )?;
    parse_int_range(
        obj.req("coldMeasuredSamples")?,
        1,
        1_000,
        &obj.field_path("coldMeasuredSamples"),
    )?;
    parse_int_range(
        obj.req("warmupSamples")?,
        1,
        1_000,
        &obj.field_path("warmupSamples"),
    )?;
    parse_int_range(
        obj.req("warmMeasuredSamples")?,
        1,
        1_000,
        &obj.field_path("warmMeasuredSamples"),
    )?;
    parse_int_range(
        obj.req("maximumExecutions")?,
        1,
        1_000_000,
        &obj.field_path("maximumExecutions"),
    )?;
    obj.finish()?;
    Ok(())
}

fn validate_benchmark_protocol(value: &Value, path: &str) -> Result<(), String> {
    let mut obj = StrictObj::new(value, path)?;
    parse_literal_str(
        obj.req("protocolVersion")?,
        "1.0.0",
        &obj.field_path("protocolVersion"),
    )?;
    parse_literal_str(obj.req("clock")?, "MONOTONIC", &obj.field_path("clock"))?;
    parse_literal_str(obj.req("unit")?, "MICROSECOND", &obj.field_path("unit"))?;
    parse_literal_str(
        obj.req("quantile")?,
        "NEAREST_RANK",
        &obj.field_path("quantile"),
    )?;
    let phases = obj
        .req("phases")?
        .as_array()
        .ok_or_else(|| format!("{}: expected tuple", obj.field_path("phases")))?;
    if phases.len() != 4 {
        return Err(format!("{}: expected 4 phases", obj.field_path("phases")));
    }
    for (idx, &expected) in BENCHMARK_PHASES.iter().enumerate() {
        parse_literal_str(
            &phases[idx],
            expected,
            &format!("{}[{idx}]", obj.field_path("phases")),
        )?;
    }
    parse_literal_str(
        obj.req("coldDefinition")?,
        "FRESH_WORKSPACE_FRESH_PROCESS_RESET_DECLARED_CACHES",
        &obj.field_path("coldDefinition"),
    )?;
    parse_literal_str(
        obj.req("warmDefinition")?,
        "FRESH_WORKSPACE_FRESH_PROCESS_RETAIN_DECLARED_CACHES",
        &obj.field_path("warmDefinition"),
    )?;
    obj.finish()?;
    Ok(())
}

fn validate_benchmark_fingerprint(value: &Value, path: &str) -> Result<(), String> {
    let mut obj = StrictObj::new(value, path)?;
    parse_identifier(obj.req("environmentId")?, &obj.field_path("environmentId"))?;
    {
        let mut os = StrictObj::new(obj.req("os")?, &obj.field_path("os"))?;
        parse_string_bounds(
            os.req("platform")?,
            Some(1),
            Some(128),
            &os.field_path("platform"),
        )?;
        parse_string_bounds(
            os.req("release")?,
            Some(1),
            Some(128),
            &os.field_path("release"),
        )?;
        parse_string_bounds(os.req("arch")?, Some(1), Some(128), &os.field_path("arch"))?;
        os.finish()?;
    }
    {
        let mut cpu = StrictObj::new(obj.req("cpu")?, &obj.field_path("cpu"))?;
        parse_string_bounds(
            cpu.req("arch")?,
            Some(1),
            Some(128),
            &cpu.field_path("arch"),
        )?;
        parse_string_bounds(
            cpu.req("model")?,
            Some(1),
            Some(512),
            &cpu.field_path("model"),
        )?;
        parse_int_range(
            cpu.req("logicalCores")?,
            1,
            1_000_000,
            &cpu.field_path("logicalCores"),
        )?;
        cpu.finish()?;
    }
    if let Some(v) = obj.req_nullable("logicalCpuLimit")? {
        parse_int_range(v, 1, 1_000_000, &obj.field_path("logicalCpuLimit"))?;
    }
    if let Some(v) = obj.req_nullable("memoryLimitBytes")? {
        parse_int_range(v, 1, MAX_SAFE_INTEGER, &obj.field_path("memoryLimitBytes"))?;
    }
    parse_literal_str(
        obj.req("executionBoundary")?,
        "UNSANDBOXED",
        &obj.field_path("executionBoundary"),
    )?;
    parse_array(
        obj.req("tools")?,
        Some(1),
        Some(100),
        &obj.field_path("tools"),
        |item, p| {
            let mut t = StrictObj::new(item, p)?;
            parse_identifier(t.req("role")?, &t.field_path("role"))?;
            parse_string_bounds(t.req("name")?, Some(1), Some(256), &t.field_path("name"))?;
            parse_string_bounds(
                t.req("version")?,
                Some(1),
                Some(256),
                &t.field_path("version"),
            )?;
            parse_sha256_digest(t.req("digest")?, &t.field_path("digest"))?;
            parse_sha256_digest(
                t.req("configurationDigest")?,
                &t.field_path("configurationDigest"),
            )?;
            t.finish()?;
            Ok(())
        },
    )?;
    parse_sha256_digest(
        obj.req("dependencyGraphDigest")?,
        &obj.field_path("dependencyGraphDigest"),
    )?;
    parse_sha256_digest(
        obj.req("phaseReporterDigest")?,
        &obj.field_path("phaseReporterDigest"),
    )?;
    obj.finish()?;
    Ok(())
}

fn validate_benchmark_run(value: &Value, path: &str) -> Result<(), String> {
    let mut obj = StrictObj::new(value, path)?;
    parse_identifier(obj.req("candidateId")?, &obj.field_path("candidateId"))?;
    parse_sha256_digest(
        obj.req("candidateDigest")?,
        &obj.field_path("candidateDigest"),
    )?;
    parse_enum_str(
        obj.req("regime")?,
        &["COLD", "WARM"],
        &obj.field_path("regime"),
    )?;
    parse_enum_str(
        obj.req("role")?,
        &["WARMUP", "MEASUREMENT"],
        &obj.field_path("role"),
    )?;
    parse_int_range(
        obj.req("ordinal")?,
        1,
        1_000_000,
        &obj.field_path("ordinal"),
    )?;
    let status = parse_enum_str(
        obj.req("status")?,
        &["COMPLETE", "INCOMPLETE"],
        &obj.field_path("status"),
    )?;
    if status == "COMPLETE" {
        parse_literal_str(obj.req("outcome")?, "PASS", &obj.field_path("outcome"))?;
        parse_array(
            obj.req("phases")?,
            Some(4),
            Some(4),
            &obj.field_path("phases"),
            |item, p| {
                let mut ph = StrictObj::new(item, p)?;
                parse_enum_str(ph.req("phase")?, BENCHMARK_PHASES, &ph.field_path("phase"))?;
                parse_int_range(
                    ph.req("durationUs")?,
                    0,
                    MAX_SAFE_INTEGER,
                    &ph.field_path("durationUs"),
                )?;
                ph.finish()?;
                Ok(())
            },
        )?;
        parse_int_range(
            obj.req("totalUs")?,
            0,
            MAX_SAFE_INTEGER,
            &obj.field_path("totalUs"),
        )?;
        if let Some(v) = obj.opt("cpuTimeUs")? {
            parse_int_range(v, 0, MAX_SAFE_INTEGER, &obj.field_path("cpuTimeUs"))?;
        }
    } else {
        parse_enum_str(
            obj.req("outcome")?,
            &[
                "ASSERTION_FAILURE",
                "COLLECTION_FAILURE",
                "COMPILE_FAILURE",
                "PROCESS_CRASH",
                "TIMEOUT",
                "INFRA_ERROR",
                "NO_TEST_DISCOVERED",
            ],
            &obj.field_path("outcome"),
        )?;
        parse_null(obj.req("phases")?, &obj.field_path("phases"))?;
        parse_null(obj.req("totalUs")?, &obj.field_path("totalUs"))?;
        parse_null(obj.req("cpuTimeUs")?, &obj.field_path("cpuTimeUs"))?;
    }
    obj.finish()?;
    Ok(())
}

fn validate_benchmark_quantiles(value: &Value, path: &str) -> Result<(), String> {
    let mut q = StrictObj::new(value, path)?;
    for f in ["minimumUs", "p50Us", "p95Us", "maximumUs"] {
        parse_int_range(q.req(f)?, 0, MAX_SAFE_INTEGER, &q.field_path(f))?;
    }
    q.finish()?;
    Ok(())
}

fn validate_benchmark_inputs(
    manifest: &crate::types::EvidenceManifest,
    policy: &Value,
    fingerprint: &Value,
    runs: &[Value],
) -> Result<(), ContractError> {
    assert_manifest_v1_consistent(manifest)?;
    let selected: Vec<&crate::types::CandidateAssessment> = manifest
        .decision
        .selected_candidate_ids
        .iter()
        .map(|id| manifest.candidates.iter().find(|c| &c.id == id))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| ContractError::code_only("AGENTIC_BENCHMARK_SOURCE_BINDING_INVALID"))?;
    let cold = parse_js_safe_int(&policy["coldMeasuredSamples"]).unwrap();
    let warmup = parse_js_safe_int(&policy["warmupSamples"]).unwrap();
    let warm = parse_js_safe_int(&policy["warmMeasuredSamples"]).unwrap();
    let max_exec = parse_js_safe_int(&policy["maximumExecutions"]).unwrap();
    let planned_per = (cold as i128) + (warmup as i128) + (warm as i128);
    if (selected.len() as i128) * planned_per > (max_exec as i128) {
        return Err(ContractError::code_only(
            "AGENTIC_BENCHMARK_EXECUTION_BUDGET_EXCEEDED",
        ));
    }
    let mut roles = HashSet::new();
    for t in fingerprint["tools"].as_array().unwrap() {
        let role = t["role"].as_str().unwrap();
        if !roles.insert(role) {
            return Err(ContractError::with_detail(
                "AGENTIC_BENCHMARK_DUPLICATE_TOOL_ROLE",
                role,
            ));
        }
    }
    let mut groups: HashMap<String, Vec<i64>> = HashMap::new();
    for run in runs {
        let regime = run["regime"].as_str().unwrap();
        let role = run["role"].as_str().unwrap();
        if regime == "COLD" && role == "WARMUP" {
            return Err(ContractError::code_only(
                "AGENTIC_BENCHMARK_COLD_WARMUP_FORBIDDEN",
            ));
        }
        if run["status"].as_str() == Some("COMPLETE") {
            let phases = run["phases"].as_array().unwrap();
            let mut sum: i128 = 0;
            for (idx, ph) in phases.iter().enumerate() {
                if ph["phase"].as_str() != Some(BENCHMARK_PHASES[idx]) {
                    return Err(ContractError::code_only("AGENTIC_BENCHMARK_TIMING_INVALID"));
                }
                sum += parse_js_safe_int(&ph["durationUs"]).unwrap() as i128;
            }
            let total_us = parse_js_safe_int(&run["totalUs"]).unwrap() as i128;
            if sum > MAX_SAFE_INTEGER as i128 || total_us != sum {
                return Err(ContractError::code_only("AGENTIC_BENCHMARK_TIMING_INVALID"));
            }
        }
        let cid = run["candidateId"].as_str().unwrap();
        let ord = parse_js_safe_int(&run["ordinal"]).unwrap();
        groups
            .entry(format!("{cid}\0{regime}\0{role}"))
            .or_default()
            .push(ord);
    }
    for mut ordinals in groups.into_values() {
        ordinals.sort_unstable();
        if ordinals
            .iter()
            .enumerate()
            .any(|(idx, &ord)| ord != (idx + 1) as i64)
        {
            return Err(ContractError::code_only(
                "AGENTIC_BENCHMARK_ORDINALS_INVALID",
            ));
        }
    }
    let selected_by_id: HashMap<&str, &crate::types::CandidateAssessment> =
        selected.iter().map(|c| (c.id.as_str(), *c)).collect();
    for run in runs {
        let cid = run["candidateId"].as_str().unwrap();
        let Some(cand) = selected_by_id.get(cid) else {
            return Err(ContractError::with_detail(
                "AGENTIC_BENCHMARK_SUBJECT_INVALID",
                cid,
            ));
        };
        if cand.status != "ELIGIBLE" {
            return Err(ContractError::with_detail(
                "AGENTIC_BENCHMARK_SUBJECT_INVALID",
                cid,
            ));
        }
        if run["candidateDigest"].as_str() != Some(cand.digest.as_str()) {
            return Err(ContractError::with_detail(
                "AGENTIC_BENCHMARK_CANDIDATE_DIGEST_MISMATCH",
                cid,
            ));
        }
    }
    for cand in selected {
        if cand.status != "ELIGIBLE" {
            return Err(ContractError::code_only(
                "AGENTIC_BENCHMARK_SUBJECT_INVALID",
            ));
        }
        let (mut c_cnt, mut wu_cnt, mut w_cnt) = (0i64, 0i64, 0i64);
        for run in runs {
            if run["candidateId"].as_str() != Some(cand.id.as_str()) {
                continue;
            }
            if run["regime"].as_str() == Some("COLD") {
                c_cnt += 1;
            } else if run["role"].as_str() == Some("WARMUP") {
                wu_cnt += 1;
            } else {
                w_cnt += 1;
            }
        }
        if c_cnt != cold || wu_cnt != warmup || w_cnt != warm {
            return Err(ContractError::with_detail(
                "AGENTIC_BENCHMARK_RUN_PLAN_INVALID",
                &cand.id,
            ));
        }
    }
    Ok(())
}

pub fn parse_agentic_benchmark_request(value: &Value) -> Result<Value, ContractError> {
    let validate = || -> Result<crate::types::EvidenceManifest, String> {
        let mut obj = StrictObj::new(value, "agenticBenchmarkRequest")?;
        parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
        let manifest =
            validate_evidence_manifest_v1_at(obj.req("sourceManifest")?, "sourceManifest")?;
        parse_identifier(obj.req("referenceWorldId")?, "referenceWorldId")?;
        validate_benchmark_policy(obj.req("policy")?, "policy")?;
        validate_benchmark_protocol(obj.req("protocol")?, "protocol")?;
        validate_benchmark_fingerprint(obj.req("fingerprint")?, "fingerprint")?;
        parse_array(
            obj.req("runs")?,
            None,
            Some(1_000_000),
            "runs",
            validate_benchmark_run,
        )?;
        obj.finish()?;
        Ok(manifest)
    };
    let manifest = validate()
        .map_err(|err| ContractError::with_detail("AGENTIC_BENCHMARK_REQUEST_INVALID", err))?;
    validate_benchmark_inputs(
        &manifest,
        &value["policy"],
        &value["fingerprint"],
        value["runs"].as_array().unwrap(),
    )?;
    Ok(value.clone())
}

fn validate_benchmark_artifact_schema(
    value: &Value,
    path: &str,
) -> Result<crate::types::EvidenceManifest, String> {
    let mut obj = StrictObj::new(value, path)?;
    parse_literal_str(
        obj.req("schemaVersion")?,
        "1.0.0",
        &obj.field_path("schemaVersion"),
    )?;
    let manifest = validate_evidence_manifest_v1_at(
        obj.req("sourceManifest")?,
        &obj.field_path("sourceManifest"),
    )?;
    parse_sha256_digest(
        obj.req("sourceArtifactDigest")?,
        &obj.field_path("sourceArtifactDigest"),
    )?;
    parse_sha256_digest(
        obj.req("sourceDecisionDigest")?,
        &obj.field_path("sourceDecisionDigest"),
    )?;
    parse_identifier(
        obj.req("referenceWorldId")?,
        &obj.field_path("referenceWorldId"),
    )?;
    validate_benchmark_policy(obj.req("policy")?, &obj.field_path("policy"))?;
    validate_benchmark_protocol(obj.req("protocol")?, &obj.field_path("protocol"))?;
    validate_benchmark_fingerprint(obj.req("fingerprint")?, &obj.field_path("fingerprint"))?;
    for df in [
        "policyDigest",
        "protocolDigest",
        "fingerprintDigest",
        "comparisonScopeDigest",
        "artifactDigest",
    ] {
        parse_sha256_digest(obj.req(df)?, &obj.field_path(df))?;
    }
    parse_array(
        obj.req("runs")?,
        None,
        Some(1_000_000),
        &obj.field_path("runs"),
        validate_benchmark_run,
    )?;
    parse_array(
        obj.req("summaries")?,
        Some(1),
        Some(2_000),
        &obj.field_path("summaries"),
        |item, p| {
            let mut s = StrictObj::new(item, p)?;
            parse_identifier(s.req("candidateId")?, &s.field_path("candidateId"))?;
            parse_sha256_digest(s.req("candidateDigest")?, &s.field_path("candidateDigest"))?;
            parse_enum_str(s.req("regime")?, &["COLD", "WARM"], &s.field_path("regime"))?;
            parse_enum_str(
                s.req("status")?,
                &["MEASURED", "INSUFFICIENT_SAMPLES", "OBSERVED_RUN_FAILURE"],
                &s.field_path("status"),
            )?;
            {
                let mut c = StrictObj::new(s.req("counters")?, &s.field_path("counters"))?;
                parse_int_range(c.req("planned")?, 1, 1_000, &c.field_path("planned"))?;
                parse_int_range(c.req("recorded")?, 0, 1_000, &c.field_path("recorded"))?;
                parse_int_range(c.req("accepted")?, 0, 1_000, &c.field_path("accepted"))?;
                parse_int_range(c.req("failed")?, 0, 2_000, &c.field_path("failed"))?;
                parse_int_range(c.req("warmup")?, 0, 1_000, &c.field_path("warmup"))?;
                c.finish()?;
            }
            {
                let mut w = StrictObj::new(s.req("wall")?, &s.field_path("wall"))?;
                if let Some(v) = w.req_nullable("total")? {
                    validate_benchmark_quantiles(v, &w.field_path("total"))?;
                }
                let mut ph = StrictObj::new(w.req("phases")?, &w.field_path("phases"))?;
                for &pn in BENCHMARK_PHASES {
                    if let Some(v) = ph.req_nullable(pn)? {
                        validate_benchmark_quantiles(v, &ph.field_path(pn))?;
                    }
                }
                ph.finish()?;
                w.finish()?;
            }
            {
                let mut cpu = StrictObj::new(s.req("cpu")?, &s.field_path("cpu"))?;
                parse_enum_str(
                    cpu.req("availability")?,
                    &["UNAVAILABLE", "PARTIAL", "COMPLETE"],
                    &cpu.field_path("availability"),
                )?;
                if let Some(v) = cpu.req_nullable("quantiles")? {
                    validate_benchmark_quantiles(v, &cpu.field_path("quantiles"))?;
                }
                cpu.finish()?;
            }
            s.finish()?;
            Ok(())
        },
    )?;
    parse_array(
        obj.req("limitations")?,
        None,
        None,
        &obj.field_path("limitations"),
        |v, p| parse_string_bounds(v, Some(1), Some(2_048), p),
    )?;
    obj.finish()?;
    Ok(manifest)
}

pub fn parse_agentic_benchmark_artifact(value: &Value) -> Result<Value, ContractError> {
    let manifest = validate_benchmark_artifact_schema(value, "agenticBenchmarkArtifact")
        .map_err(|err| ContractError::with_detail("AGENTIC_BENCHMARK_ARTIFACT_INVALID", err))?;
    validate_benchmark_inputs(
        &manifest,
        &value["policy"],
        &value["fingerprint"],
        value["runs"].as_array().unwrap(),
    )?;
    let mut keys = HashSet::new();
    for s in value["summaries"].as_array().unwrap() {
        let key = format!(
            "{}\0{}",
            s["candidateId"].as_str().unwrap(),
            s["regime"].as_str().unwrap()
        );
        if !keys.insert(key) {
            return Err(ContractError::code_only(
                "AGENTIC_BENCHMARK_SUMMARY_DUPLICATE",
            ));
        }
    }
    Ok(value.clone())
}

pub fn parse_agentic_benchmark_replay_result(value: &Value) -> Result<Value, ContractError> {
    parse_conjunctive_bool_object(
        value,
        &[
            "schemaValid",
            "sourceManifestValid",
            "sourceBindingValid",
            "policyDigestValid",
            "protocolDigestValid",
            "fingerprintDigestValid",
            "comparisonScopeDigestValid",
            "artifactDigestValid",
            "summarySemanticsValid",
        ],
        "AGENTIC_BENCHMARK_REPLAY_RESULT_INVALID",
        "AGENTIC_BENCHMARK_REPLAY_RESULT_INCONSISTENT",
        "agenticBenchmarkReplayResult",
    )
}

pub fn parse_agentic_benchmark_acquisition_request(value: &Value) -> Result<Value, ContractError> {
    let validate = || -> Result<(), String> {
        let mut obj = StrictObj::new(value, "agenticBenchmarkAcquisitionRequest")?;
        parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
        validate_verification_request_v1_at(
            obj.req("verificationRequest")?,
            "verificationRequest",
        )?;
        parse_identifier(obj.req("referenceWorldId")?, "referenceWorldId")?;
        validate_benchmark_policy(obj.req("policy")?, "policy")?;
        validate_benchmark_protocol(obj.req("protocol")?, "protocol")?;
        {
            let mut env = StrictObj::new(obj.req("environment")?, "environment")?;
            parse_identifier(env.req("environmentId")?, "environment.environmentId")?;
            if let Some(v) = env.req_nullable("logicalCpuLimit")? {
                parse_int_range(v, 1, 1_000_000, "environment.logicalCpuLimit")?;
            }
            if let Some(v) = env.req_nullable("memoryLimitBytes")? {
                parse_int_range(v, 1, MAX_SAFE_INTEGER, "environment.memoryLimitBytes")?;
            }
            env.finish()?;
        }
        {
            let mut idf = StrictObj::new(obj.req("identityFiles")?, "identityFiles")?;
            parse_string_bounds(
                idf.req("phaseReporter")?,
                Some(1),
                Some(512),
                "identityFiles.phaseReporter",
            )?;
            parse_array(
                idf.req("dependencyGraph")?,
                Some(1),
                Some(100),
                "identityFiles.dependencyGraph",
                |v, p| parse_string_bounds(v, Some(1), Some(512), p),
            )?;
            idf.finish()?;
        }
        obj.finish()?;
        Ok(())
    };
    validate().map_err(|err| {
        ContractError::with_detail("AGENTIC_BENCHMARK_ACQUISITION_REQUEST_INVALID", err)
    })?;
    let vr = parse_verification_request(&value["verificationRequest"])?;
    let ref_id = value["referenceWorldId"].as_str().unwrap();
    if !vr
        .worlds
        .iter()
        .any(|w| w.id == ref_id && w.kind == crate::types::WorldKind::Reference && w.required)
    {
        return Err(ContractError::code_only(
            "AGENTIC_BENCHMARK_ACQUISITION_REFERENCE_INVALID",
        ));
    }
    let pol = &value["policy"];
    let max_acq: i128 = (vr.policy.maximum_selected_candidates as i128)
        * ((parse_js_safe_int(&pol["coldMeasuredSamples"]).unwrap() as i128)
            + (parse_js_safe_int(&pol["warmupSamples"]).unwrap() as i128)
            + (parse_js_safe_int(&pol["warmMeasuredSamples"]).unwrap() as i128));
    if max_acq > MAX_SAFE_INTEGER as i128
        || max_acq > parse_js_safe_int(&pol["maximumExecutions"]).unwrap() as i128
    {
        return Err(ContractError::code_only(
            "AGENTIC_BENCHMARK_ACQUISITION_EXECUTION_BUDGET_EXCEEDED",
        ));
    }
    let dep_graph = value["identityFiles"]["dependencyGraph"]
        .as_array()
        .unwrap();
    assert_unique_strings(
        dep_graph.iter().map(|d| d.as_str().unwrap()),
        "AGENTIC_BENCHMARK_ACQUISITION_IDENTITY_INVALID",
    )?;
    Ok(value.clone())
}

pub fn parse_agentic_benchmark_acquisition_result(value: &Value) -> Result<Value, ContractError> {
    let validate = || -> Result<crate::types::EvidenceManifest, String> {
        let mut obj = StrictObj::new(value, "agenticBenchmarkAcquisitionResult")?;
        parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
        parse_sha256_digest(obj.req("requestDigest")?, "requestDigest")?;
        parse_enum_str(
            obj.req("status")?,
            &[
                "COMPLETE",
                "SOURCE_NOT_VERIFIED",
                "OBSERVED_RUN_FAILURE",
                "INSUFFICIENT_SAMPLES",
            ],
            "status",
        )?;
        parse_array(
            obj.req("reasonCodes")?,
            Some(1),
            None,
            "reasonCodes",
            parse_reason_code,
        )?;
        let manifest =
            validate_evidence_manifest_v1_at(obj.req("sourceManifest")?, "sourceManifest")?;
        if let Some(v) = obj.req_nullable("benchmarkArtifact")? {
            validate_benchmark_artifact_schema(v, "benchmarkArtifact")?;
        }
        {
            let mut ctx = StrictObj::new(obj.req("acquisitionContext")?, "acquisitionContext")?;
            parse_sha256_digest(
                ctx.req("snapshotRepositoryDigest")?,
                "acquisitionContext.snapshotRepositoryDigest",
            )?;
            parse_identifier(
                ctx.req("referenceWorldId")?,
                "acquisitionContext.referenceWorldId",
            )?;
            parse_array(
                ctx.req("candidateIds")?,
                None,
                None,
                "acquisitionContext.candidateIds",
                parse_identifier,
            )?;
            {
                let mut ad = StrictObj::new(ctx.req("adapter")?, "acquisitionContext.adapter")?;
                parse_string_bounds(
                    ad.req("executable")?,
                    Some(1),
                    None,
                    "acquisitionContext.adapter.executable",
                )?;
                parse_array(
                    ad.req("arguments")?,
                    None,
                    Some(100),
                    "acquisitionContext.adapter.arguments",
                    |v, p| parse_string_bounds(v, None, None, p),
                )?;
                parse_sha256_digest(
                    ad.req("executableDigest")?,
                    "acquisitionContext.adapter.executableDigest",
                )?;
                parse_string_bounds(
                    ad.req("identityFilePath")?,
                    Some(1),
                    Some(512),
                    "acquisitionContext.adapter.identityFilePath",
                )?;
                parse_sha256_digest(
                    ad.req("identityDigest")?,
                    "acquisitionContext.adapter.identityDigest",
                )?;
                ad.finish()?;
            }
            parse_array(
                ctx.req("dependencyFiles")?,
                None,
                None,
                "acquisitionContext.dependencyFiles",
                |item, p| {
                    let mut df = StrictObj::new(item, p)?;
                    parse_string_bounds(
                        df.req("path")?,
                        Some(1),
                        Some(512),
                        &df.field_path("path"),
                    )?;
                    parse_sha256_digest(df.req("digest")?, &df.field_path("digest"))?;
                    df.finish()?;
                    Ok(())
                },
            )?;
            parse_sha256_digest(
                ctx.req("dependencyGraphDigest")?,
                "acquisitionContext.dependencyGraphDigest",
            )?;
            {
                let mut cp =
                    StrictObj::new(ctx.req("cachePolicy")?, "acquisitionContext.cachePolicy")?;
                parse_literal_str(
                    cp.req("cold")?,
                    "UNIQUE_EMPTY_DIRECTORY_PER_RUN",
                    "acquisitionContext.cachePolicy.cold",
                )?;
                parse_literal_str(
                    cp.req("warm")?,
                    "ONE_INITIALLY_EMPTY_DIRECTORY_PER_CANDIDATE",
                    "acquisitionContext.cachePolicy.warm",
                )?;
                parse_literal_bool(
                    cp.req("sharedAcrossCandidates")?,
                    false,
                    "acquisitionContext.cachePolicy.sharedAcrossCandidates",
                )?;
                cp.finish()?;
            }
            ctx.finish()?;
        }
        parse_array(
            obj.req("limitations")?,
            None,
            None,
            "limitations",
            |v, p| parse_string_bounds(v, Some(1), Some(2_048), p),
        )?;
        parse_sha256_digest(obj.req("resultDigest")?, "resultDigest")?;
        obj.finish()?;
        Ok(manifest)
    };
    let manifest = validate().map_err(|err| {
        ContractError::with_detail("AGENTIC_BENCHMARK_ACQUISITION_RESULT_INVALID", err)
    })?;
    assert_manifest_v1_consistent(&manifest)?;
    if !value["benchmarkArtifact"].is_null() {
        parse_agentic_benchmark_artifact(&value["benchmarkArtifact"])?;
    }
    if (value["status"].as_str() == Some("SOURCE_NOT_VERIFIED"))
        != value["benchmarkArtifact"].is_null()
    {
        return Err(ContractError::code_only(
            "AGENTIC_BENCHMARK_ACQUISITION_RESULT_INCONSISTENT",
        ));
    }
    Ok(value.clone())
}

pub fn parse_agentic_benchmark_acquisition_replay_result(
    value: &Value,
) -> Result<Value, ContractError> {
    parse_conjunctive_bool_object(
        value,
        &[
            "schemaValid",
            "sourceManifestValid",
            "sourceBindingValid",
            "artifactReplayValid",
            "contextBindingValid",
            "resultDigestValid",
            "statusSemanticsValid",
        ],
        "AGENTIC_BENCHMARK_ACQUISITION_REPLAY_RESULT_INVALID",
        "AGENTIC_BENCHMARK_ACQUISITION_REPLAY_RESULT_INCONSISTENT",
        "agenticBenchmarkAcquisitionReplayResult",
    )
}

fn validate_profile_policy_v2(value: &Value, path: &str) -> Result<Vec<(String, i64)>, String> {
    let mut obj = StrictObj::new(value, path)?;
    parse_literal_str(
        obj.req("profileVersion")?,
        "2.0.0",
        &obj.field_path("profileVersion"),
    )?;
    parse_string_bounds(
        obj.req("profileId")?,
        Some(1),
        Some(256),
        &obj.field_path("profileId"),
    )?;
    parse_literal_str(obj.req("mode")?, "HARDENING", &obj.field_path("mode"))?;
    parse_sha256_digest(
        obj.req("requiredComparisonScopeDigest")?,
        &obj.field_path("requiredComparisonScopeDigest"),
    )?;
    {
        let mut cb = StrictObj::new(obj.req("costBasis")?, &obj.field_path("costBasis"))?;
        parse_literal_str(cb.req("regime")?, "WARM", &cb.field_path("regime"))?;
        parse_literal_str(cb.req("measure")?, "WALL", &cb.field_path("measure"))?;
        parse_literal_str(
            cb.req("aggregation")?,
            "TOTAL",
            &cb.field_path("aggregation"),
        )?;
        parse_literal_str(cb.req("statistic")?, "P95", &cb.field_path("statistic"))?;
        parse_literal_str(cb.req("unit")?, "MICROSECOND", &cb.field_path("unit"))?;
        parse_literal_str(
            cb.req("portfolioAggregation")?,
            "SUM_OF_INDIVIDUAL_P95",
            &cb.field_path("portfolioAggregation"),
        )?;
        cb.finish()?;
    }
    let lanes = parse_array(
        obj.req("lanes")?,
        Some(1),
        Some(100),
        &obj.field_path("lanes"),
        |item, p| {
            let mut l = StrictObj::new(item, p)?;
            let id = parse_identifier(l.req("id")?, &l.field_path("id"))?;
            let max_us = parse_int_range(
                l.req("maximumWarmTotalWallP95Us")?,
                1,
                MAX_SAFE_INTEGER,
                &l.field_path("maximumWarmTotalWallP95Us"),
            )?;
            l.finish()?;
            Ok((id, max_us))
        },
    )?;
    obj.finish()?;
    Ok(lanes)
}

pub fn parse_agentic_profile_request_v2(value: &Value) -> Result<Value, ContractError> {
    let validate = || -> Result<Vec<(String, i64)>, String> {
        let mut obj = StrictObj::new(value, "agenticProfileRequestV2")?;
        parse_literal_str(obj.req("schemaVersion")?, "2.0.0", "schemaVersion")?;
        validate_benchmark_artifact_schema(obj.req("benchmarkArtifact")?, "benchmarkArtifact")?;
        let lanes = validate_profile_policy_v2(obj.req("policy")?, "policy")?;
        obj.finish()?;
        Ok(lanes)
    };
    let lanes = validate()
        .map_err(|err| ContractError::with_detail("AGENTIC_PROFILE_V2_REQUEST_INVALID", err))?;
    parse_agentic_benchmark_artifact(&value["benchmarkArtifact"])?;
    check_increasing_lanes(&lanes, "AGENTIC_PROFILE_V2_POLICY_INVALID")?;
    Ok(value.clone())
}

pub fn parse_agentic_profile_report_v2(value: &Value) -> Result<Value, ContractError> {
    let status_vals = &[
        "QUALIFIED",
        "BUDGET_MISSED",
        "INSUFFICIENT_TIMING_EVIDENCE",
        "OBSERVED_BENCHMARK_FAILURE",
        "COMPARISON_SCOPE_MISMATCH",
    ];
    let validate = || -> Result<Vec<(String, i64)>, String> {
        let mut obj = StrictObj::new(value, "agenticProfileReportV2")?;
        parse_literal_str(obj.req("schemaVersion")?, "2.0.0", "schemaVersion")?;
        validate_benchmark_artifact_schema(obj.req("benchmarkArtifact")?, "benchmarkArtifact")?;
        parse_sha256_digest(
            obj.req("sourceBenchmarkArtifactDigest")?,
            "sourceBenchmarkArtifactDigest",
        )?;
        parse_sha256_digest(obj.req("comparisonScopeDigest")?, "comparisonScopeDigest")?;
        let lanes = validate_profile_policy_v2(obj.req("policy")?, "policy")?;
        parse_sha256_digest(obj.req("policyDigest")?, "policyDigest")?;
        parse_enum_str(obj.req("status")?, status_vals, "status")?;
        {
            let mut cu = StrictObj::new(obj.req("candidateUniverse")?, "candidateUniverse")?;
            parse_literal_str(
                cu.req("kind")?,
                "SOURCE_SELECTED_ELIGIBLE",
                "candidateUniverse.kind",
            )?;
            parse_array(
                cu.req("candidateIds")?,
                None,
                None,
                "candidateUniverse.candidateIds",
                parse_identifier,
            )?;
            parse_array(
                cu.req("excludedEligibleCandidateIds")?,
                None,
                None,
                "candidateUniverse.excludedEligibleCandidateIds",
                parse_identifier,
            )?;
            cu.finish()?;
        }
        parse_array(
            obj.req("candidates")?,
            None,
            None,
            "candidates",
            |item, p| {
                let mut c = StrictObj::new(item, p)?;
                parse_identifier(c.req("id")?, &c.field_path("id"))?;
                parse_sha256_digest(c.req("candidateDigest")?, &c.field_path("candidateDigest"))?;
                parse_literal_str(
                    c.req("evidenceStatus")?,
                    "ELIGIBLE",
                    &c.field_path("evidenceStatus"),
                )?;
                parse_enum_str(
                    c.req("classification")?,
                    status_vals,
                    &c.field_path("classification"),
                )?;
                parse_enum_str(
                    c.req("status")?,
                    &["MEASURED", "INSUFFICIENT_SAMPLES", "OBSERVED_RUN_FAILURE"],
                    &c.field_path("status"),
                )?;
                parse_array(
                    c.req("reasonCodes")?,
                    None,
                    None,
                    &c.field_path("reasonCodes"),
                    |v, rp| parse_string_bounds(v, Some(1), Some(256), rp),
                )?;
                {
                    let mut st = StrictObj::new(c.req("strength")?, &c.field_path("strength"))?;
                    parse_int_range(
                        st.req("targetWeightKilled")?,
                        0,
                        MAX_SAFE_INTEGER,
                        &st.field_path("targetWeightKilled"),
                    )?;
                    parse_int_range(
                        st.req("totalTargetWeight")?,
                        0,
                        MAX_SAFE_INTEGER,
                        &st.field_path("totalTargetWeight"),
                    )?;
                    parse_int_range(
                        st.req("targetWeightPermille")?,
                        0,
                        1_000,
                        &st.field_path("targetWeightPermille"),
                    )?;
                    parse_int_range(
                        st.req("requiredTargetsKilled")?,
                        0,
                        MAX_SAFE_INTEGER,
                        &st.field_path("requiredTargetsKilled"),
                    )?;
                    parse_int_range(
                        st.req("requiredTargetsTotal")?,
                        0,
                        MAX_SAFE_INTEGER,
                        &st.field_path("requiredTargetsTotal"),
                    )?;
                    parse_array(
                        st.req("killedTargetIds")?,
                        None,
                        None,
                        &st.field_path("killedTargetIds"),
                        parse_identifier,
                    )?;
                    st.finish()?;
                }
                {
                    let mut con =
                        StrictObj::new(c.req("consistency")?, &c.field_path("consistency"))?;
                    parse_enum_str(
                        con.req("claim")?,
                        &["OBSERVED_CONSISTENT", "OBSERVED_INCONSISTENT"],
                        &con.field_path("claim"),
                    )?;
                    parse_int_range(con.req("attempts")?, 0, 1_000, &con.field_path("attempts"))?;
                    con.finish()?;
                }
                {
                    let mut cost = StrictObj::new(c.req("cost")?, &c.field_path("cost"))?;
                    parse_literal_str(
                        cost.req("kind")?,
                        "BENCHMARK_WARM_TOTAL_WALL_P95",
                        &cost.field_path("kind"),
                    )?;
                    parse_int_range(
                        cost.req("acceptedSamples")?,
                        0,
                        1_000,
                        &cost.field_path("acceptedSamples"),
                    )?;
                    if let Some(v) = cost.req_nullable("p95Us")? {
                        parse_int_range(v, 0, MAX_SAFE_INTEGER, &cost.field_path("p95Us"))?;
                    }
                    cost.finish()?;
                }
                parse_enum_str(
                    c.req("paretoStatus")?,
                    &["ON_FRONTIER", "DOMINATED", "NOT_EVALUATED"],
                    &c.field_path("paretoStatus"),
                )?;
                c.finish()?;
                Ok(())
            },
        )?;
        parse_array(
            obj.req("portfolios")?,
            None,
            None,
            "portfolios",
            |item, p| {
                let mut pf = StrictObj::new(item, p)?;
                parse_identifier(pf.req("laneId")?, &pf.field_path("laneId"))?;
                parse_int_range(
                    pf.req("maximumWarmTotalWallP95Us")?,
                    1,
                    MAX_SAFE_INTEGER,
                    &pf.field_path("maximumWarmTotalWallP95Us"),
                )?;
                parse_literal_str(
                    pf.req("costModel")?,
                    "SUM_OF_INDIVIDUAL_P95",
                    &pf.field_path("costModel"),
                )?;
                parse_array(
                    pf.req("selectedCandidateIds")?,
                    None,
                    None,
                    &pf.field_path("selectedCandidateIds"),
                    parse_identifier,
                )?;
                parse_array(
                    pf.req("steps")?,
                    None,
                    None,
                    &pf.field_path("steps"),
                    |si, sp| {
                        let mut s = StrictObj::new(si, sp)?;
                        parse_int_range(s.req("ordinal")?, 1, 2_000, &s.field_path("ordinal"))?;
                        parse_identifier(s.req("candidateId")?, &s.field_path("candidateId"))?;
                        parse_array(
                            s.req("marginalTargetIds")?,
                            None,
                            None,
                            &s.field_path("marginalTargetIds"),
                            parse_identifier,
                        )?;
                        parse_int_range(
                            s.req("marginalTargetWeight")?,
                            0,
                            MAX_SAFE_INTEGER,
                            &s.field_path("marginalTargetWeight"),
                        )?;
                        parse_int_range(
                            s.req("candidateWarmTotalWallP95Us")?,
                            0,
                            MAX_SAFE_INTEGER,
                            &s.field_path("candidateWarmTotalWallP95Us"),
                        )?;
                        parse_int_range(
                            s.req("cumulativeCostUs")?,
                            0,
                            MAX_SAFE_INTEGER,
                            &s.field_path("cumulativeCostUs"),
                        )?;
                        parse_int_range(
                            s.req("cumulativeTargetWeight")?,
                            0,
                            MAX_SAFE_INTEGER,
                            &s.field_path("cumulativeTargetWeight"),
                        )?;
                        s.finish()?;
                        Ok(())
                    },
                )?;
                parse_int_range(
                    pf.req("sumIndividualWarmTotalWallP95Us")?,
                    0,
                    MAX_SAFE_INTEGER,
                    &pf.field_path("sumIndividualWarmTotalWallP95Us"),
                )?;
                parse_int_range(
                    pf.req("targetWeight")?,
                    0,
                    MAX_SAFE_INTEGER,
                    &pf.field_path("targetWeight"),
                )?;
                parse_int_range(
                    pf.req("targetWeightPermille")?,
                    0,
                    1_000,
                    &pf.field_path("targetWeightPermille"),
                )?;
                parse_int_range(
                    pf.req("requiredTargetsKilled")?,
                    0,
                    MAX_SAFE_INTEGER,
                    &pf.field_path("requiredTargetsKilled"),
                )?;
                parse_int_range(
                    pf.req("requiredTargetsTotal")?,
                    0,
                    MAX_SAFE_INTEGER,
                    &pf.field_path("requiredTargetsTotal"),
                )?;
                pf.finish()?;
                Ok(())
            },
        )?;
        parse_array(
            obj.req("limitations")?,
            None,
            None,
            "limitations",
            |v, p| parse_string_bounds(v, Some(1), Some(2_048), p),
        )?;
        parse_sha256_digest(obj.req("reportDigest")?, "reportDigest")?;
        obj.finish()?;
        Ok(lanes)
    };
    let lanes = validate()
        .map_err(|err| ContractError::with_detail("AGENTIC_PROFILE_V2_REPORT_INVALID", err))?;
    parse_agentic_benchmark_artifact(&value["benchmarkArtifact"])?;
    check_increasing_lanes(&lanes, "AGENTIC_PROFILE_V2_POLICY_INVALID")?;
    let u_arr = value["candidateUniverse"]["candidateIds"]
        .as_array()
        .unwrap();
    let e_arr = value["candidateUniverse"]["excludedEligibleCandidateIds"]
        .as_array()
        .unwrap();
    let c_arr = value["candidates"].as_array().unwrap();
    let u_set: HashSet<&str> = u_arr.iter().map(|v| v.as_str().unwrap()).collect();
    let e_set: HashSet<&str> = e_arr.iter().map(|v| v.as_str().unwrap()).collect();
    let c_set: HashSet<&str> = c_arr.iter().map(|v| v["id"].as_str().unwrap()).collect();
    if u_set.len() != u_arr.len()
        || c_set.len() != c_arr.len()
        || e_set.len() != e_arr.len()
        || c_set.len() != u_set.len()
        || c_set.iter().any(|id| !u_set.contains(id))
        || e_set.iter().any(|id| u_set.contains(id))
    {
        return Err(ContractError::code_only(
            "AGENTIC_PROFILE_V2_REPORT_INCONSISTENT",
        ));
    }
    Ok(value.clone())
}

pub fn parse_agentic_profile_replay_result_v2(value: &Value) -> Result<Value, ContractError> {
    parse_conjunctive_bool_object(
        value,
        &[
            "schemaValid",
            "sourceBenchmarkValid",
            "sourceBindingValid",
            "policyDigestValid",
            "reportDigestValid",
            "semanticsValid",
        ],
        "AGENTIC_PROFILE_V2_REPLAY_RESULT_INVALID",
        "AGENTIC_PROFILE_V2_REPLAY_RESULT_INCONSISTENT",
        "agenticProfileReplayResultV2",
    )
}

// ============================================================================
// Agentic Corpus Experiment Plan, Request, Artifact, Replay, Receipt, Result
// ============================================================================

fn validate_experiment_arm(value: &Value, path: &str) -> Result<(), String> {
    let mut obj = StrictObj::new(value, path)?;
    let parse_ref = |item: &Value, p: &str| -> Result<(), String> {
        let mut r = StrictObj::new(item, p)?;
        parse_identifier(r.req("candidateId")?, &r.field_path("candidateId"))?;
        parse_sha256_digest(r.req("candidateDigest")?, &r.field_path("candidateDigest"))?;
        r.finish()?;
        Ok(())
    };
    parse_array(
        obj.req("candidateUniverse")?,
        Some(1),
        Some(100_000),
        &obj.field_path("candidateUniverse"),
        parse_ref,
    )?;
    parse_array(
        obj.req("selectedCandidates")?,
        Some(1),
        Some(100_000),
        &obj.field_path("selectedCandidates"),
        parse_ref,
    )?;
    parse_sha256_digest(
        obj.req("selectedSuiteDigest")?,
        &obj.field_path("selectedSuiteDigest"),
    )?;
    obj.finish()?;
    Ok(())
}

pub fn parse_agentic_corpus_experiment_plan(value: &Value) -> Result<Value, ContractError> {
    let code = "AGENTIC_CORPUS_EXPERIMENT_PLAN_INVALID";
    let validate = || -> Result<(), String> {
        let mut obj = StrictObj::new(value, "agenticCorpusExperimentPlan")?;
        parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
        parse_literal_str(obj.req("planVersion")?, "1.0.0", "planVersion")?;
        parse_identifier(obj.req("experimentId")?, "experimentId")?;
        parse_literal_str(obj.req("hypothesis")?, "H3", "hypothesis")?;
        parse_literal_str(obj.req("partition")?, "HOLDOUT", "partition")?;
        parse_sha256_digest(obj.req("trustPolicyDigest")?, "trustPolicyDigest")?;
        parse_sha256_digest(
            obj.req("allocationCommitmentDigest")?,
            "allocationCommitmentDigest",
        )?;
        parse_sha256_digest(obj.req("allocationDigest")?, "allocationDigest")?;
        {
            let mut pr = StrictObj::new(obj.req("protocol")?, "protocol")?;
            parse_identifier(pr.req("protocolId")?, "protocol.protocolId")?;
            parse_literal_str(
                pr.req("protocolVersion")?,
                "1.0.0",
                "protocol.protocolVersion",
            )?;
            parse_int_range(
                pr.req("minimumStableAttempts")?,
                2,
                1_000,
                "protocol.minimumStableAttempts",
            )?;
            parse_literal_str(
                pr.req("taxonomy")?,
                "TESTFORGE_OBSERVATION_V1",
                "protocol.taxonomy",
            )?;
            parse_literal_str(
                pr.req("detectionRule")?,
                "ATTRIBUTED_ASSERTION_FAILURE_ON_BUGGY_PASS_ON_FIXED",
                "protocol.detectionRule",
            )?;
            parse_literal_str(
                pr.req("nonEvidenceRule")?,
                "ERRORS_ARE_INSUFFICIENT_NOT_DETECTIONS",
                "protocol.nonEvidenceRule",
            )?;
            parse_int_range(
                pr.req("maximumDetectionDeficitCases")?,
                0,
                100_000,
                "protocol.maximumDetectionDeficitCases",
            )?;
            pr.finish()?;
        }
        parse_array(
            obj.req("subjects")?,
            Some(1),
            Some(100_000),
            "subjects",
            |item, p| {
                let mut s = StrictObj::new(item, p)?;
                parse_identifier(s.req("caseId")?, &s.field_path("caseId"))?;
                parse_sha256_digest(s.req("caseDigest")?, &s.field_path("caseDigest"))?;
                parse_sha256_digest(
                    s.req("provenanceDigest")?,
                    &s.field_path("provenanceDigest"),
                )?;
                parse_identifier(s.req("sourceId")?, &s.field_path("sourceId"))?;
                parse_sha256_digest(
                    s.req("sourceIdentityDigest")?,
                    &s.field_path("sourceIdentityDigest"),
                )?;
                parse_sha256_digest(
                    s.req("buggyRevisionDigest")?,
                    &s.field_path("buggyRevisionDigest"),
                )?;
                parse_sha256_digest(
                    s.req("fixedRevisionDigest")?,
                    &s.field_path("fixedRevisionDigest"),
                )?;
                parse_sha256_digest(
                    s.req("reconstructionDigest")?,
                    &s.field_path("reconstructionDigest"),
                )?;
                parse_sha256_digest(
                    s.req("requiredSuiteDigest")?,
                    &s.field_path("requiredSuiteDigest"),
                )?;
                parse_sha256_digest(
                    s.req("qualificationReceiptDigest")?,
                    &s.field_path("qualificationReceiptDigest"),
                )?;
                s.finish()?;
                Ok(())
            },
        )?;
        parse_array(
            obj.req("adapters")?,
            Some(1),
            Some(1_000),
            "adapters",
            |item, p| {
                let mut a = StrictObj::new(item, p)?;
                parse_identifier(a.req("adapterId")?, &a.field_path("adapterId"))?;
                parse_literal_str(
                    a.req("adapterVersion")?,
                    "1.0.0",
                    &a.field_path("adapterVersion"),
                )?;
                parse_sha256_digest(a.req("identityDigest")?, &a.field_path("identityDigest"))?;
                parse_literal_str(
                    a.req("resultProtocol")?,
                    "TESTFORGE_H3_STRUCTURED_RESULT_V1",
                    &a.field_path("resultProtocol"),
                )?;
                a.finish()?;
                Ok(())
            },
        )?;
        {
            let mut arms = StrictObj::new(obj.req("arms")?, "arms")?;
            validate_experiment_arm(arms.req("baseline")?, "arms.baseline")?;
            validate_experiment_arm(arms.req("profile")?, "arms.profile")?;
            arms.finish()?;
        }
        parse_array(
            obj.req("commands")?,
            Some(1),
            Some(1_000_000),
            "commands",
            |item, p| {
                let mut c = StrictObj::new(item, p)?;
                parse_identifier(c.req("commandId")?, &c.field_path("commandId"))?;
                parse_identifier(c.req("adapterId")?, &c.field_path("adapterId"))?;
                parse_enum_str(
                    c.req("arm")?,
                    &["BASELINE", "PROFILE"],
                    &c.field_path("arm"),
                )?;
                parse_sha256_digest(
                    c.req("executableIdentityDigest")?,
                    &c.field_path("executableIdentityDigest"),
                )?;
                parse_string_bounds(
                    c.req("executable")?,
                    Some(1),
                    Some(1_024),
                    &c.field_path("executable"),
                )?;
                parse_array(
                    c.req("arguments")?,
                    None,
                    Some(1_000),
                    &c.field_path("arguments"),
                    |v, ap| parse_string_bounds(v, None, Some(4_096), ap),
                )?;
                parse_enum_str(
                    c.req("subjectState")?,
                    &["BUGGY", "FIXED", "REQUIRED_SUITE"],
                    &c.field_path("subjectState"),
                )?;
                parse_sha256_digest(c.req("testSuiteDigest")?, &c.field_path("testSuiteDigest"))?;
                parse_int_range(
                    c.req("timeoutMs")?,
                    1,
                    86_400_000,
                    &c.field_path("timeoutMs"),
                )?;
                parse_int_range(
                    c.req("maxStdoutBytes")?,
                    0,
                    16_777_216,
                    &c.field_path("maxStdoutBytes"),
                )?;
                parse_int_range(
                    c.req("maxStderrBytes")?,
                    0,
                    16_777_216,
                    &c.field_path("maxStderrBytes"),
                )?;
                c.finish()?;
                Ok(())
            },
        )?;
        parse_array(
            obj.req("schedule")?,
            Some(1),
            Some(1_000_000),
            "schedule",
            |item, p| {
                let mut s = StrictObj::new(item, p)?;
                parse_identifier(s.req("runId")?, &s.field_path("runId"))?;
                parse_identifier(s.req("caseId")?, &s.field_path("caseId"))?;
                parse_enum_str(
                    s.req("arm")?,
                    &["BASELINE", "PROFILE"],
                    &s.field_path("arm"),
                )?;
                parse_int_range(
                    s.req("attemptOrdinal")?,
                    1,
                    1_000,
                    &s.field_path("attemptOrdinal"),
                )?;
                parse_enum_str(
                    s.req("subjectState")?,
                    &["BUGGY", "FIXED", "REQUIRED_SUITE"],
                    &s.field_path("subjectState"),
                )?;
                parse_identifier(s.req("commandId")?, &s.field_path("commandId"))?;
                s.finish()?;
                Ok(())
            },
        )?;
        {
            let mut b = StrictObj::new(obj.req("budget")?, "budget")?;
            parse_literal_str(b.req("unit")?, "PLANNED_PROCESS_EXECUTION", "budget.unit")?;
            parse_int_range(
                b.req("baselinePlannedProcessExecutions")?,
                1,
                MAX_SAFE_INTEGER,
                "budget.baselinePlannedProcessExecutions",
            )?;
            parse_int_range(
                b.req("profilePlannedProcessExecutions")?,
                1,
                MAX_SAFE_INTEGER,
                "budget.profilePlannedProcessExecutions",
            )?;
            parse_bool(
                b.req("equalPlannedProcessExecutions")?,
                "budget.equalPlannedProcessExecutions",
            )?;
            parse_int_range(
                b.req("baselinePlannedTimeoutMs")?,
                1,
                MAX_SAFE_INTEGER,
                "budget.baselinePlannedTimeoutMs",
            )?;
            parse_int_range(
                b.req("profilePlannedTimeoutMs")?,
                1,
                MAX_SAFE_INTEGER,
                "budget.profilePlannedTimeoutMs",
            )?;
            parse_bool(
                b.req("equalPlannedTimeoutBudget")?,
                "budget.equalPlannedTimeoutBudget",
            )?;
            b.finish()?;
        }
        parse_array(
            obj.req("limitations")?,
            Some(1),
            Some(100),
            "limitations",
            |v, p| parse_string_bounds(v, Some(1), Some(2_048), p),
        )?;
        parse_sha256_digest(obj.req("planDigest")?, "planDigest")?;
        obj.finish()?;
        Ok(())
    };
    validate().map_err(|err| ContractError::with_detail(code, err))?;
    assert_portable_identifier_collection(
        value["subjects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["caseId"].as_str().unwrap()),
        code,
    )?;
    assert_portable_identifier_collection(
        value["adapters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["adapterId"].as_str().unwrap()),
        code,
    )?;
    assert_portable_identifier_collection(
        value["commands"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["commandId"].as_str().unwrap()),
        code,
    )?;
    assert_portable_identifier_collection(
        value["schedule"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["runId"].as_str().unwrap()),
        code,
    )?;
    for arm_name in ["baseline", "profile"] {
        let arm = &value["arms"][arm_name];
        let uni = arm["candidateUniverse"].as_array().unwrap();
        let sel = arm["selectedCandidates"].as_array().unwrap();
        assert_portable_identifier_collection(
            uni.iter().map(|c| c["candidateId"].as_str().unwrap()),
            code,
        )?;
        assert_portable_identifier_collection(
            sel.iter().map(|c| c["candidateId"].as_str().unwrap()),
            code,
        )?;
        let uni_map: HashMap<&str, &str> = uni
            .iter()
            .map(|c| {
                (
                    c["candidateId"].as_str().unwrap(),
                    c["candidateDigest"].as_str().unwrap(),
                )
            })
            .collect();
        if sel.iter().any(|c| {
            uni_map.get(c["candidateId"].as_str().unwrap())
                != Some(&c["candidateDigest"].as_str().unwrap())
        }) {
            return Err(ContractError::code_only(code));
        }
    }
    Ok(value.clone())
}

pub fn parse_agentic_corpus_experiment_plan_replay_result(
    value: &Value,
) -> Result<Value, ContractError> {
    parse_conjunctive_bool_object(
        value,
        &[
            "schemaValid",
            "externalPlanAnchorValid",
            "planDigestValid",
            "allocationBindingValid",
            "subjectSetValid",
            "armsValid",
            "commandsValid",
            "scheduleValid",
            "budgetValid",
        ],
        "AGENTIC_CORPUS_EXPERIMENT_PLAN_REPLAY_RESULT_INVALID",
        "AGENTIC_CORPUS_EXPERIMENT_PLAN_REPLAY_RESULT_INVALID_INCONSISTENT",
        "agenticCorpusExperimentPlanReplayResult",
    )
}

fn validate_experiment_request_fields(obj: &mut StrictObj<'_>) -> Result<(), String> {
    parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
    parse_literal_str(obj.req("experimentVersion")?, "1.0.0", "experimentVersion")?;
    parse_identifier(obj.req("experimentId")?, "experimentId")?;
    parse_literal_str(obj.req("hypothesis")?, "H3", "hypothesis")?;
    parse_literal_str(obj.req("partition")?, "HOLDOUT", "partition")?;
    parse_sha256_digest(obj.req("planDigest")?, "planDigest")?;
    parse_sha256_digest(obj.req("allocationDigest")?, "allocationDigest")?;
    parse_sha256_digest(obj.req("trustPolicyDigest")?, "trustPolicyDigest")?;
    parse_array(
        obj.req("evidenceBindings")?,
        Some(1),
        Some(1_000_000),
        "evidenceBindings",
        |item, p| {
            let mut b = StrictObj::new(item, p)?;
            parse_identifier(b.req("runId")?, &b.field_path("runId"))?;
            parse_sha256_digest(b.req("receiptDigest")?, &b.field_path("receiptDigest"))?;
            parse_sha256_digest(
                b.req("receiptContentDigest")?,
                &b.field_path("receiptContentDigest"),
            )?;
            b.finish()?;
            Ok(())
        },
    )?;
    parse_literal_str(
        obj.req("payloadSchemaId")?,
        "https://testforge.dev/payloads/agentic-corpus-experiment-h3.v1.json",
        "payloadSchemaId",
    )?;
    {
        let mut pl = StrictObj::new(obj.req("payload")?, "payload")?;
        let parse_obs = |v: &Value, p: &str| -> Result<(), String> {
            let mut o = StrictObj::new(v, p)?;
            ObservationOutcome::parse_value(o.req("outcome")?, &o.field_path("outcome"))?;
            parse_bool(o.req("attributed")?, &o.field_path("attributed"))?;
            o.finish()?;
            Ok(())
        };
        let parse_attempt = |v: &Value, p: &str| -> Result<(), String> {
            let mut a = StrictObj::new(v, p)?;
            parse_int_range(a.req("ordinal")?, 1, 1_000, &a.field_path("ordinal"))?;
            parse_obs(a.req("buggy")?, &a.field_path("buggy"))?;
            parse_obs(a.req("fixed")?, &a.field_path("fixed"))?;
            parse_obs(a.req("requiredSuite")?, &a.field_path("requiredSuite"))?;
            let mut r = StrictObj::new(a.req("runIds")?, &a.field_path("runIds"))?;
            parse_identifier(r.req("buggy")?, &r.field_path("buggy"))?;
            parse_identifier(r.req("fixed")?, &r.field_path("fixed"))?;
            parse_identifier(r.req("requiredSuite")?, &r.field_path("requiredSuite"))?;
            r.finish()?;
            a.finish()?;
            Ok(())
        };
        parse_array(
            pl.req("cases")?,
            Some(1),
            Some(100_000),
            "payload.cases",
            |item, p| {
                let mut c = StrictObj::new(item, p)?;
                parse_identifier(c.req("caseId")?, &c.field_path("caseId"))?;
                parse_array(
                    c.req("baselineAttempts")?,
                    Some(1),
                    Some(1_000),
                    &c.field_path("baselineAttempts"),
                    parse_attempt,
                )?;
                parse_array(
                    c.req("profileAttempts")?,
                    Some(1),
                    Some(1_000),
                    &c.field_path("profileAttempts"),
                    parse_attempt,
                )?;
                c.finish()?;
                Ok(())
            },
        )?;
        pl.finish()?;
    }
    parse_array(
        obj.req("limitations")?,
        Some(1),
        Some(100),
        "limitations",
        |v, p| parse_string_bounds(v, Some(1), Some(2_048), p),
    )?;
    Ok(())
}

fn validate_experiment_common(value: &Value, code: &str) -> Result<(), ContractError> {
    let cases = value["payload"]["cases"].as_array().unwrap();
    let bindings = value["evidenceBindings"].as_array().unwrap();
    assert_portable_identifier_collection(
        cases.iter().map(|c| c["caseId"].as_str().unwrap()),
        code,
    )?;
    assert_portable_identifier_collection(
        bindings.iter().map(|b| b["runId"].as_str().unwrap()),
        code,
    )?;
    assert_unique_strings(
        bindings
            .iter()
            .map(|b| b["receiptDigest"].as_str().unwrap()),
        code,
    )?;
    assert_unique_strings(
        bindings
            .iter()
            .map(|b| b["receiptContentDigest"].as_str().unwrap()),
        code,
    )?;
    let mut run_ids: Vec<&str> = Vec::new();
    for item in cases {
        for field in ["baselineAttempts", "profileAttempts"] {
            let attempts = item[field].as_array().unwrap();
            let mut seen_ord = HashSet::new();
            for a in attempts {
                let ord = parse_js_safe_int(&a["ordinal"]).unwrap();
                if !seen_ord.insert(ord) {
                    return Err(ContractError::code_only(code));
                }
                for rf in ["buggy", "fixed", "requiredSuite"] {
                    run_ids.push(a["runIds"][rf].as_str().unwrap());
                }
            }
        }
    }
    assert_unique_strings(run_ids, code)?;
    Ok(())
}

pub fn parse_agentic_corpus_experiment_request(value: &Value) -> Result<Value, ContractError> {
    let code = "AGENTIC_CORPUS_EXPERIMENT_REQUEST_INVALID";
    let validate = || -> Result<(), String> {
        let mut obj = StrictObj::new(value, "agenticCorpusExperimentRequest")?;
        validate_experiment_request_fields(&mut obj)?;
        obj.finish()?;
        Ok(())
    };
    validate().map_err(|err| ContractError::with_detail(code, err))?;
    validate_experiment_common(value, code)?;
    Ok(value.clone())
}

fn validate_experiment_artifact_schema(value: &Value, path: &str) -> Result<(), String> {
    let mut obj = StrictObj::new(value, path)?;
    validate_experiment_request_fields(&mut obj)?;
    parse_sha256_digest(
        obj.req("candidateSetDigest")?,
        &obj.field_path("candidateSetDigest"),
    )?;
    parse_sha256_digest(
        obj.req("evidenceSetDigest")?,
        &obj.field_path("evidenceSetDigest"),
    )?;
    parse_sha256_digest(obj.req("payloadDigest")?, &obj.field_path("payloadDigest"))?;
    {
        let mut r = StrictObj::new(obj.req("result")?, &obj.field_path("result"))?;
        parse_enum_str(
            r.req("status")?,
            &["SUPPORTED", "NOT_SUPPORTED", "INSUFFICIENT"],
            &r.field_path("status"),
        )?;
        parse_array(
            r.req("evaluatedCaseIds")?,
            Some(1),
            None,
            &r.field_path("evaluatedCaseIds"),
            parse_identifier,
        )?;
        parse_array(
            r.req("baselineDetectedCaseIds")?,
            None,
            None,
            &r.field_path("baselineDetectedCaseIds"),
            parse_identifier,
        )?;
        parse_array(
            r.req("profileDetectedCaseIds")?,
            None,
            None,
            &r.field_path("profileDetectedCaseIds"),
            parse_identifier,
        )?;
        parse_array(
            r.req("insufficientCaseIds")?,
            None,
            None,
            &r.field_path("insufficientCaseIds"),
            parse_identifier,
        )?;
        parse_int_range(
            r.req("baselineDetectedCount")?,
            0,
            MAX_SAFE_INTEGER,
            &r.field_path("baselineDetectedCount"),
        )?;
        parse_int_range(
            r.req("profileDetectedCount")?,
            0,
            MAX_SAFE_INTEGER,
            &r.field_path("profileDetectedCount"),
        )?;
        parse_int_range(
            r.req("maximumDetectionDeficitCases")?,
            0,
            MAX_SAFE_INTEGER,
            &r.field_path("maximumDetectionDeficitCases"),
        )?;
        parse_bool(r.req("nonInferior")?, &r.field_path("nonInferior"))?;
        parse_array(
            r.req("sourceResults")?,
            None,
            None,
            &r.field_path("sourceResults"),
            |item, p| {
                let mut sr = StrictObj::new(item, p)?;
                parse_identifier(sr.req("sourceId")?, &sr.field_path("sourceId"))?;
                parse_sha256_digest(
                    sr.req("sourceIdentityDigest")?,
                    &sr.field_path("sourceIdentityDigest"),
                )?;
                parse_array(
                    sr.req("evaluatedCaseIds")?,
                    Some(1),
                    None,
                    &sr.field_path("evaluatedCaseIds"),
                    parse_identifier,
                )?;
                parse_int_range(
                    sr.req("baselineDetectedCount")?,
                    0,
                    MAX_SAFE_INTEGER,
                    &sr.field_path("baselineDetectedCount"),
                )?;
                parse_int_range(
                    sr.req("profileDetectedCount")?,
                    0,
                    MAX_SAFE_INTEGER,
                    &sr.field_path("profileDetectedCount"),
                )?;
                parse_bool(sr.req("nonInferior")?, &sr.field_path("nonInferior"))?;
                sr.finish()?;
                Ok(())
            },
        )?;
        r.finish()?;
    }
    parse_sha256_digest(
        obj.req("artifactDigest")?,
        &obj.field_path("artifactDigest"),
    )?;
    obj.finish()?;
    Ok(())
}

pub fn parse_agentic_corpus_experiment_artifact(value: &Value) -> Result<Value, ContractError> {
    let code = "AGENTIC_CORPUS_EXPERIMENT_ARTIFACT_INVALID";
    validate_experiment_artifact_schema(value, "agenticCorpusExperimentArtifact")
        .map_err(|err| ContractError::with_detail(code, err))?;
    validate_experiment_common(value, code)?;
    Ok(value.clone())
}

pub fn parse_agentic_corpus_experiment_replay_request(
    value: &Value,
) -> Result<Value, ContractError> {
    let validate = || -> Result<(), String> {
        let mut obj = StrictObj::new(value, "agenticCorpusExperimentReplayRequest")?;
        validate_experiment_artifact_schema(obj.req("artifact")?, "artifact")?;
        obj.finish()?;
        Ok(())
    };
    validate().map_err(|err| {
        ContractError::with_detail("AGENTIC_CORPUS_EXPERIMENT_REPLAY_REQUEST_INVALID", err)
    })?;
    parse_agentic_corpus_experiment_artifact(&value["artifact"])?;
    Ok(value.clone())
}

pub fn parse_agentic_corpus_experiment_replay_result(
    value: &Value,
) -> Result<Value, ContractError> {
    parse_conjunctive_bool_object(
        value,
        &[
            "schemaValid",
            "artifactDigestValid",
            "externalTrustAnchorValid",
            "externalCommitmentAnchorValid",
            "commitmentRevealValid",
            "allocationReplayValid",
            "allocationBindingValid",
            "externalPlanAnchorValid",
            "planDigestValid",
            "planSemanticsValid",
            "subjectDigestsValid",
            "provenanceReplayValid",
            "scheduleValid",
            "budgetValid",
            "evidenceSetDigestValid",
            "receiptBindingsValid",
            "candidateEvidenceValid",
            "outputBytesResolved",
            "structuredResultsValid",
            "payloadSupported",
            "payloadDigestValid",
            "observationSemanticsValid",
            "resultSemanticsValid",
        ],
        "AGENTIC_CORPUS_EXPERIMENT_REPLAY_RESULT_INVALID",
        "AGENTIC_CORPUS_EXPERIMENT_REPLAY_RESULT_INCONSISTENT",
        "agenticCorpusExperimentReplayResult",
    )
}

pub fn parse_agentic_corpus_experiment_receipt(value: &Value) -> Result<Value, ContractError> {
    let validate = || -> Result<(), String> {
        let mut obj = StrictObj::new(value, "agenticCorpusExperimentReceipt")?;
        parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
        parse_literal_str(obj.req("receiptVersion")?, "1.0.0", "receiptVersion")?;
        parse_identifier(obj.req("runId")?, "runId")?;
        parse_sha256_digest(obj.req("planDigest")?, "planDigest")?;
        parse_identifier(obj.req("commandId")?, "commandId")?;
        parse_sha256_digest(obj.req("commandDigest")?, "commandDigest")?;
        parse_identifier(obj.req("caseId")?, "caseId")?;
        parse_enum_str(obj.req("arm")?, &["BASELINE", "PROFILE"], "arm")?;
        parse_int_range(obj.req("attemptOrdinal")?, 1, 1_000, "attemptOrdinal")?;
        parse_enum_str(
            obj.req("subjectState")?,
            &["BUGGY", "FIXED", "REQUIRED_SUITE"],
            "subjectState",
        )?;
        parse_sha256_digest(obj.req("repositoryDigest")?, "repositoryDigest")?;
        parse_sha256_digest(obj.req("testSuiteDigest")?, "testSuiteDigest")?;
        parse_int_range(
            obj.req("appliedTimeoutMs")?,
            1,
            86_400_000,
            "appliedTimeoutMs",
        )?;
        {
            let mut pr = StrictObj::new(obj.req("process")?, "process")?;
            if let Some(v) = pr.req_nullable("exitCode")? {
                parse_int_range(v, 0, 255, "process.exitCode")?;
            }
            parse_bool(pr.req("timedOut")?, "process.timedOut")?;
            parse_sha256_digest(pr.req("stdoutDigest")?, "process.stdoutDigest")?;
            parse_sha256_digest(pr.req("stderrDigest")?, "process.stderrDigest")?;
            pr.finish()?;
        }
        parse_sha256_digest(obj.req("structuredResultDigest")?, "structuredResultDigest")?;
        parse_sha256_digest(obj.req("receiptDigest")?, "receiptDigest")?;
        obj.finish()?;
        Ok(())
    };
    validate().map_err(|err| {
        ContractError::with_detail("AGENTIC_CORPUS_EXPERIMENT_RECEIPT_INVALID", err)
    })?;
    Ok(value.clone())
}

pub fn parse_agentic_corpus_experiment_structured_result(
    value: &Value,
) -> Result<Value, ContractError> {
    let code = "AGENTIC_CORPUS_EXPERIMENT_STRUCTURED_RESULT_INVALID";
    let validate = || -> Result<(ObservationOutcome, bool), String> {
        let mut obj = StrictObj::new(value, "agenticCorpusExperimentStructuredResult")?;
        parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
        parse_literal_str(
            obj.req("protocol")?,
            "TESTFORGE_H3_STRUCTURED_RESULT_V1",
            "protocol",
        )?;
        let outcome = ObservationOutcome::parse_value(obj.req("outcome")?, "outcome")?;
        let attributed = parse_bool(obj.req("attributed")?, "attributed")?;
        obj.finish()?;
        Ok((outcome, attributed))
    };
    let (outcome, attributed) = validate().map_err(|err| ContractError::with_detail(code, err))?;
    if attributed && outcome != ObservationOutcome::AssertionFailure {
        return Err(ContractError::code_only(code));
    }
    Ok(value.clone())
}

// ============================================================================
// EvidenceProviderManifest & EvidenceExport
// ============================================================================

pub fn parse_evidence_provider_manifest(value: &Value) -> Result<Value, ContractError> {
    let validate = || -> Result<(), String> {
        let mut obj = StrictObj::new(value, "evidenceProviderManifest")?;
        parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
        {
            let mut p = StrictObj::new(obj.req("provider")?, "provider")?;
            parse_literal_str(p.req("name")?, "assertledger", "provider.name")?;
            parse_string_bounds(p.req("version")?, Some(1), Some(128), "provider.version")?;
            let sr = p.req("sourceRevision")?;
            match sr
                .as_object()
                .and_then(|m| m.get("status"))
                .and_then(Value::as_str)
            {
                Some("RECORDED") => {
                    let mut r = StrictObj::new(sr, "provider.sourceRevision")?;
                    parse_literal_str(
                        r.req("status")?,
                        "RECORDED",
                        "provider.sourceRevision.status",
                    )?;
                    parse_git_object_id(r.req("commit")?, "provider.sourceRevision.commit")?;
                    parse_enum_str(
                        r.req("worktree")?,
                        &["CLEAN", "DIRTY"],
                        "provider.sourceRevision.worktree",
                    )?;
                    r.finish()?;
                }
                Some("UNKNOWN") => {
                    let mut r = StrictObj::new(sr, "provider.sourceRevision")?;
                    parse_literal_str(
                        r.req("status")?,
                        "UNKNOWN",
                        "provider.sourceRevision.status",
                    )?;
                    r.finish()?;
                }
                _ => return Err("provider.sourceRevision.status: invalid".to_string()),
            }
            p.finish()?;
        }
        parse_string_bounds(obj.req("scope")?, Some(1), Some(2_048), "scope")?;
        {
            let mut f = StrictObj::new(obj.req("formats")?, "formats")?;
            let parse_fmt = |item: &Value, p: &str| -> Result<(), String> {
                let mut fm = StrictObj::new(item, p)?;
                parse_string_bounds(
                    fm.req("schemaId")?,
                    Some(1),
                    Some(512),
                    &fm.field_path("schemaId"),
                )?;
                parse_string_bounds(
                    fm.req("schemaVersion")?,
                    Some(1),
                    Some(128),
                    &fm.field_path("schemaVersion"),
                )?;
                fm.finish()?;
                Ok(())
            };
            parse_array(
                f.req("accepts")?,
                None,
                Some(100),
                "formats.accepts",
                parse_fmt,
            )?;
            parse_array(f.req("emits")?, None, Some(100), "formats.emits", parse_fmt)?;
            f.finish()?;
        }
        parse_array(
            obj.req("capabilities")?,
            None,
            Some(100),
            "capabilities",
            |item, p| {
                let mut c = StrictObj::new(item, p)?;
                parse_reason_code(c.req("id")?, &c.field_path("id"))?;
                parse_enum_str(
                    c.req("status")?,
                    &["SUPPORTED", "SUPPORTED_WHEN_RECORDED", "UNSUPPORTED"],
                    &c.field_path("status"),
                )?;
                parse_enum_str(
                    c.req("modality")?,
                    &["TEST_OBSERVED", "RECORDED_METADATA", "NONE"],
                    &c.field_path("modality"),
                )?;
                parse_string_bounds(
                    c.req("description")?,
                    Some(1),
                    Some(2_048),
                    &c.field_path("description"),
                )?;
                c.finish()?;
                Ok(())
            },
        )?;
        parse_array(
            obj.req("adapters")?,
            None,
            Some(100),
            "adapters",
            |item, p| {
                let mut a = StrictObj::new(item, p)?;
                parse_enum_str(
                    a.req("kind")?,
                    &["node-test", "testforge-command"],
                    &a.field_path("kind"),
                )?;
                if let Some(v) = a.req_nullable("profileId")? {
                    parse_string_bounds(v, Some(1), Some(128), &a.field_path("profileId"))?;
                }
                if let Some(v) = a.req_nullable("profileVersion")? {
                    parse_string_bounds(v, Some(1), Some(128), &a.field_path("profileVersion"))?;
                }
                parse_bool(a.req("official")?, &a.field_path("official"))?;
                a.finish()?;
                Ok(())
            },
        )?;
        {
            let mut cost = StrictObj::new(obj.req("cost")?, "cost")?;
            parse_literal_str(cost.req("unit")?, "PROCESS_EXECUTIONS", "cost.unit")?;
            parse_string_bounds(cost.req("estimate")?, Some(1), Some(512), "cost.estimate")?;
            parse_array(
                cost.req("assumptions")?,
                None,
                Some(100),
                "cost.assumptions",
                |v, p| parse_string_bounds(v, Some(1), Some(2_048), p),
            )?;
            cost.finish()?;
        }
        parse_array(obj.req("limits")?, None, Some(100), "limits", |v, p| {
            parse_string_bounds(v, Some(1), Some(2_048), p)
        })?;
        parse_sha256_digest(obj.req("manifestDigest")?, "manifestDigest")?;
        obj.finish()?;
        Ok(())
    };
    validate()
        .map_err(|err| ContractError::with_detail("EVIDENCE_PROVIDER_MANIFEST_INVALID", err))?;
    let caps = value["capabilities"].as_array().unwrap();
    assert_unique_strings(
        caps.iter().map(|c| c["id"].as_str().unwrap()),
        "EVIDENCE_PROVIDER_MANIFEST_INCONSISTENT",
    )?;
    Ok(value.clone())
}

fn validate_consumer_request(value: &Value, path: &str) -> Result<(), String> {
    let mut obj = StrictObj::new(value, path)?;
    if let Some(v) = obj.req_nullable("reference")? {
        parse_string_bounds(v, Some(1), Some(256), &obj.field_path("reference"))?;
    }
    if let Some(v) = obj.req_nullable("profileId")? {
        parse_string_bounds(v, Some(1), Some(256), &obj.field_path("profileId"))?;
    }
    parse_array(
        obj.req("obligations")?,
        None,
        Some(100),
        &obj.field_path("obligations"),
        |item, p| {
            let mut o = StrictObj::new(item, p)?;
            parse_identifier(o.req("id")?, &o.field_path("id"))?;
            parse_reason_code(o.req("control")?, &o.field_path("control"))?;
            o.finish()?;
            Ok(())
        },
    )?;
    obj.finish()?;
    Ok(())
}

pub fn parse_evidence_export_request(value: &Value) -> Result<Value, ContractError> {
    let validate = || -> Result<crate::types::EvidenceManifest, String> {
        let mut obj = StrictObj::new(value, "evidenceExportRequest")?;
        parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
        let manifest = validate_evidence_manifest_v1_at(obj.req("manifest")?, "manifest")?;
        if let Some(v) = obj.req_nullable("consumerRequest")? {
            validate_consumer_request(v, "consumerRequest")?;
        }
        obj.finish()?;
        Ok(manifest)
    };
    let manifest = validate()
        .map_err(|err| ContractError::with_detail("EVIDENCE_EXPORT_REQUEST_INVALID", err))?;
    assert_manifest_v1_consistent(&manifest)?;
    if let Some(obs) = value["consumerRequest"]
        .as_object()
        .and_then(|c| c["obligations"].as_array())
    {
        assert_unique_identifiers(
            obs.iter().map(|o| o["id"].as_str().unwrap()),
            "EVIDENCE_EXPORT_REQUEST_INVALID",
        )?;
    }
    Ok(value.clone())
}

pub fn parse_evidence_export(value: &Value) -> Result<Value, ContractError> {
    let validate = || -> Result<crate::types::EvidenceManifest, String> {
        let mut obj = StrictObj::new(value, "evidenceExport")?;
        parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
        let manifest =
            validate_evidence_manifest_v1_at(obj.req("sourceManifest")?, "sourceManifest")?;
        parse_sha256_digest(obj.req("sourceArtifactDigest")?, "sourceArtifactDigest")?;
        if let Some(v) = obj.req_nullable("consumerRequest")? {
            validate_consumer_request(v, "consumerRequest")?;
        }
        {
            let mut r = StrictObj::new(obj.req("result")?, "result")?;
            parse_enum_str(
                r.req("detection")?,
                &["OBSERVED", "NOT_OBSERVED", "NOT_ESTABLISHED"],
                "result.detection",
            )?;
            parse_enum_str(
                r.req("modality")?,
                &["TEST_OBSERVED", "NONE"],
                "result.modality",
            )?;
            parse_enum_str(
                r.req("reasonCode")?,
                &[
                    "REGRESSION_ASSERTION_OBSERVED",
                    "TARGET_PASSED_WITHOUT_DETECTION",
                    "ENGINE_ERROR",
                    "CONTROL_EVIDENCE_INVALID",
                    "CANDIDATE_EVIDENCE_INCONCLUSIVE",
                    "CANDIDATE_EVIDENCE_INVALID",
                    "TARGET_STRENGTH_INSUFFICIENT",
                    "OPERATIONAL_OUTCOME_NOT_DETECTION",
                ],
                "result.reasonCode",
            )?;
            {
                let mut d = StrictObj::new(r.req("decision")?, "result.decision")?;
                parse_enum_str(
                    d.req("status")?,
                    &["VERIFIED", "REJECTED", "INCONCLUSIVE", "ENGINE_ERROR"],
                    "result.decision.status",
                )?;
                parse_array(
                    d.req("selectedCandidateIds")?,
                    None,
                    None,
                    "result.decision.selectedCandidateIds",
                    parse_identifier,
                )?;
                parse_array(
                    d.req("reasonCodes")?,
                    None,
                    None,
                    "result.decision.reasonCodes",
                    parse_reason_code,
                )?;
                d.finish()?;
            }
            parse_array(
                r.req("candidates")?,
                None,
                None,
                "result.candidates",
                |item, p| {
                    let mut c = StrictObj::new(item, p)?;
                    parse_identifier(c.req("id")?, &c.field_path("id"))?;
                    parse_sha256_digest(c.req("digest")?, &c.field_path("digest"))?;
                    parse_enum_str(
                        c.req("status")?,
                        &[
                            "ELIGIBLE",
                            "UNSTABLE",
                            "INCONCLUSIVE",
                            "INVALID",
                            "WEAK_ORACLE",
                        ],
                        &c.field_path("status"),
                    )?;
                    parse_bool(c.req("selected")?, &c.field_path("selected"))?;
                    parse_array(
                        c.req("reasonCodes")?,
                        None,
                        None,
                        &c.field_path("reasonCodes"),
                        parse_reason_code,
                    )?;
                    parse_array(
                        c.req("worlds")?,
                        None,
                        None,
                        &c.field_path("worlds"),
                        |wi, wp| {
                            let mut w = StrictObj::new(wi, wp)?;
                            parse_identifier(w.req("worldId")?, &w.field_path("worldId"))?;
                            parse_enum_str(
                                w.req("kind")?,
                                &["REFERENCE", "TARGET", "NEUTRAL"],
                                &w.field_path("kind"),
                            )?;
                            parse_bool(w.req("required")?, &w.field_path("required"))?;
                            parse_int_range(
                                w.req("weight")?,
                                0,
                                1_000_000,
                                &w.field_path("weight"),
                            )?;
                            parse_enum_str(
                                w.req("outcome")?,
                                &[
                                    "PASS",
                                    "ASSERTION_FAILURE",
                                    "COLLECTION_FAILURE",
                                    "COMPILE_FAILURE",
                                    "PROCESS_CRASH",
                                    "TIMEOUT",
                                    "INFRA_ERROR",
                                    "NO_TEST_DISCOVERED",
                                    "DIVERGENT",
                                    "MISSING",
                                ],
                                &w.field_path("outcome"),
                            )?;
                            parse_int_range(
                                w.req("attempts")?,
                                0,
                                MAX_SAFE_INTEGER,
                                &w.field_path("attempts"),
                            )?;
                            parse_enum_str(
                                w.req("signal")?,
                                &["RED", "GREEN", "NONE"],
                                &w.field_path("signal"),
                            )?;
                            parse_enum_str(
                                w.req("detection")?,
                                &[
                                    "OBSERVED",
                                    "NOT_OBSERVED",
                                    "NOT_ESTABLISHED",
                                    "NOT_APPLICABLE",
                                ],
                                &w.field_path("detection"),
                            )?;
                            w.finish()?;
                            Ok(())
                        },
                    )?;
                    c.finish()?;
                    Ok(())
                },
            )?;
            r.finish()?;
        }
        {
            let mut intg = StrictObj::new(obj.req("integrity")?, "integrity")?;
            parse_literal_str(intg.req("sourceReplay")?, "VALID", "integrity.sourceReplay")?;
            let rails = intg
                .req("verifiedRails")?
                .as_array()
                .ok_or_else(|| "integrity.verifiedRails: expected tuple".to_string())?;
            let expected_rails = [
                "SCHEMA",
                "DECISION_DIGEST",
                "ARTIFACT_DIGEST",
                "DECISION_SEMANTICS",
            ];
            if rails.len() != 4 {
                return Err("integrity.verifiedRails: expected 4 items".to_string());
            }
            for (i, &er) in expected_rails.iter().enumerate() {
                parse_literal_str(&rails[i], er, &format!("integrity.verifiedRails[{i}]"))?;
            }
            let mut b = StrictObj::new(intg.req("bindings")?, "integrity.bindings")?;
            parse_sha256_digest(
                b.req("artifactDigest")?,
                "integrity.bindings.artifactDigest",
            )?;
            parse_sha256_digest(
                b.req("decisionDigest")?,
                "integrity.bindings.decisionDigest",
            )?;
            let rd = b.req("repositoryDigest")?;
            if parse_sha256_digest(rd, "integrity.bindings.repositoryDigest").is_err()
                && rd.as_str() != Some("invalid")
            {
                return Err("integrity.bindings.repositoryDigest: invalid".to_string());
            }
            parse_sha256_digest(b.req("policyDigest")?, "integrity.bindings.policyDigest")?;
            parse_array(
                b.req("worldDigests")?,
                None,
                None,
                "integrity.bindings.worldDigests",
                |item, p| {
                    let mut wd = StrictObj::new(item, p)?;
                    parse_identifier(wd.req("worldId")?, &wd.field_path("worldId"))?;
                    parse_sha256_digest(wd.req("digest")?, &wd.field_path("digest"))?;
                    wd.finish()?;
                    Ok(())
                },
            )?;
            b.finish()?;
            intg.finish()?;
        }
        {
            let mut auth = StrictObj::new(obj.req("authenticity")?, "authenticity")?;
            parse_literal_str(
                auth.req("status")?,
                "UNAUTHENTICATED",
                "authenticity.status",
            )?;
            parse_literal_str(auth.req("attestation")?, "NONE", "authenticity.attestation")?;
            let mut dp = StrictObj::new(
                auth.req("declaredProducer")?,
                "authenticity.declaredProducer",
            )?;
            parse_string_bounds(
                dp.req("name")?,
                Some(1),
                Some(128),
                "authenticity.declaredProducer.name",
            )?;
            parse_string_bounds(
                dp.req("version")?,
                Some(1),
                Some(128),
                "authenticity.declaredProducer.version",
            )?;
            dp.finish()?;
            auth.finish()?;
        }
        {
            let mut env = StrictObj::new(obj.req("environment")?, "environment")?;
            {
                let mut iso = StrictObj::new(env.req("isolation")?, "environment.isolation")?;
                parse_literal_str(
                    iso.req("kind")?,
                    "trusted-local",
                    "environment.isolation.kind",
                )?;
                parse_literal_str(
                    iso.req("level")?,
                    "UNSANDBOXED",
                    "environment.isolation.level",
                )?;
                iso.finish()?;
            }
            parse_array(
                env.req("environmentAllowlist")?,
                None,
                Some(100),
                "environment.environmentAllowlist",
                |v, p| parse_string_bounds(v, Some(1), Some(128), p),
            )?;
            {
                let mut ad = StrictObj::new(env.req("adapter")?, "environment.adapter")?;
                parse_enum_str(
                    ad.req("kind")?,
                    &["node-test", "testforge-command"],
                    "environment.adapter.kind",
                )?;
                parse_string_bounds(
                    ad.req("name")?,
                    Some(1),
                    Some(128),
                    "environment.adapter.name",
                )?;
                parse_string_bounds(
                    ad.req("version")?,
                    Some(1),
                    Some(128),
                    "environment.adapter.version",
                )?;
                let fw = ad.req("framework")?;
                match fw
                    .as_object()
                    .and_then(|m| m.get("status"))
                    .and_then(Value::as_str)
                {
                    Some("RECORDED") => {
                        let mut f = StrictObj::new(fw, "environment.adapter.framework")?;
                        parse_literal_str(
                            f.req("status")?,
                            "RECORDED",
                            "environment.adapter.framework.status",
                        )?;
                        parse_string_bounds(
                            f.req("profileId")?,
                            Some(1),
                            Some(128),
                            "environment.adapter.framework.profileId",
                        )?;
                        parse_string_bounds(
                            f.req("profileVersion")?,
                            Some(1),
                            Some(128),
                            "environment.adapter.framework.profileVersion",
                        )?;
                        parse_bool(f.req("official")?, "environment.adapter.framework.official")?;
                        if let Some(v) = f.req_nullable("nodeVersion")? {
                            parse_string_bounds(
                                v,
                                Some(1),
                                Some(128),
                                "environment.adapter.framework.nodeVersion",
                            )?;
                        }
                        if let Some(v) = f.req_nullable("executableDigest")? {
                            parse_sha256_digest(
                                v,
                                "environment.adapter.framework.executableDigest",
                            )?;
                        }
                        f.finish()?;
                    }
                    Some("UNKNOWN") => {
                        let mut f = StrictObj::new(fw, "environment.adapter.framework")?;
                        parse_literal_str(
                            f.req("status")?,
                            "UNKNOWN",
                            "environment.adapter.framework.status",
                        )?;
                        f.finish()?;
                    }
                    _ => return Err("environment.adapter.framework.status: invalid".to_string()),
                }
                ad.finish()?;
            }
            env.finish()?;
        }
        {
            let mut conf = StrictObj::new(obj.req("confidence")?, "confidence")?;
            parse_literal_str(
                conf.req("level")?,
                "REPLAY_CONSISTENT_UNAUTHENTICATED",
                "confidence.level",
            )?;
            parse_array(
                conf.req("established")?,
                None,
                None,
                "confidence.established",
                |v, p| {
                    parse_enum_str(
                        v,
                        &[
                            "SOURCE_SCHEMA_VALID",
                            "DECISION_DIGEST_RECOMPUTED",
                            "ARTIFACT_DIGEST_RECOMPUTED",
                            "DECISION_RECOMPUTED_FROM_RECORDED_OBSERVATIONS",
                        ],
                        p,
                    )
                },
            )?;
            parse_array(
                conf.req("notEstablished")?,
                None,
                None,
                "confidence.notEstablished",
                |v, p| {
                    parse_enum_str(
                        v,
                        &[
                            "PRODUCER_AUTHENTICITY",
                            "OBSERVATION_TRUTHFULNESS",
                            "EXECUTION_ISOLATION",
                            "EXECUTION_FRESHNESS",
                            "WORLD_SEMANTIC_RELEVANCE",
                        ],
                        p,
                    )
                },
            )?;
            conf.finish()?;
        }
        {
            let mut sc = StrictObj::new(obj.req("scope")?, "scope")?;
            parse_int_range(
                sc.req("requiredAttempts")?,
                1,
                1_000,
                "scope.requiredAttempts",
            )?;
            parse_int_range(
                sc.req("candidates")?,
                0,
                MAX_SAFE_INTEGER,
                "scope.candidates",
            )?;
            parse_int_range(
                sc.req("observations")?,
                0,
                MAX_SAFE_INTEGER,
                "scope.observations",
            )?;
            parse_enum_str(
                sc.req("gitRevisions")?,
                &["RECORDED", "PARTIAL", "NOT_RECORDED"],
                "scope.gitRevisions",
            )?;
            parse_array(sc.req("worlds")?, None, None, "scope.worlds", |item, p| {
                let mut w = StrictObj::new(item, p)?;
                parse_identifier(w.req("id")?, &w.field_path("id"))?;
                parse_enum_str(
                    w.req("kind")?,
                    &["REFERENCE", "TARGET", "NEUTRAL"],
                    &w.field_path("kind"),
                )?;
                parse_bool(w.req("required")?, &w.field_path("required"))?;
                parse_int_range(w.req("weight")?, 0, 1_000_000, &w.field_path("weight"))?;
                parse_sha256_digest(w.req("digest")?, &w.field_path("digest"))?;
                parse_string_bounds(
                    w.req("declaredProvenance")?,
                    Some(1),
                    Some(1_024),
                    &w.field_path("declaredProvenance"),
                )?;
                if let Some(v) = w.req_nullable("git")? {
                    let mut g = StrictObj::new(v, &w.field_path("git"))?;
                    parse_enum_str(
                        g.req("role")?,
                        &["reference", "target", "neutral"],
                        &g.field_path("role"),
                    )?;
                    parse_git_object_id(g.req("commit")?, &g.field_path("commit"))?;
                    parse_git_object_id(g.req("tree")?, &g.field_path("tree"))?;
                    parse_enum_str(
                        g.req("objectFormat")?,
                        &["sha1", "sha256"],
                        &g.field_path("objectFormat"),
                    )?;
                    g.finish()?;
                }
                w.finish()?;
                Ok(())
            })?;
            sc.finish()?;
        }
        {
            let mut ctrl = StrictObj::new(obj.req("controls")?, "controls")?;
            parse_array(
                ctrl.req("executed")?,
                None,
                None,
                "controls.executed",
                |item, p| {
                    let mut e = StrictObj::new(item, p)?;
                    parse_enum_str(
                        e.req("control")?,
                        &[
                            "CONTROL_WITHOUT_CANDIDATE",
                            "REFERENCE_PASS",
                            "REGRESSION_DETECTION",
                            "NEUTRAL_PASS",
                            "STABILITY_REPETITION",
                        ],
                        &e.field_path("control"),
                    )?;
                    parse_enum_str(
                        e.req("status")?,
                        &["EXECUTED", "NOT_EXECUTED"],
                        &e.field_path("status"),
                    )?;
                    parse_int_range(
                        e.req("observations")?,
                        0,
                        MAX_SAFE_INTEGER,
                        &e.field_path("observations"),
                    )?;
                    e.finish()?;
                    Ok(())
                },
            )?;
            let req_v = ctrl.req("requested")?;
            let mut req_ok = false;
            if let Ok(mut r1) = StrictObj::new(req_v, "controls.requested")
                && r1.req("status").ok().and_then(Value::as_str) == Some("NOT_SUPPLIED")
                && r1.finish().is_ok()
            {
                req_ok = true;
            }
            if !req_ok {
                let mut r2 = StrictObj::new(req_v, "controls.requested")?;
                parse_enum_str(
                    r2.req("status")?,
                    &["NO_OBLIGATIONS", "COVERED", "PARTIAL", "NOT_COVERED"],
                    "controls.requested.status",
                )?;
                parse_array(
                    r2.req("obligations")?,
                    None,
                    None,
                    "controls.requested.obligations",
                    |item, p| {
                        let mut o = StrictObj::new(item, p)?;
                        parse_identifier(o.req("id")?, &o.field_path("id"))?;
                        parse_reason_code(o.req("control")?, &o.field_path("control"))?;
                        parse_enum_str(
                            o.req("coverage")?,
                            &["EXECUTED", "NOT_EXECUTED", "UNSUPPORTED"],
                            &o.field_path("coverage"),
                        )?;
                        o.finish()?;
                        Ok(())
                    },
                )?;
                r2.finish()?;
            }
            parse_array(
                ctrl.req("omittedGates")?,
                None,
                None,
                "controls.omittedGates",
                |item, p| {
                    let mut g = StrictObj::new(item, p)?;
                    parse_identifier(g.req("candidateId")?, &g.field_path("candidateId"))?;
                    parse_enum_str(
                        g.req("gate")?,
                        &[
                            "COMPLETENESS",
                            "STABILITY",
                            "DISCOVERY",
                            "REFERENCE",
                            "NEUTRAL",
                            "TARGET_STRENGTH",
                        ],
                        &g.field_path("gate"),
                    )?;
                    parse_array(
                        g.req("reasonCodes")?,
                        None,
                        None,
                        &g.field_path("reasonCodes"),
                        parse_reason_code,
                    )?;
                    g.finish()?;
                    Ok(())
                },
            )?;
            ctrl.finish()?;
        }
        {
            let pv = obj.req("profile")?;
            let mut p_ok = false;
            if let Ok(mut p1) = StrictObj::new(pv, "profile")
                && p1.req("status").ok().and_then(Value::as_str) == Some("NOT_REQUESTED")
                && p1.finish().is_ok()
            {
                p_ok = true;
            }
            if !p_ok {
                let mut p2 = StrictObj::new(pv, "profile")?;
                parse_literal_str(p2.req("status")?, "UNKNOWN_PROFILE", "profile.status")?;
                parse_string_bounds(
                    p2.req("requestedProfileId")?,
                    Some(1),
                    Some(256),
                    "profile.requestedProfileId",
                )?;
                p2.finish()?;
            }
        }
        {
            let mut pol = StrictObj::new(obj.req("policy")?, "policy")?;
            parse_string_bounds(
                pol.req("policyVersion")?,
                Some(1),
                Some(128),
                "policy.policyVersion",
            )?;
            parse_sha256_digest(pol.req("digest")?, "policy.digest")?;
            pol.finish()?;
        }
        {
            let mut cost = StrictObj::new(obj.req("cost")?, "cost")?;
            {
                let mut est = StrictObj::new(cost.req("estimated")?, "cost.estimated")?;
                parse_literal_str(
                    est.req("unit")?,
                    "PROCESS_EXECUTIONS",
                    "cost.estimated.unit",
                )?;
                parse_int_range(
                    est.req("value")?,
                    0,
                    MAX_SAFE_INTEGER,
                    "cost.estimated.value",
                )?;
                parse_literal_str(
                    est.req("basis")?,
                    "RECORDED_CAMPAIGN_SHAPE",
                    "cost.estimated.basis",
                )?;
                parse_array(
                    est.req("assumptions")?,
                    None,
                    None,
                    "cost.estimated.assumptions",
                    |v, p| parse_string_bounds(v, Some(1), Some(2_048), p),
                )?;
                est.finish()?;
            }
            {
                let mut obs = StrictObj::new(cost.req("observed")?, "cost.observed")?;
                parse_literal_str(obs.req("unit")?, "PROCESS_EXECUTIONS", "cost.observed.unit")?;
                parse_int_range(
                    obs.req("executions")?,
                    0,
                    MAX_SAFE_INTEGER,
                    "cost.observed.executions",
                )?;
                if let Some(v) = obs.req_nullable("recordedWallTimeMs")? {
                    parse_finite_nonneg_f64(v).ok_or_else(|| {
                        "cost.observed.recordedWallTimeMs: expected finite non-negative number"
                            .to_string()
                    })?;
                }
                parse_enum_str(
                    obs.req("wallTimeCoverage")?,
                    &["COMPLETE", "PARTIAL", "NOT_RECORDED"],
                    "cost.observed.wallTimeCoverage",
                )?;
                obs.finish()?;
            }
            {
                let mut ex = StrictObj::new(cost.req("execution")?, "cost.execution")?;
                parse_literal_str(ex.req("freshness")?, "UNKNOWN", "cost.execution.freshness")?;
                parse_literal_str(ex.req("cache")?, "NOT_RECORDED", "cost.execution.cache")?;
                ex.finish()?;
            }
            cost.finish()?;
        }
        parse_array(
            obj.req("limitations")?,
            None,
            None,
            "limitations",
            |v, p| parse_string_bounds(v, Some(1), Some(2_048), p),
        )?;
        parse_sha256_digest(obj.req("exportDigest")?, "exportDigest")?;
        obj.finish()?;
        Ok(manifest)
    };
    let manifest =
        validate().map_err(|err| ContractError::with_detail("EVIDENCE_EXPORT_INVALID", err))?;
    assert_manifest_v1_consistent(&manifest)?;
    assert_unique_identifiers(
        value["result"]["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["id"].as_str().unwrap()),
        "EVIDENCE_EXPORT_INCONSISTENT",
    )?;
    assert_unique_identifiers(
        value["scope"]["worlds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["id"].as_str().unwrap()),
        "EVIDENCE_EXPORT_INCONSISTENT",
    )?;
    if let Some(obs) = value["consumerRequest"]
        .as_object()
        .and_then(|c| c["obligations"].as_array())
    {
        assert_unique_identifiers(
            obs.iter().map(|o| o["id"].as_str().unwrap()),
            "EVIDENCE_EXPORT_INCONSISTENT",
        )?;
    }
    Ok(value.clone())
}

pub fn parse_evidence_export_replay_result(value: &Value) -> Result<Value, ContractError> {
    parse_conjunctive_bool_object(
        value,
        &[
            "schemaValid",
            "sourceManifestValid",
            "exportDigestValid",
            "semanticsValid",
        ],
        "EVIDENCE_EXPORT_REPLAY_RESULT_INVALID",
        "EVIDENCE_EXPORT_REPLAY_RESULT_INCONSISTENT",
        "evidenceExportReplayResult",
    )
}
