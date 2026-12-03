//! Complete MCP tool registry: 37 read-only tools by default + 11 opt-in unsafe execution tools
//! (`src/mcp/index.ts:103-750`).

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::sync::Arc;

use contracts_rs::schemas;
use rmcp::model::{JsonObject, MetaObject, Tool, ToolAnnotations};

use crate::schemas as mcp_schemas;

/// SEP-1865 MCP Apps URI for the embedded AssertLedger Proof Card UI.
pub const PROOF_CARD_RESOURCE_URI: &str = "ui://assertledger/proof-card.html";

/// Standard MCP Apps HTML MIME type (SEP-1865).
pub const MCP_APP_MIME_TYPE: &str = "text/html;profile=mcp-app";

/// Identifies one logical tool family; legacy `testforge_*` aliases share the exact same
/// `ToolKind`, schema objects, titles, descriptions, and annotations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolKind {
    // Read-only tools (20 families -> 37 registered tool names)
    QualificationPlan,
    QualificationCi,
    QualificationReplay,
    Explain,
    Analyze,
    Doctor,
    Replay,
    Benchmark,
    BenchmarkReplay,
    BenchmarkAcquireReplay,
    CorpusAllocate,
    CorpusAllocationReplay,
    Profile,
    ProfileReplay,
    ProfileV2,
    ProfileV2Replay,
    Export,
    ExportReplay,
    Provider,
    Schema,

    // Unsafe execution tools (6 families -> 11 registered tool names, opt-in only)
    Qualify,
    DoctorRuntime,
    Check,
    Verify,
    VerifyV3,
    BenchmarkAcquire,
}

impl ToolKind {
    pub const fn is_unsafe(self) -> bool {
        matches!(
            self,
            Self::Qualify
                | Self::DoctorRuntime
                | Self::Check
                | Self::Verify
                | Self::VerifyV3
                | Self::BenchmarkAcquire
        )
    }
}

/// One registered tool entry binding a wire name to its MCP metadata and handler family.
#[derive(Debug, Clone)]
pub struct RegisteredTool {
    pub kind: ToolKind,
    pub tool: Tool,
}

fn read_only_annotations() -> ToolAnnotations {
    ToolAnnotations::from_raw(None, Some(true), Some(false), Some(true), Some(false))
}

fn unsafe_annotations() -> ToolAnnotations {
    ToolAnnotations::from_raw(None, Some(false), Some(true), Some(false), Some(true))
}

fn ui_meta_for_tool(kind: ToolKind, name: &str) -> Option<MetaObject> {
    let has_proof_card_ui = matches!(
        kind,
        ToolKind::Replay
            | ToolKind::QualificationReplay
            | ToolKind::Doctor
            | ToolKind::Provider
            | ToolKind::Verify
            | ToolKind::VerifyV3
            | ToolKind::Check
            | ToolKind::Qualify
            | ToolKind::DoctorRuntime
    );
    if !has_proof_card_ui {
        return None;
    }

    let mut meta = MetaObject::new();
    meta.insert(
        "ui".to_string(),
        serde_json::json!({
            "resourceUri": PROOF_CARD_RESOURCE_URI,
        }),
    );
    if name == "assertledger_provider" {
        meta.insert(
            "com.google.antigravity/ui".to_string(),
            serde_json::json!({
                "entrypoints": [
                    {
                        "type": "aux_pane",
                        "title": "AssertLedger Proof",
                    }
                ],
            }),
        );
    }
    Some(meta)
}

#[allow(clippy::too_many_arguments)]
fn register_one(
    out: &mut Vec<RegisteredTool>,
    kind: ToolKind,
    name: &'static str,
    title: &'static str,
    description: &'static str,
    input_schema: Arc<JsonObject>,
    output_schema: Option<Arc<JsonObject>>,
    annotations: Option<ToolAnnotations>,
) {
    let mut tool = Tool::new(
        Cow::Borrowed(name),
        Cow::Borrowed(description),
        input_schema,
    )
    .with_title(title);
    if let Some(output) = output_schema {
        tool = tool.with_raw_output_schema(output);
    }
    if let Some(ann) = annotations {
        tool = tool.with_annotations(ann);
    }
    if let Some(meta) = ui_meta_for_tool(kind, name) {
        tool = tool.with_meta(meta);
    }
    out.push(RegisteredTool { kind, tool });
}

#[allow(clippy::too_many_arguments)]
fn register_pair(
    out: &mut Vec<RegisteredTool>,
    kind: ToolKind,
    preferred: &'static str,
    legacy: &'static str,
    title: &'static str,
    description: &'static str,
    input_schema: Arc<JsonObject>,
    output_schema: Option<Arc<JsonObject>>,
    annotations: Option<ToolAnnotations>,
) {
    register_one(
        out,
        kind,
        preferred,
        title,
        description,
        Arc::clone(&input_schema),
        output_schema.as_ref().map(Arc::clone),
        annotations.clone(),
    );
    register_one(
        out,
        kind,
        legacy,
        title,
        description,
        input_schema,
        output_schema,
        annotations,
    );
}

/// Builds the active tool registry in exact `src/mcp/index.ts` registration order.
///
/// - When `allow_unsafe_execution == false` (default, ADR-006): registers **37** read-only tools.
/// - When `allow_unsafe_execution == true`: registers **48** tools (37 read-only + 11 unsafe).
pub fn build_tool_registry(allow_unsafe_execution: bool) -> Vec<RegisteredTool> {
    let mut tools = Vec::with_capacity(if allow_unsafe_execution { 48 } else { 37 });

    // 1. assertledger_qualification_plan (read-only, no legacy alias)
    register_one(
        &mut tools,
        ToolKind::QualificationPlan,
        "assertledger_qualification_plan",
        "Seal a qualification plan",
        "Seal operator-owned obligations and discriminant worlds before candidate execution. The plan digest must be anchored outside candidate control.",
        mcp_schemas::qualification_plan_input_schema(),
        Some(mcp_schemas::qualification_plan_output_schema()),
        Some(read_only_annotations()),
    );

    // 2. assertledger_qualification_ci (read-only, no legacy alias)
    register_one(
        &mut tools,
        ToolKind::QualificationCi,
        "assertledger_qualification_ci",
        "Admit signed CI observations",
        "Verify an external observer signature against the operator trust root already sealed in an intact receipt. Require exact commit, base, steps and terminal success. Does not run a pipeline or authorize merge.",
        mcp_schemas::qualification_ci_input_schema(),
        Some(mcp_schemas::contract_output_schema(
            schemas::qualification_receipt_json_schema,
        )),
        Some(read_only_annotations()),
    );

    // 3. assertledger_qualification_replay (read-only, no legacy alias)
    register_one(
        &mut tools,
        ToolKind::QualificationReplay,
        "assertledger_qualification_replay",
        "Replay scoped qualification",
        "Recompute receipt integrity, completeness, decision and optional domain. Does not execute tests or authenticate the producer.",
        mcp_schemas::qualification_replay_input_schema(),
        Some(mcp_schemas::contract_output_schema(
            schemas::qualification_replay_result_json_schema,
        )),
        Some(read_only_annotations()),
    );

    // 4. assertledger_qualify (UNSAFE opt-in only, no legacy alias)
    if allow_unsafe_execution {
        register_one(
            &mut tools,
            ToolKind::Qualify,
            "assertledger_qualify",
            "Execute scoped orchestration qualification",
            "DANGEROUS: execute operator-sealed actions and candidate code in explicitly UNSANDBOXED trusted-local workspaces. Reports each covered and open obligation; never authorizes merge.",
            mcp_schemas::wrapper_input_schema(
                "request",
                schemas::qualification_execution_request_json_schema,
            ),
            Some(mcp_schemas::contract_output_schema(
                schemas::qualification_receipt_json_schema,
            )),
            Some(unsafe_annotations()),
        );
    }

    // 5. assertledger_explain / testforge_explain
    register_pair(
        &mut tools,
        ToolKind::Explain,
        "assertledger_explain",
        "testforge_explain",
        "Explain evidence reason codes",
        "Return versioned guidance and safe next actions without changing any verdict or executing code.",
        mcp_schemas::explain_input_schema(),
        Some(mcp_schemas::diagnostic_report_output_schema()),
        Some(read_only_annotations()),
    );

    // 6. assertledger_analyze / testforge_analyze (annotations omitted per src/mcp/index.ts:213-218)
    register_pair(
        &mut tools,
        ToolKind::Analyze,
        "assertledger_analyze",
        "testforge_analyze",
        "Analyze a repository",
        "Produce deterministic repository context for test generation.",
        mcp_schemas::root_only_input_schema(),
        Some(mcp_schemas::contract_output_schema(
            schemas::repository_analysis_json_schema,
        )),
        None,
    );

    // 7. assertledger_doctor / testforge_doctor
    register_pair(
        &mut tools,
        ToolKind::Doctor,
        "assertledger_doctor",
        "testforge_doctor",
        "Inspect repository readiness",
        "Return a static AssertLedger initialization plan without writing files or executing repository code. Optional framework selects the test framework; exclude names entries to leave out of the inventory at any depth.",
        mcp_schemas::static_doctor_input_schema(),
        Some(mcp_schemas::doctor_output_schema()),
        Some(read_only_annotations()),
    );

    // 8-12. Opt-in UNSAFE execution tools
    if allow_unsafe_execution {
        register_pair(
            &mut tools,
            ToolKind::DoctorRuntime,
            "assertledger_doctor_runtime",
            "testforge_doctor_runtime",
            "Check the controlled Node runtime",
            "UNSANDBOXED trusted-local: check the generated node:test runtime with controlled synthetic probes. Does not run repository tests or prove campaign evidence. Available only with server-operator authorization.",
            mcp_schemas::root_only_input_schema(),
            Some(mcp_schemas::runtime_doctor_output_schema()),
            Some(unsafe_annotations()),
        );

        register_pair(
            &mut tools,
            ToolKind::Check,
            "assertledger_check",
            "testforge_check",
            "Qualify a committed regression test",
            "UNSANDBOXED trusted-local: execute the same node:test candidate on fixed, buggy and declared neutral Git revisions. Publish evidence in a new repository-relative directory. Available only with server-operator authorization.",
            mcp_schemas::check_input_schema(),
            Some(mcp_schemas::contract_output_schema(
                schemas::evidence_manifest_json_schema,
            )),
            Some(unsafe_annotations()),
        );

        register_pair(
            &mut tools,
            ToolKind::Verify,
            "assertledger_verify",
            "testforge_verify",
            "Verify candidate tests",
            "DANGEROUS: execute untrusted candidate code locally, then deterministically evaluate the evidence. This tool exists only when enabled by the server operator.",
            mcp_schemas::wrapper_input_schema("request", schemas::verification_request_json_schema),
            Some(mcp_schemas::contract_output_schema(
                schemas::evidence_manifest_json_schema,
            )),
            Some(unsafe_annotations()),
        );

        register_pair(
            &mut tools,
            ToolKind::VerifyV3,
            "assertledger_verify_v3",
            "testforge_verify_v3",
            "Verify v3 candidate tests",
            "DANGEROUS: execute untrusted candidate code locally, then deterministically evaluate the evidence. This tool exists only when enabled by the server operator.",
            mcp_schemas::wrapper_input_schema(
                "request",
                schemas::verification_request_v3_json_schema,
            ),
            Some(mcp_schemas::contract_output_schema(
                schemas::evidence_manifest_v3_json_schema,
            )),
            Some(unsafe_annotations()),
        );

        register_pair(
            &mut tools,
            ToolKind::BenchmarkAcquire,
            "assertledger_benchmark_acquire",
            "testforge_benchmark_acquire",
            "Acquire phase-aware benchmark evidence",
            "DANGEROUS: execute a fresh verification campaign and strict phase-aware benchmark runs in UNSANDBOXED trusted-local workspaces. This tool exists only when enabled by the server operator.",
            mcp_schemas::wrapper_input_schema(
                "request",
                schemas::agentic_benchmark_acquisition_request_json_schema,
            ),
            Some(mcp_schemas::contract_output_schema(
                schemas::agentic_benchmark_acquisition_result_json_schema,
            )),
            Some(unsafe_annotations()),
        );
    }

    // 13. assertledger_replay / testforge_replay (annotations omitted per src/mcp/index.ts:428-434)
    register_pair(
        &mut tools,
        ToolKind::Replay,
        "assertledger_replay",
        "testforge_replay",
        "Replay evidence",
        "Strictly validate an evidence manifest, then independently replay its integrity seals and deterministic decision semantics.",
        mcp_schemas::wrapper_input_schema("manifest", schemas::evidence_manifest_json_schema),
        Some(mcp_schemas::contract_output_schema(
            schemas::replay_result_json_schema,
        )),
        None,
    );

    // 14. assertledger_benchmark / testforge_benchmark
    register_pair(
        &mut tools,
        ToolKind::Benchmark,
        "assertledger_benchmark",
        "testforge_benchmark",
        "Derive an Agentic Benchmark Artifact",
        "Deterministically summarize declared cold/warm phased measurements without changing the source VERIFIED decision.",
        mcp_schemas::wrapper_input_schema(
            "request",
            schemas::agentic_benchmark_request_json_schema,
        ),
        Some(mcp_schemas::contract_output_schema(
            schemas::agentic_benchmark_artifact_json_schema,
        )),
        Some(read_only_annotations()),
    );

    // 15. assertledger_benchmark_replay / testforge_benchmark_replay
    register_pair(
        &mut tools,
        ToolKind::BenchmarkReplay,
        "assertledger_benchmark_replay",
        "testforge_benchmark_replay",
        "Replay an Agentic Benchmark Artifact",
        "Strictly validate and independently replay benchmark source binding, digests, scope, and summary semantics.",
        mcp_schemas::wrapper_input_schema(
            "artifact",
            schemas::agentic_benchmark_artifact_json_schema,
        ),
        Some(mcp_schemas::contract_output_schema(
            schemas::agentic_benchmark_replay_result_json_schema,
        )),
        Some(read_only_annotations()),
    );

    // 16. assertledger_benchmark_acquire_replay / testforge_benchmark_acquire_replay
    register_pair(
        &mut tools,
        ToolKind::BenchmarkAcquireReplay,
        "assertledger_benchmark_acquire_replay",
        "testforge_benchmark_acquire_replay",
        "Replay benchmark acquisition evidence",
        "Strictly replay the acquisition source, artifact, context, digest, and status bindings without executing code.",
        mcp_schemas::wrapper_input_schema(
            "result",
            schemas::agentic_benchmark_acquisition_result_json_schema,
        ),
        Some(mcp_schemas::contract_output_schema(
            schemas::agentic_benchmark_acquisition_replay_result_json_schema,
        )),
        Some(read_only_annotations()),
    );

    // 17. assertledger_corpus_allocate / testforge_corpus_allocate
    register_pair(
        &mut tools,
        ToolKind::CorpusAllocate,
        "assertledger_corpus_allocate",
        "testforge_corpus_allocate",
        "Create a deterministic corpus allocation",
        "Assign declared case identifiers to calibration and holdout partitions using the versioned SHA-256 allocation algorithm.",
        mcp_schemas::wrapper_input_schema(
            "request",
            schemas::agentic_corpus_allocation_request_json_schema,
        ),
        Some(mcp_schemas::contract_output_schema(
            schemas::agentic_corpus_allocation_json_schema,
        )),
        Some(read_only_annotations()),
    );

    // 18. assertledger_corpus_allocation_replay / testforge_corpus_allocation_replay
    register_pair(
        &mut tools,
        ToolKind::CorpusAllocationReplay,
        "assertledger_corpus_allocation_replay",
        "testforge_corpus_allocation_replay",
        "Replay a corpus allocation",
        "Strictly recompute the allocation digest, source ordering, assignment scores, and partition semantics.",
        mcp_schemas::wrapper_input_schema(
            "allocation",
            schemas::agentic_corpus_allocation_json_schema,
        ),
        Some(mcp_schemas::contract_output_schema(
            schemas::agentic_corpus_allocation_replay_result_json_schema,
        )),
        Some(read_only_annotations()),
    );

    // 19. assertledger_profile / testforge_profile
    register_pair(
        &mut tools,
        ToolKind::Profile,
        "assertledger_profile",
        "testforge_profile",
        "Derive an Agentic Test Profile",
        "Derive a deterministic hardening-test evidence and latency profile from a replay-valid AssertLedger manifest.",
        mcp_schemas::wrapper_input_schema("request", schemas::agentic_profile_request_json_schema),
        Some(mcp_schemas::contract_output_schema(
            schemas::agentic_profile_report_json_schema,
        )),
        Some(read_only_annotations()),
    );

    // 20. assertledger_profile_replay / testforge_profile_replay
    register_pair(
        &mut tools,
        ToolKind::ProfileReplay,
        "assertledger_profile_replay",
        "testforge_profile_replay",
        "Replay an Agentic Test Profile",
        "Strictly validate and independently replay a self-contained Agentic Test Profile report.",
        mcp_schemas::wrapper_input_schema("report", schemas::agentic_profile_report_json_schema),
        Some(mcp_schemas::contract_output_schema(
            schemas::agentic_profile_replay_result_json_schema,
        )),
        Some(read_only_annotations()),
    );

    // 21. assertledger_profile_v2 / testforge_profile_v2
    register_pair(
        &mut tools,
        ToolKind::ProfileV2,
        "assertledger_profile_v2",
        "testforge_profile_v2",
        "Derive an Agentic Test Profile v2",
        "Derive a deterministic strength and warm-cost profile from a replay-valid benchmark artifact without changing VERIFIED.",
        mcp_schemas::wrapper_input_schema(
            "request",
            schemas::agentic_profile_request_v2_json_schema,
        ),
        Some(mcp_schemas::contract_output_schema(
            schemas::agentic_profile_report_v2_json_schema,
        )),
        Some(read_only_annotations()),
    );

    // 22. assertledger_profile_v2_replay / testforge_profile_v2_replay
    register_pair(
        &mut tools,
        ToolKind::ProfileV2Replay,
        "assertledger_profile_v2_replay",
        "testforge_profile_v2_replay",
        "Replay an Agentic Test Profile v2",
        "Strictly validate and replay benchmark binding, policy, report digest, and Profile v2 semantics.",
        mcp_schemas::wrapper_input_schema("report", schemas::agentic_profile_report_v2_json_schema),
        Some(mcp_schemas::contract_output_schema(
            schemas::agentic_profile_replay_result_v2_json_schema,
        )),
        Some(read_only_annotations()),
    );

    // 23. assertledger_export / testforge_export
    register_pair(
        &mut tools,
        ToolKind::Export,
        "assertledger_export",
        "testforge_export",
        "Export AssertLedger evidence",
        "Export a replay-valid AssertLedger manifest as typed evidence that separates result, integrity, authenticity, environment, confidence, controls, and cost. Consumers decide admissibility.",
        mcp_schemas::wrapper_input_schema("request", schemas::evidence_export_request_json_schema),
        Some(mcp_schemas::contract_output_schema(
            schemas::evidence_export_json_schema,
        )),
        Some(read_only_annotations()),
    );

    // 24. assertledger_export_replay / testforge_export_replay
    register_pair(
        &mut tools,
        ToolKind::ExportReplay,
        "assertledger_export_replay",
        "testforge_export_replay",
        "Replay an AssertLedger evidence export",
        "Strictly validate a self-contained evidence export and recompute it from its embedded source manifest.",
        mcp_schemas::wrapper_input_schema("evidenceExport", schemas::evidence_export_json_schema),
        Some(mcp_schemas::contract_output_schema(
            schemas::evidence_export_replay_result_json_schema,
        )),
        Some(read_only_annotations()),
    );

    // 25. assertledger_provider / testforge_provider
    register_pair(
        &mut tools,
        ToolKind::Provider,
        "assertledger_provider",
        "testforge_provider",
        "Describe the AssertLedger evidence provider",
        "Return the provider version, source revision, announced capabilities, formats, cost model, and limits. Announced capabilities never prove that a control ran.",
        mcp_schemas::provider_input_schema(),
        Some(mcp_schemas::contract_output_schema(
            schemas::evidence_provider_manifest_json_schema,
        )),
        Some(read_only_annotations()),
    );

    // 26. assertledger_schema / testforge_schema (no outputSchema, no annotations per src/mcp/index.ts:741-745)
    register_pair(
        &mut tools,
        ToolKind::Schema,
        "assertledger_schema",
        "testforge_schema",
        "Get an AssertLedger schema",
        "Return a versioned JSON Schema used by AssertLedger.",
        mcp_schemas::schema_input_schema(),
        None,
        None,
    );

    tools
}
