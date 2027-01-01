//! JSON Schema builders for all 48 MCP tools (`src/mcp/index.ts`).
//!
//! Uses Wave 0's frozen `assertledger-contracts` schemas directly (zero `schemars` divergence, ADR-007)
//! and strips top-level `$id` in `mcp_output_schema` matching `src/mcp/index.ts:64-66`.

use std::sync::Arc;

use assertledger_contracts::schemas;
use rmcp::model::JsonObject;
use serde_json::{Map, Value, json};

/// Exact 36 schema names accepted by `assertledger_schema` / `testforge_schema`
/// (`src/mcp/index.ts:702-739`).
pub const MCP_SCHEMA_NAMES: &[&str] = &[
    "qualification-plan",
    "qualification-execution-request",
    "qualification-receipt",
    "qualification-replay-result",
    "agentic-corpus-allocation-request",
    "agentic-corpus-allocation",
    "agentic-corpus-allocation-replay-result",
    "agentic-corpus-allocation-commitment",
    "agentic-corpus-allocation-reveal",
    "agentic-corpus-allocation-commitment-replay-result",
    "agentic-corpus-experiment-plan",
    "agentic-corpus-experiment-plan-replay-result",
    "agentic-corpus-experiment-request",
    "agentic-corpus-experiment-artifact",
    "agentic-corpus-experiment-replay-request",
    "agentic-corpus-experiment-replay-result",
    "agentic-benchmark-request",
    "agentic-benchmark-artifact",
    "agentic-benchmark-replay-result",
    "agentic-benchmark-acquisition-request",
    "agentic-benchmark-acquisition-result",
    "agentic-benchmark-acquisition-replay-result",
    "agentic-profile-request",
    "agentic-profile-report",
    "agentic-profile-replay-result",
    "agentic-profile-request-v2",
    "agentic-profile-report-v2",
    "agentic-profile-replay-result-v2",
    "verification-request",
    "repository-analysis",
    "evidence-manifest",
    "replay-result",
    "evidence-provider-manifest",
    "evidence-export-request",
    "evidence-export",
    "evidence-export-replay-result",
];

fn into_arc_object(value: Value) -> Arc<JsonObject> {
    match value {
        Value::Object(map) => Arc::new(map),
        _ => Arc::new(Map::new()),
    }
}

/// Port of `mcpOutputSchema(schema)` (`src/mcp/index.ts:64-66`):
/// strips top-level `$id` while keeping `$schema` and all other keys intact.
pub fn mcp_output_schema(mut schema: Value) -> Arc<JsonObject> {
    if let Some(obj) = schema.as_object_mut() {
        obj.shift_remove("$id");
    }
    into_arc_object(schema)
}

/// Strips top-level `$schema` and `$id` when embedding a contract schema as a property inside a
/// wrapper object schema (mirrors Zod's `z.strictObject({ prop: ContractSchema })`).
fn embedded_subschema(mut schema: Value) -> Value {
    if let Some(obj) = schema.as_object_mut() {
        obj.shift_remove("$schema");
        obj.shift_remove("$id");
    }
    schema
}

/// Builds a JSON Schema 2020-12 strict object schema (`additionalProperties: false`).
pub fn strict_object_schema(properties: Vec<(&str, Value)>, required: &[&str]) -> Arc<JsonObject> {
    let mut props = Map::new();
    for (key, schema) in properties {
        props.insert(key.to_string(), schema);
    }

    let mut root = Map::new();
    root.insert(
        "$schema".to_string(),
        Value::String("https://json-schema.org/draft/2020-12/schema".to_string()),
    );
    root.insert("type".to_string(), Value::String("object".to_string()));
    root.insert("properties".to_string(), Value::Object(props));
    if !required.is_empty() {
        root.insert(
            "required".to_string(),
            Value::Array(
                required
                    .iter()
                    .map(|name| Value::String((*name).to_string()))
                    .collect(),
            ),
        );
    }
    root.insert("additionalProperties".to_string(), Value::Bool(false));
    Arc::new(root)
}

fn load_schema(loader: fn() -> Result<Value, String>) -> Value {
    loader().unwrap_or_else(|_| json!({ "type": "object" }))
}

pub fn wrapper_input_schema(prop: &str, loader: fn() -> Result<Value, String>) -> Arc<JsonObject> {
    strict_object_schema(
        vec![(prop, embedded_subschema(load_schema(loader)))],
        &[prop],
    )
}

pub fn contract_output_schema(loader: fn() -> Result<Value, String>) -> Arc<JsonObject> {
    mcp_output_schema(load_schema(loader))
}

pub fn qualification_plan_input_schema() -> Arc<JsonObject> {
    wrapper_input_schema("plan", schemas::qualification_plan_json_schema)
}

pub fn qualification_plan_output_schema() -> Arc<JsonObject> {
    strict_object_schema(
        vec![
            (
                "plan",
                embedded_subschema(load_schema(schemas::qualification_plan_json_schema)),
            ),
            ("planDigest", json!({ "type": "string" })),
        ],
        &["plan", "planDigest"],
    )
}

pub fn qualification_ci_observation_subschema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "protocolVersion": { "type": "string", "const": "1.0.0" },
            "provider": { "type": "string", "const": "bitbucket-pipelines" },
            "repositoryId": { "type": "string", "minLength": 1, "maxLength": 512 },
            "observerId": { "type": "string", "minLength": 1, "maxLength": 128 },
            "commit": { "type": "string", "minLength": 1, "maxLength": 128 },
            "baseCommit": { "type": "string", "minLength": 1, "maxLength": 128 },
            "candidateDigest": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" },
            "inputDigest": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" },
            "planDigest": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" },
            "pipelineId": { "type": "string", "minLength": 1, "maxLength": 256 },
            "pipelineUrl": { "type": "string", "minLength": 1, "maxLength": 2048 },
            "steps": {
                "type": "array",
                "minItems": 1,
                "maxItems": 1000,
                "items": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string", "minLength": 1, "maxLength": 128 },
                        "commandDigest": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" },
                        "commit": { "type": "string", "minLength": 1, "maxLength": 128 },
                        "result": { "type": "string", "enum": ["PASSED", "FAILED", "STOPPED", "ERROR"] }
                    },
                    "required": ["id", "commandDigest", "commit", "result"],
                    "additionalProperties": false
                }
            },
            "terminalResult": { "type": "string", "enum": ["PASSED", "FAILED", "STOPPED", "ERROR"] },
            "signature": { "type": "string", "minLength": 1, "maxLength": 512 }
        },
        "required": [
            "protocolVersion",
            "provider",
            "repositoryId",
            "observerId",
            "commit",
            "baseCommit",
            "candidateDigest",
            "inputDigest",
            "planDigest",
            "pipelineId",
            "pipelineUrl",
            "steps",
            "terminalResult",
            "signature"
        ],
        "additionalProperties": false
    })
}

pub fn qualification_ci_input_schema() -> Arc<JsonObject> {
    strict_object_schema(
        vec![
            (
                "receipt",
                embedded_subschema(load_schema(schemas::qualification_receipt_json_schema)),
            ),
            ("observation", qualification_ci_observation_subschema()),
        ],
        &["receipt", "observation"],
    )
}

pub fn qualification_expected_domain_subschema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "planDigest": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" },
            "candidateDigest": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" },
            "inputDigest": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" },
            "commit": { "type": "string", "minLength": 1, "maxLength": 128 },
            "baseCommit": { "type": "string", "minLength": 1, "maxLength": 128 },
            "mechanismDigest": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" }
        },
        "required": ["planDigest", "candidateDigest", "inputDigest", "commit", "baseCommit"],
        "additionalProperties": false
    })
}

pub fn qualification_replay_input_schema() -> Arc<JsonObject> {
    strict_object_schema(
        vec![
            (
                "receipt",
                embedded_subschema(load_schema(schemas::qualification_receipt_json_schema)),
            ),
            ("expectedDomain", qualification_expected_domain_subschema()),
        ],
        &["receipt"],
    )
}

pub fn explain_input_schema() -> Arc<JsonObject> {
    strict_object_schema(
        vec![(
            "codes",
            json!({
                "type": "array",
                "maxItems": 128,
                "items": {
                    "type": "string",
                    "pattern": "^[A-Z][A-Z0-9_]{0,95}$"
                }
            }),
        )],
        &["codes"],
    )
}

pub fn diagnostic_report_output_schema() -> Arc<JsonObject> {
    strict_object_schema(
        vec![
            (
                "catalogueVersion",
                json!({ "type": "string", "const": "1.0.0" }),
            ),
            (
                "diagnostics",
                json!({
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "code": { "type": "string", "pattern": "^[A-Z][A-Z0-9_]{0,95}$" },
                            "known": { "type": "boolean" },
                            "severity": { "type": "string", "enum": ["info", "blocker", "error", "limitation"] },
                            "explanation": { "type": "string", "minLength": 1 },
                            "nextAction": { "type": "string", "minLength": 1 }
                        },
                        "required": ["code", "known", "severity", "explanation", "nextAction"],
                        "additionalProperties": false
                    }
                }),
            ),
        ],
        &["catalogueVersion", "diagnostics"],
    )
}

pub fn root_only_input_schema() -> Arc<JsonObject> {
    strict_object_schema(
        vec![("root", json!({ "type": "string", "minLength": 1 }))],
        &["root"],
    )
}

pub fn static_doctor_input_schema() -> Arc<JsonObject> {
    strict_object_schema(
        vec![
            ("root", json!({ "type": "string", "minLength": 1 })),
            (
                "exclude",
                json!({
                    "type": "array",
                    "maxItems": 1000,
                    "items": { "type": "string" }
                }),
            ),
            ("framework", json!({ "type": "string", "minLength": 1 })),
        ],
        &["root"],
    )
}

pub fn doctor_output_schema() -> Arc<JsonObject> {
    let v1 = embedded_subschema(load_schema(schemas::repository_init_result_json_schema));
    let v2 = embedded_subschema(load_schema(schemas::repository_init_result_v2_json_schema));
    let v3 = embedded_subschema(load_schema(schemas::repository_init_result_v3_json_schema));
    into_arc_object(json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "anyOf": [v1, v2, v3]
    }))
}

fn runtime_doctor_check_schema(reason_codes: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": {
            "id": {
                "type": "string",
                "enum": [
                    "authorization",
                    "configuration",
                    "adapter",
                    "executable",
                    "dependencies",
                    "temporary-workspace",
                    "synthetic-preflight",
                    "repository-campaign"
                ]
            },
            "status": { "type": "string", "enum": ["PASS", "BLOCKED", "LIMITATION"] },
            "reasonCode": {
                "anyOf": [
                    { "type": "string", "enum": reason_codes },
                    { "type": "null" }
                ]
            },
            "summary": { "type": "string", "minLength": 1 },
            "nextAction": {
                "anyOf": [
                    { "type": "string", "minLength": 1 },
                    { "type": "null" }
                ]
            }
        },
        "required": ["id", "status", "reasonCode", "summary", "nextAction"],
        "additionalProperties": false
    })
}

pub fn runtime_doctor_output_schema() -> Arc<JsonObject> {
    let v1_codes = assertledger_contracts::runtime_doctor::RUNTIME_DOCTOR_REASON_CODES_V1;
    let v2_codes = assertledger_contracts::runtime_doctor::RUNTIME_DOCTOR_REASON_CODES_V2;
    let v1 = json!({
        "type": "object",
        "properties": {
            "schemaVersion": { "type": "string", "const": "1.0.0" },
            "status": { "type": "string", "enum": ["READY", "BLOCKED"] },
            "executionMode": { "type": "string", "const": "UNSANDBOXED_TRUSTED_LOCAL" },
            "repositoryRoot": { "type": "string", "minLength": 1 },
            "adapter": { "anyOf": [{ "type": "string", "const": "node:test" }, { "type": "null" }] },
            "nodeVersion": { "anyOf": [{ "type": "string", "minLength": 1 }, { "type": "null" }] },
            "checks": { "type": "array", "minItems": 2, "items": runtime_doctor_check_schema(v1_codes) },
            "reasonCodes": { "type": "array", "items": { "type": "string", "enum": v1_codes } },
            "limitations": {
                "type": "array",
                "minItems": 1,
                "maxItems": 1,
                "items": {
                    "type": "string",
                    "const": "Runtime doctor uses controlled synthetic node:test probes and does not run repository tests or prove campaign evidence."
                }
            }
        },
        "required": ["schemaVersion", "status", "executionMode", "repositoryRoot", "adapter", "nodeVersion", "checks", "reasonCodes", "limitations"],
        "additionalProperties": false
    });
    let v2 = json!({
        "type": "object",
        "properties": {
            "schemaVersion": { "type": "string", "const": "2.0.0" },
            "status": { "type": "string", "enum": ["READY", "BLOCKED"] },
            "executionMode": { "type": "string", "const": "UNSANDBOXED_TRUSTED_LOCAL" },
            "repositoryRoot": { "type": "string", "minLength": 1 },
            "adapter": { "anyOf": [{ "type": "string", "const": "bun:test" }, { "type": "null" }] },
            "nodeVersion": { "type": "null" },
            "bunVersion": { "anyOf": [{ "type": "string", "minLength": 1 }, { "type": "null" }] },
            "checks": { "type": "array", "minItems": 2, "items": runtime_doctor_check_schema(v2_codes) },
            "reasonCodes": { "type": "array", "items": { "type": "string", "enum": v2_codes } },
            "limitations": {
                "type": "array",
                "minItems": 1,
                "maxItems": 1,
                "items": {
                    "type": "string",
                    "const": "Runtime doctor uses controlled synthetic Bun callback probes and does not run repository tests or prove campaign evidence."
                }
            }
        },
        "required": ["schemaVersion", "status", "executionMode", "repositoryRoot", "adapter", "nodeVersion", "bunVersion", "checks", "reasonCodes", "limitations"],
        "additionalProperties": false
    });
    into_arc_object(json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "anyOf": [v1, v2]
    }))
}

pub fn check_input_schema() -> Arc<JsonObject> {
    strict_object_schema(
        vec![
            ("repository", json!({ "type": "string", "minLength": 1 })),
            ("before", json!({ "type": "string", "minLength": 1 })),
            ("after", json!({ "type": "string", "minLength": 1 })),
            ("neutral", json!({ "type": "string", "minLength": 1 })),
            ("neutralReason", json!({ "type": "string", "minLength": 1 })),
            ("test", json!({ "type": "string", "minLength": 1 })),
            (
                "baseTests",
                json!({
                    "type": "array",
                    "minItems": 1,
                    "items": { "type": "string", "minLength": 1 }
                }),
            ),
            ("out", json!({ "type": "string", "minLength": 1 })),
        ],
        &[
            "repository",
            "before",
            "neutral",
            "neutralReason",
            "test",
            "baseTests",
            "out",
        ],
    )
}

pub fn provider_input_schema() -> Arc<JsonObject> {
    strict_object_schema(vec![], &[])
}

pub fn schema_input_schema() -> Arc<JsonObject> {
    strict_object_schema(
        vec![(
            "name",
            json!({
                "type": "string",
                "enum": MCP_SCHEMA_NAMES
            }),
        )],
        &["name"],
    )
}
