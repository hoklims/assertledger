use std::borrow::Cow;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Worktree cleanliness captured when a build's source revision was recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WorktreeState {
    Clean,
    Dirty,
}

/// Source revision schema from `EvidenceProviderManifestSchema.shape.provider.shape.sourceRevision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SourceRevision {
    Recorded {
        commit: Cow<'static, str>,
        worktree: WorktreeState,
    },
    Unknown,
}

// Generated at compile time by `build.rs` from `../../dist/build-info.json` using the exact same
// rules as `src/build-info.ts`. Exposes `pub const ASSERTLEDGER_SOURCE_REVISION: SourceRevision`.
include!(concat!(env!("OUT_DIR"), "/assertledger_source_revision.rs"));

/// Matches `GitObjectIdSchema = z.string().regex(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/)`.
pub fn is_valid_git_object_id(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64)
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates a JSON value strictly against `EvidenceSourceRevisionSchema`.
pub fn validate_source_revision_value(value: &Value) -> Option<SourceRevision> {
    let map = value.as_object()?;
    match map.get("status").and_then(Value::as_str)? {
        "UNKNOWN" => {
            if map.len() == 1 {
                Some(SourceRevision::Unknown)
            } else {
                None
            }
        }
        "RECORDED" => {
            if map.len() != 3 {
                return None;
            }
            let commit = map.get("commit").and_then(Value::as_str)?;
            if !is_valid_git_object_id(commit) {
                return None;
            }
            let worktree = match map.get("worktree").and_then(Value::as_str)? {
                "CLEAN" => WorktreeState::Clean,
                "DIRTY" => WorktreeState::Dirty,
                _ => return None,
            };
            Some(SourceRevision::Recorded {
                commit: Cow::Owned(commit.to_owned()),
                worktree,
            })
        }
        _ => None,
    }
}

/// Parses a `build-info.json` document using the exact fallback semantics of `src/build-info.ts`.
pub fn parse_source_revision(raw_json: &str) -> SourceRevision {
    let Ok(document) = serde_json::from_str::<Value>(raw_json) else {
        return SourceRevision::Unknown;
    };
    let Some(source_revision) = document
        .as_object()
        .and_then(|obj| obj.get("sourceRevision"))
    else {
        return SourceRevision::Unknown;
    };
    validate_source_revision_value(source_revision).unwrap_or(SourceRevision::Unknown)
}

/// Reads the source revision recorded by `scripts/write-build-info.ts`.
///
/// A missing file, unreadable JSON, or an invalid record stays `SourceRevision::Unknown`
/// rather than borrowing the current checkout's revision.
pub fn read_source_revision(path: impl AsRef<Path>) -> SourceRevision {
    match fs::read_to_string(path) {
        Ok(raw) => parse_source_revision(&raw),
        Err(_) => SourceRevision::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
    }

    fn unique_temp_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!(
            "assertledger-build-info-rs-{label}-{}-{nanos}.json",
            std::process::id()
        ))
    }

    #[test]
    fn constant_matches_disk_build_info_json() {
        let from_disk = read_source_revision(repo_root().join("dist").join("build-info.json"));
        assert_eq!(ASSERTLEDGER_SOURCE_REVISION, from_disk);
    }

    #[test]
    fn matches_compiled_dist_build_info_js_constant() -> Result<(), Box<dyn Error>> {
        let root = repo_root();
        let dist_build_info = root.join("dist").join("build-info.js");
        if !dist_build_info.is_file() {
            return Ok(());
        }

        let output = Command::new("node")
            .current_dir(&root)
            .args([
                "--input-type=module",
                "-e",
                "import { ASSERTLEDGER_SOURCE_REVISION } from './dist/build-info.js'; process.stdout.write(JSON.stringify(ASSERTLEDGER_SOURCE_REVISION));",
            ])
            .output()?;

        assert!(
            output.status.success(),
            "node failed with status {:?}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let ts_json = String::from_utf8(output.stdout)?;
        let rust_json = serde_json::to_string(&ASSERTLEDGER_SOURCE_REVISION)?;
        assert_eq!(rust_json, ts_json);
        Ok(())
    }

    #[test]
    fn matches_compiled_dist_build_info_js_read_source_revision_on_temp_files()
    -> Result<(), Box<dyn Error>> {
        let root = repo_root();
        let sha1 = "c".repeat(40);
        let sha256 = "0123456789abcdef".repeat(4);

        let missing_path = unique_temp_path("parity-missing");
        let temp_cases: Vec<(PathBuf, Option<String>)> = vec![
            (missing_path, None),
            (unique_temp_path("parity-bad-json"), Some("{not json".into())),
            (
                unique_temp_path("parity-head"),
                Some(r#"{"sourceRevision":{"status":"RECORDED","commit":"HEAD","worktree":"CLEAN"}}"#.into()),
            ),
            (
                unique_temp_path("parity-extra-key"),
                Some(format!(
                    r#"{{"sourceRevision":{{"status":"RECORDED","commit":"{sha1}","worktree":"CLEAN","extra":1}}}}"#
                )),
            ),
            (
                unique_temp_path("parity-unknown-extra"),
                Some(r#"{"sourceRevision":{"status":"UNKNOWN","extra":true}}"#.into()),
            ),
            (
                unique_temp_path("parity-sha1"),
                Some(format!(
                    r#"{{"sourceRevision":{{"status":"RECORDED","commit":"{sha1}","worktree":"CLEAN"}},"ignored":true}}"#
                )),
            ),
            (
                unique_temp_path("parity-sha256"),
                Some(format!(
                    r#"{{"sourceRevision":{{"status":"RECORDED","commit":"{sha256}","worktree":"DIRTY"}}}}"#
                )),
            ),
        ];

        for (path, content) in &temp_cases {
            if let Some(body) = content {
                fs::write(path, body)?;
            }
        }

        let rust_expected_inputs: Vec<SourceRevision> = vec![
            SourceRevision::Unknown,
            SourceRevision::Unknown,
            SourceRevision::Unknown,
            SourceRevision::Unknown,
            SourceRevision::Unknown,
            SourceRevision::Recorded {
                commit: Cow::Owned(sha1),
                worktree: WorktreeState::Clean,
            },
            SourceRevision::Recorded {
                commit: Cow::Owned(sha256),
                worktree: WorktreeState::Dirty,
            },
        ];

        let mut rust_values = Vec::with_capacity(temp_cases.len());
        for (idx, ((path, _), expected)) in temp_cases
            .iter()
            .zip(rust_expected_inputs.iter())
            .enumerate()
        {
            let rust_val = read_source_revision(path);
            assert_eq!(&rust_val, expected, "rust mismatch on case {idx}");
            rust_values.push(rust_val);
        }

        let dist_build_info = root.join("dist").join("build-info.js");
        if !dist_build_info.is_file() {
            for (path, content) in &temp_cases {
                if content.is_some() {
                    let _ = fs::remove_file(path);
                }
            }
            return Ok(());
        }

        let script = r#"
import { pathToFileURL } from "node:url";
import { readSourceRevision } from "./dist/build-info.js";
const results = process.argv.slice(1).map((p) => readSourceRevision(pathToFileURL(p)));
process.stdout.write(JSON.stringify(results));
"#;

        let mut command = Command::new("node");
        command
            .current_dir(&root)
            .args(["--input-type=module", "-e", script]);
        for (path, _) in &temp_cases {
            command.arg(path);
        }
        let output = command.output();

        for (path, content) in &temp_cases {
            if content.is_some() {
                let _ = fs::remove_file(path);
            }
        }

        let output = output?;
        assert!(
            output.status.success(),
            "node failed with status {:?}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let ts_results: Vec<Value> = serde_json::from_slice(&output.stdout)?;
        assert_eq!(ts_results.len(), temp_cases.len());

        for (idx, rust_val) in rust_values.iter().enumerate() {
            assert_eq!(
                serde_json::to_value(rust_val)?,
                ts_results[idx],
                "TS/Rust parity mismatch on case {idx}"
            );
        }

        Ok(())
    }

    #[test]
    fn accepts_valid_sha1_sha256_and_outer_extra_fields() {
        let sha1 = "a".repeat(40);
        let sha256 = "f".repeat(64);

        assert_eq!(
            parse_source_revision(&format!(
                r#"{{"sourceRevision":{{"status":"RECORDED","commit":"{sha1}","worktree":"DIRTY"}},"meta":1}}"#
            )),
            SourceRevision::Recorded {
                commit: Cow::Owned(sha1),
                worktree: WorktreeState::Dirty,
            }
        );

        assert_eq!(
            parse_source_revision(&format!(
                r#"{{"sourceRevision":{{"status":"RECORDED","commit":"{sha256}","worktree":"CLEAN"}}}}"#
            )),
            SourceRevision::Recorded {
                commit: Cow::Owned(sha256),
                worktree: WorktreeState::Clean,
            }
        );

        assert_eq!(
            parse_source_revision(r#"{"sourceRevision":{"status":"UNKNOWN"}}"#),
            SourceRevision::Unknown
        );
    }

    #[test]
    fn rejects_invalid_commits_worktrees_extra_keys_and_malformed_json() {
        let valid_sha1 = "0".repeat(40);
        let uppercase_sha1 = "A".repeat(40);
        let len_39 = "a".repeat(39);
        let len_41 = "a".repeat(41);
        let len_63 = "a".repeat(63);
        let len_65 = "a".repeat(65);
        let non_hex = "g".repeat(40);

        let invalid_cases = [
            "".to_owned(),
            "{not json".to_owned(),
            "null".to_owned(),
            "[]".to_owned(),
            "42".to_owned(),
            "{}".to_owned(),
            r#"{"sourceRevision":null}"#.to_owned(),
            r#"{"sourceRevision":{}}"#.to_owned(),
            r#"{"sourceRevision":{"status":"UNKNOWN","extra":1}}"#.to_owned(),
            format!(
                r#"{{"sourceRevision":{{"status":"RECORDED","commit":"{valid_sha1}","worktree":"CLEAN","extra":1}}}}"#
            ),
            format!(
                r#"{{"sourceRevision":{{"status":"RECORDED","commit":"{uppercase_sha1}","worktree":"CLEAN"}}}}"#
            ),
            format!(
                r#"{{"sourceRevision":{{"status":"RECORDED","commit":"{len_39}","worktree":"CLEAN"}}}}"#
            ),
            format!(
                r#"{{"sourceRevision":{{"status":"RECORDED","commit":"{len_41}","worktree":"CLEAN"}}}}"#
            ),
            format!(
                r#"{{"sourceRevision":{{"status":"RECORDED","commit":"{len_63}","worktree":"CLEAN"}}}}"#
            ),
            format!(
                r#"{{"sourceRevision":{{"status":"RECORDED","commit":"{len_65}","worktree":"CLEAN"}}}}"#
            ),
            format!(
                r#"{{"sourceRevision":{{"status":"RECORDED","commit":"{non_hex}","worktree":"CLEAN"}}}}"#
            ),
            format!(
                r#"{{"sourceRevision":{{"status":"RECORDED","commit":"{valid_sha1}\n","worktree":"CLEAN"}}}}"#
            ),
            format!(
                r#"{{"sourceRevision":{{"status":"RECORDED","commit":"{valid_sha1}","worktree":"clean"}}}}"#
            ),
            format!(r#"{{"sourceRevision":{{"status":"RECORDED","commit":"{valid_sha1}"}}}}"#),
            format!(
                "\u{feff}{{\"sourceRevision\":{{\"status\":\"RECORDED\",\"commit\":\"{valid_sha1}\",\"worktree\":\"CLEAN\"}}}}"
            ),
        ];

        for raw in invalid_cases {
            assert_eq!(
                parse_source_revision(&raw),
                SourceRevision::Unknown,
                "expected Unknown for invalid input {raw:?}"
            );
        }
    }

    #[test]
    fn serializes_with_exact_contract_key_order() -> Result<(), Box<dyn Error>> {
        let recorded = SourceRevision::Recorded {
            commit: Cow::Borrowed("0123456789abcdef0123456789abcdef01234567"),
            worktree: WorktreeState::Clean,
        };
        assert_eq!(
            serde_json::to_string(&recorded)?,
            r#"{"status":"RECORDED","commit":"0123456789abcdef0123456789abcdef01234567","worktree":"CLEAN"}"#
        );
        assert_eq!(
            serde_json::to_string(&SourceRevision::Unknown)?,
            r#"{"status":"UNKNOWN"}"#
        );
        Ok(())
    }
}
