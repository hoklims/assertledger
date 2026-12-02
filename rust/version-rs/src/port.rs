use std::error::Error;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use serde_json::Value;

/// Exact error message thrown by `src/version.ts` when `package.json` lacks a valid version string.
pub const PACKAGE_VERSION_INVALID_ERROR: &str = "PACKAGE_VERSION_INVALID";

/// Embedded copy of the repository `package.json`, matching `new URL("../package.json", import.meta.url)`.
const EMBEDDED_PACKAGE_JSON: &str = include_str!("../../../package.json");

// Generated at compile time by `build.rs` from `../../package.json` using the exact same validation
// rules as `src/version.ts`. Exposes `pub const ASSERTLEDGER_VERSION: &str`.
include!(concat!(env!("OUT_DIR"), "/assertledger_version.rs"));

/// Errors produced when reading or validating AssertLedger's package version.
#[derive(Debug)]
pub enum VersionError {
    /// Failed to read `package.json` from disk (`readFileSync`).
    Io(io::Error),
    /// `package.json` did not contain valid JSON (`JSON.parse` `SyntaxError`).
    InvalidJson(serde_json::Error),
    /// Root JSON document was `null`, where JS `document.version` throws a `TypeError`.
    NullDocument,
    /// `document.version` was missing, not a string, or an empty string (`PACKAGE_VERSION_INVALID`).
    PackageVersionInvalid,
}

impl fmt::Display for VersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "{err}"),
            Self::InvalidJson(err) => write!(f, "SyntaxError: {err}"),
            Self::NullDocument => {
                f.write_str("TypeError: Cannot read properties of null (reading 'version')")
            }
            Self::PackageVersionInvalid => f.write_str(PACKAGE_VERSION_INVALID_ERROR),
        }
    }
}

impl Error for VersionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::InvalidJson(err) => Some(err),
            Self::NullDocument | Self::PackageVersionInvalid => None,
        }
    }
}

impl From<io::Error> for VersionError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for VersionError {
    fn from(value: serde_json::Error) -> Self {
        Self::InvalidJson(value)
    }
}

/// Parses a `package.json` JSON string using the exact semantics of `readPackageVersion` in `src/version.ts`.
pub fn parse_package_version(raw_json: &str) -> Result<String, VersionError> {
    let document: Value = serde_json::from_str(raw_json)?;
    if document.is_null() {
        return Err(VersionError::NullDocument);
    }

    match document.get("version") {
        Some(Value::String(version)) if !version.is_empty() => Ok(version.clone()),
        _ => Err(VersionError::PackageVersionInvalid),
    }
}

/// Reads and validates a `package.json` file at `path` using the exact semantics of `src/version.ts`.
pub fn read_package_version_from_path(path: impl AsRef<Path>) -> Result<String, VersionError> {
    let raw = fs::read_to_string(path)?;
    parse_package_version(&raw)
}

/// Reads and validates the embedded repository `package.json` at runtime.
pub fn read_package_version() -> Result<String, VersionError> {
    parse_package_version(EMBEDDED_PACKAGE_JSON)
}

#[cfg(test)]
mod tests {
    use super::*;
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
            "assertledger-version-rs-{label}-{}-{nanos}.json",
            std::process::id()
        ))
    }

    #[test]
    fn embedded_constant_matches_runtime_parser_and_repo_package_json() -> Result<(), Box<dyn Error>>
    {
        let from_embedded = read_package_version()?;
        let from_disk = read_package_version_from_path(repo_root().join("package.json"))?;

        assert!(!ASSERTLEDGER_VERSION.is_empty());
        assert_eq!(ASSERTLEDGER_VERSION, from_embedded);
        assert_eq!(ASSERTLEDGER_VERSION, from_disk);
        Ok(())
    }

    #[test]
    fn matches_compiled_dist_version_js_output() -> Result<(), Box<dyn Error>> {
        let root = repo_root();
        let dist_version = root.join("dist").join("version.js");
        if !dist_version.is_file() {
            return Ok(());
        }

        let output = Command::new("node")
            .current_dir(&root)
            .args([
                "--input-type=module",
                "-e",
                "import { ASSERTLEDGER_VERSION } from './dist/version.js'; process.stdout.write(ASSERTLEDGER_VERSION);",
            ])
            .output()?;

        assert!(
            output.status.success(),
            "node failed with status {:?}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let ts_version = String::from_utf8(output.stdout)?;
        assert_eq!(ASSERTLEDGER_VERSION, ts_version);
        assert_eq!(read_package_version()?, ts_version);
        Ok(())
    }

    #[test]
    fn accepts_non_empty_string_versions_without_trimming() -> Result<(), Box<dyn Error>> {
        assert_eq!(parse_package_version(r#"{"version":"2.1.0"}"#)?, "2.1.0");
        assert_eq!(
            parse_package_version(r#"{"name":"x","version":"0.0.1-alpha.1+build.7"}"#)?,
            "0.0.1-alpha.1+build.7"
        );
        // JS checks `document.version.length === 0`, not `.trim().length === 0`.
        assert_eq!(parse_package_version(r#"{"version":" "}"#)?, " ");
        assert_eq!(
            parse_package_version(r#"{"version":"2.1.0-\u00e9-\ud83d\ude80"}"#)?,
            "2.1.0-é-🚀"
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_or_missing_version_with_exact_error_code() {
        let cases = [
            r#"{}"#,
            r#"{"version":""}"#,
            r#"{"version":null}"#,
            r#"{"version":123}"#,
            r#"{"version":true}"#,
            r#"{"version":["2.1.0"]}"#,
            r#"{"version":{"major":2}}"#,
            r#"[]"#,
            r#"42"#,
            r#""2.1.0""#,
            r#"false"#,
        ];

        for raw in cases {
            let err = parse_package_version(raw);
            assert!(
                matches!(err, Err(VersionError::PackageVersionInvalid)),
                "expected PackageVersionInvalid for input {raw}, got {err:?}"
            );
            if let Err(error) = err {
                assert_eq!(error.to_string(), "PACKAGE_VERSION_INVALID");
            }
        }
    }

    #[test]
    fn rejects_null_json_document_with_type_error() {
        let err = parse_package_version("null");
        assert!(matches!(err, Err(VersionError::NullDocument)));
        if let Err(error) = err {
            assert!(error.to_string().starts_with("TypeError:"));
        }
    }

    #[test]
    fn rejects_malformed_json_and_utf8_bom() {
        for raw in [
            "",
            "{",
            r#"{"version":}"#,
            "\u{feff}{\"version\":\"1.0.0\"}",
        ] {
            let err = parse_package_version(raw);
            assert!(
                matches!(err, Err(VersionError::InvalidJson(_))),
                "expected InvalidJson for input {raw:?}, got {err:?}"
            );
            if let Err(error) = err {
                assert!(error.to_string().starts_with("SyntaxError:"));
                assert!(error.source().is_some());
            }
        }
    }

    #[test]
    fn reads_temp_file_and_reports_missing_or_malformed_files() -> Result<(), Box<dyn Error>> {
        let missing = unique_temp_path("missing");
        let missing_err = read_package_version_from_path(&missing);
        assert!(matches!(missing_err, Err(VersionError::Io(_))));
        if let Err(error) = missing_err {
            assert!(error.source().is_some());
        }

        let valid_path = unique_temp_path("valid");
        fs::write(&valid_path, r#"{"version":"9.8.7"}"#)?;
        let read_result = read_package_version_from_path(&valid_path);
        let _ = fs::remove_file(&valid_path);
        assert_eq!(read_result?, "9.8.7");

        let invalid_path = unique_temp_path("invalid");
        fs::write(&invalid_path, r#"{"version":""}"#)?;
        let invalid_result = read_package_version_from_path(&invalid_path);
        let _ = fs::remove_file(&invalid_path);
        assert!(matches!(
            invalid_result,
            Err(VersionError::PackageVersionInvalid)
        ));

        let corrupt_path = unique_temp_path("corrupt");
        fs::write(&corrupt_path, "{not valid json")?;
        let corrupt_result = read_package_version_from_path(&corrupt_path);
        let _ = fs::remove_file(&corrupt_path);
        assert!(matches!(corrupt_result, Err(VersionError::InvalidJson(_))));

        Ok(())
    }
}
