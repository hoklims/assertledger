use std::error::Error;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use serde_json::Value;

/// Exact error message used when a JSON manifest lacks a valid non-empty version string.
pub const PACKAGE_VERSION_INVALID_ERROR: &str = "PACKAGE_VERSION_INVALID";

/// AssertLedger version sourced directly from the Cargo workspace package version (`3.20.0`).
pub const ASSERTLEDGER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Errors produced when reading or validating a JSON package version.
#[derive(Debug)]
pub enum VersionError {
    /// Failed to read manifest file from disk.
    Io(io::Error),
    /// Input did not contain valid JSON (`SyntaxError`).
    InvalidJson(serde_json::Error),
    /// Root JSON document was `null`, where `document.version` throws a `TypeError`.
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

/// Parses a JSON manifest string and extracts a valid non-empty `"version"` field.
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

/// Reads and validates a JSON manifest file at `path`.
pub fn read_package_version_from_path(path: impl AsRef<Path>) -> Result<String, VersionError> {
    let raw = fs::read_to_string(path)?;
    parse_package_version(&raw)
}

/// Returns AssertLedger's package version sourced from `CARGO_PKG_VERSION`.
pub fn read_package_version() -> Result<String, VersionError> {
    if ASSERTLEDGER_VERSION.is_empty() {
        return Err(VersionError::PackageVersionInvalid);
    }
    Ok(ASSERTLEDGER_VERSION.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!(
            "assertledger-version-{label}-{}-{nanos}.json",
            std::process::id()
        ))
    }

    #[test]
    fn constant_matches_cargo_pkg_version_and_runtime_accessor() {
        let from_runtime = read_package_version().expect("read package version");

        assert_eq!(ASSERTLEDGER_VERSION, "3.20.0");
        assert_eq!(ASSERTLEDGER_VERSION, env!("CARGO_PKG_VERSION"));
        assert_eq!(ASSERTLEDGER_VERSION, from_runtime);
    }

    #[test]
    fn accepts_non_empty_string_versions_without_trimming() {
        assert_eq!(
            parse_package_version(r#"{"version":"3.0.0"}"#).expect("parse 3.0.0"),
            "3.0.0"
        );
        assert_eq!(
            parse_package_version(r#"{"name":"x","version":"0.0.1-alpha.1+build.7"}"#)
                .expect("parse prerelease"),
            "0.0.1-alpha.1+build.7"
        );
        // Preserves non-empty string semantics without trimming whitespace.
        assert_eq!(
            parse_package_version(r#"{"version":" "}"#).expect("parse whitespace"),
            " "
        );
        assert_eq!(
            parse_package_version(r#"{"version":"3.0.0-\u00e9-\ud83d\ude80"}"#)
                .expect("parse unicode"),
            "3.0.0-é-🚀"
        );
    }

    #[test]
    fn rejects_invalid_or_missing_version_with_exact_error_code() {
        let cases = [
            r#"{}"#,
            r#"{"version":""}"#,
            r#"{"version":null}"#,
            r#"{"version":123}"#,
            r#"{"version":true}"#,
            r#"{"version":["3.0.0"]}"#,
            r#"{"version":{"major":3}}"#,
            r#"[]"#,
            r#"42"#,
            r#""3.0.0""#,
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
    fn reads_temp_file_and_reports_missing_or_malformed_files() {
        let missing = unique_temp_path("missing");
        let missing_err = read_package_version_from_path(&missing);
        assert!(matches!(missing_err, Err(VersionError::Io(_))));
        if let Err(error) = missing_err {
            assert!(error.source().is_some());
        }

        let valid_path = unique_temp_path("valid");
        fs::write(&valid_path, r#"{"version":"9.8.7"}"#).expect("write valid");
        let read_result = read_package_version_from_path(&valid_path);
        let _ = fs::remove_file(&valid_path);
        assert_eq!(read_result.expect("read valid"), "9.8.7");

        let invalid_path = unique_temp_path("invalid");
        fs::write(&invalid_path, r#"{"version":""}"#).expect("write invalid");
        let invalid_result = read_package_version_from_path(&invalid_path);
        let _ = fs::remove_file(&invalid_path);
        assert!(matches!(
            invalid_result,
            Err(VersionError::PackageVersionInvalid)
        ));

        let corrupt_path = unique_temp_path("corrupt");
        fs::write(&corrupt_path, "{not valid json").expect("write corrupt");
        let corrupt_result = read_package_version_from_path(&corrupt_path);
        let _ = fs::remove_file(&corrupt_path);
        assert!(matches!(corrupt_result, Err(VersionError::InvalidJson(_))));
    }
}
