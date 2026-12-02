use std::env;
use std::error::Error;
use std::fs;
use std::path::PathBuf;

use serde_json::Value;

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let package_json_path = manifest_dir.join("..").join("..").join("package.json");
    println!("cargo:rerun-if-changed={}", package_json_path.display());

    let version = if package_json_path.is_file() {
        let raw = fs::read_to_string(&package_json_path)?;
        let document: Value = serde_json::from_str(&raw)?;
        if document.is_null() {
            return Err("TypeError: Cannot read properties of null (reading 'version')".into());
        }
        document
            .get("version")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or("PACKAGE_VERSION_INVALID")?
            .to_owned()
    } else {
        let fallback = env::var("CARGO_PKG_VERSION")?;
        if fallback.is_empty() {
            return Err("PACKAGE_VERSION_INVALID".into());
        }
        fallback
    };

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let generated = format!("pub const ASSERTLEDGER_VERSION: &str = {version:?};\n");
    fs::write(out_dir.join("assertledger_version.rs"), generated)?;
    Ok(())
}
