use std::env;
use std::error::Error;
use std::fs;
use std::path::PathBuf;

use serde_json::Value;

fn is_valid_git_object_id(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64)
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_recorded(raw: &str) -> Option<(String, &'static str)> {
    let document: Value = serde_json::from_str(raw).ok()?;
    let revision = document.as_object()?.get("sourceRevision")?.as_object()?;
    if revision.get("status").and_then(Value::as_str)? != "RECORDED" || revision.len() != 3 {
        return None;
    }
    let commit = revision.get("commit").and_then(Value::as_str)?;
    if !is_valid_git_object_id(commit) {
        return None;
    }
    let worktree = match revision.get("worktree").and_then(Value::as_str)? {
        "CLEAN" => "WorktreeState::Clean",
        "DIRTY" => "WorktreeState::Dirty",
        _ => return None,
    };
    Some((commit.to_owned(), worktree))
}

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let build_info_path = manifest_dir
        .join("..")
        .join("..")
        .join("dist")
        .join("build-info.json");
    println!("cargo:rerun-if-changed={}", build_info_path.display());

    // Mirror `src/build-info.ts`: missing, unreadable, malformed, or invalid records remain
    // UNKNOWN rather than borrowing the current checkout's git revision.
    let generated = match fs::read_to_string(&build_info_path)
        .ok()
        .and_then(|raw| parse_recorded(&raw))
    {
        Some((commit, worktree)) => format!(
            "pub const ASSERTLEDGER_SOURCE_REVISION: SourceRevision = SourceRevision::Recorded {{\n    commit: Cow::Borrowed({commit:?}),\n    worktree: {worktree},\n}};\n"
        ),
        None => {
            "pub const ASSERTLEDGER_SOURCE_REVISION: SourceRevision = SourceRevision::Unknown;\n"
                .to_owned()
        }
    };

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    fs::write(out_dir.join("assertledger_source_revision.rs"), generated)?;
    Ok(())
}
