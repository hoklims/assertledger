//! Symlink-safe, user-level CLI preferences (`tone`: `human | dev`, `lang`: `fr | en`).
//!
//! Stored under:
//! - `$ASSERTLEDGER_CONFIG_DIR/preferences.json` when `ASSERTLEDGER_CONFIG_DIR` is set
//! - `%LOCALAPPDATA%\AssertLedger\preferences.json` on Windows
//! - `$XDG_CONFIG_HOME/assertledger/preferences.json` or `$HOME/.config/assertledger/preferences.json` on Unix
//!
//! Security & determinism invariants:
//! - `#![forbid(unsafe_code)]`
//! - Never follows symlinks or Windows NTFS reparse directories when reading or writing.
//! - Bounded reads (max 16 KiB) and atomic temp-file + rename writes.
//! - Only auto-loaded for interactive terminal sessions (`is_tty == true`) or when
//!   `ASSERTLEDGER_CONFIG_DIR` is explicitly set, so non-TTY scripts, CI pipelines, and
//!   automated tests remain 100% deterministic.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

use crate::units::brief::{self, Lang};

const PREFS_FILE_NAME: &str = "preferences.json";
const MAX_PREFS_BYTES: u64 = 16 * 1024;

static PREFS_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tone {
    Human,
    Dev,
}

impl Tone {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Tone::Human => "human",
            Tone::Dev => "dev",
        }
    }
}

pub(crate) fn parse_tone(raw: &str) -> Result<Tone, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "human" | "humain" | "friendly" => Ok(Tone::Human),
        "dev" | "developer" | "developpeur" | "technical" => Ok(Tone::Dev),
        _ => Err(format!(
            "Invalid --tone value '{raw}': expected 'human' or 'dev'"
        )),
    }
}

pub(crate) fn env_tone() -> Option<Tone> {
    let raw = std::env::var("ASSERTLEDGER_TONE").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    parse_tone(trimmed).ok()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UserPreferences {
    pub tone: Option<Tone>,
    pub lang: Option<Lang>,
    pub provider: Option<String>,
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub(crate) fn has_explicit_config_dir_env() -> bool {
    non_empty_env("ASSERTLEDGER_CONFIG_DIR").is_some()
}

pub(crate) fn preferences_dir() -> Option<PathBuf> {
    if let Some(override_dir) = non_empty_env("ASSERTLEDGER_CONFIG_DIR") {
        return Some(PathBuf::from(override_dir));
    }
    #[cfg(windows)]
    {
        if let Some(local) = non_empty_env("LOCALAPPDATA") {
            return Some(PathBuf::from(local).join("AssertLedger"));
        }
        if let Some(roaming) = non_empty_env("APPDATA") {
            return Some(PathBuf::from(roaming).join("AssertLedger"));
        }
        if let Some(profile) = non_empty_env("USERPROFILE") {
            return Some(PathBuf::from(profile).join(".config").join("assertledger"));
        }
        None
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = non_empty_env("XDG_CONFIG_HOME") {
            return Some(PathBuf::from(xdg).join("assertledger"));
        }
        if let Some(home) = non_empty_env("HOME") {
            return Some(PathBuf::from(home).join(".config").join("assertledger"));
        }
        None
    }
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

fn is_unsafe_link(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || (meta.file_type().is_dir() && is_reparse_point(meta))
}

/// Loads user preferences from `dir/preferences.json`, refusing symlinks, reparse directories,
/// oversized files, or invalid JSON without failing.
pub(crate) fn load_user_preferences_from_dir(dir: &Path) -> UserPreferences {
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return UserPreferences::default();
    };
    if is_unsafe_link(&dir_meta) || !dir_meta.is_dir() {
        return UserPreferences::default();
    }
    let path = dir.join(PREFS_FILE_NAME);
    let Ok(file_meta) = fs::symlink_metadata(&path) else {
        return UserPreferences::default();
    };
    if is_unsafe_link(&file_meta) || !file_meta.is_file() {
        return UserPreferences::default();
    }
    let Ok(file) = File::open(&path) else {
        return UserPreferences::default();
    };
    let mut buf = Vec::new();
    if file
        .take(MAX_PREFS_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
        || (buf.len() as u64) > MAX_PREFS_BYTES
    {
        return UserPreferences::default();
    }
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&buf) else {
        return UserPreferences::default();
    };
    let tone = obj
        .get("tone")
        .and_then(Value::as_str)
        .and_then(|s| parse_tone(s).ok());
    let lang = obj
        .get("lang")
        .and_then(Value::as_str)
        .and_then(|s| brief::parse_lang(s).ok());
    let provider = obj
        .get("provider")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 32)
        .map(str::to_ascii_lowercase);
    UserPreferences {
        tone,
        lang,
        provider,
    }
}

/// Loads user preferences when `is_tty == true` OR `ASSERTLEDGER_CONFIG_DIR` is explicitly set.
/// Returns empty defaults in non-TTY scripts/CI so user-local preferences never alter automation.
pub(crate) fn load_user_preferences_for_session(is_tty: bool) -> UserPreferences {
    if !is_tty && !has_explicit_config_dir_env() {
        return UserPreferences::default();
    }
    let Some(dir) = preferences_dir() else {
        return UserPreferences::default();
    };
    load_user_preferences_from_dir(&dir)
}

/// Atomically writes user preferences into `dir/preferences.json` while refusing symlinks
/// and reparse directories on both the directory and the target file.
pub(crate) fn save_user_preferences_to_dir(
    dir: &Path,
    prefs: &UserPreferences,
) -> Result<PathBuf, String> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if is_unsafe_link(&meta) || !meta.is_dir() {
            return Err("REFUSED_UNSAFE_PREFERENCES_DIR".to_string());
        }
    } else {
        // Ensure any existing ancestor right above `dir` isn't a symlink/reparse dir before creating.
        if let Some(parent) = dir.parent()
            && let Ok(parent_meta) = fs::symlink_metadata(parent)
            && (is_unsafe_link(&parent_meta) || !parent_meta.is_dir())
        {
            return Err("REFUSED_UNSAFE_PREFERENCES_PARENT".to_string());
        }
        fs::create_dir_all(dir)
            .map_err(|e| format!("Failed to create preferences directory: {e}"))?;
        let created_meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("Failed to stat preferences directory: {e}"))?;
        if is_unsafe_link(&created_meta) || !created_meta.is_dir() {
            return Err("REFUSED_UNSAFE_PREFERENCES_DIR".to_string());
        }
    }

    let path = dir.join(PREFS_FILE_NAME);
    if let Ok(meta) = fs::symlink_metadata(&path)
        && (is_unsafe_link(&meta) || !meta.is_file())
    {
        return Err("REFUSED_UNSAFE_PREFERENCES_FILE".to_string());
    }

    let payload = json!({
        "schemaVersion": "1.0.0",
        "tone": prefs.tone.map(Tone::as_str),
        "lang": prefs.lang.map(|l| match l { Lang::Fr => "fr", Lang::En => "en" }),
        "provider": prefs.provider,
    });
    let mut bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| format!("Failed to serialize preferences: {e}"))?;
    bytes.push(b'\n');

    let tmp = dir.join(format!(
        ".preferences-{}-{}.tmp",
        std::process::id(),
        PREFS_WRITE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("Failed to create temporary preferences file: {e}"))?;
        file.write_all(&bytes)
            .and_then(|()| file.flush())
            .map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("Failed to write temporary preferences file: {e}")
            })?;
    }

    // Atomic replace (with Windows-safe fallback when target already exists).
    if let Err(first_err) = fs::rename(&tmp, &path) {
        #[cfg(windows)]
        {
            if let Ok(meta) = fs::symlink_metadata(&path)
                && !is_unsafe_link(&meta)
                && meta.is_file()
            {
                let _ = fs::remove_file(&path);
                if fs::rename(&tmp, &path).is_ok() {
                    return Ok(path);
                }
            }
        }
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed to save preferences: {first_err}"));
    }

    Ok(path)
}

pub(crate) fn save_user_preferences(prefs: &UserPreferences) -> Result<PathBuf, String> {
    let Some(dir) = preferences_dir() else {
        return Err("PREFERENCES_DIR_UNAVAILABLE".to_string());
    };
    save_user_preferences_to_dir(&dir, prefs)
}

/// Resolves language with saved-preference fallback:
/// explicit `--lang` > `ASSERTLEDGER_LANG` > saved `prefs.lang` > `LC_ALL` / `LANG` > `Lang::En`.
pub(crate) fn resolve_lang_with_prefs(explicit: Option<Lang>, saved: Option<Lang>) -> Lang {
    if let Some(lang) = explicit {
        return lang;
    }
    if let Some(env_al) = non_empty_env("ASSERTLEDGER_LANG") {
        return brief::resolve_lang_from_env(None, Some(&env_al), None, None);
    }
    if let Some(lang) = saved {
        return lang;
    }
    brief::resolve_lang(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_prefs_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-prefs-test-{label}-{}-{}",
            std::process::id(),
            PREFS_WRITE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp prefs dir");
        dir
    }

    #[test]
    fn tone_parsing_accepts_human_and_dev_aliases() {
        assert_eq!(parse_tone("human").unwrap(), Tone::Human);
        assert_eq!(parse_tone("Humain").unwrap(), Tone::Human);
        assert_eq!(parse_tone("friendly").unwrap(), Tone::Human);
        assert_eq!(parse_tone("dev").unwrap(), Tone::Dev);
        assert_eq!(parse_tone("developer").unwrap(), Tone::Dev);
        assert_eq!(parse_tone("Developpeur").unwrap(), Tone::Dev);
        assert!(parse_tone("alien").is_err());
    }

    #[test]
    fn preferences_roundtrip_and_overwrite_atomically() {
        let dir = temp_prefs_dir("roundtrip");
        assert_eq!(
            load_user_preferences_from_dir(&dir),
            UserPreferences::default()
        );

        let first = UserPreferences {
            tone: Some(Tone::Human),
            lang: Some(Lang::Fr),
            provider: Some("codex".to_string()),
        };
        let saved = save_user_preferences_to_dir(&dir, &first).expect("save first");
        assert!(saved.is_file());
        assert_eq!(load_user_preferences_from_dir(&dir), first);

        let second = UserPreferences {
            tone: Some(Tone::Dev),
            lang: Some(Lang::En),
            provider: Some("antigravity".to_string()),
        };
        save_user_preferences_to_dir(&dir, &second).expect("overwrite second");
        assert_eq!(load_user_preferences_from_dir(&dir), second);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_or_oversized_preferences_fail_closed_to_defaults() {
        let dir = temp_prefs_dir("corrupt");
        fs::write(dir.join(PREFS_FILE_NAME), "{not json").expect("write corrupt");
        assert_eq!(
            load_user_preferences_from_dir(&dir),
            UserPreferences::default()
        );

        let huge = " ".repeat((MAX_PREFS_BYTES as usize) + 64);
        fs::write(dir.join(PREFS_FILE_NAME), huge).expect("write huge");
        assert_eq!(
            load_user_preferences_from_dir(&dir),
            UserPreferences::default()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_preferences_file_and_dir_are_refused() {
        use std::os::unix::fs::symlink;

        let base = temp_prefs_dir("symlink");
        let target = base.join("target.json");
        fs::write(&target, r#"{"tone":"human","lang":"fr"}"#).expect("write target");

        let dir_with_linked_file = base.join("linked-file");
        fs::create_dir_all(&dir_with_linked_file).expect("mkdir");
        symlink(&target, dir_with_linked_file.join(PREFS_FILE_NAME)).expect("symlink file");
        assert_eq!(
            load_user_preferences_from_dir(&dir_with_linked_file),
            UserPreferences::default()
        );
        assert!(
            save_user_preferences_to_dir(
                &dir_with_linked_file,
                &UserPreferences {
                    tone: Some(Tone::Dev),
                    lang: Some(Lang::En),
                    provider: None,
                }
            )
            .is_err()
        );

        let real_dir = base.join("real-dir");
        fs::create_dir_all(&real_dir).expect("mkdir real");
        fs::write(
            real_dir.join(PREFS_FILE_NAME),
            r#"{"tone":"human","lang":"fr"}"#,
        )
        .expect("write real prefs");
        let linked_dir = base.join("linked-dir");
        symlink(&real_dir, &linked_dir).expect("symlink dir");
        assert_eq!(
            load_user_preferences_from_dir(&linked_dir),
            UserPreferences::default()
        );
        assert!(
            save_user_preferences_to_dir(
                &linked_dir,
                &UserPreferences {
                    tone: Some(Tone::Dev),
                    lang: Some(Lang::En),
                    provider: None,
                }
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }
}
