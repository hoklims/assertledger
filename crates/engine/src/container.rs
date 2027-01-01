//! Hardened container execution types, option parsing, and USTAR+PAX tar archive codec
//! (`src/engine/container.ts`).
//!
//! Live container lifecycle execution (`prepare_container_backend`, `run_container_execution`)
//! lives in `assertledger-engine-runtime::container` per ADR-009.

use crate::common::compare_ordinal;
use crate::js;
use flate2::Compression;
use flate2::write::GzEncoder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const DEFAULT_CONTAINER_RUNTIME_COMMAND: &[&str] = &["docker"];
pub const CONTAINER_ROOT: &str = "/assertledger";
pub const CONTAINER_WORKSPACE: &str = "/assertledger/repository";
pub const CONTAINER_OUT_DIR: &str = "/assertledger/out";
pub const CONTAINER_RESULT_FILE: &str = "/assertledger/out/result.json";
pub const CONTAINER_REPORTER_FILE: &str = "/assertledger/reporter/node-test-reporter.mjs";
pub const CONTAINER_ASSET_DIRECTORY: &str = "/assertledger/reporter";

pub const CONTAINER_LIMITATIONS: &[&str] = &[
    "Container isolation relies on the operator-administered container runtime and the shared host kernel; it is not a virtual machine boundary.",
    "The writable workspace volume has no size limit enforced by AssertLedger; container storage limits remain operator-administered.",
    "An interrupted AssertLedger process can leave a container labeled assertledger.execution until the operator removes it.",
    "The image contents and declared environment values are operator inputs; AssertLedger verifies the image digest but does not inspect its contents.",
];

const SANDBOX_ID: u64 = 65_534;
const TAR_BLOCK_BYTES: usize = 512;
const ZERO_TAR_BLOCK: [u8; TAR_BLOCK_BYTES] = [0u8; TAR_BLOCK_BYTES];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContainerLimits {
    pub memory_bytes: u64,
    pub cpu_millicores: u64,
    pub pids: u64,
    pub temporary_directory_bytes: u64,
}

impl Default for ContainerLimits {
    fn default() -> Self {
        Self {
            memory_bytes: 1_073_741_824,
            cpu_millicores: 2_000,
            pids: 256,
            temporary_directory_bytes: 67_108_864,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContainerEnvEntry {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContainerIsolation {
    pub kind: String,
    pub image: String,
    pub environment: Vec<ContainerEnvEntry>,
    pub limits: ContainerLimits,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContainerImageRecord {
    pub reference: String,
    pub id: String,
    pub os: String,
    pub architecture: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContainerRuntimeRecord {
    pub client_version: String,
    pub server_version: String,
    pub server_os: String,
    pub server_architecture: String,
    pub cgroup_version: String,
    pub security_options: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContainerControlsRecord {
    pub network: String,
    pub root_filesystem: String,
    pub host_mounts: String,
    pub workspace: String,
    pub user: String,
    pub capabilities: String,
    pub no_new_privileges: bool,
    pub image_pull: String,
    pub log_driver: String,
    pub environment: Vec<ContainerEnvEntry>,
    pub limits: ContainerLimits,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContainerBackendRecord {
    pub kind: String,
    pub level: String,
    pub image: ContainerImageRecord,
    pub runtime: ContainerRuntimeRecord,
    pub controls: ContainerControlsRecord,
}

#[derive(Debug, Clone)]
pub struct CachedUploadArchive {
    pub bytes: Vec<u8>,
    pub digest: String,
    pub size: usize,
}

#[derive(Debug, Clone)]
pub struct ContainerUploadArchives {
    pub entries: HashMap<String, CachedUploadArchive>,
    pub bytes: usize,
    pub maximum_bytes: usize,
}

impl ContainerUploadArchives {
    pub fn new(maximum_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            bytes: 0,
            maximum_bytes,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ContainerAsset {
    pub name: String,
    pub content: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ArchiveFileEntry<'a> {
    pub path: &'a str,
    pub bytes: &'a [u8],
}

/// Port of `parseContainerTransport(value)` (`src/engine/container.ts:169`).
pub fn parse_container_transport(value: &Value) -> Result<String, String> {
    if js::is_undefined(value) {
        return Ok("auto".to_string());
    }
    match value.as_str() {
        Some("auto") => Ok("auto".to_string()),
        Some("cli") => Ok("cli".to_string()),
        Some("stdio") => Ok("stdio".to_string()),
        _ => Err("CONTAINER_TRANSPORT_INVALID".to_string()),
    }
}

/// Port of `parseContainerRuntimeCommand(value)` (`src/engine/container.ts:176`).
///
/// Validates an operator runtime command: a non-empty argv array, never a shell string.
pub fn parse_container_runtime_command(value: &Value) -> Result<Vec<String>, String> {
    let parsed_owned: Value;
    let command = if let Some(s) = value.as_str() {
        parsed_owned = serde_json::from_str::<Value>(s)
            .map_err(|_| "CONTAINER_RUNTIME_COMMAND_INVALID".to_string())?;
        &parsed_owned
    } else {
        value
    };
    let arr = command
        .as_array()
        .ok_or_else(|| "CONTAINER_RUNTIME_COMMAND_INVALID".to_string())?;
    if arr.is_empty() || arr.len() > 16 {
        return Err("CONTAINER_RUNTIME_COMMAND_INVALID".to_string());
    }
    let mut out = Vec::with_capacity(arr.len());
    for part in arr {
        let s = part
            .as_str()
            .ok_or_else(|| "CONTAINER_RUNTIME_COMMAND_INVALID".to_string())?;
        let utf16_len = s.encode_utf16().count();
        if utf16_len == 0 || utf16_len > 4_096 {
            return Err("CONTAINER_RUNTIME_COMMAND_INVALID".to_string());
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn re_asset_name() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9_][a-z0-9._-]{0,63}$").map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

/// Validates a single-segment output or reporter asset filename inside the container
/// (lowercase ASCII alphanumerics, underscores, dots, and hyphens only; rejects slashes and
/// traversal).
pub fn validate_container_output_file_name(name: &str) -> Result<(), String> {
    if name == "." || name == ".." || !re_asset_name()?.is_match(name) {
        return Err("CONTAINER_ASSET_NAME_INVALID".to_string());
    }
    Ok(())
}

// ---- USTAR + PAX TAR ARCHIVE WRITER & STRICT RESULT READER ----

fn copy_bytes_at(dst: &mut [u8], offset: usize, src: &[u8], max_len: usize) {
    let copy_len = src.len().min(max_len);
    if let (Some(target), Some(source)) =
        (dst.get_mut(offset..offset + copy_len), src.get(..copy_len))
    {
        target.copy_from_slice(source);
    }
}

fn write_octal(header: &mut [u8], offset: usize, length: usize, value: u64) {
    let width = length.saturating_sub(1);
    let formatted = format!("{value:0width$o}\0");
    copy_bytes_at(header, offset, formatted.as_bytes(), length);
}

fn pax_record(key: &str, value: &str) -> String {
    let body = format!(" {key}={value}\n");
    let body_bytes = body.len();
    let mut length = body_bytes + 1;
    while length.to_string().len() + body_bytes != length {
        length = length.to_string().len() + body_bytes;
    }
    format!("{length}{body}")
}

fn tar_padding_len(size: usize) -> usize {
    (TAR_BLOCK_BYTES - (size % TAR_BLOCK_BYTES)) % TAR_BLOCK_BYTES
}

fn write_tar_padding<W: Write>(writer: &mut W, size: usize) -> Result<(), String> {
    let pad = tar_padding_len(size);
    if let Some(padding) = ZERO_TAR_BLOCK.get(..pad)
        && !padding.is_empty()
    {
        writer.write_all(padding).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn ustar_header(
    name: &str,
    entry_type: u8,
    size: u64,
    mode: u64,
    owner: u64,
    link_name: &str,
) -> [u8; TAR_BLOCK_BYTES] {
    let mut header = [0u8; TAR_BLOCK_BYTES];
    copy_bytes_at(&mut header, 0, name.as_bytes(), 100);
    copy_bytes_at(&mut header, 157, link_name.as_bytes(), 100);
    write_octal(&mut header, 100, 8, mode);
    write_octal(&mut header, 108, 8, owner);
    write_octal(&mut header, 116, 8, owner);
    write_octal(&mut header, 124, 12, size);
    write_octal(&mut header, 136, 12, 0);
    if let Some(slot) = header.get_mut(148..156) {
        slot.fill(0x20);
    }
    if let Some(slot) = header.get_mut(156) {
        *slot = entry_type;
    }
    copy_bytes_at(&mut header, 257, b"ustar\0", 6);
    copy_bytes_at(&mut header, 263, b"00", 2);
    let checksum: u64 = header.iter().map(|&b| u64::from(b)).sum();
    let chk_str = format!("{checksum:06o}\0 ");
    copy_bytes_at(&mut header, 148, chk_str.as_bytes(), 8);
    header
}

fn is_ascii_ustar_field(s: &str) -> bool {
    s.len() <= 100 && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

fn write_entry_headers<W: Write>(
    writer: &mut W,
    name: &str,
    entry_type: u8,
    size: u64,
    mode: u64,
    owner: u64,
    link_name: &str,
) -> Result<(), String> {
    let ascii_name = is_ascii_ustar_field(name);
    let ascii_link = is_ascii_ustar_field(link_name);
    let max_octal = 1u64 << 33; // 8^11
    let mut records = String::new();
    if !ascii_name {
        records.push_str(&pax_record("path", name));
    }
    if !ascii_link {
        records.push_str(&pax_record("linkpath", link_name));
    }
    if size >= max_octal {
        records.push_str(&pax_record("size", &size.to_string()));
    }
    if !records.is_empty() {
        let body = records.as_bytes();
        let hdr = ustar_header("PaxHeader", b'x', body.len() as u64, 0o644, 0, "");
        writer.write_all(&hdr).map_err(|e| e.to_string())?;
        writer.write_all(body).map_err(|e| e.to_string())?;
        let pad = tar_padding_len(body.len());
        if pad > 0 {
            writer
                .write_all(&vec![0u8; pad])
                .map_err(|e| e.to_string())?;
        }
    }
    let fallback_name = if entry_type == b'5' {
        "entry/"
    } else {
        "entry"
    };
    let hdr = ustar_header(
        if ascii_name { name } else { fallback_name },
        entry_type,
        if size < max_octal { size } else { 0 },
        mode,
        owner,
        if ascii_link { link_name } else { "link" },
    );
    writer.write_all(&hdr).map_err(|e| e.to_string())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

fn relative_path_components(from: &Path, to: &Path) -> Option<String> {
    let from_comps: Vec<_> = from.components().collect();
    let to_comps: Vec<_> = to.components().collect();
    if from_comps.first() != to_comps.first() {
        return None;
    }
    let common = from_comps
        .iter()
        .zip(to_comps.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let mut parts: Vec<String> = Vec::new();
    for _ in common..from_comps.len() {
        parts.push("..".to_string());
    }
    for comp in to_comps.iter().skip(common) {
        parts.push(comp.as_os_str().to_string_lossy().into_owned());
    }
    if parts.is_empty() {
        Some(".".to_string())
    } else {
        Some(parts.join("/"))
    }
}

fn workspace_link_target(workspace: &Path, host_path: &Path) -> Result<Option<String>, String> {
    let raw_target = std::fs::read_link(host_path).map_err(|e| e.to_string())?;
    let parent = host_path.parent().unwrap_or(workspace);
    let resolved = if raw_target.is_absolute() {
        normalize_lexical(&raw_target)
    } else {
        normalize_lexical(&parent.join(raw_target))
    };
    let ws_norm = normalize_lexical(workspace);
    let from_root = relative_path_components(&ws_norm, &resolved);
    match from_root {
        None => return Ok(None),
        Some(rel) if rel == ".." || rel.starts_with("../") => return Ok(None),
        _ => {}
    }
    let parent_norm = normalize_lexical(parent);
    Ok(relative_path_components(&parent_norm, &resolved))
}

fn write_workspace_entries<W: Write>(
    writer: &mut W,
    directory: &Path,
    archive_path: &str,
    workspace: &Path,
    readonly_workspace: bool,
) -> Result<(), String> {
    let (owner, dir_mode, file_mode) = if readonly_workspace {
        (0, 0o555, 0o444)
    } else {
        (SANDBOX_ID, 0o755, 0o644)
    };
    let mut names: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(directory).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort_by(|a, b| compare_ordinal(a, b));

    for name in names {
        let host_path = directory.join(&name);
        let entry_path = format!("{archive_path}/{name}");
        let meta = std::fs::symlink_metadata(&host_path).map_err(|e| e.to_string())?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = workspace_link_target(workspace, &host_path)?
                .ok_or_else(|| "CONTAINER_WORKSPACE_ENTRY_UNSUPPORTED".to_string())?;
            write_entry_headers(writer, &entry_path, b'2', 0, 0o777, owner, &target)?;
        } else if ft.is_dir() {
            write_entry_headers(
                writer,
                &format!("{entry_path}/"),
                b'5',
                0,
                dir_mode,
                owner,
                "",
            )?;
            write_workspace_entries(
                writer,
                &host_path,
                &entry_path,
                workspace,
                readonly_workspace,
            )?;
        } else if ft.is_file() {
            let bytes = std::fs::read(&host_path).map_err(|e| e.to_string())?;
            let expected_size = meta.len();
            if bytes.len() as u64 != expected_size {
                return Err("CONTAINER_WORKSPACE_CHANGED".to_string());
            }
            write_entry_headers(
                writer,
                &entry_path,
                b'0',
                expected_size,
                file_mode,
                owner,
                "",
            )?;
            writer.write_all(&bytes).map_err(|e| e.to_string())?;
            let pad = tar_padding_len(bytes.len());
            if pad > 0 {
                writer
                    .write_all(&vec![0u8; pad])
                    .map_err(|e| e.to_string())?;
            }
        } else {
            return Err("CONTAINER_WORKSPACE_ENTRY_UNSUPPORTED".to_string());
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ContainerUploadOptions<'a> {
    pub compress: bool,
    pub readonly_workspace: bool,
    pub out_assets: &'a [ContainerAsset],
}

fn write_archive_prefix<W: Write>(
    writer: &mut W,
    reporter_source: Option<&str>,
    assets: &[ContainerAsset],
    options: ContainerUploadOptions<'_>,
) -> Result<(), String> {
    let mut files: Vec<(&str, &str)> = Vec::new();
    if let Some(rep) = reporter_source {
        files.push(("node-test-reporter.mjs", rep));
    }
    for asset in assets {
        files.push((&asset.name, &asset.content));
    }
    let name_re = re_asset_name()?;
    let mut seen = HashSet::new();
    for (name, _) in &files {
        if !name_re.is_match(name) || !seen.insert(*name) {
            return Err("CONTAINER_ASSET_NAME_INVALID".to_string());
        }
    }
    let mut seen_out = HashSet::new();
    for out_asset in options.out_assets {
        validate_container_output_file_name(&out_asset.name)?;
        if !seen_out.insert(out_asset.name.as_str()) {
            return Err("CONTAINER_ASSET_NAME_INVALID".to_string());
        }
    }

    write_entry_headers(writer, "out/", b'5', 0, 0o755, SANDBOX_ID, "")?;
    for out_asset in options.out_assets {
        let bytes = out_asset.content.as_bytes();
        write_entry_headers(
            writer,
            &format!("out/{}", out_asset.name),
            b'0',
            bytes.len() as u64,
            0o600,
            SANDBOX_ID,
            "",
        )?;
        writer.write_all(bytes).map_err(|e| e.to_string())?;
        write_tar_padding(writer, bytes.len())?;
    }
    if !files.is_empty() {
        write_entry_headers(writer, "reporter/", b'5', 0, 0o555, 0, "")?;
    }
    for (name, content) in files {
        let bytes = content.as_bytes();
        write_entry_headers(
            writer,
            &format!("reporter/{name}"),
            b'0',
            bytes.len() as u64,
            0o444,
            0,
            "",
        )?;
        writer.write_all(bytes).map_err(|e| e.to_string())?;
        write_tar_padding(writer, bytes.len())?;
    }
    let (repo_owner, repo_dir_mode) = if options.readonly_workspace {
        (0, 0o555)
    } else {
        (SANDBOX_ID, 0o755)
    };
    write_entry_headers(
        writer,
        "repository/",
        b'5',
        0,
        repo_dir_mode,
        repo_owner,
        "",
    )?;
    Ok(())
}

enum ArchiveTreeNode<'a> {
    Dir(HashMap<&'a str, ArchiveTreeNode<'a>>),
    File(&'a [u8]),
}

fn insert_archive_tree_entry<'a>(
    root: &mut HashMap<&'a str, ArchiveTreeNode<'a>>,
    rel_path: &'a str,
    bytes: &'a [u8],
) -> Result<(), String> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains('\\')
        || rel_path.contains('\0')
    {
        return Err("CONTAINER_WORKSPACE_ENTRY_UNSUPPORTED".to_string());
    }
    let segments: Vec<&'a str> = rel_path.split('/').collect();
    if segments
        .iter()
        .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return Err("CONTAINER_WORKSPACE_ENTRY_UNSUPPORTED".to_string());
    }
    let Some((file_name, parent_segments)) = segments.split_last() else {
        return Err("CONTAINER_WORKSPACE_ENTRY_UNSUPPORTED".to_string());
    };
    let mut current = root;
    for seg in parent_segments {
        let next = current
            .entry(seg)
            .or_insert_with(|| ArchiveTreeNode::Dir(HashMap::new()));
        match next {
            ArchiveTreeNode::Dir(children) => current = children,
            ArchiveTreeNode::File(_) => {
                return Err("CONTAINER_WORKSPACE_ENTRY_UNSUPPORTED".to_string());
            }
        }
    }
    if current.contains_key(file_name) {
        return Err("CONTAINER_WORKSPACE_ENTRY_UNSUPPORTED".to_string());
    }
    current.insert(file_name, ArchiveTreeNode::File(bytes));
    Ok(())
}

fn write_archive_tree_nodes<W: Write>(
    writer: &mut W,
    nodes: &HashMap<&str, ArchiveTreeNode<'_>>,
    archive_path: &str,
    readonly_workspace: bool,
) -> Result<(), String> {
    let (owner, dir_mode, file_mode) = if readonly_workspace {
        (0, 0o555, 0o444)
    } else {
        (SANDBOX_ID, 0o755, 0o644)
    };
    let mut names: Vec<&str> = nodes.keys().copied().collect();
    names.sort_by(|a, b| compare_ordinal(a, b));
    for name in names {
        let Some(node) = nodes.get(name) else {
            continue;
        };
        let entry_path = format!("{archive_path}/{name}");
        match node {
            ArchiveTreeNode::Dir(children) => {
                write_entry_headers(
                    writer,
                    &format!("{entry_path}/"),
                    b'5',
                    0,
                    dir_mode,
                    owner,
                    "",
                )?;
                write_archive_tree_nodes(writer, children, &entry_path, readonly_workspace)?;
            }
            ArchiveTreeNode::File(bytes) => {
                write_entry_headers(
                    writer,
                    &entry_path,
                    b'0',
                    bytes.len() as u64,
                    file_mode,
                    owner,
                    "",
                )?;
                writer.write_all(bytes).map_err(|e| e.to_string())?;
                write_tar_padding(writer, bytes.len())?;
            }
        }
    }
    Ok(())
}

pub fn build_upload_archive_from_entries(
    entries: &[ArchiveFileEntry<'_>],
    reporter_source: Option<&str>,
    assets: &[ContainerAsset],
    compress: bool,
) -> Result<Vec<u8>, String> {
    build_upload_archive_from_entries_with_options(
        entries,
        reporter_source,
        assets,
        ContainerUploadOptions {
            compress,
            readonly_workspace: false,
            out_assets: &[],
        },
    )
}

pub fn build_upload_archive_from_entries_with_options(
    entries: &[ArchiveFileEntry<'_>],
    reporter_source: Option<&str>,
    assets: &[ContainerAsset],
    options: ContainerUploadOptions<'_>,
) -> Result<Vec<u8>, String> {
    let mut tree: HashMap<&str, ArchiveTreeNode<'_>> = HashMap::new();
    for entry in entries {
        insert_archive_tree_entry(&mut tree, entry.path, entry.bytes)?;
    }

    if options.compress {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        write_archive_prefix(&mut encoder, reporter_source, assets, options)?;
        write_archive_tree_nodes(
            &mut encoder,
            &tree,
            "repository",
            options.readonly_workspace,
        )?;
        encoder
            .write_all(&[0u8; TAR_BLOCK_BYTES * 2])
            .map_err(|e| e.to_string())?;
        encoder.finish().map_err(|e| e.to_string())
    } else {
        let estimated: usize = entries
            .iter()
            .map(|e| e.bytes.len().saturating_add(TAR_BLOCK_BYTES * 2))
            .fold(8192usize, usize::saturating_add);
        let mut raw = Vec::with_capacity(estimated);
        write_archive_prefix(&mut raw, reporter_source, assets, options)?;
        write_archive_tree_nodes(&mut raw, &tree, "repository", options.readonly_workspace)?;
        raw.extend_from_slice(&[0u8; TAR_BLOCK_BYTES * 2]);
        Ok(raw)
    }
}

pub fn build_upload_archive(
    workspace: &Path,
    reporter_source: Option<&str>,
    assets: &[ContainerAsset],
    compress: bool,
) -> Result<Vec<u8>, String> {
    build_upload_archive_with_options(
        workspace,
        reporter_source,
        assets,
        ContainerUploadOptions {
            compress,
            readonly_workspace: false,
            out_assets: &[],
        },
    )
}

pub fn build_upload_archive_with_options(
    workspace: &Path,
    reporter_source: Option<&str>,
    assets: &[ContainerAsset],
    options: ContainerUploadOptions<'_>,
) -> Result<Vec<u8>, String> {
    if options.compress {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        write_archive_prefix(&mut encoder, reporter_source, assets, options)?;
        write_workspace_entries(
            &mut encoder,
            workspace,
            "repository",
            workspace,
            options.readonly_workspace,
        )?;
        encoder
            .write_all(&[0u8; TAR_BLOCK_BYTES * 2])
            .map_err(|e| e.to_string())?;
        encoder.finish().map_err(|e| e.to_string())
    } else {
        let mut raw = Vec::new();
        write_archive_prefix(&mut raw, reporter_source, assets, options)?;
        write_workspace_entries(
            &mut raw,
            workspace,
            "repository",
            workspace,
            options.readonly_workspace,
        )?;
        raw.extend_from_slice(&[0u8; TAR_BLOCK_BYTES * 2]);
        Ok(raw)
    }
}

pub fn build_compressed_upload_archive(
    workspace: &Path,
    reporter_source: Option<&str>,
    assets: &[ContainerAsset],
) -> Result<Vec<u8>, String> {
    build_upload_archive(workspace, reporter_source, assets, true)
}

fn read_octal(header: &[u8], offset: usize, length: usize) -> Option<u64> {
    let slice = header.get(offset..offset + length)?;
    let text = std::str::from_utf8(slice).ok()?;
    let trimmed = text.trim_end_matches(['\0', ' ']);
    if trimmed.is_empty() || !trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    u64::from_str_radix(trimmed, 8).ok()
}

fn nul_terminated(slice: &[u8]) -> String {
    let prefix = slice.split(|&b| b == 0).next().unwrap_or(slice);
    String::from_utf8_lossy(prefix).into_owned()
}

/// Port of `readContainerResultArchive(archive, maximumBytes)` (`src/engine/container.ts:598`).
///
/// Extracts the single regular `result.json` entry that `cp CONTAINER:FILE -` streams.
pub fn read_container_result_archive(archive: &[u8], maximum_bytes: usize) -> Option<Vec<u8>> {
    read_container_named_file_archive(archive, "result.json", maximum_bytes)
}

/// Extracts a single regular file matching `expected_name` from a tar stream produced by
/// `docker cp CONTAINER:/assertledger/out/<expected_name> -`.
///
/// Rejects symlinks, hardlinks, directories, multiple entries, mismatched names, checksum
/// mismatches, and files exceeding `maximum_bytes`.
pub fn read_container_named_file_archive(
    archive: &[u8],
    expected_name: &str,
    maximum_bytes: usize,
) -> Option<Vec<u8>> {
    if validate_container_output_file_name(expected_name).is_err() {
        return None;
    }
    let mut offset = 0usize;
    let mut pax_path: Option<String> = None;
    let mut pax_size: Option<usize> = None;
    let mut result: Option<Vec<u8>> = None;

    while let Some(header) = archive.get(offset..offset.saturating_add(TAR_BLOCK_BYTES)) {
        if header.iter().all(|&b| b == 0) {
            return result;
        }
        let recorded_checksum = read_octal(header, 148, 8)?;
        let checksum: u64 = header
            .iter()
            .enumerate()
            .map(|(idx, &b)| {
                if (148..156).contains(&idx) {
                    0x20u64
                } else {
                    u64::from(b)
                }
            })
            .sum();
        let header_size = usize::try_from(read_octal(header, 124, 12)?).ok()?;
        if recorded_checksum != checksum {
            return None;
        }
        let size = pax_size.unwrap_or(header_size);
        let data_start = offset + TAR_BLOCK_BYTES;
        let pad = tar_padding_len(size);
        let next = data_start.checked_add(size)?.checked_add(pad)?;
        if next > archive.len() {
            return None;
        }
        let data = archive.get(data_start..data_start + size)?;
        let entry_type = *header.get(156)?;
        offset = next;

        if entry_type == b'x' || entry_type == b'g' {
            if entry_type == b'g' {
                continue;
            }
            let text = String::from_utf8_lossy(data);
            for record in text.split('\n') {
                if let Some((_, rest)) = record.split_once(' ')
                    && let Some((k, v)) = rest.split_once('=')
                {
                    if k == "path" {
                        pax_path = Some(v.to_string());
                    } else if k == "size" {
                        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                            return None;
                        }
                        pax_size = Some(v.parse().ok()?);
                    }
                }
            }
            continue;
        }

        let prefix = nul_terminated(header.get(345..500)?);
        let short_name = nul_terminated(header.get(0..100)?);
        let name = pax_path.take().unwrap_or_else(|| {
            if !prefix.is_empty() {
                format!("{prefix}/{short_name}")
            } else {
                short_name
            }
        });
        pax_size = None;

        if result.is_some()
            || (entry_type != b'0' && entry_type != 0)
            || name != expected_name
            || size > maximum_bytes
        {
            return None;
        }
        result = Some(data.to_vec());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readonly_workspace_upload_archive_sets_root_owner_and_readonly_modes() {
        let dir =
            std::env::temp_dir().join(format!("assertledger-ro-tar-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("mkdir src");
        std::fs::write(dir.join("src/calc.js"), "module.exports = 1;\n").expect("write calc");

        let out_assets = [ContainerAsset {
            name: "jest-hmac.key".to_string(),
            content: "a".repeat(64),
        }];
        let archive = build_upload_archive_with_options(
            &dir,
            None,
            &[],
            ContainerUploadOptions {
                compress: false,
                readonly_workspace: true,
                out_assets: &out_assets,
            },
        )
        .expect("build readonly archive");
        let _ = std::fs::remove_dir_all(&dir);

        let mut offset = 0usize;
        let mut entries: HashMap<String, (u64, u64, u64)> = HashMap::new();
        while offset + TAR_BLOCK_BYTES <= archive.len() {
            let header = &archive[offset..offset + TAR_BLOCK_BYTES];
            if header.iter().all(|&b| b == 0) {
                break;
            }
            let name = nul_terminated(&header[0..100]);
            let mode = read_octal(header, 100, 8).expect("mode");
            let uid = read_octal(header, 108, 8).expect("uid");
            let gid = read_octal(header, 116, 8).expect("gid");
            let size = usize::try_from(read_octal(header, 124, 12).expect("size")).expect("usize");
            entries.insert(name, (mode, uid, gid));
            offset += TAR_BLOCK_BYTES + size + tar_padding_len(size);
        }

        assert_eq!(entries.get("out/"), Some(&(0o755, SANDBOX_ID, SANDBOX_ID)));
        assert_eq!(
            entries.get("out/jest-hmac.key"),
            Some(&(0o600, SANDBOX_ID, SANDBOX_ID))
        );
        assert_eq!(entries.get("repository/"), Some(&(0o555, 0, 0)));
        assert_eq!(entries.get("repository/src/"), Some(&(0o555, 0, 0)));
        assert_eq!(entries.get("repository/src/calc.js"), Some(&(0o444, 0, 0)));
    }
}
