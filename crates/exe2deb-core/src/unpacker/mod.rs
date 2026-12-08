pub mod archive;
pub mod inno;
pub mod lnk;
pub mod msi;
pub mod nsis;
pub mod sandbox;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{Exe2DebError, Result};
use crate::model::{ArchiveKind, InspectionReport, InstallerKind};

pub(crate) const MAX_ARCHIVE_ENTRIES: usize = 50_000;
pub(crate) const MAX_ARCHIVE_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
pub(crate) const MAX_ARCHIVE_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Case-insensitive resolution for a sanitized relative file path under `base_dir`,
/// rejecting symlinks and path escapes.
pub(crate) fn resolve_rel_ci(base_dir: &Path, rel: &Path) -> Option<PathBuf> {
    let mut cur = base_dir.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(os_seg) = comp else {
            return None;
        };
        let seg_str = os_seg.to_str()?;
        let exact = cur.join(os_seg);
        let next = if let Ok(meta) = std::fs::symlink_metadata(&exact) {
            if meta.file_type().is_symlink() {
                return None;
            }
            exact
        } else {
            let rd = std::fs::read_dir(&cur).ok()?;
            let mut entries: Vec<_> = rd.flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            let matched = entries.into_iter().find(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(seg_str))
            })?;
            let p = matched.path();
            if std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
                return None;
            }
            p
        };
        cur = next;
    }

    let meta = std::fs::symlink_metadata(&cur).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let canon_base = std::fs::canonicalize(base_dir).ok()?;
    let canon_target = std::fs::canonicalize(&cur).ok()?;
    if !canon_target.starts_with(&canon_base) {
        return None;
    }
    Some(cur)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnpackedShortcut {
    pub name: String,
    pub target_rel_path: String,
    pub args: Vec<String>,
    pub working_dir: Option<String>,
    pub icon_rel_path: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum RegValueKind {
    Sz,
    ExpandSz,
    Dword,
    Qword,
    Binary,
    MultiSz,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegEntrySpec {
    pub hive: String,
    pub subkey: String,
    pub value_name: Option<String>,
    pub value_type: RegValueKind,
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnpackResult {
    pub output_dir: PathBuf,
    pub backend_used: String,
    pub extracted_files: Vec<PathBuf>,
    pub shortcuts: Vec<UnpackedShortcut>,
    pub registry_entries: Vec<RegEntrySpec>,
    pub app_name_hint: Option<String>,
    pub version_hint: Option<String>,
    pub primary_entrypoint: Option<PathBuf>,
    pub warnings: Vec<String>,
}

/// Sanitize a relative archive/installer entry path to prevent Zip-Slip / traversal / drive-letter escapes.
/// Returns `None` for any unsafe path (`..`, leading `/`/`\`, Windows drive `C:`, NUL, control chars).
pub fn sanitize_rel_path(raw: &str) -> Option<PathBuf> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\r') || raw.contains('\n') {
        return None;
    }

    let normalized = raw.replace('\\', "/");
    let trimmed = normalized.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') {
        return None;
    }

    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return None;
    }

    let mut clean = PathBuf::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains(':') || seg.chars().any(|c| c.is_control()) {
            return None;
        }
        clean.push(seg);
    }

    if clean.as_os_str().is_empty() {
        None
    } else {
        Some(clean)
    }
}

/// Returns `true` if a symlink/hardlink target could escape the extraction root.
pub fn is_unsafe_symlink_target(target: &str) -> bool {
    let trimmed = target.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
        return true;
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return true;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    trimmed
        .replace('\\', "/")
        .split('/')
        .any(|seg| seg == "..")
}

/// Safely write a regular file under `dest_root` after verifying `rel` has no traversal or symlink ancestors.
pub fn write_sanitized_file(dest_root: &Path, rel: &Path, bytes: &[u8]) -> Result<PathBuf> {
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(Exe2DebError::Unpack {
                    backend: "sanitize".to_string(),
                    detail: format!("unsafe relative path '{}'", rel.display()),
                });
            }
        }
    }

    let mut cursor = dest_root.to_path_buf();
    let components: Vec<_> = rel.components().collect();
    for (idx, comp) in components.iter().enumerate() {
        cursor.push(comp.as_os_str());
        if let Ok(meta) = std::fs::symlink_metadata(&cursor)
            && meta.file_type().is_symlink()
        {
            return Err(Exe2DebError::Unpack {
                backend: "sanitize".to_string(),
                detail: format!("refusing to write through symlink '{}'", cursor.display()),
            });
        }
        if idx + 1 < components.len() && !cursor.exists() {
            std::fs::create_dir_all(&cursor).map_err(|e| Exe2DebError::io_path(&cursor, e))?;
        }
    }

    std::fs::write(&cursor, bytes).map_err(|e| Exe2DebError::io_path(&cursor, e))?;
    Ok(cursor)
}

/// Collect all regular non-symlink files inside `root` as relative paths (sorted deterministically).
pub fn collect_extracted_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry.map_err(|e| Exe2DebError::Unpack {
            backend: "walkdir".to_string(),
            detail: format!("failed walking '{}': {e}", root.display()),
        })?;
        if entry.file_type().is_symlink() {
            continue;
        }
        if entry.file_type().is_file()
            && let Ok(rel) = entry.path().strip_prefix(root)
            && !rel.as_os_str().is_empty()
        {
            files.push(rel.to_path_buf());
        }
    }
    files.sort();
    Ok(files)
}

/// Decompress a UPX-packed PE executable into `work_dir` using `upx -d` if `upx` is installed.
/// Returns `Ok(None)` cleanly if `upx` is missing or cannot decompress the binary.
pub fn decompress_upx_if_needed(exe_path: &Path, work_dir: &Path) -> Result<Option<PathBuf>> {
    let file_name = exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("app.exe");
    let out_path = work_dir.join(format!("unpacked_{file_name}"));
    if out_path.exists() {
        let _ = std::fs::remove_file(&out_path);
    }

    let mut cmd = Command::new("upx");
    cmd.arg("-d")
        .arg("-o")
        .arg(&out_path)
        .arg(exe_path);

    match cmd.output() {
        Ok(out) if out.status.success() && out_path.is_file() => Ok(Some(out_path)),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            tracing::warn!("`upx -d` failed for '{}': {}", exe_path.display(), stderr.trim());
            let _ = std::fs::remove_file(&out_path);
            Ok(None)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            tracing::warn!("`upx` binary not found on PATH; skipping UPX decompression");
            Ok(None)
        }
        Err(err) => {
            tracing::warn!("failed invoking `upx`: {err}");
            Ok(None)
        }
    }
}

/// Run the first available external CLI tool from `candidates`.
pub(crate) fn run_cli_tool(
    candidates: &[&str],
    args: &[&OsStr],
) -> std::result::Result<(String, Output), String> {
    let mut last_err = String::new();
    for &tool in candidates {
        match Command::new(tool).args(args).output() {
            Ok(out) => {
                if out.status.success() {
                    return Ok((tool.to_string(), out));
                }
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                last_err = format!(
                    "'{tool}' exited with {}: {}{}",
                    out.status,
                    stderr.trim(),
                    if stdout.trim().is_empty() {
                        String::new()
                    } else {
                        format!(" {}", stdout.trim())
                    }
                );
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                last_err = format!("'{tool}' not found on PATH");
            }
            Err(err) => {
                last_err = format!("failed spawning '{tool}': {err}");
            }
        }
    }
    Err(last_err)
}

/// Unpack an installer or archive into `dest_dir` using pure-Rust extractors with CLI fallbacks,
/// then mine `.lnk` shortcuts and determine the primary application entrypoint.
pub fn unpack_installer(
    input: &Path,
    report: &InspectionReport,
    dest_dir: &Path,
) -> Result<UnpackResult> {
    if !dest_dir.exists() {
        std::fs::create_dir_all(dest_dir).map_err(|e| Exe2DebError::io_path(dest_dir, e))?;
    }

    let mut result = match &report.installer_kind {
        InstallerKind::Nsis { .. } => nsis::unpack_nsis(input, dest_dir)?,
        InstallerKind::InnoSetup { .. } => inno::unpack_inno(input, dest_dir)?,
        InstallerKind::Msi => msi::unpack_msi(input, dest_dir)?,
        InstallerKind::WixBurn { .. } => archive::unpack_wix_burn(input, dest_dir)?,
        InstallerKind::InstallShield { .. } => archive::unpack_installshield(input, dest_dir)?,
        InstallerKind::SevenZipSfx { .. }
        | InstallerKind::RawArchive {
            format: ArchiveKind::SevenZip,
        } => archive::unpack_sevenz(input, dest_dir)?,
        InstallerKind::ZipSfx
        | InstallerKind::RawArchive {
            format: ArchiveKind::Zip,
        } => archive::unpack_zip(input, dest_dir)?,
        InstallerKind::RawArchive {
            format: ArchiveKind::Cab,
        } => archive::unpack_cab(input, dest_dir)?,
        InstallerKind::None => {
            if report.binary_format == crate::model::BinaryFormat::Asar {
                archive::unpack_asar(input, dest_dir)?
            } else {
                return Err(Exe2DebError::Unpack {
                    backend: "none".to_string(),
                    detail: format!("'{}' is not an installer or archive", input.display()),
                });
            }
        }
    };

    // Refresh extracted file list and mine any .lnk files placed inside dest_dir.
    result.extracted_files = collect_extracted_files(dest_dir)?;
    let mined_lnks = lnk::mine_lnk_directory(dest_dir);
    for sc in mined_lnks {
        if !result.shortcuts.iter().any(|existing| {
            existing.target_rel_path.eq_ignore_ascii_case(&sc.target_rel_path)
                && existing.args == sc.args
        }) {
            result.shortcuts.push(sc);
        }
    }

    if result.app_name_hint.is_none() {
        result.app_name_hint = report
            .pe_metadata
            .as_ref()
            .and_then(|m| m.product_name.clone())
            .filter(|s| !s.trim().is_empty());
    }
    if result.version_hint.is_none() {
        result.version_hint = report
            .pe_metadata
            .as_ref()
            .and_then(|m| m.file_version.clone().or_else(|| m.product_version.clone()))
            .filter(|s| !s.trim().is_empty());
    }

    result.primary_entrypoint = select_primary_entrypoint(
        dest_dir,
        &result.extracted_files,
        &result.shortcuts,
        result.app_name_hint.as_deref(),
    );

    Ok(result)
}

fn is_uninstaller_or_redist(rel: &Path) -> bool {
    let lower = rel.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let file_name = rel
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    file_name.starts_with("unins")
        || file_name.contains("uninstall")
        || file_name.starts_with("vcredist")
        || file_name.starts_with("dxsetup")
        || file_name.starts_with("dotnetfx")
        || file_name.starts_with("ndp4")
        || file_name == "setup.exe"
        || file_name == "install.exe"
        || file_name == "update.exe"
        || file_name == "updater.exe"
        || file_name.starts_with("updater_")
        || file_name.starts_with("updater-")
        || file_name.contains("autoupdate")
        || file_name == "squirrel.exe"
        || file_name == "crashreporter.exe"
        || file_name == "crashpad_handler.exe"
        || file_name.starts_with("crashreport")
        || lower.starts_with("_plugins/")
        || lower.starts_with("$pluginsdir/")
        || lower.starts_with("_temp/")
}

fn is_auxiliary_shortcut_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.contains("uninstall")
        || lower.contains("check for update")
        || lower == "updater"
        || lower.ends_with(" updater")
        || lower.contains("crash report")
}

fn resolve_shortcut_target(
    dest_dir: &Path,
    extracted_files: &[PathBuf],
    raw_target: &str,
) -> Option<PathBuf> {
    let norm = raw_target.replace('\\', "/");
    let clean_norm = norm.trim_start_matches("./");
    if let Some(rel) = sanitize_rel_path(clean_norm)
        && dest_dir.join(&rel).is_file()
    {
        return Some(rel);
    }

    // Case-insensitive full relative path match against extracted files
    for file in extracted_files {
        let fstr = file.to_string_lossy().replace('\\', "/");
        if fstr.eq_ignore_ascii_case(clean_norm) {
            return Some(file.clone());
        }
    }

    // Filename match (ignoring leading Windows install prefixes like C:\Program Files\App\...)
    let target_fname = clean_norm.rsplit('/').next().unwrap_or(clean_norm);
    if !target_fname.is_empty() {
        let matches: Vec<&PathBuf> = extracted_files
            .iter()
            .filter(|f| {
                f.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case(target_fname))
            })
            .collect();
        if let Some(first) = matches.first() {
            return Some((*first).clone());
        }
    }

    None
}

/// Select the primary application entrypoint from an unpacked directory tree.
/// Priority:
/// 1. Electron `resources/app.asar` if present alongside an Electron binary
/// 2. Valid mined shortcut (`.lnk` / Inno `[Icons]` / MSI `Shortcut`) pointing to an existing file (deprioritizing uninstallers)
/// 3. File matching `app_name_hint` (`.exe`, `.jar`, `.asar`)
/// 4. Largest non-uninstaller / non-redist `.exe` / `.jar` / `.com`
pub fn select_primary_entrypoint(
    dest_dir: &Path,
    extracted_files: &[PathBuf],
    shortcuts: &[UnpackedShortcut],
    app_name_hint: Option<&str>,
) -> Option<PathBuf> {
    // 1. Check mined shortcuts whose target exists in extracted_files
    let mut shortcut_hits: Vec<PathBuf> = Vec::new();
    for sc in shortcuts {
        if is_auxiliary_shortcut_name(&sc.name) {
            continue;
        }
        if let Some(resolved) = resolve_shortcut_target(dest_dir, extracted_files, &sc.target_rel_path)
            && !is_uninstaller_or_redist(&resolved)
        {
            shortcut_hits.push(resolved);
        }
    }
    if let Some(best_sc) = shortcut_hits.into_iter().next() {
        return Some(best_sc);
    }

    // 2. Collect candidate launchable files
    let launchable: Vec<&PathBuf> = extracted_files
        .iter()
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "exe" | "jar" | "com"))
        })
        .collect();

    if launchable.is_empty() {
        // Check for standalone app.asar
        return extracted_files
            .iter()
            .find(|p| {
                p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("asar"))
            })
            .cloned();
    }

    // 3. Score candidates: non-uninstaller > matches app_name_hint > shallow depth > larger file size
    let hint_norm = app_name_hint
        .map(|s| {
            s.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_lowercase()
        })
        .filter(|s| s.len() >= 2);

    launchable
        .into_iter()
        .max_by_key(|p| {
            let uninst_penalty: i32 = if is_uninstaller_or_redist(p) { -1000 } else { 0 };
            let stem = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_lowercase();
            let name_bonus: i32 = if let Some(ref hint) = hint_norm {
                if stem == *hint {
                    500
                } else if stem.contains(hint) || hint.contains(&stem) {
                    250
                } else {
                    0
                }
            } else {
                0
            };
            let ext_bonus: i32 = match p
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase()
                .as_str()
            {
                "exe" => 50,
                "jar" => 40,
                _ => 10,
            };
            let depth_penalty = -(p.components().count() as i32) * 5;
            let size = std::fs::metadata(dest_dir.join(p)).map_or(0, |m| m.len());
            (uninst_penalty + name_bonus + ext_bonus + depth_penalty, size)
        })
        .cloned()
}

fn expand_reg_placeholders(raw: &str, app_name: Option<&str>) -> String {
    let safe_app: String = app_name
        .unwrap_or("App")
        .chars()
        .filter(|&c| !c.is_control() && c != '[' && c != ']' && c != '\0')
        .collect();
    let app = if safe_app.is_empty() {
        "App"
    } else {
        safe_app.as_str()
    };
    let install_dir = format!("C:\\Program Files\\{app}");
    raw.replace("$INSTDIR", &install_dir)
        .replace("$OUTDIR", &install_dir)
        .replace("{app}", &install_dir)
        .replace("[TARGETDIR]", &install_dir)
        .replace("[INSTALLDIR]", &install_dir)
        .replace("{pf}", "C:\\Program Files")
        .replace("{autopf}", "C:\\Program Files")
        .replace("$PROGRAMFILES", "C:\\Program Files")
        .replace("[ProgramFilesFolder]", "C:\\Program Files")
        .replace("{sys}", "C:\\Windows\\System32")
        .replace("{win}", "C:\\Windows")
        .replace("$APPDATA", "C:\\users\\Public\\AppData\\Roaming")
}

fn normalize_reg_hive(raw: &str) -> &'static str {
    let up = raw.trim().to_ascii_uppercase();
    if up == "HKLM" || up == "HKEY_LOCAL_MACHINE" || up == "2" {
        "HKEY_LOCAL_MACHINE"
    } else if up == "HKCR" || up == "HKEY_CLASSES_ROOT" || up == "0" {
        "HKEY_CLASSES_ROOT"
    } else if up == "HKU" || up == "HKEY_USERS" || up == "3" {
        "HKEY_USERS"
    } else if up == "HKCC" || up == "HKEY_CURRENT_CONFIG" {
        "HKEY_CURRENT_CONFIG"
    } else {
        "HKEY_CURRENT_USER"
    }
}

fn escape_reg_str(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0' && !c.is_control())
        .collect();
    cleaned.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Render a UTF-8 `Windows Registry Editor Version 5.00` `.reg` file for Wine prefix setup.
pub fn render_install_reg(
    entries: &[RegEntrySpec],
    dpi: Option<u32>,
    suppress_auto_update: bool,
    app_name: Option<&str>,
) -> String {
    let mut grouped: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();

    // Standard metric-compatible FontSubstitutes for Wine clarity
    let font_key =
        "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes"
            .to_string();
    let font_vals = grouped.entry(font_key).or_default();
    font_vals.push(("\"MS Shell Dlg\"".to_string(), "\"DejaVu Sans\"".to_string()));
    font_vals.push(("\"MS Shell Dlg 2\"".to_string(), "\"DejaVu Sans\"".to_string()));
    font_vals.push(("\"Tahoma\"".to_string(), "\"DejaVu Sans\"".to_string()));
    font_vals.push(("\"Segoe UI\"".to_string(), "\"DejaVu Sans\"".to_string()));

    if let Some(dpi_val) = dpi {
        let desktop_key = "HKEY_CURRENT_USER\\Control Panel\\Desktop".to_string();
        grouped
            .entry(desktop_key)
            .or_default()
            .push(("\"LogPixels\"".to_string(), format!("dword:{dpi_val:08x}")));
    }

    if suppress_auto_update {
        let au_key = "HKEY_CURRENT_USER\\Software\\exe2deb".to_string();
        grouped
            .entry(au_key)
            .or_default()
            .push(("\"SuppressAutoUpdate\"".to_string(), "dword:00000001".to_string()));
    }

    let mut seen_names: BTreeSet<(String, String)> = BTreeSet::new();
    for entry in entries {
        if entry.hive.contains(['\r', '\n', '\0', '[', ']'])
            || entry.hive.chars().any(|c| c.is_control())
        {
            continue;
        }
        let hive = normalize_reg_hive(&entry.hive);
        let subkey = expand_reg_placeholders(&entry.subkey, app_name)
            .trim_matches('\\')
            .to_string();
        if subkey.is_empty()
            || subkey.contains(['\r', '\n', '\0', '[', ']'])
            || subkey.chars().any(|c| c.is_control())
        {
            continue;
        }
        let full_key = format!("{hive}\\{subkey}");
        let val_name = match entry.value_name.as_deref().map(str::trim) {
            None | Some("") | Some("@") => "@".to_string(),
            Some(n) => format!("\"{}\"", escape_reg_str(n)),
        };

        if !seen_names.insert((full_key.clone(), val_name.clone())) {
            continue;
        }

        let expanded = expand_reg_placeholders(&entry.data, app_name);
        let rendered_val = match entry.value_type {
            RegValueKind::Dword => {
                let t = expanded.trim();
                let parsed = if let Some(hex_s) = t
                    .strip_prefix("0x")
                    .or_else(|| t.strip_prefix("0X"))
                    .or_else(|| t.strip_prefix('$'))
                {
                    u32::from_str_radix(hex_s.trim(), 16).unwrap_or(0)
                } else {
                    t.parse::<u32>().unwrap_or(0)
                };
                format!("dword:{parsed:08x}")
            }
            RegValueKind::Qword => {
                let t = expanded.trim();
                let parsed = if let Some(hex_s) = t
                    .strip_prefix("0x")
                    .or_else(|| t.strip_prefix("0X"))
                    .or_else(|| t.strip_prefix('$'))
                {
                    u64::from_str_radix(hex_s.trim(), 16).unwrap_or(0)
                } else {
                    t.parse::<u64>().unwrap_or(0)
                };
                let bytes: Vec<String> = parsed
                    .to_le_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                format!("hex(b):{}", bytes.join(","))
            }
            RegValueKind::Binary => {
                let trimmed = expanded.trim();
                let raw_bytes: Vec<u8> = if !trimmed.is_empty()
                    && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    let padded = if trimmed.len().is_multiple_of(2) {
                        trimmed.to_string()
                    } else {
                        format!("0{trimmed}")
                    };
                    hex::decode(&padded).unwrap_or_else(|_| expanded.as_bytes().to_vec())
                } else if let Some(delim_bytes) = parse_delimited_hex_bytes(trimmed) {
                    delim_bytes
                } else {
                    expanded.as_bytes().to_vec()
                };
                if raw_bytes.is_empty() {
                    "hex:".to_string()
                } else {
                    let bytes: Vec<String> = raw_bytes.iter().map(|b| format!("{b:02x}")).collect();
                    format!("hex:{}", bytes.join(","))
                }
            }
            RegValueKind::MultiSz => {
                let normalized = expanded
                    .replace("\r\n", "\n")
                    .replace("{break}", "\0")
                    .replace("[~]", "\0")
                    .replace('\n', "\0");
                let mut utf16_bytes: Vec<u8> = Vec::new();
                let parts: Vec<&str> = normalized.split('\0').collect();
                let has_any = parts.iter().any(|p| !p.is_empty());
                if has_any {
                    for part in parts {
                        let clean_part: String = part
                            .chars()
                            .filter(|&c| !c.is_control() && c != '\0')
                            .collect();
                        if clean_part.is_empty() {
                            continue;
                        }
                        for u in clean_part.encode_utf16() {
                            utf16_bytes.extend_from_slice(&u.to_le_bytes());
                        }
                        utf16_bytes.extend_from_slice(&0u16.to_le_bytes());
                    }
                }
                utf16_bytes.extend_from_slice(&0u16.to_le_bytes());
                let hex_parts: Vec<String> =
                    utf16_bytes.iter().map(|b| format!("{b:02x}")).collect();
                format!("hex(7):{}", hex_parts.join(","))
            }
            RegValueKind::ExpandSz => {
                let cleaned: String = expanded
                    .chars()
                    .filter(|&c| c != '\r' && c != '\n' && c != '\0' && !c.is_control())
                    .collect();
                let mut utf16_bytes: Vec<u8> = Vec::with_capacity((cleaned.len() + 1) * 2);
                for u in cleaned.encode_utf16() {
                    utf16_bytes.extend_from_slice(&u.to_le_bytes());
                }
                utf16_bytes.extend_from_slice(&0u16.to_le_bytes());
                let hex_parts: Vec<String> =
                    utf16_bytes.iter().map(|b| format!("{b:02x}")).collect();
                format!("hex(2):{}", hex_parts.join(","))
            }
            RegValueKind::Sz => {
                format!("\"{}\"", escape_reg_str(&expanded))
            }
        };

        grouped
            .entry(full_key)
            .or_default()
            .push((val_name, rendered_val));
    }

    let mut out = String::from("Windows Registry Editor Version 5.00\n\n");
    for (key, vals) in grouped {
        out.push('[');
        out.push_str(&key);
        out.push_str("]\n");
        for (name, val) in vals {
            out.push_str(&name);
            out.push('=');
            out.push_str(&val);
            out.push('\n');
        }
        out.push('\n');
    }
    out
}

fn parse_delimited_hex_bytes(trimmed: &str) -> Option<Vec<u8>> {
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(trimmed)
        .trim();
    if inner.is_empty() {
        return None;
    }
    let tokens: Vec<&str> = inner
        .split([',', ' ', '\t'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(tokens.len());
    for tok in tokens {
        if tok.len() > 2 || !tok.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        out.push(u8::from_str_radix(tok, 16).ok()?);
    }
    Some(out)
}
