use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

use cab::Cabinet;
use msi::{Package, Select, Value};

use crate::error::{Exe2DebError, Result};
use crate::unpacker::archive::{fallback_7z_cli, purge_unsafe_symlinks, unpack_cab_bytes};
use crate::unpacker::lnk::split_windows_args;
use crate::unpacker::{
    MAX_ARCHIVE_ENTRIES, MAX_ARCHIVE_ENTRY_BYTES, MAX_ARCHIVE_TOTAL_BYTES, RegEntrySpec,
    RegValueKind, UnpackResult, UnpackedShortcut, collect_extracted_files, resolve_rel_ci,
    run_cli_tool, sanitize_rel_path, write_sanitized_file,
};

fn val_str(val: &Value) -> Option<String> {
    match val {
        Value::Str(s) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

fn val_int(val: &Value) -> Option<i32> {
    match val {
        Value::Int(n) => Some(*n),
        _ => None,
    }
}

fn msi_long_name(raw: &str) -> &str {
    raw.split_once('|').map_or(raw, |(_, long)| long)
}

fn msi_target_dir_name(raw: &str) -> &str {
    let trimmed = raw.trim();
    let target_part = if !trimmed.contains(['\\', '/']) {
        trimmed.split_once(':').map_or(trimmed, |(t, _)| t)
    } else {
        trimmed
    };
    msi_long_name(target_part.trim())
}

fn resolve_dir_path(
    dir_key: &str,
    dir_table: &BTreeMap<String, (Option<String>, String)>,
    depth: usize,
) -> Option<PathBuf> {
    if depth > 32 {
        return None;
    }
    let upper = dir_key.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "TARGETDIR"
            | "PROGRAMFILESFOLDER"
            | "PROGRAMFILES64FOLDER"
            | "COMMONFILESFOLDER"
            | "COMMONFILES64FOLDER"
            | "APPLICATIONFOLDER"
            | "APPDIR"
            | "INSTALLDIR"
            | "INSTALLFOLDER"
    ) {
        return Some(PathBuf::new());
    }

    let (parent_opt, default_dir) = dir_table.get(dir_key)?;
    let mut path = if let Some(parent) = parent_opt {
        resolve_dir_path(parent, dir_table, depth + 1).unwrap_or_default()
    } else {
        PathBuf::new()
    };

    let long = msi_target_dir_name(default_dir);
    if !long.is_empty()
        && long != "."
        && !long.eq_ignore_ascii_case("SourceDir")
        && let Some(clean_seg) = sanitize_rel_path(long)
    {
        path.push(clean_seg);
    }
    Some(path)
}

struct MsiFileRecord {
    file_key: String,
    component: String,
    file_name: String,
}

enum MsiCabError {
    LimitExceeded(String),
    Other(String),
}

fn cleanup_written_paths(paths: &[PathBuf]) {
    for p in paths {
        let _ = std::fs::remove_file(p);
    }
}

pub fn unpack_msi(input: &Path, dest_dir: &Path) -> Result<UnpackResult> {
    let bytes = std::fs::read(input).map_err(|e| Exe2DebError::io_path(input, e))?;
    let mut warnings = Vec::new();

    // Find CFBF start (either offset 0 for .msi or embedded overlay inside .exe)
    const CFBF_MAGIC: &[u8; 8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";
    let cfbf_offset = bytes
        .windows(CFBF_MAGIC.len())
        .position(|w| w == CFBF_MAGIC)
        .unwrap_or(0);
    let msi_slice = &bytes[cfbf_offset..];

    if let Ok(mut pkg) = Package::open(Cursor::new(msi_slice)) {
        let mut props: BTreeMap<String, String> = BTreeMap::new();
        if pkg.has_table("Property")
            && let Ok(rows) = pkg.select_rows(Select::table("Property"))
        {
            for row in rows {
                if let (Some(k), Some(v)) = (val_str(&row["Property"]), val_str(&row["Value"])) {
                    props.insert(k, v);
                }
            }
        }

        let mut dir_table: BTreeMap<String, (Option<String>, String)> = BTreeMap::new();
        if pkg.has_table("Directory")
            && let Ok(rows) = pkg.select_rows(Select::table("Directory"))
        {
            for row in rows {
                if let Some(dir) = val_str(&row["Directory"]) {
                    let parent = val_str(&row["Directory_Parent"]);
                    let def = val_str(&row["DefaultDir"]).unwrap_or_default();
                    dir_table.insert(dir, (parent, def));
                }
            }
        }

        let mut comp_to_dir: BTreeMap<String, String> = BTreeMap::new();
        if pkg.has_table("Component")
            && let Ok(rows) = pkg.select_rows(Select::table("Component"))
        {
            for row in rows {
                if let (Some(comp), Some(dir)) =
                    (val_str(&row["Component"]), val_str(&row["Directory_"]))
                {
                    comp_to_dir.insert(comp, dir);
                }
            }
        }

        let mut file_records: Vec<MsiFileRecord> = Vec::new();
        if pkg.has_table("File")
            && let Ok(rows) = pkg.select_rows(Select::table("File"))
        {
            for row in rows {
                if let (Some(file_key), Some(comp), Some(fname)) = (
                    val_str(&row["File"]),
                    val_str(&row["Component_"]),
                    val_str(&row["FileName"]),
                ) {
                    file_records.push(MsiFileRecord {
                        file_key,
                        component: comp,
                        file_name: msi_long_name(&fname).to_string(),
                    });
                }
            }
        }

        let mut media_entries: Vec<(i32, String)> = Vec::new();
        if pkg.has_table("Media")
            && let Ok(rows) = pkg.select_rows(Select::table("Media"))
        {
            for row in rows {
                let last_seq = val_int(&row["LastSequence"]).unwrap_or(i32::MAX);
                if let Some(cab) = val_str(&row["Cabinet"]) {
                    media_entries.push((last_seq, cab));
                }
            }
        }
        media_entries.sort_by_key(|(seq, _)| *seq);

        // Map file_key / file_name -> resolved relative output path
        let target_rel_for_record = |rec: &MsiFileRecord| -> Option<PathBuf> {
            let mut rel = comp_to_dir
                .get(&rec.component)
                .and_then(|d| resolve_dir_path(d, &dir_table, 0))
                .unwrap_or_default();
            let clean_name = sanitize_rel_path(&rec.file_name)?;
            rel.push(clean_name);
            Some(rel)
        };

        let mut extracted_count = 0usize;
        let mut cab_errors = Vec::new();
        let mut all_written_paths: Vec<PathBuf> = Vec::new();

        // Collect all stream names inside CFBF so we can match `#cab` case-insensitively
        let stream_names: Vec<String> = pkg.streams().collect();

        for (_last_seq, cab_ref) in &media_entries {
            let cab_bytes = if let Some(embedded_name) = cab_ref.strip_prefix('#') {
                let actual_stream = stream_names
                    .iter()
                    .find(|s| s.eq_ignore_ascii_case(embedded_name))
                    .cloned()
                    .unwrap_or_else(|| embedded_name.to_string());
                match pkg.read_stream(&actual_stream) {
                    Ok(reader) => {
                        let mut buf = Vec::new();
                        if let Err(e) = reader
                            .take(MAX_ARCHIVE_TOTAL_BYTES.saturating_add(1))
                            .read_to_end(&mut buf)
                        {
                            cab_errors.push(format!("reading stream '{actual_stream}': {e}"));
                            continue;
                        }
                        if (buf.len() as u64) > MAX_ARCHIVE_TOTAL_BYTES {
                            cleanup_written_paths(&all_written_paths);
                            return Err(Exe2DebError::Unpack {
                                backend: "msi+cab-pure-rust".to_string(),
                                detail: format!(
                                    "embedded MSI CAB stream '{actual_stream}' exceeds max size limit (> {MAX_ARCHIVE_TOTAL_BYTES} bytes)"
                                ),
                            });
                        }
                        buf
                    }
                    Err(e) => {
                        cab_errors.push(format!("opening stream '{actual_stream}': {e}"));
                        continue;
                    }
                }
            } else if let Some(parent) = input.parent() {
                let Some(clean_cab_rel) = sanitize_rel_path(cab_ref) else {
                    cab_errors.push(format!("rejected unsafe external CAB reference '{cab_ref}'"));
                    continue;
                };
                let base_dir = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
                let exact_cab = base_dir.join(&clean_cab_rel);
                if std::fs::symlink_metadata(&exact_cab)
                    .is_ok_and(|m| m.file_type().is_symlink())
                {
                    cab_errors.push(format!(
                        "rejected symlink external CAB '{}'",
                        exact_cab.display()
                    ));
                    continue;
                }
                let ext_cab = resolve_rel_ci(base_dir, &clean_cab_rel).unwrap_or(exact_cab);
                if std::fs::symlink_metadata(&ext_cab)
                    .is_ok_and(|m| m.file_type().is_symlink())
                {
                    cab_errors.push(format!(
                        "rejected symlink external CAB '{}'",
                        ext_cab.display()
                    ));
                    continue;
                }
                if let (Ok(canon_base), Ok(canon_cab)) =
                    (std::fs::canonicalize(base_dir), std::fs::canonicalize(&ext_cab))
                    && !canon_cab.starts_with(&canon_base)
                {
                    cab_errors.push(format!(
                        "rejected escaping external CAB '{}'",
                        ext_cab.display()
                    ));
                    continue;
                }
                match std::fs::metadata(&ext_cab) {
                    Ok(meta) if meta.len() > MAX_ARCHIVE_TOTAL_BYTES => {
                        cleanup_written_paths(&all_written_paths);
                        return Err(Exe2DebError::Unpack {
                            backend: "msi+cab-pure-rust".to_string(),
                            detail: format!(
                                "external MSI CAB '{}' exceeds max size limit (> {MAX_ARCHIVE_TOTAL_BYTES} bytes)",
                                ext_cab.display()
                            ),
                        });
                    }
                    _ => {}
                }
                match std::fs::File::open(&ext_cab) {
                    Ok(file) => {
                        let mut buf = Vec::new();
                        if let Err(e) = file
                            .take(MAX_ARCHIVE_TOTAL_BYTES.saturating_add(1))
                            .read_to_end(&mut buf)
                        {
                            cab_errors.push(format!("reading external CAB '{}': {e}", ext_cab.display()));
                            continue;
                        }
                        if (buf.len() as u64) > MAX_ARCHIVE_TOTAL_BYTES {
                            cleanup_written_paths(&all_written_paths);
                            return Err(Exe2DebError::Unpack {
                                backend: "msi+cab-pure-rust".to_string(),
                                detail: format!(
                                    "external MSI CAB '{}' exceeds max size limit (> {MAX_ARCHIVE_TOTAL_BYTES} bytes)",
                                    ext_cab.display()
                                ),
                            });
                        }
                        buf
                    }
                    Err(e) => {
                        cab_errors.push(format!("reading external CAB '{}': {e}", ext_cab.display()));
                        continue;
                    }
                }
            } else {
                continue;
            };

            match extract_msi_cab_to_dest(
                &cab_bytes,
                &file_records,
                &target_rel_for_record,
                dest_dir,
                &mut warnings,
                &mut all_written_paths,
            ) {
                Ok(n) => extracted_count += n,
                Err(MsiCabError::LimitExceeded(detail)) => {
                    cleanup_written_paths(&all_written_paths);
                    return Err(Exe2DebError::Unpack {
                        backend: "msi+cab-pure-rust".to_string(),
                        detail,
                    });
                }
                Err(MsiCabError::Other(e)) => cab_errors.push(e),
            }
        }

        // Also check any raw CAB streams if Media table lacked entries
        if extracted_count == 0 && media_entries.is_empty() {
            for sname in &stream_names {
                if sname.to_ascii_lowercase().ends_with(".cab")
                    && let Ok(reader) = pkg.read_stream(sname)
                {
                    let mut buf = Vec::new();
                    if let Err(e) = reader
                        .take(MAX_ARCHIVE_TOTAL_BYTES.saturating_add(1))
                        .read_to_end(&mut buf)
                    {
                        cab_errors.push(format!("reading raw CAB stream '{sname}': {e}"));
                        continue;
                    }
                    if (buf.len() as u64) > MAX_ARCHIVE_TOTAL_BYTES {
                        cleanup_written_paths(&all_written_paths);
                        return Err(Exe2DebError::Unpack {
                            backend: "msi+cab-pure-rust".to_string(),
                            detail: format!(
                                "raw MSI CAB stream '{sname}' exceeds max size limit (> {MAX_ARCHIVE_TOTAL_BYTES} bytes)"
                            ),
                        });
                    }
                    match extract_msi_cab_to_dest(
                        &buf,
                        &file_records,
                        &target_rel_for_record,
                        dest_dir,
                        &mut warnings,
                        &mut all_written_paths,
                    ) {
                        Ok(n) => extracted_count += n,
                        Err(MsiCabError::LimitExceeded(detail)) => {
                            cleanup_written_paths(&all_written_paths);
                            return Err(Exe2DebError::Unpack {
                                backend: "msi+cab-pure-rust".to_string(),
                                detail,
                            });
                        }
                        Err(MsiCabError::Other(e)) => cab_errors.push(e),
                    }
                }
            }
        }

        // Handle uncompressed loose source files next to the .msi
        if extracted_count == 0
            && media_entries.is_empty()
            && let Some(parent) = input.parent()
        {
            let base_dir = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            for rec in &file_records {
                if let Some(rel) = target_rel_for_record(rec) {
                    let src = resolve_rel_ci(base_dir, &rel)
                        .or_else(|| resolve_rel_ci(base_dir, Path::new(&rec.file_name)));
                    if let Some(src_path) = src
                        && let Ok(data) = std::fs::read(&src_path)
                    {
                        write_sanitized_file(dest_dir, &rel, &data)?;
                        extracted_count += 1;
                    }
                }
            }
        }

        if extracted_count > 0 {
            let mut shortcuts = Vec::new();
            if pkg.has_table("Shortcut")
                && let Ok(rows) = pkg.select_rows(Select::table("Shortcut"))
            {
                for row in rows {
                    let name = val_str(&row["Name"])
                        .map(|n| msi_long_name(&n).to_string())
                        .unwrap_or_else(|| "Shortcut".to_string());
                    let comp = val_str(&row["Component_"]);
                    let target = val_str(&row["Target"]).unwrap_or_default();
                    let args = val_str(&row["Arguments"])
                        .map(|a| split_windows_args(&a))
                        .unwrap_or_default();
                    let desc = val_str(&row["Description"]);
                    let wkdir = val_str(&row["WkDir"])
                        .and_then(|d| resolve_dir_path(&d, &dir_table, 0))
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(|p| p.to_string_lossy().replace('\\', "/"));

                    // Resolve [#FileKey] or component file
                    let resolved_rec = if let Some(inner) = target
                        .strip_prefix("[#")
                        .and_then(|s| s.strip_suffix(']'))
                    {
                        file_records.iter().find(|r| r.file_key == inner)
                    } else if let Some(ref c) = comp {
                        file_records
                            .iter()
                            .find(|r| &r.component == c && r.file_name.to_ascii_lowercase().ends_with(".exe"))
                            .or_else(|| file_records.iter().find(|r| &r.component == c))
                    } else {
                        None
                    };

                    if let Some(rec) = resolved_rec
                        && let Some(rel) = target_rel_for_record(rec)
                    {
                        shortcuts.push(UnpackedShortcut {
                            name,
                            target_rel_path: rel.to_string_lossy().replace('\\', "/"),
                            args,
                            working_dir: wkdir,
                            icon_rel_path: None,
                            description: desc,
                        });
                    }
                }
            }

            let mut registry_entries = Vec::new();
            if pkg.has_table("Registry")
                && let Ok(rows) = pkg.select_rows(Select::table("Registry"))
            {
                for row in rows {
                    let root = val_int(&row["Root"]).unwrap_or(1);
                    let hive = match root {
                        0 => "HKCR",
                        1 => "HKCU",
                        2 => "HKLM",
                        3 => "HKU",
                        _ => "HKCU",
                    };
                    let Some(subkey) = val_str(&row["Key"]) else {
                        continue;
                    };
                    let vname = val_str(&row["Name"]);
                    let raw_val = val_str(&row["Value"]).unwrap_or_default();
                    let (value_type, data) = if let Some(rest) = raw_val.strip_prefix('#') {
                        if let Some(hex_s) = rest.strip_prefix('x').or_else(|| rest.strip_prefix('X')) {
                            (RegValueKind::Binary, hex_s.trim().to_string())
                        } else if let Some(exp) = rest.strip_prefix('%') {
                            (RegValueKind::ExpandSz, exp.to_string())
                        } else {
                            (RegValueKind::Dword, rest.to_string())
                        }
                    } else {
                        (RegValueKind::Sz, raw_val)
                    };
                    registry_entries.push(RegEntrySpec {
                        hive: hive.to_string(),
                        subkey,
                        value_name: vname,
                        value_type,
                        data,
                    });
                }
            }

            return Ok(UnpackResult {
                output_dir: dest_dir.to_path_buf(),
                backend_used: "msi+cab-pure-rust".to_string(),
                extracted_files: collect_extracted_files(dest_dir)?,
                shortcuts,
                registry_entries,
                app_name_hint: props.get("ProductName").cloned(),
                version_hint: props.get("ProductVersion").cloned(),
                primary_entrypoint: None,
                warnings,
            });
        }

        if !cab_errors.is_empty() {
            warnings.extend(cab_errors);
        }
    } else {
        warnings.push("Pure-Rust msi::Package::open failed; trying external fallbacks".to_string());
    }

    // Fallback 1: msiextract (msitools)
    let msi_args = [
        std::ffi::OsStr::new("-C"),
        dest_dir.as_os_str(),
        input.as_os_str(),
    ];
    if let Ok((tool, _)) = run_cli_tool(&["msiextract"], &msi_args) {
        purge_unsafe_symlinks(dest_dir, &mut warnings);
        let files = collect_extracted_files(dest_dir)?;
        if !files.is_empty() {
            return Ok(UnpackResult {
                output_dir: dest_dir.to_path_buf(),
                backend_used: format!("{tool}-cli"),
                extracted_files: files,
                shortcuts: Vec::new(),
                registry_entries: Vec::new(),
                app_name_hint: None,
                version_hint: None,
                primary_entrypoint: None,
                warnings,
            });
        }
    }

    // Fallback 2: 7z x
    if let Ok(tool) = fallback_7z_cli(input, dest_dir, &mut warnings) {
        let files = collect_extracted_files(dest_dir)?;
        if !files.is_empty() {
            return Ok(UnpackResult {
                output_dir: dest_dir.to_path_buf(),
                backend_used: format!("{tool}-msi"),
                extracted_files: files,
                shortcuts: Vec::new(),
                registry_entries: Vec::new(),
                app_name_hint: None,
                version_hint: None,
                primary_entrypoint: None,
                warnings,
            });
        }
    }

    Err(Exe2DebError::Unpack {
        backend: "msi".to_string(),
        detail: format!(
            "failed extracting MSI '{}' ({})",
            input.display(),
            warnings.join("; ")
        ),
    })
}

fn extract_msi_cab_to_dest(
    cab_bytes: &[u8],
    file_records: &[MsiFileRecord],
    target_rel_for_record: &dyn Fn(&MsiFileRecord) -> Option<PathBuf>,
    dest_dir: &Path,
    warnings: &mut Vec<String>,
    all_written_paths: &mut Vec<PathBuf>,
) -> std::result::Result<usize, MsiCabError> {
    if let Ok(mut cabinet) = Cabinet::new(Cursor::new(cab_bytes)) {
        let mut names = Vec::new();
        for folder in cabinet.folder_entries() {
            for entry in folder.file_entries() {
                names.push(entry.name().to_string());
                if names.len() > MAX_ARCHIVE_ENTRIES {
                    return Err(MsiCabError::LimitExceeded(format!(
                        "MSI CAB exceeds max entry limit (> {MAX_ARCHIVE_ENTRIES})"
                    )));
                }
            }
        }
        let mut count = 0usize;
        let mut written_paths: Vec<PathBuf> = Vec::new();
        let mut pure_err: Option<String> = None;
        let mut total_bytes: u64 = 0;
        for name in names {
            let reader = match cabinet.read_file(&name) {
                Ok(r) => r,
                Err(e) => {
                    pure_err = Some(format!("cab read_file('{name}'): {e}"));
                    break;
                }
            };
            let cap = MAX_ARCHIVE_ENTRY_BYTES
                .min(MAX_ARCHIVE_TOTAL_BYTES.saturating_sub(total_bytes));
            let mut buf = Vec::new();
            if let Err(e) = reader.take(cap.saturating_add(1)).read_to_end(&mut buf) {
                pure_err = Some(format!("cab decompress('{name}'): {e}"));
                break;
            }
            if (buf.len() as u64) > cap {
                cleanup_written_paths(&written_paths);
                return Err(MsiCabError::LimitExceeded(format!(
                    "MSI CAB entry '{name}' exceeds uncompressed size limit"
                )));
            }
            total_bytes = total_bytes.saturating_add(buf.len() as u64);

            let matched = file_records
                .iter()
                .find(|r| r.file_key.eq_ignore_ascii_case(&name))
                .or_else(|| {
                    file_records
                        .iter()
                        .find(|r| r.file_name.eq_ignore_ascii_case(&name))
                });

            let rel_opt = matched
                .and_then(target_rel_for_record)
                .or_else(|| sanitize_rel_path(&name));
            if let Some(rel) = rel_opt {
                let written = write_sanitized_file(dest_dir, &rel, &buf)
                    .map_err(|e| MsiCabError::Other(e.to_string()))?;
                written_paths.push(written);
                count += 1;
            } else {
                warnings.push(format!("Skipped unsafe MSI CAB entry '{name}'"));
            }
        }
        if pure_err.is_none() && count > 0 {
            all_written_paths.extend(written_paths);
            return Ok(count);
        }
        cleanup_written_paths(&written_paths);
        if let Some(err) = pure_err {
            warnings.push(format!("Pure-Rust MSI CAB failed ({err}); trying CLI fallback"));
        }
    }

    // Fallback to cabextract / 7z into temp dir and remap
    let tmp = tempfile::TempDir::new().map_err(|e| MsiCabError::Other(e.to_string()))?;
    let sub = unpack_cab_bytes(cab_bytes, None, tmp.path()).map_err(|e| match e {
        Exe2DebError::Unpack { ref backend, ref detail } if backend == "cab-pure-rust" => {
            MsiCabError::LimitExceeded(detail.clone())
        }
        other => MsiCabError::Other(other.to_string()),
    })?;
    let mut count = 0usize;
    for rel in sub.extracted_files {
        let raw_name = rel.to_string_lossy();
        let data = std::fs::read(tmp.path().join(&rel))
            .map_err(|e| MsiCabError::Other(e.to_string()))?;
        let matched = file_records
            .iter()
            .find(|r| r.file_key.eq_ignore_ascii_case(&raw_name))
            .or_else(|| {
                file_records
                    .iter()
                    .find(|r| r.file_name.eq_ignore_ascii_case(&raw_name))
            });
        let target_rel = matched
            .and_then(target_rel_for_record)
            .or_else(|| sanitize_rel_path(&raw_name));
        if let Some(t) = target_rel {
            let written = write_sanitized_file(dest_dir, &t, &data)
                .map_err(|e| MsiCabError::Other(e.to_string()))?;
            all_written_paths.push(written);
            count += 1;
        }
    }
    Ok(count)
}
