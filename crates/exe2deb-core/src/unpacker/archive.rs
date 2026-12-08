use std::ffi::OsString;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

use asar::AsarReader;
use cab::Cabinet;
use sevenz_rust2::{ArchiveReader, Password};
use walkdir::WalkDir;
use zip::ZipArchive;

use crate::analyzer::inspect_path_with_options;
use crate::error::{Exe2DebError, Result};
use crate::model::InstallerKind;
use crate::unpacker::{
    MAX_ARCHIVE_ENTRIES, MAX_ARCHIVE_ENTRY_BYTES, MAX_ARCHIVE_TOTAL_BYTES, UnpackResult,
    collect_extracted_files, is_unsafe_symlink_target, resolve_rel_ci, run_cli_tool,
    sanitize_rel_path, unpack_installer, write_sanitized_file,
};

fn empty_result(dest_dir: &Path, backend: impl Into<String>) -> UnpackResult {
    UnpackResult {
        output_dir: dest_dir.to_path_buf(),
        backend_used: backend.into(),
        extracted_files: Vec::new(),
        shortcuts: Vec::new(),
        registry_entries: Vec::new(),
        app_name_hint: None,
        version_hint: None,
        primary_entrypoint: None,
        warnings: Vec::new(),
    }
}

pub(crate) fn is_pe_sections_only(files: &[PathBuf]) -> bool {
    if files.is_empty() {
        return false;
    }
    files.iter().all(|rel| {
        if rel.components().count() != 1 {
            return false;
        }
        let name = rel.to_string_lossy().to_ascii_lowercase();
        matches!(
            name.as_str(),
            ".text"
                | ".rdata"
                | ".data"
                | ".rsrc"
                | ".reloc"
                | ".pdata"
                | ".idata"
                | ".edata"
                | ".bss"
                | ".tls"
                | ".xdata"
                | ".didat"
                | ".gfids"
                | ".00cfg"
                | ".wixburn"
                | "certificate"
                | "[0]"
        )
    })
}

pub(crate) fn fallback_7z_cli(
    input: &Path,
    dest_dir: &Path,
    warnings: &mut Vec<String>,
) -> std::result::Result<String, String> {
    let cli_tmp = tempfile::TempDir::new().map_err(|e| e.to_string())?;
    let out_arg = OsString::from(format!("-o{}", cli_tmp.path().display()));
    let args = [
        std::ffi::OsStr::new("x"),
        std::ffi::OsStr::new("-y"),
        out_arg.as_os_str(),
        input.as_os_str(),
    ];
    let (tool, _output) = run_cli_tool(&["7z", "7zz", "7za"], &args)?;
    purge_unsafe_symlinks(cli_tmp.path(), warnings);

    let staged = collect_extracted_files(cli_tmp.path()).map_err(|e| e.to_string())?;
    if is_pe_sections_only(&staged) {
        return Err(format!(
            "'{tool}' extracted only PE section artifacts, not an installer payload"
        ));
    }

    for rel in staged {
        let data = std::fs::read(cli_tmp.path().join(&rel)).map_err(|e| e.to_string())?;
        write_sanitized_file(dest_dir, &rel, &data).map_err(|e| e.to_string())?;
    }
    Ok(tool)
}

pub(crate) fn purge_unsafe_symlinks(dest_dir: &Path, warnings: &mut Vec<String>) {
    let canon_dest = std::fs::canonicalize(dest_dir).ok();
    let mut symlinks: Vec<PathBuf> = Vec::new();
    for entry in WalkDir::new(dest_dir).follow_links(false) {
        let Ok(entry) = entry else {
            continue;
        };
        if entry.file_type().is_symlink() {
            symlinks.push(entry.into_path());
        }
    }
    for p in symlinks {
        let unsafe_target = match std::fs::read_link(&p) {
            Ok(target) => {
                is_unsafe_symlink_target(&target.to_string_lossy())
                    || canon_dest.as_ref().is_some_and(|cd| {
                        std::fs::canonicalize(&p)
                            .map(|ct| !ct.starts_with(cd))
                            .unwrap_or(false)
                    })
            }
            Err(_) => true,
        };
        if unsafe_target {
            warnings.push(format!("Removed unsafe symlink '{}'", p.display()));
            if std::fs::remove_file(&p).is_err() {
                let _ = std::fs::remove_dir(&p);
            }
        }
    }
}

pub fn unpack_zip(input: &Path, dest_dir: &Path) -> Result<UnpackResult> {
    let bytes = std::fs::read(input).map_err(|e| Exe2DebError::io_path(input, e))?;
    let mut warnings = Vec::new();

    match ZipArchive::new(Cursor::new(&bytes)) {
        Ok(mut archive) => {
            if archive.is_empty() {
                return Err(Exe2DebError::Unpack {
                    backend: "zip-pure-rust".to_string(),
                    detail: format!("ZIP archive '{}' is empty", input.display()),
                });
            }

            if archive.len() > MAX_ARCHIVE_ENTRIES {
                return Err(Exe2DebError::Unpack {
                    backend: "zip-pure-rust".to_string(),
                    detail: format!(
                        "ZIP archive '{}' exceeds max entry limit ({} > {MAX_ARCHIVE_ENTRIES})",
                        input.display(),
                        archive.len()
                    ),
                });
            }

            let mut extracted_any = false;
            let mut failed_entry_err: Option<String> = None;
            let mut written_paths: Vec<PathBuf> = Vec::new();
            let mut total_bytes: u64 = 0;

            for idx in 0..archive.len() {
                let entry = match archive.by_index(idx) {
                    Ok(e) => e,
                    Err(e) => {
                        failed_entry_err = Some(e.to_string());
                        break;
                    }
                };

                let raw_name = match entry.name() {
                    Ok(name) => name.into_owned(),
                    Err(e) => {
                        warnings.push(format!("Skipped unreadable ZIP entry name ({e})"));
                        continue;
                    }
                };
                let is_symlink = entry.is_symlink()
                    || entry
                        .unix_mode()
                        .is_some_and(|mode| (mode & 0o17_0000) == 0o12_0000);

                if is_symlink {
                    let mut target_buf = Vec::new();
                    let _ = entry.take(4096 + 1).read_to_end(&mut target_buf);
                    let target_str = String::from_utf8_lossy(&target_buf);
                    if is_unsafe_symlink_target(&target_str) {
                        warnings.push(format!(
                            "Skipped unsafe ZIP symlink '{raw_name}' -> '{}'",
                            target_str.trim()
                        ));
                        continue;
                    }
                    warnings.push(format!("Skipped symlink entry '{raw_name}' in ZIP payload"));
                    continue;
                }

                if entry.is_dir() {
                    continue;
                }

                // Dual check: zip's enclosed_name() AND our strict sanitize_rel_path()
                let Some(_enclosed) = entry.enclosed_name() else {
                    warnings.push(format!("Skipped traversal ZIP entry '{raw_name}'"));
                    continue;
                };
                let Some(rel) = sanitize_rel_path(&raw_name) else {
                    warnings.push(format!("Skipped unsafe ZIP entry '{raw_name}'"));
                    continue;
                };

                let declared_sz = entry.size();
                if declared_sz > MAX_ARCHIVE_ENTRY_BYTES
                    || total_bytes.saturating_add(declared_sz) > MAX_ARCHIVE_TOTAL_BYTES
                {
                    for p in written_paths {
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(Exe2DebError::Unpack {
                        backend: "zip-pure-rust".to_string(),
                        detail: format!(
                            "ZIP entry '{raw_name}' exceeds uncompressed size limit"
                        ),
                    });
                }

                let cap = MAX_ARCHIVE_ENTRY_BYTES
                    .min(MAX_ARCHIVE_TOTAL_BYTES.saturating_sub(total_bytes));
                let mut buf = Vec::new();
                if let Err(e) = entry.take(cap.saturating_add(1)).read_to_end(&mut buf) {
                    failed_entry_err = Some(format!("entry '{raw_name}': {e}"));
                    break;
                }
                if (buf.len() as u64) > cap {
                    for p in written_paths {
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(Exe2DebError::Unpack {
                        backend: "zip-pure-rust".to_string(),
                        detail: format!(
                            "ZIP entry '{raw_name}' decompressed stream exceeds size limit"
                        ),
                    });
                }
                total_bytes = total_bytes.saturating_add(buf.len() as u64);

                match write_sanitized_file(dest_dir, &rel, &buf) {
                    Ok(written) => {
                        written_paths.push(written);
                        extracted_any = true;
                    }
                    Err(e) => {
                        for p in written_paths {
                            let _ = std::fs::remove_file(p);
                        }
                        return Err(e);
                    }
                }
            }

            if failed_entry_err.is_none() && extracted_any {
                let mut res = empty_result(dest_dir, "zip-pure-rust");
                res.extracted_files = collect_extracted_files(dest_dir)?;
                res.warnings = warnings;
                return Ok(res);
            }

            for p in written_paths {
                let _ = std::fs::remove_file(p);
            }

            if let Some(err) = failed_entry_err {
                warnings.push(format!("Pure-Rust ZIP reader hit '{err}'; trying 7z fallback"));
            } else if !extracted_any {
                return Err(Exe2DebError::Unpack {
                    backend: "zip-pure-rust".to_string(),
                    detail: format!(
                        "ZIP archive '{}' yielded no safe extractable files",
                        input.display()
                    ),
                });
            }
        }
        Err(e) => {
            warnings.push(format!("Pure-Rust ZIP open failed ({e}); trying 7z fallback"));
        }
    }

    match fallback_7z_cli(input, dest_dir, &mut warnings) {
        Ok(tool) => {
            let files = collect_extracted_files(dest_dir)?;
            if files.is_empty() {
                return Err(Exe2DebError::Unpack {
                    backend: format!("{tool}-cli"),
                    detail: format!("'{}' extracted 0 files", input.display()),
                });
            }
            let mut res = empty_result(dest_dir, format!("{tool}-cli"));
            res.extracted_files = files;
            res.warnings = warnings;
            Ok(res)
        }
        Err(cli_err) => Err(Exe2DebError::Unpack {
            backend: "zip".to_string(),
            detail: format!("failed unpacking '{}': {cli_err}", input.display()),
        }),
    }
}

pub fn unpack_sevenz(input: &Path, dest_dir: &Path) -> Result<UnpackResult> {
    let bytes = std::fs::read(input).map_err(|e| Exe2DebError::io_path(input, e))?;
    let mut warnings = Vec::new();

    const MAGIC_7Z: &[u8; 6] = b"7z\xBC\xAF\x27\x1C";
    const MAX_7Z_TOTAL_SIZE: u64 = 2 * 1024 * 1024 * 1024;
    const MAX_7Z_ENTRIES: usize = 50_000;
    const MAX_7Z_MEMORY_KB: usize = 512 * 1024;

    let mut offsets: Vec<usize> = bytes
        .windows(MAGIC_7Z.len())
        .enumerate()
        .filter_map(|(idx, w)| (w == MAGIC_7Z).then_some(idx))
        .collect();
    if offsets.is_empty() {
        offsets.push(0);
    }

    for offset in offsets {
        let slice = &bytes[offset..];
        let mut reader = match ArchiveReader::new_with_memory_limit(
            Cursor::new(slice),
            Password::empty(),
            MAX_7Z_MEMORY_KB,
        ) {
            Ok(r) => r,
            Err(e) => {
                warnings.push(format!("sevenz-rust2 at offset {offset} failed ({e})"));
                continue;
            }
        };

        let file_count = reader.archive().files.len();
        if file_count > MAX_7Z_ENTRIES {
            return Err(Exe2DebError::Unpack {
                backend: "sevenz-rust2".to_string(),
                detail: format!("7z archive exceeds max entry limit ({file_count} > {MAX_7Z_ENTRIES})"),
            });
        }
        let declared_total = reader
            .archive()
            .files
            .iter()
            .try_fold(0u64, |acc, f| acc.checked_add(f.size));
        if declared_total.is_none_or(|t| t > MAX_7Z_TOTAL_SIZE) {
            return Err(Exe2DebError::Unpack {
                backend: "sevenz-rust2".to_string(),
                detail: "7z archive exceeds max total uncompressed size limit".to_string(),
            });
        }

        let mut extracted_any = false;
        let mut total_written: u64 = 0;
        let mut inner_io_err: Option<Exe2DebError> = None;

        let iter_res = reader.for_each_entries(|entry, data_reader| {
            if entry.is_directory || entry.is_anti_item {
                return Ok(true);
            }
            if entry.has_windows_attributes {
                let is_reparse = (entry.windows_attributes & 0x0000_0400) != 0;
                let posix_type = (entry.windows_attributes >> 16) & 0o17_0000;
                if is_reparse || posix_type == 0o12_0000 {
                    warnings.push(format!("Skipped symlink/reparse 7z entry '{}'", entry.name));
                    return Ok(true);
                }
            }

            let Some(rel) = sanitize_rel_path(&entry.name) else {
                warnings.push(format!("Skipped unsafe 7z entry '{}'", entry.name));
                return Ok(true);
            };

            let mut buf = Vec::new();
            data_reader.read_to_end(&mut buf)?;
            total_written = total_written.saturating_add(buf.len() as u64);
            if total_written > MAX_7Z_TOTAL_SIZE {
                return Err(sevenz_rust2::Error::TotalSizeLimitExceeded {
                    max: MAX_7Z_TOTAL_SIZE,
                    actual: total_written,
                });
            }
            if let Err(e) = write_sanitized_file(dest_dir, &rel, &buf) {
                inner_io_err = Some(e);
                return Ok(false);
            }
            extracted_any = true;
            Ok(true)
        });

        if let Some(err) = inner_io_err {
            return Err(err);
        }

        match iter_res {
            Ok(()) if extracted_any => {
                purge_unsafe_symlinks(dest_dir, &mut warnings);
                let files = collect_extracted_files(dest_dir)?;
                if !files.is_empty() {
                    let mut res = empty_result(dest_dir, "sevenz-rust2");
                    res.extracted_files = files;
                    res.warnings = warnings;
                    return Ok(res);
                }
                return Err(Exe2DebError::Unpack {
                    backend: "sevenz-rust2".to_string(),
                    detail: format!(
                        "7z archive '{}' yielded no safe extractable files",
                        input.display()
                    ),
                });
            }
            Ok(()) => {
                return Err(Exe2DebError::Unpack {
                    backend: "sevenz-rust2".to_string(),
                    detail: format!(
                        "7z archive '{}' yielded no safe extractable files",
                        input.display()
                    ),
                });
            }
            Err(e) => {
                warnings.push(format!(
                    "sevenz-rust2 decompression failed at offset {offset} ({e}); trying CLI fallback"
                ));
            }
        }
    }

    match fallback_7z_cli(input, dest_dir, &mut warnings) {
        Ok(tool) => {
            let files = collect_extracted_files(dest_dir)?;
            if files.is_empty() {
                return Err(Exe2DebError::Unpack {
                    backend: format!("{tool}-cli"),
                    detail: format!("'{}' extracted 0 files", input.display()),
                });
            }
            let mut res = empty_result(dest_dir, format!("{tool}-cli"));
            res.extracted_files = files;
            res.warnings = warnings;
            Ok(res)
        }
        Err(cli_err) => Err(Exe2DebError::Unpack {
            backend: "sevenz".to_string(),
            detail: format!("7z extraction failed for '{}': {cli_err}", input.display()),
        }),
    }
}

pub fn unpack_cab(input: &Path, dest_dir: &Path) -> Result<UnpackResult> {
    let bytes = std::fs::read(input).map_err(|e| Exe2DebError::io_path(input, e))?;
    unpack_cab_bytes(&bytes, Some(input), dest_dir)
}

pub(crate) fn unpack_cab_bytes(
    bytes: &[u8],
    disk_path: Option<&Path>,
    dest_dir: &Path,
) -> Result<UnpackResult> {
    let mut warnings = Vec::new();

    if let Ok(mut cabinet) = Cabinet::new(Cursor::new(bytes)) {
        let mut names = Vec::new();
        for folder in cabinet.folder_entries() {
            for file in folder.file_entries() {
                names.push(file.name().to_string());
                if names.len() > MAX_ARCHIVE_ENTRIES {
                    return Err(Exe2DebError::Unpack {
                        backend: "cab-pure-rust".to_string(),
                        detail: format!(
                            "CAB archive exceeds max entry limit (> {MAX_ARCHIVE_ENTRIES})"
                        ),
                    });
                }
            }
        }

        let mut pure_err: Option<String> = None;
        let mut count = 0usize;
        let mut written_paths: Vec<PathBuf> = Vec::new();
        let mut total_bytes: u64 = 0;
        for name in names {
            let Some(rel) = sanitize_rel_path(&name) else {
                warnings.push(format!("Skipped unsafe CAB entry '{name}'"));
                continue;
            };
            let reader = match cabinet.read_file(&name) {
                Ok(r) => r,
                Err(e) => {
                    pure_err = Some(format!("read_file('{name}'): {e}"));
                    break;
                }
            };
            let cap = MAX_ARCHIVE_ENTRY_BYTES
                .min(MAX_ARCHIVE_TOTAL_BYTES.saturating_sub(total_bytes));
            let mut buf = Vec::new();
            if let Err(e) = reader.take(cap.saturating_add(1)).read_to_end(&mut buf) {
                pure_err = Some(format!("decompress('{name}'): {e}"));
                break;
            }
            if (buf.len() as u64) > cap {
                for p in written_paths {
                    let _ = std::fs::remove_file(p);
                }
                return Err(Exe2DebError::Unpack {
                    backend: "cab-pure-rust".to_string(),
                    detail: format!("CAB entry '{name}' exceeds uncompressed size limit"),
                });
            }
            total_bytes = total_bytes.saturating_add(buf.len() as u64);
            match write_sanitized_file(dest_dir, &rel, &buf) {
                Ok(written) => {
                    written_paths.push(written);
                    count += 1;
                }
                Err(e) => {
                    for p in written_paths {
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(e);
                }
            }
        }

        if pure_err.is_none() && count > 0 {
            let mut res = empty_result(dest_dir, "cab-pure-rust");
            res.extracted_files = collect_extracted_files(dest_dir)?;
            res.warnings = warnings;
            return Ok(res);
        }
        for p in written_paths {
            let _ = std::fs::remove_file(p);
        }
        if let Some(err) = pure_err {
            warnings.push(format!("Pure-Rust CAB failed ({err}); trying CLI fallback"));
        }
    } else {
        warnings.push("Pure-Rust CAB header parse failed; trying CLI fallback".to_string());
    }

    // Materialize to temp file if only in-memory bytes were provided (e.g. embedded MSI stream)
    let temp_holder;
    let cab_file = if let Some(p) = disk_path {
        p
    } else {
        let tmp = tempfile::NamedTempFile::new()?;
        std::fs::write(tmp.path(), bytes)?;
        temp_holder = tmp;
        temp_holder.path()
    };

    let cab_args = [
        std::ffi::OsStr::new("-q"),
        std::ffi::OsStr::new("-d"),
        dest_dir.as_os_str(),
        cab_file.as_os_str(),
    ];
    if let Ok((tool, _)) = run_cli_tool(&["cabextract"], &cab_args) {
        purge_unsafe_symlinks(dest_dir, &mut warnings);
        let files = collect_extracted_files(dest_dir)?;
        if !files.is_empty() {
            let mut res = empty_result(dest_dir, format!("{tool}-cli"));
            res.extracted_files = files;
            res.warnings = warnings;
            return Ok(res);
        }
    }

    match fallback_7z_cli(cab_file, dest_dir, &mut warnings) {
        Ok(tool) => {
            let files = collect_extracted_files(dest_dir)?;
            if !files.is_empty() {
                let mut res = empty_result(dest_dir, format!("{tool}-cli"));
                res.extracted_files = files;
                res.warnings = warnings;
                return Ok(res);
            }
        }
        Err(e) => warnings.push(format!("7z CAB fallback failed: {e}")),
    }

    Err(Exe2DebError::Unpack {
        backend: "cab".to_string(),
        detail: format!(
            "failed unpacking CAB{} ({})",
            disk_path
                .map(|p| format!(" '{}'", p.display()))
                .unwrap_or_default(),
            warnings.join("; ")
        ),
    })
}

pub fn unpack_asar(input: &Path, dest_dir: &Path) -> Result<UnpackResult> {
    let bytes = std::fs::read(input).map_err(|e| Exe2DebError::io_path(input, e))?;
    if bytes.len() < 16 {
        return Err(Exe2DebError::Unpack {
            backend: "asar".to_string(),
            detail: format!("ASAR archive '{}' is empty or truncated", input.display()),
        });
    }

    let reader = AsarReader::new(&bytes, Some(input.to_path_buf())).map_err(|e| {
        Exe2DebError::Unpack {
            backend: "asar".to_string(),
            detail: format!("failed parsing ASAR '{}': {e}", input.display()),
        }
    })?;

    let mut warnings = Vec::new();
    for (rel_path, file) in reader.files() {
        let raw = rel_path.to_string_lossy();
        let Some(safe_rel) = sanitize_rel_path(&raw) else {
            warnings.push(format!("Skipped unsafe ASAR entry '{raw}'"));
            continue;
        };
        write_sanitized_file(dest_dir, &safe_rel, file.data())?;
    }

    // Copy sibling *.asar.unpacked directory if present
    let unpacked_src = PathBuf::from(format!("{}.unpacked", input.display()));
    if unpacked_src.is_dir() {
        for entry in WalkDir::new(&unpacked_src).follow_links(false) {
            let Ok(entry) = entry else { continue };
            if entry.file_type().is_file()
                && let Ok(rel) = entry.path().strip_prefix(&unpacked_src)
                && let Some(safe_rel) = sanitize_rel_path(&rel.to_string_lossy())
            {
                let data = std::fs::read(entry.path())
                    .map_err(|e| Exe2DebError::io_path(entry.path(), e))?;
                write_sanitized_file(dest_dir, &safe_rel, &data)?;
            }
        }
    }

    let files = collect_extracted_files(dest_dir)?;
    if files.is_empty() {
        return Err(Exe2DebError::Unpack {
            backend: "asar".to_string(),
            detail: format!("ASAR '{}' contained no extractable files", input.display()),
        });
    }

    let mut res = empty_result(dest_dir, "asar-pure-rust");
    res.extracted_files = files;
    res.warnings = warnings;
    Ok(res)
}

pub fn unpack_wix_burn(input: &Path, dest_dir: &Path) -> Result<UnpackResult> {
    if !dest_dir.exists() {
        std::fs::create_dir_all(dest_dir).map_err(|e| Exe2DebError::io_path(dest_dir, e))?;
    }
    let mut warnings = Vec::new();
    let mut backend = String::new();

    if let Ok(tool) = fallback_7z_cli(input, dest_dir, &mut warnings) {
        backend = format!("{tool}-burn");
    } else {
        let cab_args = [
            std::ffi::OsStr::new("-q"),
            std::ffi::OsStr::new("-d"),
            dest_dir.as_os_str(),
            input.as_os_str(),
        ];
        if let Ok((tool, _)) = run_cli_tool(&["cabextract"], &cab_args) {
            purge_unsafe_symlinks(dest_dir, &mut warnings);
            backend = format!("{tool}-burn");
        }
    }

    // Also scan for embedded MSCF CAB in PE overlay and extract directly
    if collect_extracted_files(dest_dir)?.is_empty() {
        let bytes = std::fs::read(input).map_err(|e| Exe2DebError::io_path(input, e))?;
        for (mscf_pos, w) in bytes.windows(4).enumerate() {
            if w == b"MSCF"
                && let Ok(sub) = unpack_cab_bytes(&bytes[mscf_pos..], None, dest_dir)
            {
                backend = sub.backend_used;
                warnings.extend(sub.warnings);
                break;
            }
        }
    }

    let mut files = collect_extracted_files(dest_dir)?;
    let mut shortcuts = Vec::new();
    let mut registry_entries = Vec::new();
    let mut app_name_hint = None;
    let mut version_hint = None;

    // Recursively unpack any .msi payloads extracted from Burn container in a clean subdir
    let msi_files: Vec<PathBuf> = files
        .iter()
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("msi"))
        })
        .cloned()
        .collect();

    for msi_rel in msi_files {
        let msi_abs = dest_dir.join(&msi_rel);
        match inspect_path_with_options(&msi_abs, false) {
            Ok(sub_report) if matches!(sub_report.installer_kind, InstallerKind::Msi) => {
                let msi_tmp = tempfile::TempDir::new()?;
                match unpack_installer(&msi_abs, &sub_report, msi_tmp.path()) {
                    Ok(sub_res) => {
                        for rel in &sub_res.extracted_files {
                            let src_p = msi_tmp.path().join(rel);
                            let data = std::fs::read(&src_p)
                                .map_err(|e| Exe2DebError::io_path(src_p, e))?;
                            write_sanitized_file(dest_dir, rel, &data)?;
                        }
                        let _ = std::fs::remove_file(&msi_abs);
                        shortcuts.extend(sub_res.shortcuts);
                        registry_entries.extend(sub_res.registry_entries);
                        if app_name_hint.is_none() {
                            app_name_hint = sub_res.app_name_hint;
                        }
                        if version_hint.is_none() {
                            version_hint = sub_res.version_hint;
                        }
                        warnings.extend(sub_res.warnings);
                    }
                    Err(e) => {
                        warnings.push(format!(
                            "Failed unpacking embedded Burn MSI '{}': {e}",
                            msi_rel.display()
                        ));
                    }
                }
            }
            Ok(_) => {}
            Err(e) => {
                warnings.push(format!(
                    "Failed inspecting embedded Burn MSI '{}': {e}",
                    msi_rel.display()
                ));
            }
        }
    }

    files = collect_extracted_files(dest_dir)?;
    if files.is_empty() {
        return Err(Exe2DebError::Unpack {
            backend: "wix-burn".to_string(),
            detail: format!(
                "could not statically extract WiX Burn bundle '{}' (Engine 3 sandbox recommended)",
                input.display()
            ),
        });
    }

    Ok(UnpackResult {
        output_dir: dest_dir.to_path_buf(),
        backend_used: if backend.is_empty() {
            "wix-burn-cab".to_string()
        } else {
            backend
        },
        extracted_files: files,
        shortcuts,
        registry_entries,
        app_name_hint,
        version_hint,
        primary_entrypoint: None,
        warnings,
    })
}

pub fn unpack_installshield(input: &Path, dest_dir: &Path) -> Result<UnpackResult> {
    if !dest_dir.exists() {
        std::fs::create_dir_all(dest_dir).map_err(|e| Exe2DebError::io_path(dest_dir, e))?;
    }
    let mut warnings = Vec::new();
    let mut backend = String::new();

    if let Some(parent) = input.parent() {
        let base_dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let target = resolve_rel_ci(base_dir, Path::new("data1.hdr"))
            .or_else(|| resolve_rel_ci(base_dir, Path::new("data1.cab")));
        if let Some(ref is_cab) = target {
            let args = [
                std::ffi::OsStr::new("-d"),
                dest_dir.as_os_str(),
                std::ffi::OsStr::new("x"),
                is_cab.as_os_str(),
            ];
            if let Ok((tool, _)) = run_cli_tool(&["unshield"], &args) {
                purge_unsafe_symlinks(dest_dir, &mut warnings);
                backend = format!("{tool}-cli");
            }
        }
    }

    if collect_extracted_files(dest_dir)?.is_empty()
        && let Ok(tool) = fallback_7z_cli(input, dest_dir, &mut warnings)
    {
        backend = format!("{tool}-installshield");
    }

    if collect_extracted_files(dest_dir)?.is_empty() {
        let cab_args = [
            std::ffi::OsStr::new("-q"),
            std::ffi::OsStr::new("-d"),
            dest_dir.as_os_str(),
            input.as_os_str(),
        ];
        if let Ok((tool, _)) = run_cli_tool(&["cabextract"], &cab_args) {
            purge_unsafe_symlinks(dest_dir, &mut warnings);
            backend = format!("{tool}-installshield");
        }
    }

    if collect_extracted_files(dest_dir)?.is_empty() {
        let bytes = std::fs::read(input).map_err(|e| Exe2DebError::io_path(input, e))?;
        for (mscf_pos, w) in bytes.windows(4).enumerate() {
            if w == b"MSCF"
                && let Ok(sub) = unpack_cab_bytes(&bytes[mscf_pos..], None, dest_dir)
            {
                backend = sub.backend_used;
                warnings.extend(sub.warnings);
                break;
            }
        }
    }

    let files = collect_extracted_files(dest_dir)?;
    if files.is_empty() {
        return Err(Exe2DebError::Unpack {
            backend: "installshield".to_string(),
            detail: format!(
                "could not statically extract InstallShield installer '{}' (install `unshield` or use Engine 3 sandbox)",
                input.display()
            ),
        });
    }

    Ok(UnpackResult {
        output_dir: dest_dir.to_path_buf(),
        backend_used: if backend.is_empty() {
            "installshield".to_string()
        } else {
            backend
        },
        extracted_files: files,
        shortcuts: Vec::new(),
        registry_entries: Vec::new(),
        app_name_hint: None,
        version_hint: None,
        primary_entrypoint: None,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::is_pe_sections_only;
    use std::path::PathBuf;

    #[test]
    fn pe_sections_only_detects_raw_pe_dump_artifacts() {
        assert!(is_pe_sections_only(&[
            PathBuf::from(".text"),
            PathBuf::from(".rdata"),
            PathBuf::from(".data"),
            PathBuf::from(".rsrc"),
            PathBuf::from("CERTIFICATE"),
        ]));
        assert!(!is_pe_sections_only(&[
            PathBuf::from(".text"),
            PathBuf::from("App.exe"),
        ]));
        assert!(!is_pe_sections_only(&[]));
    }
}
