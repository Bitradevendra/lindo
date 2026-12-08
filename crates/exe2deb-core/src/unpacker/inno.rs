use std::path::{Path, PathBuf};

use innospect::InnoInstaller;
use innospect::analysis::registryop::RegistryOpKind;
use innospect::header::HeaderString;
use innospect::records::file::{FileEntryType, FileFlag};
use innospect::records::registry::{RegistryHive, RegistryValueType};

use crate::error::{Exe2DebError, Result};
use crate::unpacker::archive::purge_unsafe_symlinks;
use crate::unpacker::lnk::split_windows_args;
use crate::unpacker::{
    RegEntrySpec, RegValueKind, UnpackResult, UnpackedShortcut, collect_extracted_files,
    resolve_rel_ci, run_cli_tool, sanitize_rel_path, write_sanitized_file,
};

const MAX_INNO_SLICES: u32 = 1024;

pub(crate) fn sanitize_inno_slice_name(raw: &str) -> Option<String> {
    let clean = sanitize_rel_path(raw)?;
    if clean.components().count() != 1 {
        return None;
    }
    clean.to_str().map(str::to_string)
}

pub(crate) fn normalize_inno_dest(dest: &str) -> Option<std::path::PathBuf> {
    let trimmed = dest.trim();
    let stripped = if trimmed.starts_with("{{") {
        trimmed.replace("{{", "{")
    } else if let Some(rest) = trimmed
        .strip_prefix("{app}\\")
        .or_else(|| trimmed.strip_prefix("{app}/"))
    {
        rest.replace("{{", "{")
    } else if let Some(rest) = trimmed
        .strip_prefix("{autopf}\\")
        .or_else(|| trimmed.strip_prefix("{autopf}/"))
    {
        rest.replace("{{", "{")
    } else if let Some(rest) = trimmed
        .strip_prefix("{pf}\\")
        .or_else(|| trimmed.strip_prefix("{pf}/"))
    {
        rest.replace("{{", "{")
    } else if let Some(rest) = trimmed
        .strip_prefix("{sys}\\")
        .or_else(|| trimmed.strip_prefix("{sys}/"))
    {
        format!("sys/{}", rest.replace("{{", "{"))
    } else if let Some(rest) = trimmed
        .strip_prefix("{cf}\\")
        .or_else(|| trimmed.strip_prefix("{cf}/"))
    {
        format!("common/{}", rest.replace("{{", "{"))
    } else if trimmed.starts_with('{')
        && !trimmed.starts_with("{{")
        && let Some((_, rest)) = trimmed.split_once('}')
    {
        rest.trim_start_matches(['\\', '/']).replace("{{", "{")
    } else {
        trimmed.replace("{{", "{")
    };
    sanitize_rel_path(&stripped)
}

fn inno_hive_str(hive: RegistryHive) -> &'static str {
    match hive {
        RegistryHive::ClassesRoot => "HKCR",
        RegistryHive::CurrentUser | RegistryHive::Auto => "HKCU",
        RegistryHive::LocalMachine => "HKLM",
        RegistryHive::Users => "HKU",
        RegistryHive::CurrentConfig => "HKCC",
        _ => "HKCU",
    }
}

pub fn unpack_inno(input: &Path, dest_dir: &Path) -> Result<UnpackResult> {
    let bytes = std::fs::read(input).map_err(|e| Exe2DebError::io_path(input, e))?;
    let mut warnings = Vec::new();

    match InnoInstaller::from_bytes(&bytes) {
        Ok(installer) => {
            // Load sibling disk-spanning .bin slice files if required
            let mut slice_bufs: Vec<Vec<u8>> = Vec::new();
            let mut slice_load_failed = false;
            if installer.uses_slice_files() {
                let count = installer.slice_count();
                if count == 0 || count > MAX_INNO_SLICES {
                    warnings.push(format!(
                        "Inno Setup slice_count ({count}) invalid or exceeds limit ({MAX_INNO_SLICES}); trying innoextract fallback"
                    ));
                    slice_load_failed = true;
                } else if let (Some(parent), Some(inst_name)) = (
                    input.parent(),
                    input.file_name().and_then(|s| s.to_str()),
                ) {
                    let base_dir = if parent.as_os_str().is_empty() {
                        Path::new(".")
                    } else {
                        parent
                    };
                    for slice_idx in 0..count {
                        let sname = installer.slice_file_name(slice_idx, inst_name);
                        let Some(safe_sname) = sanitize_inno_slice_name(&sname) else {
                            warnings.push(format!(
                                "Rejected unsafe Inno slice filename '{sname}'; trying innoextract fallback"
                            ));
                            slice_load_failed = true;
                            break;
                        };
                        let exact_spath = base_dir.join(&safe_sname);
                        if std::fs::symlink_metadata(&exact_spath)
                            .is_ok_and(|m| m.file_type().is_symlink())
                        {
                            warnings.push(format!(
                                "Rejected symlink Inno slice file '{}'; trying innoextract fallback",
                                exact_spath.display()
                            ));
                            slice_load_failed = true;
                            break;
                        }
                        let Some(spath) = resolve_rel_ci(base_dir, Path::new(&safe_sname)) else {
                            warnings.push(format!(
                                "Missing Inno slice file '{}'; trying innoextract fallback",
                                exact_spath.display()
                            ));
                            slice_load_failed = true;
                            break;
                        };
                        match std::fs::read(&spath) {
                            Ok(buf) => slice_bufs.push(buf),
                            Err(e) => {
                                warnings.push(format!(
                                    "Failed reading Inno slice '{}': {e}; trying innoextract fallback",
                                    spath.display()
                                ));
                                slice_load_failed = true;
                                break;
                            }
                        }
                    }
                } else {
                    slice_load_failed = true;
                }
            }
            let refs: Vec<&[u8]> = slice_bufs.iter().map(Vec::as_slice).collect();
            let installer = if slice_load_failed {
                None
            } else if !refs.is_empty() {
                match installer.with_slices(&refs) {
                    Ok(sliced) => Some(sliced),
                    Err(e) => {
                        warnings.push(format!(
                            "innospect slice attachment failed ({e}); trying innoextract fallback"
                        ));
                        None
                    }
                }
            } else {
                Some(installer)
            };

            if let Some(installer) = installer {
                let mut needs_fallback = false;
                let mut extracted_count = 0usize;
                let mut written_paths: Vec<PathBuf> = Vec::new();

                for entry in installer.files() {
                    if entry.location_index == u32::MAX
                        || entry.flags.contains(&FileFlag::DontCopy)
                        || entry.flags.contains(&FileFlag::Download)
                        || entry.file_type == Some(FileEntryType::UninstExe)
                    {
                        continue;
                    }
                    if entry.flags.contains(&FileFlag::ExtractArchive) {
                        warnings.push(
                            "Inno Setup uses ExtractArchive flag; falling back to innoextract"
                                .to_string(),
                        );
                        needs_fallback = true;
                        break;
                    }
                    let Some(rel) = normalize_inno_dest(&entry.destination) else {
                        warnings.push(format!(
                            "Skipped unsafe Inno destination '{}'",
                            entry.destination
                        ));
                        continue;
                    };
                    match installer.extract_to_vec(entry) {
                        Ok(data) => {
                            let written = write_sanitized_file(dest_dir, &rel, &data)?;
                            written_paths.push(written);
                            extracted_count += 1;
                        }
                        Err(e) => {
                            warnings.push(format!(
                                "innospect extraction error ({e}); trying innoextract fallback"
                            ));
                            needs_fallback = true;
                            break;
                        }
                    }
                }

                if needs_fallback {
                    for p in written_paths {
                        let _ = std::fs::remove_file(p);
                    }
                } else if extracted_count > 0 {
                    let mut shortcuts = Vec::new();
                    for sc in installer.shortcuts() {
                        let target_raw = sc
                            .target
                            .map(|t| t.destination.as_str())
                            .unwrap_or(sc.icon.filename.as_str());
                        if let Some(rel) = normalize_inno_dest(target_raw) {
                            let args = split_windows_args(&sc.icon.parameters);
                            let working_dir = normalize_inno_dest(&sc.icon.working_dir)
                                .map(|p| p.to_string_lossy().replace('\\', "/"));
                            let icon_rel_path = normalize_inno_dest(&sc.icon.icon_file)
                                .map(|p| p.to_string_lossy().replace('\\', "/"));
                            shortcuts.push(UnpackedShortcut {
                                name: sc.icon.name.clone(),
                                target_rel_path: rel.to_string_lossy().replace('\\', "/"),
                                args,
                                working_dir,
                                icon_rel_path,
                                description: if sc.icon.comment.is_empty() {
                                    None
                                } else {
                                    Some(sc.icon.comment.clone())
                                },
                            });
                        }
                    }

                    let mut registry_entries = Vec::new();
                    for reg_op in installer.registry_ops() {
                        if matches!(
                            reg_op.kind,
                            RegistryOpKind::Write
                                | RegistryOpKind::WriteIfMissing
                                | RegistryOpKind::ReplaceValue
                                | RegistryOpKind::ReplaceKey
                        ) {
                            let src = reg_op.source;
                            let value_type = match src.value_type {
                                Some(RegistryValueType::None) => continue,
                                Some(RegistryValueType::DWord) => RegValueKind::Dword,
                                Some(RegistryValueType::QWord) => RegValueKind::Qword,
                                Some(RegistryValueType::Binary) | None => RegValueKind::Binary,
                                Some(RegistryValueType::ExpandString) => RegValueKind::ExpandSz,
                                Some(RegistryValueType::MultiString) => RegValueKind::MultiSz,
                                Some(RegistryValueType::String) | Some(_) => RegValueKind::Sz,
                            };
                            registry_entries.push(RegEntrySpec {
                                hive: inno_hive_str(src.hive).to_string(),
                                subkey: src.subkey.clone(),
                                value_name: if src.value_name.is_empty() {
                                    None
                                } else {
                                    Some(src.value_name.clone())
                                },
                                value_type,
                                data: src.value_text().into_owned(),
                            });
                        }
                    }

                    let app_name_hint = installer
                        .header()
                        .and_then(|h| h.string(HeaderString::AppName))
                        .filter(|s| !s.trim().is_empty())
                        .map(str::to_string);
                    let version_hint = installer
                        .header()
                        .and_then(|h| h.string(HeaderString::AppVersion))
                        .filter(|s| !s.trim().is_empty())
                        .map(str::to_string);

                    return Ok(UnpackResult {
                        output_dir: dest_dir.to_path_buf(),
                        backend_used: "innospect-pure-rust".to_string(),
                        extracted_files: collect_extracted_files(dest_dir)?,
                        shortcuts,
                        registry_entries,
                        app_name_hint,
                        version_hint,
                        primary_entrypoint: None,
                        warnings,
                    });
                }
            }
        }
        Err(e) => {
            warnings.push(format!(
                "innospect failed ({e}); trying innoextract CLI fallback"
            ));
        }
    }

    let cli_tmp = tempfile::TempDir::new()?;
    let args = [
        std::ffi::OsStr::new("--extract"),
        std::ffi::OsStr::new("--silent"),
        std::ffi::OsStr::new("--output-dir"),
        cli_tmp.path().as_os_str(),
        input.as_os_str(),
    ];
    match run_cli_tool(&["innoextract"], &args) {
        Ok((tool, _)) => {
            purge_unsafe_symlinks(cli_tmp.path(), &mut warnings);
            let staged_files = collect_extracted_files(cli_tmp.path())?;
            for rel in &staged_files {
                let src_p = cli_tmp.path().join(rel);
                let data = std::fs::read(&src_p)
                    .map_err(|e| Exe2DebError::io_path(src_p, e))?;
                write_sanitized_file(dest_dir, rel, &data)?;
            }
            let files = collect_extracted_files(dest_dir)?;
            if files.is_empty() {
                return Err(Exe2DebError::Unpack {
                    backend: format!("{tool}-cli"),
                    detail: format!("innoextract extracted 0 files from '{}'", input.display()),
                });
            }
            Ok(UnpackResult {
                output_dir: dest_dir.to_path_buf(),
                backend_used: format!("{tool}-cli"),
                extracted_files: files,
                shortcuts: Vec::new(),
                registry_entries: Vec::new(),
                app_name_hint: None,
                version_hint: None,
                primary_entrypoint: None,
                warnings,
            })
        }
        Err(cli_err) => Err(Exe2DebError::Unpack {
            backend: "inno".to_string(),
            detail: format!(
                "Inno Setup extraction failed for '{}' ({}; CLI fallback: {cli_err})",
                input.display(),
                warnings.join("; ")
            ),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{normalize_inno_dest, sanitize_inno_slice_name};
    use std::path::Path;

    #[test]
    fn inno_slice_name_sanitization_blocks_traversal_and_paths() {
        assert!(sanitize_inno_slice_name("../../evil.bin").is_none());
        assert!(sanitize_inno_slice_name(r"C:\evil.bin").is_none());
        assert!(sanitize_inno_slice_name("sub/setup-1.bin").is_none());
        assert_eq!(
            sanitize_inno_slice_name("My.App.v1.0-1.bin").as_deref(),
            Some("My.App.v1.0-1.bin")
        );
    }

    #[test]
    fn inno_dest_preserves_doubled_literal_braces() {
        assert_eq!(
            normalize_inno_dest(r"{{literal}\app.exe").as_deref(),
            Some(Path::new("{literal}/app.exe"))
        );
        assert_eq!(
            normalize_inno_dest(r"{app}\bin\app.exe").as_deref(),
            Some(Path::new("bin/app.exe"))
        );
        assert!(normalize_inno_dest(r"{app}\..\..\etc\passwd").is_none());
    }
}
