use std::path::{Path, PathBuf};

use nsis::NsisInstaller;
use nsis::decompress::{CompressionMode, DecodeLimit, decompress_block, read_length_prefix};
use nsis::installer::analysis::{RegValueType, RegistryOp};

use crate::analyzer::pe::{analyze_pe_bytes, ensure_aligned_4};
use crate::error::{Exe2DebError, Result};
use crate::unpacker::archive::{fallback_7z_cli, unpack_sevenz};
use crate::unpacker::lnk::split_windows_args;
use crate::unpacker::{
    RegEntrySpec, RegValueKind, UnpackResult, UnpackedShortcut, collect_extracted_files,
    sanitize_rel_path, write_sanitized_file,
};

const MAX_NSIS_DECOMPRESSED: usize = 1024 * 1024 * 1024; // 1 GiB
const MAX_NSIS_BIN_REG: usize = 16 * 1024 * 1024; // 16 MiB

fn parse_nsis_with_fallbacks(aligned: &[u8]) -> std::result::Result<NsisInstaller<'_>, String> {
    if let Ok(inst) = NsisInstaller::builder(aligned)
        .max_decompressed_size(MAX_NSIS_DECOMPRESSED)
        .parse()
    {
        return Ok(inst);
    }

    if let Ok(pe) = analyze_pe_bytes(aligned)
        && let Some(ov_off) = pe.metadata.and_then(|m| m.overlay_offset)
        && let Ok(inst) = NsisInstaller::builder(aligned)
            .max_decompressed_size(MAX_NSIS_DECOMPRESSED)
            .with_overlay_offset(ov_off as usize)
            .parse()
    {
        return Ok(inst);
    }

    if let Ok((fh_off, _)) = nsis::header::scan_for_first_header(aligned)
        && let Ok(inst) = NsisInstaller::builder(aligned)
            .max_decompressed_size(MAX_NSIS_DECOMPRESSED)
            .with_overlay_offset(0)
            .with_first_header_overlay_offset(fh_off)
            .parse()
    {
        return Ok(inst);
    }

    Err("pure-rust NSIS parser could not locate valid NSIS header in PE/overlay".to_string())
}

fn read_nsis_reg_bin_data(
    installer: &NsisInstaller<'_>,
    raw_offset: i32,
) -> std::result::Result<Vec<u8>, String> {
    if raw_offset < 0 {
        return Err(format!("negative NSIS binary data offset {raw_offset}"));
    }
    let rel_off = raw_offset as u32 as usize;
    let (source, source_offset) = match installer.compression_mode() {
        CompressionMode::Solid => (installer.solid_data(), rel_off),
        CompressionMode::NonSolid => (
            installer.file_data(),
            installer.data_block_offset().saturating_add(rel_off),
        ),
    };
    let slice = source
        .get(source_offset..)
        .ok_or_else(|| format!("NSIS RegBin offset {source_offset} out of bounds"))?;
    let (is_compressed, size) =
        read_length_prefix(slice).map_err(|e| format!("NSIS RegBin length prefix: {e}"))?;
    let payload_start = source_offset
        .checked_add(4)
        .ok_or_else(|| "NSIS RegBin offset overflow".to_string())?;
    let payload_end = payload_start
        .checked_add(size as usize)
        .ok_or_else(|| "NSIS RegBin size overflow".to_string())?;
    let payload = source
        .get(payload_start..payload_end)
        .ok_or_else(|| "NSIS RegBin payload out of bounds".to_string())?;
    if !is_compressed {
        return Ok(payload.to_vec());
    }
    decompress_block(
        payload,
        installer.compression(),
        DecodeLimit::Capped(MAX_NSIS_BIN_REG),
    )
    .map(|d| d.data)
    .map_err(|e| format!("NSIS RegBin decompress: {e}"))
}

fn unpack_nsis_plugin_7z_archives(
    root: &Path,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let files = collect_extracted_files(root)?;
    for rel in files {
        let rel_lower = rel.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        if (rel_lower.starts_with("_plugins/") || rel_lower.starts_with("$pluginsdir/"))
            && rel_lower.ends_with(".7z")
        {
            let inner_7z = root.join(&rel);
            match unpack_sevenz(&inner_7z, root) {
                Ok(sub) => {
                    let _ = std::fs::remove_file(&inner_7z);
                    warnings.push(format!(
                        "Unpacked embedded NSIS 7z payload '{}' ({} files)",
                        inner_7z.display(),
                        sub.extracted_files.len()
                    ));
                }
                Err(e) => {
                    warnings.push(format!(
                        "Failed unpacking embedded NSIS 7z payload '{}': {e}",
                        inner_7z.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

pub fn unpack_nsis(input: &Path, dest_dir: &Path) -> Result<UnpackResult> {
    let bytes = std::fs::read(input).map_err(|e| Exe2DebError::io_path(input, e))?;
    let aligned = ensure_aligned_4(&bytes);
    let mut warnings = Vec::new();

    match parse_nsis_with_fallbacks(&aligned) {
        Ok(installer) => {
            let mut extracted_count = 0usize;
            let mut written_paths: Vec<PathBuf> = Vec::new();
            let mut pure_err: Option<String> = None;

            for file_res in installer.files() {
                let file = match file_res {
                    Ok(f) => f,
                    Err(e) => {
                        pure_err = Some(format!("NSIS file header error: {e}"));
                        break;
                    }
                };

                let dest_str = match file.dest_path() {
                    Ok(p) => p.to_path(),
                    Err(e) => {
                        pure_err = Some(format!("NSIS dest_path error: {e}"));
                        break;
                    }
                };

                let Some(rel) = sanitize_rel_path(&dest_str) else {
                    warnings.push(format!("Skipped unsafe NSIS path '{dest_str}'"));
                    continue;
                };

                let data = match file.decompress() {
                    Ok(d) => d,
                    Err(e) => {
                        pure_err = Some(format!("NSIS decompress '{dest_str}': {e}"));
                        break;
                    }
                };

                let written = write_sanitized_file(dest_dir, &rel, &data)?;
                written_paths.push(written);
                extracted_count += 1;
            }

            if pure_err.is_none() && extracted_count > 0 {
                unpack_nsis_plugin_7z_archives(dest_dir, &mut warnings)?;

                let mut shortcuts = Vec::new();
                for sc_res in installer.shortcuts() {
                    if let Ok(sc) = sc_res
                        && let (Ok(link_p), Ok(target_p)) = (sc.link_path(), sc.target())
                    {
                        let link_str = link_p.to_path();
                        let name = Path::new(&link_str)
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("App")
                            .to_string();
                        let target_rel = target_p.to_path();
                        if let Some(clean_target) = sanitize_rel_path(&target_rel) {
                            let args = sc
                                .parameters()
                                .ok()
                                .map(|p| split_windows_args(&p.to_string()))
                                .unwrap_or_default();
                            let working_dir = clean_target
                                .parent()
                                .filter(|p| !p.as_os_str().is_empty())
                                .map(|p| p.to_string_lossy().replace('\\', "/"));
                            shortcuts.push(UnpackedShortcut {
                                name,
                                target_rel_path: clean_target.to_string_lossy().replace('\\', "/"),
                                args,
                                working_dir,
                                icon_rel_path: None,
                                description: None,
                            });
                        }
                    }
                }

                let mut registry_entries = Vec::new();
                for reg_res in installer.registry_ops() {
                    if let Ok(RegistryOp::Write(w)) = reg_res {
                        let root_name = w.root_name();
                        if root_name == "UNKNOWN_HKEY" {
                            warnings.push(format!(
                                "Skipped NSIS registry entry with unknown HKEY root 0x{:08x}",
                                w.root() as u32
                            ));
                            continue;
                        }
                        let (Ok(key), Ok(vname)) = (w.key(), w.value_name()) else {
                            continue;
                        };
                        let reg_type = w.reg_type();
                        let (value_type, data_str) = if reg_type == RegValueType::Bin {
                            match read_nsis_reg_bin_data(&installer, w.entry().offset(3)) {
                                Ok(raw_bin) => (RegValueKind::Binary, hex::encode(&raw_bin)),
                                Err(e) => {
                                    warnings.push(format!(
                                        "Skipped unreadable NSIS RegBin entry '{}': {e}",
                                        key
                                    ));
                                    continue;
                                }
                            }
                        } else {
                            let Ok(data) = w.data() else {
                                continue;
                            };
                            let vt = match reg_type {
                                RegValueType::Str => RegValueKind::Sz,
                                RegValueType::ExpandStr => RegValueKind::ExpandSz,
                                RegValueType::Dword => RegValueKind::Dword,
                                RegValueType::MultiStr => RegValueKind::MultiSz,
                                RegValueType::Bin => RegValueKind::Binary,
                                RegValueType::Unknown(_) => RegValueKind::Sz,
                            };
                            (vt, data.to_string())
                        };

                        let vname_str = vname.to_string();
                        registry_entries.push(RegEntrySpec {
                            hive: root_name.to_string(),
                            subkey: key.to_string(),
                            value_name: if vname_str.is_empty() {
                                None
                            } else {
                                Some(vname_str)
                            },
                            value_type,
                            data: data_str,
                        });
                    }
                }

                let app_name_hint = installer
                    .install_dir()
                    .ok()
                    .map(|d| d.to_string())
                    .and_then(|p| {
                        p.rsplit(['/', '\\'])
                            .find(|seg| !seg.is_empty() && !seg.starts_with('$'))
                            .map(str::to_string)
                    });

                return Ok(UnpackResult {
                    output_dir: dest_dir.to_path_buf(),
                    backend_used: "nsis-pure-rust".to_string(),
                    extracted_files: collect_extracted_files(dest_dir)?,
                    shortcuts,
                    registry_entries,
                    app_name_hint,
                    version_hint: None,
                    primary_entrypoint: None,
                    warnings,
                });
            }

            for p in written_paths {
                let _ = std::fs::remove_file(p);
            }

            if let Some(err) = pure_err {
                warnings.push(format!("Pure-Rust NSIS extractor hit '{err}'; trying 7z fallback"));
            } else {
                warnings.push("Pure-Rust NSIS extractor yielded 0 files; trying 7z fallback".to_string());
            }
        }
        Err(e) => {
            warnings.push(format!("Pure-Rust NSIS parser failed ({e}); trying 7z CLI fallback"));
        }
    }

    let cli_tmp = tempfile::TempDir::new()?;
    match fallback_7z_cli(input, cli_tmp.path(), &mut warnings) {
        Ok(tool) => {
            unpack_nsis_plugin_7z_archives(cli_tmp.path(), &mut warnings)?;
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
                    backend: format!("{tool}-nsis"),
                    detail: format!("NSIS fallback extracted 0 files from '{}'", input.display()),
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
            backend: "nsis".to_string(),
            detail: format!(
                "NSIS extraction failed for '{}' ({}; CLI fallback: {cli_err})",
                input.display(),
                warnings.join("; ")
            ),
        }),
    }
}
