use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

use asar::AsarReader;
use flate2::read::ZlibDecoder;
use walkdir::WalkDir;
use zip::ZipArchive;

use crate::analyzer::runtime_detect::DOTNET_BUNDLE_SIG;
use crate::deb::normalize::normalize_architecture;
use crate::engines::{
    ConvertOptions, app_toml_deb_entry, build_and_verify_deb_atomically,
    build_standard_metadata_files, make_control, normalize_runtime_slot, posix_single_quote,
    resolve_pkg_and_version, validate_uri_scheme, validate_virtual_desktop,
};
use crate::error::{Exe2DebError, Result};
use crate::model::{
    APP_MANIFEST_SCHEMA_VERSION, AppManifest, BinaryArch, BundledRuntime, CompatConfig,
    DebArtifact, DebBuildSummary, DebFileEntry, DebFileSource, DebVerifyReport, DxTier,
    EngineKind, ExecConfig, InspectionReport, PackageMeta, PythonBundlerKind,
};
use crate::unpacker::{UnpackResult, sanitize_rel_path};

pub fn build_native_swap_deb(
    input_path: &Path,
    payload_root: &Path,
    entrypoint_path: &Path,
    report: &InspectionReport,
    unpack_info: Option<&UnpackResult>,
    opts: &ConvertOptions,
    out_path: Option<&Path>,
) -> Result<(DebBuildSummary, DebVerifyReport)> {
    let (pkg, version, display_name, description) =
        resolve_pkg_and_version(input_path, report, unpack_info, opts)?;

    let engine = report.recommended_engine;
    let mut staged_files: Vec<DebFileEntry> = Vec::new();
    let mut depends: Vec<String> = Vec::new();
    let mut default_arch = "all".to_string();
    let manifest_entrypoint;
    let wrapper_script;

    match (&report.bundled_runtime, engine) {
        (BundledRuntime::Electron { asar_path, app_dir, .. }, EngineKind::NativeElectron) => {
            let (found_asar, found_app_dir) =
                locate_electron_payload(input_path, payload_root, entrypoint_path, asar_path.as_deref(), app_dir.as_deref());

            if let Some(asar_file) = found_asar {
                let bytes = std::fs::read(&asar_file)
                    .map_err(|e| Exe2DebError::io_path(&asar_file, e))?;
                if bytes.is_empty() {
                    return Err(Exe2DebError::Unpack {
                        backend: "native-electron".to_string(),
                        detail: format!("Electron app.asar at '{}' is empty", asar_file.display()),
                    });
                }
                let reader = AsarReader::new(&bytes, Some(asar_file.clone())).map_err(|e| {
                    Exe2DebError::Unpack {
                        backend: "native-electron".to_string(),
                        detail: format!(
                            "corrupt Electron app.asar '{}': {e}",
                            asar_file.display()
                        ),
                    }
                })?;
                if reader.files().is_empty() {
                    return Err(Exe2DebError::Unpack {
                        backend: "native-electron".to_string(),
                        detail: format!("Electron app.asar '{}' contains 0 files", asar_file.display()),
                    });
                }
                for (rel_path, file) in reader.files() {
                    let rel_str = rel_path.to_string_lossy();
                    if rel_str.to_ascii_lowercase().ends_with(".node") {
                        let data = file.data();
                        if data.starts_with(b"MZ") {
                            return Err(Exe2DebError::Unsupported(format!(
                                "Electron app.asar contains Windows PE native addon '{rel_str}' (not Linux ELF); use --engine wine"
                            )));
                        }
                        if data.starts_with(b"\x7FELF") {
                            default_arch = "amd64".to_string();
                        }
                    }
                }

                let dest_asar = format!("opt/exe2deb/apps/{pkg}/app.asar");
                staged_files.push(DebFileEntry {
                    package_path: dest_asar.clone(),
                    mode: 0o644,
                    contents: DebFileSource::Bytes(bytes),
                });

                let unpacked_dir = PathBuf::from(format!("{}.unpacked", asar_file.display()));
                if is_non_symlink_dir(&unpacked_dir) {
                    let has_native = collect_dir_entries(
                        &unpacked_dir,
                        &format!("opt/exe2deb/apps/{pkg}/app.asar.unpacked"),
                        &mut staged_files,
                    )?;
                    if has_native {
                        default_arch = "amd64".to_string();
                    }
                }

                manifest_entrypoint = "app.asar".to_string();
                let target_arg = posix_single_quote(&format!("/{dest_asar}"));
                wrapper_script = format!(
                    "#!/bin/sh\nset -eu\nexec electron {target_arg} \"$@\"\n"
                );
            } else if let Some(dir) = found_app_dir {
                let has_native =
                    collect_dir_entries(&dir, &format!("opt/exe2deb/apps/{pkg}/app"), &mut staged_files)?;
                if has_native {
                    default_arch = "amd64".to_string();
                }
                manifest_entrypoint = "app".to_string();
                let target_arg = posix_single_quote(&format!("/opt/exe2deb/apps/{pkg}/app"));
                wrapper_script = format!(
                    "#!/bin/sh\nset -eu\nexec electron {target_arg} \"$@\"\n"
                );
            } else {
                return Err(Exe2DebError::Unsupported(
                    "Electron binary lacks readable resources/app.asar or resources/app directory for NativeElectron swap"
                        .to_string(),
                ));
            }
            depends.push("electron".to_string());
        }

        (BundledRuntime::JavaWrapper { jar_offset, .. }, EngineKind::NativeJava) => {
            let jar_bytes = extract_valid_jar_bytes(input_path, payload_root, entrypoint_path, *jar_offset)?;
            let dest_jar = format!("opt/exe2deb/apps/{pkg}/app.jar");
            staged_files.push(DebFileEntry {
                package_path: dest_jar.clone(),
                mode: 0o644,
                contents: DebFileSource::Bytes(jar_bytes),
            });
            manifest_entrypoint = "app.jar".to_string();
            let target_arg = posix_single_quote(&format!("/{dest_jar}"));
            wrapper_script = format!(
                "#!/bin/sh\nset -eu\nexec java -jar {target_arg} \"$@\"\n"
            );
            depends.push("default-jre".to_string());
        }

        (
            BundledRuntime::DotnetSingleFile {
                bundle_major,
                target_framework,
                is_pure_il,
                ..
            },
            EngineKind::NativeDotnet,
        ) => {
            if !*is_pure_il {
                return Err(Exe2DebError::Unsupported(
                    ".NET application contains Windows-native dependencies and cannot use NativeDotnet"
                        .to_string(),
                ));
            }
            let (extracted, main_dll) =
                extract_dotnet_payload(entrypoint_path, *bundle_major)?;
            for (rel, data) in extracted {
                staged_files.push(DebFileEntry {
                    package_path: format!("opt/exe2deb/apps/{pkg}/{rel}"),
                    mode: 0o644,
                    contents: DebFileSource::Bytes(data),
                });
            }
            let runtime_pkg = dotnet_runtime_package(target_framework.as_deref());
            depends.push(runtime_pkg);
            manifest_entrypoint = main_dll.clone();
            let target_arg = posix_single_quote(&format!("/opt/exe2deb/apps/{pkg}/{main_dll}"));
            wrapper_script = format!(
                "#!/bin/sh\nset -eu\nexec dotnet {target_arg} \"$@\"\n"
            );
        }

        (
            BundledRuntime::PythonBundler {
                bundler,
                has_native_win_extensions,
                ..
            },
            EngineKind::NativePython,
        ) => {
            if *has_native_win_extensions {
                return Err(Exe2DebError::Unsupported(
                    "Python bundle contains Windows-native .pyd/.dll extensions and cannot use NativePython"
                        .to_string(),
                ));
            }
            let (extracted, main_py) =
                extract_python_payload(payload_root, entrypoint_path, *bundler)?;
            for (rel, data) in extracted {
                staged_files.push(DebFileEntry {
                    package_path: format!("opt/exe2deb/apps/{pkg}/{rel}"),
                    mode: 0o644,
                    contents: DebFileSource::Bytes(data),
                });
            }
            depends.push("python3".to_string());
            manifest_entrypoint = main_py.clone();
            let target_arg = posix_single_quote(&format!("/opt/exe2deb/apps/{pkg}/{main_py}"));
            wrapper_script = format!(
                "#!/bin/sh\nset -eu\nexec python3 {target_arg} \"$@\"\n"
            );
        }

        _ => {
            return Err(Exe2DebError::Unsupported(format!(
                "engine {engine} is not supported by Native Swap builder"
            )));
        }
    }

    staged_files.push(DebFileEntry {
        package_path: format!("usr/bin/{pkg}"),
        mode: 0o755,
        contents: DebFileSource::Bytes(wrapper_script.into_bytes()),
    });

    let uri_schemes: Vec<String> = opts
        .uri_schemes
        .iter()
        .filter_map(|s| validate_uri_scheme(s).ok())
        .collect();

    let manifest = AppManifest {
        schema_version: APP_MANIFEST_SCHEMA_VERSION,
        package: PackageMeta {
            name: pkg.clone(),
            version: version.clone(),
            display_name: display_name.clone(),
            description: description.clone(),
            maintainer: Some("Exe2Deb Packager <exe2deb@localhost>".to_string()),
            homepage: None,
        },
        engine,
        execution: ExecConfig {
            entrypoint: manifest_entrypoint,
            args: Vec::new(),
            working_dir: None,
            arch: BinaryArch::AnyCpu,
            runtime_slot: opts
                .runtime_slot
                .as_deref()
                .map(normalize_runtime_slot)
                .transpose()?
                .unwrap_or_else(|| "default".to_string()),
            virtual_desktop: opts.virtual_desktop.as_deref().and_then(|v| {
                validate_virtual_desktop(v)
                    .ok()
                    .map(|(w, h)| format!("{w}x{h}"))
            }),
            uri_schemes: uri_schemes.clone(),
            com_ports: opts.com_ports.clone(),
        },
        compatibility: CompatConfig {
            dx_tier: DxTier::None,
            run_as_invoker: true,
            dpi_aware: opts.dpi.is_some(),
            auto_update_suppress: opts.no_auto_update,
            ..CompatConfig::default()
        },
    };
    staged_files.push(app_toml_deb_entry(&pkg, &manifest)?);

    let icon_bytes = std::fs::read(entrypoint_path)
        .ok()
        .filter(|b| b.starts_with(b"MZ") || b.starts_with(b"ZM"))
        .or_else(|| {
            std::fs::read(input_path)
                .ok()
                .filter(|b| b.starts_with(b"MZ") || b.starts_with(b"ZM"))
        });
    let wm_class = entrypoint_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&pkg);
    let (meta_files, scripts, lintian_overrides) = build_standard_metadata_files(
        &pkg,
        &display_name,
        wm_class,
        &description,
        icon_bytes.as_deref(),
        &uri_schemes,
        report,
    )?;
    staged_files.extend(meta_files);

    let architecture = if let Some(ref raw_arch) = opts.arch_override {
        normalize_architecture(raw_arch)?
    } else {
        default_arch
    };

    let artifact = DebArtifact {
        control: make_control(pkg, version, architecture, depends, description, None),
        files: staged_files,
        scripts,
        compression: opts.compression,
        lintian_overrides,
        conffiles: Vec::new(),
    };

    build_and_verify_deb_atomically(&artifact, out_path)
}

fn is_non_symlink_file(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn is_non_symlink_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

fn locate_electron_payload(
    input_path: &Path,
    payload_root: &Path,
    entrypoint_path: &Path,
    asar_hint: Option<&Path>,
    dir_hint: Option<&Path>,
) -> (Option<PathBuf>, Option<PathBuf>) {
    if let Some(p) = asar_hint
        && is_non_symlink_file(p)
    {
        return (Some(p.to_path_buf()), None);
    }
    if input_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("asar"))
        && is_non_symlink_file(input_path)
    {
        return (Some(input_path.to_path_buf()), None);
    }

    for base in [entrypoint_path.parent(), Some(payload_root)].into_iter().flatten() {
        let std_asar = base.join("resources").join("app.asar");
        if is_non_symlink_dir(&base.join("resources")) && is_non_symlink_file(&std_asar) {
            return (Some(std_asar), None);
        }
        // Case-insensitive lookup for Resources/App.asar
        if let Ok(entries) = std::fs::read_dir(base) {
            let mut sorted_entries: Vec<_> = entries.flatten().collect();
            sorted_entries.sort_by_key(|e| e.file_name());
            for ent in sorted_entries {
                let p = ent.path();
                if is_non_symlink_dir(&p)
                    && ent.file_name().to_string_lossy().eq_ignore_ascii_case("resources")
                    && let Ok(sub_entries) = std::fs::read_dir(&p)
                {
                    let mut sorted_sub: Vec<_> = sub_entries.flatten().collect();
                    sorted_sub.sort_by_key(|e| e.file_name());
                    for sub in sorted_sub {
                        let sp = sub.path();
                        if is_non_symlink_file(&sp)
                            && sub.file_name().to_string_lossy().eq_ignore_ascii_case("app.asar")
                        {
                            return (Some(sp), None);
                        }
                        if is_non_symlink_dir(&sp)
                            && sub.file_name().to_string_lossy().eq_ignore_ascii_case("app")
                            && is_non_symlink_file(&sp.join("package.json"))
                        {
                            return (None, Some(sp));
                        }
                    }
                }
            }
        }
    }

    if let Some(d) = dir_hint
        && is_non_symlink_dir(d)
    {
        return (None, Some(d.to_path_buf()));
    }

    (None, None)
}

fn collect_dir_entries(
    src_dir: &Path,
    dest_prefix: &str,
    out: &mut Vec<DebFileEntry>,
) -> Result<bool> {
    let mut has_native = false;
    for entry in WalkDir::new(src_dir).follow_links(false) {
        let entry = entry.map_err(|e| Exe2DebError::Unpack {
            backend: "native-electron".to_string(),
            detail: format!("failed walking '{}': {e}", src_dir.display()),
        })?;
        if entry.file_type().is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(src_dir)
            .map_err(|e| Exe2DebError::Unpack {
                backend: "native-electron".to_string(),
                detail: e.to_string(),
            })?;
        let Some(clean_rel) = sanitize_rel_path(&rel.to_string_lossy()) else {
            continue;
        };
        let rel_fwd = clean_rel.to_string_lossy().replace('\\', "/");
        let data = std::fs::read(entry.path())
            .map_err(|e| Exe2DebError::io_path(entry.path(), e))?;
        if rel_fwd.to_ascii_lowercase().ends_with(".node") {
            if data.starts_with(b"MZ") {
                return Err(Exe2DebError::Unsupported(format!(
                    "Electron bundle contains Windows PE native addon '{rel_fwd}' (not Linux ELF); use --engine wine"
                )));
            }
            if data.starts_with(b"\x7FELF") {
                has_native = true;
            }
        }
        out.push(DebFileEntry {
            package_path: format!("{dest_prefix}/{rel_fwd}"),
            mode: 0o644,
            contents: DebFileSource::Bytes(data),
        });
    }
    Ok(has_native)
}

fn extract_valid_jar_bytes(
    input_path: &Path,
    payload_root: &Path,
    entrypoint_path: &Path,
    jar_offset: Option<usize>,
) -> Result<Vec<u8>> {
    let raw = std::fs::read(entrypoint_path).map_err(|e| Exe2DebError::io_path(entrypoint_path, e))?;

    let jar_candidate: Option<Vec<u8>> = if let Some(off) = jar_offset {
        raw.get(off..).map(|s| s.to_vec())
    } else if input_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("jar"))
    {
        Some(raw)
    } else {
        // Check sibling .jar in payload_root / entrypoint parent (deterministic sorted order)
        let mut found = None;
        for dir in [entrypoint_path.parent(), Some(payload_root)].into_iter().flatten() {
            if let Ok(rd) = std::fs::read_dir(dir) {
                let mut entries: Vec<_> = rd.flatten().collect();
                entries.sort_by_key(|e| e.file_name());
                for ent in entries {
                    let p = ent.path();
                    if is_non_symlink_file(&p)
                        && p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("jar"))
                    {
                        found = std::fs::read(&p).ok();
                        break;
                    }
                }
            }
            if found.is_some() {
                break;
            }
        }
        found
    };

    let Some(bytes) = jar_candidate else {
        return Err(Exe2DebError::Unpack {
            backend: "native-java".to_string(),
            detail: format!(
                "no embedded or sibling JAR archive found for '{}'",
                entrypoint_path.display()
            ),
        });
    };

    let archive = ZipArchive::new(Cursor::new(&bytes)).map_err(|e| Exe2DebError::Unpack {
        backend: "native-java".to_string(),
        detail: format!("embedded JAR is corrupt or invalid ZIP: {e}"),
    })?;
    if archive.is_empty() {
        return Err(Exe2DebError::Unpack {
            backend: "native-java".to_string(),
            detail: "embedded JAR archive is empty".to_string(),
        });
    }
    let has_java_marker = archive.file_names().flatten().any(|n| {
        n.eq_ignore_ascii_case("META-INF/MANIFEST.MF")
            || n.to_ascii_lowercase().ends_with(".class")
    });
    if !has_java_marker {
        return Err(Exe2DebError::Unpack {
            backend: "native-java".to_string(),
            detail: "ZIP overlay lacks META-INF/MANIFEST.MF or .class entries".to_string(),
        });
    }

    Ok(bytes)
}

fn read_u32_le(bytes: &[u8], cur: &mut usize) -> Option<u32> {
    let s = bytes.get(*cur..*cur + 4)?;
    *cur += 4;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(bytes: &[u8], cur: &mut usize) -> Option<u64> {
    let s = bytes.get(*cur..*cur + 8)?;
    *cur += 8;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_7bit_str(bytes: &[u8], cur: &mut usize) -> Option<String> {
    let mut len: usize = 0;
    let mut shift = 0u32;
    for _ in 0..5 {
        let b = *bytes.get(*cur)?;
        *cur += 1;
        len |= ((b & 0x7F) as usize) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    let slice = bytes.get(*cur..(*cur).checked_add(len)?)?;
    *cur += len;
    Some(String::from_utf8_lossy(slice).to_string())
}

type ExtractedBundleFiles = (Vec<(String, Vec<u8>)>, String);

const MAX_DOTNET_BUNDLE_FILES: usize = 50_000;
const MAX_DOTNET_FILE_BYTES: usize = 256 * 1024 * 1024;
const MAX_PY_ENTRY_BYTES: usize = 128 * 1024 * 1024;

fn extract_dotnet_payload(
    entrypoint_path: &Path,
    bundle_major: u32,
) -> Result<ExtractedBundleFiles> {
    let mut extracted: Vec<(String, Vec<u8>)> = Vec::new();

    // Handle non-bundled apphost stubs (bundle_major == 0)
    // These are .NET 6/8+ apps that use a small apphost exe + sibling .runtimeconfig.json/.deps.json
    if bundle_major == 0 {
        if let Some(parent) = entrypoint_path.parent() {
            for entry in WalkDir::new(parent).follow_links(false) {
                let entry = entry.map_err(|e| Exe2DebError::Unpack {
                    backend: "native-dotnet".to_string(),
                    detail: format!("failed walking '{}': {e}", parent.display()),
                })?;
                if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                    continue;
                }
                let p = entry.path();
                let Ok(rel) = p.strip_prefix(parent) else {
                    continue;
                };
                let Some(clean_rel) = sanitize_rel_path(&rel.to_string_lossy()) else {
                    continue;
                };
                let rel_fwd = clean_rel.to_string_lossy().replace('\\', "/");
                let lower = rel_fwd.to_ascii_lowercase();
                if lower.starts_with("runtimes/win") || lower.ends_with(".exe") {
                    continue;
                }
                if lower.ends_with(".dll")
                    || lower.ends_with(".runtimeconfig.json")
                    || lower.ends_with(".deps.json")
                    || lower.ends_with(".json")
                {
                    let data = std::fs::read(p).map_err(|e| Exe2DebError::io_path(p, e))?;
                    extracted.push((rel_fwd, data));
                }
            }
        }
    } else if bundle_major > 0 {
        // Validate bundle_major bounds for bundled single-file apps (known versions: 1-8 as of .NET 8)
        if bundle_major > 20 {
            return Err(Exe2DebError::Unpack {
                backend: "native-dotnet".to_string(),
                detail: format!("invalid .NET bundle major version {bundle_major} (expected 1-20)"),
            });
        }

        let bytes = std::fs::read(entrypoint_path).map_err(|e| Exe2DebError::io_path(entrypoint_path, e))?;
        let sig_pos = bytes
            .windows(DOTNET_BUNDLE_SIG.len())
            .rposition(|w| w == DOTNET_BUNDLE_SIG)
            .ok_or_else(|| Exe2DebError::Unpack {
                backend: "native-dotnet".to_string(),
                detail: "missing .NET single-file BundleSignature".to_string(),
            })?;
        if sig_pos < 8 {
            return Err(Exe2DebError::Unpack {
                backend: "native-dotnet".to_string(),
                detail: "corrupt .NET single-file bundle header pointer".to_string(),
            });
        }
        let hdr_off_u64 = u64::from_le_bytes([
            bytes[sig_pos - 8],
            bytes[sig_pos - 7],
            bytes[sig_pos - 6],
            bytes[sig_pos - 5],
            bytes[sig_pos - 4],
            bytes[sig_pos - 3],
            bytes[sig_pos - 2],
            bytes[sig_pos - 1],
        ]);
        let hdr_off = usize::try_from(hdr_off_u64).map_err(|_| Exe2DebError::Unpack {
            backend: "native-dotnet".to_string(),
            detail: "overflow in .NET BundleHeader offset".to_string(),
        })?;

        let mut cur = hdr_off;
        let major = read_u32_le(&bytes, &mut cur).ok_or_else(|| Exe2DebError::Unpack {
            backend: "native-dotnet".to_string(),
            detail: "truncated .NET BundleHeader".to_string(),
        })?;
        let _minor = read_u32_le(&bytes, &mut cur).ok_or_else(|| Exe2DebError::Unpack {
            backend: "native-dotnet".to_string(),
            detail: "truncated .NET BundleHeader minor".to_string(),
        })?;
        let file_count = read_u32_le(&bytes, &mut cur).ok_or_else(|| Exe2DebError::Unpack {
            backend: "native-dotnet".to_string(),
            detail: "truncated .NET BundleHeader file_count".to_string(),
        })? as usize;
        if file_count > MAX_DOTNET_BUNDLE_FILES {
            return Err(Exe2DebError::Unpack {
                backend: "native-dotnet".to_string(),
                detail: format!(
                    ".NET bundle file_count ({file_count}) exceeds limit ({MAX_DOTNET_BUNDLE_FILES})"
                ),
            });
        }
        let _bundle_id = read_7bit_str(&bytes, &mut cur).ok_or_else(|| Exe2DebError::Unpack {
            backend: "native-dotnet".to_string(),
            detail: "truncated .NET bundle_id".to_string(),
        })?;

        if major >= 2 {
            // deps_off, deps_sz, rc_off, rc_sz, flags
            for _ in 0..5 {
                read_u64_le(&bytes, &mut cur).ok_or_else(|| Exe2DebError::Unpack {
                    backend: "native-dotnet".to_string(),
                    detail: "truncated .NET v2+ bundle header fields".to_string(),
                })?;
            }
        }

        for idx in 0..file_count {
            let offset_u64 = read_u64_le(&bytes, &mut cur).ok_or_else(|| Exe2DebError::Unpack {
                backend: "native-dotnet".to_string(),
                detail: format!("truncated .NET bundle entry #{idx} offset"),
            })?;
            let size_u64 = read_u64_le(&bytes, &mut cur).ok_or_else(|| Exe2DebError::Unpack {
                backend: "native-dotnet".to_string(),
                detail: format!("truncated .NET bundle entry #{idx} size"),
            })?;
            let compressed_size_u64 = if major >= 6 {
                read_u64_le(&bytes, &mut cur).ok_or_else(|| Exe2DebError::Unpack {
                    backend: "native-dotnet".to_string(),
                    detail: format!("truncated .NET bundle entry #{idx} compressed_size"),
                })?
            } else {
                0
            };
            let &file_type = bytes.get(cur).ok_or_else(|| Exe2DebError::Unpack {
                backend: "native-dotnet".to_string(),
                detail: format!("truncated .NET bundle entry #{idx} file_type"),
            })?;
            cur += 1;
            let rel_raw = read_7bit_str(&bytes, &mut cur).ok_or_else(|| Exe2DebError::Unpack {
                backend: "native-dotnet".to_string(),
                detail: format!("truncated .NET bundle entry #{idx} path"),
            })?;
            let Some(clean_rel) = sanitize_rel_path(&rel_raw) else {
                return Err(Exe2DebError::Unpack {
                    backend: "native-dotnet".to_string(),
                    detail: format!("unsafe .NET bundle entry path '{rel_raw}'"),
                });
            };
            let rel_fwd = clean_rel.to_string_lossy().replace('\\', "/");
            let lower = rel_fwd.to_ascii_lowercase();

            // Skip Windows-native runtime assets / apphost binaries
            if file_type == 2 || lower.starts_with("runtimes/win") || lower.ends_with(".exe") {
                continue;
            }

            let offset = usize::try_from(offset_u64).map_err(|_| Exe2DebError::Unpack {
                backend: "native-dotnet".to_string(),
                detail: format!(".NET bundle entry '{rel_fwd}' offset overflow"),
            })?;
            let size = usize::try_from(size_u64)
                .ok()
                .filter(|&s| s <= MAX_DOTNET_FILE_BYTES)
                .ok_or_else(|| Exe2DebError::Unpack {
                    backend: "native-dotnet".to_string(),
                    detail: format!(".NET bundle entry '{rel_fwd}' size ({size_u64}) exceeds limit"),
                })?;

            let data = if compressed_size_u64 > 0 {
                let comp_size = usize::try_from(compressed_size_u64)
                    .ok()
                    .filter(|&s| s <= MAX_DOTNET_FILE_BYTES)
                    .ok_or_else(|| Exe2DebError::Unpack {
                        backend: "native-dotnet".to_string(),
                        detail: format!(
                            ".NET bundle entry '{rel_fwd}' compressed_size ({compressed_size_u64}) exceeds limit"
                        ),
                    })?;
                let end = offset.checked_add(comp_size).ok_or_else(|| Exe2DebError::Unpack {
                    backend: "native-dotnet".to_string(),
                    detail: format!(".NET bundle entry '{rel_fwd}' span overflow"),
                })?;
                if end > bytes.len() || offset >= end {
                    return Err(Exe2DebError::Unpack {
                        backend: "native-dotnet".to_string(),
                        detail: format!(".NET bundle entry '{rel_fwd}' compressed span out of bounds"),
                    });
                }
                let mut dec = ZlibDecoder::new(&bytes[offset..end])
                    .take((MAX_DOTNET_FILE_BYTES as u64) + 1);
                let mut out = Vec::with_capacity(size.min(1024 * 1024));
                dec.read_to_end(&mut out).map_err(|e| Exe2DebError::Unpack {
                    backend: "native-dotnet".to_string(),
                    detail: format!("failed decompressing .NET entry '{rel_fwd}': {e}"),
                })?;
                if out.len() > MAX_DOTNET_FILE_BYTES || (size > 0 && out.len() != size) {
                    return Err(Exe2DebError::Unpack {
                        backend: "native-dotnet".to_string(),
                        detail: format!(
                            ".NET bundle entry '{rel_fwd}' decompressed size mismatch ({} vs expected {size})",
                            out.len()
                        ),
                    });
                }
                out
            } else {
                let end = offset.checked_add(size).ok_or_else(|| Exe2DebError::Unpack {
                    backend: "native-dotnet".to_string(),
                    detail: format!(".NET bundle entry '{rel_fwd}' span overflow"),
                })?;
                if end > bytes.len() || offset >= end {
                    return Err(Exe2DebError::Unpack {
                        backend: "native-dotnet".to_string(),
                        detail: format!(".NET bundle entry '{rel_fwd}' span out of bounds"),
                    });
                }
                bytes[offset..end].to_vec()
            };

            extracted.push((rel_fwd, data));
        }
    } else if let Some(parent) = entrypoint_path.parent() {
        for entry in WalkDir::new(parent).follow_links(false) {
            let entry = entry.map_err(|e| Exe2DebError::Unpack {
                backend: "native-dotnet".to_string(),
                detail: format!("failed walking '{}': {e}", parent.display()),
            })?;
            if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            let Ok(rel) = p.strip_prefix(parent) else {
                continue;
            };
            let Some(clean_rel) = sanitize_rel_path(&rel.to_string_lossy()) else {
                continue;
            };
            let rel_fwd = clean_rel.to_string_lossy().replace('\\', "/");
            let lower = rel_fwd.to_ascii_lowercase();
            if lower.starts_with("runtimes/win") || lower.ends_with(".exe") {
                continue;
            }
            if lower.ends_with(".dll")
                || lower.ends_with(".runtimeconfig.json")
                || lower.ends_with(".deps.json")
                || lower.ends_with(".json")
            {
                let data = std::fs::read(p).map_err(|e| Exe2DebError::io_path(p, e))?;
                extracted.push((rel_fwd, data));
            }
        }
    }

    let main_dll = pick_dotnet_main_dll(entrypoint_path, &extracted).ok_or_else(|| {
        Exe2DebError::Unpack {
            backend: "native-dotnet".to_string(),
            detail: "no managed .dll assembly found inside .NET application".to_string(),
        }
    })?;

    Ok((extracted, main_dll))
}

fn pick_dotnet_main_dll(entrypoint_path: &Path, files: &[(String, Vec<u8>)]) -> Option<String> {
    let exe_stem = entrypoint_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let expected = format!("{exe_stem}.dll");
    if let Some((path, _)) = files
        .iter()
        .find(|(p, _)| p.eq_ignore_ascii_case(&expected))
    {
        return Some(path.clone());
    }

    // Match `<Name>.runtimeconfig.json` -> `<Name>.dll`
    for (p, _) in files {
        if let Some(prefix) = p.strip_suffix(".runtimeconfig.json") {
            let candidate = format!("{prefix}.dll");
            if let Some((dll_path, _)) = files
                .iter()
                .find(|(dp, _)| dp.eq_ignore_ascii_case(&candidate))
            {
                return Some(dll_path.clone());
            }
        }
    }

    files
        .iter()
        .find(|(p, _)| p.to_ascii_lowercase().ends_with(".dll"))
        .map(|(p, _)| p.clone())
}

fn dotnet_runtime_package(tfm: Option<&str>) -> String {
    if let Some(t) = tfm {
        let lower = t.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("net") {
            let major_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(major) = major_str.parse::<u32>()
                && (5..=12).contains(&major)
            {
                return format!("dotnet-runtime-{major}.0");
            }
        }
    }
    "dotnet-runtime-8.0".to_string()
}

fn extract_python_payload(
    payload_root: &Path,
    entrypoint_path: &Path,
    bundler: PythonBundlerKind,
) -> Result<ExtractedBundleFiles> {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let search_root = entrypoint_path.parent().unwrap_or(payload_root);

    // Collect sibling Python scripts/packages/library.zip, excluding Windows PE/DLLs
    for entry in WalkDir::new(search_root).follow_links(false) {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let Ok(rel) = p.strip_prefix(search_root) else {
            continue;
        };
        let Some(clean_rel) = sanitize_rel_path(&rel.to_string_lossy()) else {
            continue;
        };
        let rel_fwd = clean_rel.to_string_lossy().replace('\\', "/");
        let lower = rel_fwd.to_ascii_lowercase();
        if lower.ends_with(".exe") || lower.ends_with(".dll") || lower.ends_with(".pyd") {
            continue;
        }
        if lower.ends_with(".py")
            || lower.ends_with(".pyc")
            || lower.ends_with(".pyz")
            || lower == "requirements.txt"
            || lower.ends_with("library.zip")
            || lower.ends_with(".json")
            || lower.ends_with(".txt")
            || lower.ends_with(".ini")
            || lower.ends_with(".cfg")
            || lower.ends_with(".toml")
            || lower.ends_with(".yaml")
            || lower.ends_with(".yml")
        {
            let data = std::fs::read(p).map_err(|e| Exe2DebError::io_path(p, e))?;
            files.push((rel_fwd, data));
        }
    }

    // If no sibling .py files were found and this is a one-file PyInstaller PE, unpack CArchive TOC
    if files.iter().all(|(p, _)| !p.ends_with(".py")) && bundler == PythonBundlerKind::PyInstaller {
        let raw =
            std::fs::read(entrypoint_path).map_err(|e| Exe2DebError::io_path(entrypoint_path, e))?;
        extract_pyinstaller_carchive(&raw, &mut files)?;
    }

    let main_entry = files
        .iter()
        .find(|(p, _)| p.eq_ignore_ascii_case("main.py"))
        .or_else(|| {
            files
                .iter()
                .find(|(p, _)| p.eq_ignore_ascii_case("__main__.py"))
        })
        .or_else(|| files.iter().find(|(p, _)| p.ends_with(".py")))
        .or_else(|| files.iter().find(|(p, _)| p.ends_with(".pyc") || p.ends_with(".pyz")))
        .map(|(p, _)| p.clone())
        .ok_or_else(|| Exe2DebError::Unpack {
            backend: "native-python".to_string(),
            detail: "no extractable pure-Python script found in Python bundle".to_string(),
        })?;

    Ok((files, main_entry))
}

fn is_plain_python_source(payload: &[u8]) -> bool {
    if payload.is_empty() || payload.contains(&0) {
        return false;
    }
    // PyInstaller type 's' marshaled code objects start with TYPE_CODE (0x63 / 0xE3)
    if matches!(payload.first().copied(), Some(0xE3 | 0x63))
        && payload.get(1).is_some_and(|&b| b < 0x20)
    {
        return false;
    }
    std::str::from_utf8(payload).is_ok()
}

fn pyc_magic_for_pyvers(pyvers: i32) -> [u8; 4] {
    match pyvers {
        38 => [0x55, 0x0D, 0x0D, 0x0A],
        39 => [0x61, 0x0D, 0x0D, 0x0A],
        310 => [0x6F, 0x0D, 0x0D, 0x0A],
        311 => [0xA7, 0x0D, 0x0D, 0x0A],
        312 => [0xCB, 0x0D, 0x0D, 0x0A],
        313 => [0xF3, 0x0D, 0x0D, 0x0A],
        314 => [0x2B, 0x0E, 0x0D, 0x0A], // Python 3.14
        315 => [0x5B, 0x0E, 0x0D, 0x0A], // Python 3.15 (projected)
        // For unknown future versions, use a safe default (3.11 magic)
        // This ensures marshaled code objects produce valid .pyc files
        _ => [0xA7, 0x0D, 0x0D, 0x0A],
    }
}

fn extract_pyinstaller_carchive(bytes: &[u8], out: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
    const COOKIE_MAGIC: &[u8; 8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
    let Some(pos) = bytes.windows(COOKIE_MAGIC.len()).rposition(|w| w == COOKIE_MAGIC) else {
        return Ok(());
    };
    if pos + 24 > bytes.len() {
        return Ok(());
    }
    let pkg_length =
        i32::from_be_bytes([bytes[pos + 8], bytes[pos + 9], bytes[pos + 10], bytes[pos + 11]]);
    let toc_offset = i32::from_be_bytes([
        bytes[pos + 12],
        bytes[pos + 13],
        bytes[pos + 14],
        bytes[pos + 15],
    ]);
    let toc_length = i32::from_be_bytes([
        bytes[pos + 16],
        bytes[pos + 17],
        bytes[pos + 18],
        bytes[pos + 19],
    ]);
    let pyvers = i32::from_be_bytes([
        bytes[pos + 20],
        bytes[pos + 21],
        bytes[pos + 22],
        bytes[pos + 23],
    ]);
    if pkg_length <= 0
        || (pkg_length as usize) > bytes.len()
        || toc_offset < 0
        || toc_length <= 0
        || toc_offset.saturating_add(toc_length) > pkg_length
    {
        return Ok(());
    }

    let has_valid_pylib = pos + 88 <= bytes.len() && {
        let pylib = &bytes[pos + 24..pos + 88];
        let nul_pos = pylib.iter().position(|&b| b == 0);
        nul_pos.is_some_and(|n| {
            n > 0
                && pylib[..n].iter().all(|&b| (0x20..=0x7E).contains(&b))
                && pylib[n..].iter().all(|&b| b == 0)
        })
    };
    let cookie_len = if has_valid_pylib { 88 } else { 24 };
    let pkg_end = pos + cookie_len;
    let pkg_start = pkg_end.saturating_sub(pkg_length as usize);
    let toc_start = pkg_start.saturating_add(toc_offset as usize);
    let toc_end = toc_start.saturating_add(toc_length as usize).min(bytes.len());
    let toc = &bytes[toc_start..toc_end];

    let mut off = 0usize;
    while off + 18 <= toc.len() {
        let entry_size =
            i32::from_be_bytes([toc[off], toc[off + 1], toc[off + 2], toc[off + 3]]) as usize;
        if entry_size < 18 || off + entry_size > toc.len() {
            break;
        }
        let dpos = i32::from_be_bytes([toc[off + 4], toc[off + 5], toc[off + 6], toc[off + 7]]);
        let dlen = i32::from_be_bytes([toc[off + 8], toc[off + 9], toc[off + 10], toc[off + 11]]);
        let ulen =
            i32::from_be_bytes([toc[off + 12], toc[off + 13], toc[off + 14], toc[off + 15]]);
        let cflag = toc[off + 16];
        let typecd = toc[off + 17] as char;
        let name_bytes = &toc[off + 18..off + entry_size];
        let name_end = name_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_bytes.len());
        let raw_name = String::from_utf8_lossy(&name_bytes[..name_end]).to_string();
        off += entry_size;

        if !matches!(typecd, 's' | 'm' | 'M' | 'z' | 'Z') || dpos < 0 || dlen <= 0 {
            continue;
        }
        if (dlen as usize) > MAX_PY_ENTRY_BYTES || ulen < 0 || (ulen as usize) > MAX_PY_ENTRY_BYTES {
            return Err(Exe2DebError::Unpack {
                backend: "native-python".to_string(),
                detail: format!(
                    "PyInstaller CArchive entry '{raw_name}' exceeds max uncompressed/compressed size limit"
                ),
            });
        }
        let abs_start = pkg_start.saturating_add(dpos as usize);
        let abs_end = abs_start.saturating_add(dlen as usize);
        if abs_end > bytes.len() {
            continue;
        }
        let payload = if cflag == 1 {
            let mut dec = ZlibDecoder::new(&bytes[abs_start..abs_end])
                .take((MAX_PY_ENTRY_BYTES as u64) + 1);
            let mut decoded = Vec::with_capacity((ulen as usize).min(1024 * 1024));
            if dec.read_to_end(&mut decoded).is_err() || decoded.len() > MAX_PY_ENTRY_BYTES {
                continue;
            }
            decoded
        } else {
            bytes[abs_start..abs_end].to_vec()
        };

        let (file_name, final_payload) = if typecd == 's' {
            if is_plain_python_source(&payload) {
                let name = if raw_name.ends_with(".py") {
                    raw_name
                } else {
                    format!("{raw_name}.py")
                };
                (name, payload)
            } else {
                // Marshaled Python code object: prepend 16-byte .pyc header and save as .pyc (never broken .py)
                let base = raw_name.strip_suffix(".py").unwrap_or(&raw_name);
                let mut pyc = Vec::with_capacity(16 + payload.len());
                pyc.extend_from_slice(&pyc_magic_for_pyvers(pyvers));
                pyc.extend_from_slice(&[0u8; 12]);
                pyc.extend_from_slice(&payload);
                (format!("{base}.pyc"), pyc)
            }
        } else {
            (raw_name, payload)
        };
        if let Some(clean) = sanitize_rel_path(&file_name) {
            out.push((clean.to_string_lossy().replace('\\', "/"), final_payload));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{extract_dotnet_payload, extract_pyinstaller_carchive};
    use crate::analyzer::runtime_detect::DOTNET_BUNDLE_SIG;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;
    use tempfile::TempDir;

    fn build_single_file_dotnet(entries: &[(u64, u64, u64, u8, &str)], payload: &[u8]) -> Vec<u8> {
        let mut buf = payload.to_vec();
        let hdr_off = buf.len() as u64;
        buf.extend_from_slice(&6u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        let bid = b"testbundle";
        buf.push(bid.len() as u8);
        buf.extend_from_slice(bid);
        for _ in 0..5 {
            buf.extend_from_slice(&0u64.to_le_bytes());
        }
        for (off, sz, comp_sz, ftype, path) in entries {
            buf.extend_from_slice(&off.to_le_bytes());
            buf.extend_from_slice(&sz.to_le_bytes());
            buf.extend_from_slice(&comp_sz.to_le_bytes());
            buf.push(*ftype);
            buf.push(path.len() as u8);
            buf.extend_from_slice(path.as_bytes());
        }
        buf.extend_from_slice(&hdr_off.to_le_bytes());
        buf.extend_from_slice(&DOTNET_BUNDLE_SIG);
        buf
    }

    #[test]
    fn dotnet_compressed_entry_extracts_and_bounds_reject_oom_and_truncation() {
        let tmp = TempDir::new().unwrap();
        let raw_dll = b"MZ\x90\0CompressedManagedAssemblyData";
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw_dll).unwrap();
        let comp = enc.finish().unwrap();

        let ok_exe = tmp.path().join("OkCompressed.exe");
        let ok_bytes = build_single_file_dotnet(
            &[(0, raw_dll.len() as u64, comp.len() as u64, 1, "OkCompressed.dll")],
            &comp,
        );
        std::fs::write(&ok_exe, ok_bytes).unwrap();
        let (files, main_dll) = extract_dotnet_payload(&ok_exe, 6).unwrap();
        assert_eq!(main_dll, "OkCompressed.dll");
        assert_eq!(files[0].1, raw_dll);

        let oom_exe = tmp.path().join("OomDotnet.exe");
        let oom_bytes = build_single_file_dotnet(
            &[(0, u64::MAX, comp.len() as u64, 1, "Oom.dll")],
            &comp,
        );
        std::fs::write(&oom_exe, oom_bytes).unwrap();
        assert!(extract_dotnet_payload(&oom_exe, 6).is_err());

        let trunc_exe = tmp.path().join("TruncDotnet.exe");
        let trunc_bytes = build_single_file_dotnet(
            &[(0, 4096, 0, 1, "Trunc.dll")],
            b"MZ",
        );
        std::fs::write(&trunc_exe, trunc_bytes).unwrap();
        assert!(extract_dotnet_payload(&trunc_exe, 6).is_err());
    }

    #[test]
    fn pyinstaller_24b_cookie_oom_guard_and_marshaled_s_handling() {
        // 1. 24-byte cookie followed by trailing signature bytes + marshaled type 's'
        let marshaled_code = b"\xE3\x00\x00\x00\x00\x00\x00\x00bytecode\x00";
        let mut toc = Vec::new();
        let entry_name = b"main\0";
        let entry_size = 18 + entry_name.len() + 1; // 24 (4-byte aligned)
        toc.extend_from_slice(&(entry_size as i32).to_be_bytes());
        toc.extend_from_slice(&0i32.to_be_bytes()); // dpos
        toc.extend_from_slice(&(marshaled_code.len() as i32).to_be_bytes()); // dlen
        toc.extend_from_slice(&(marshaled_code.len() as i32).to_be_bytes()); // ulen
        toc.push(0); // cflag
        toc.push(b's'); // typecd
        toc.extend_from_slice(entry_name);
        toc.resize(entry_size, 0);

        let toc_offset = marshaled_code.len() as i32;
        let toc_length = toc.len() as i32;
        let pkg_length = toc_offset + toc_length + 24;

        let mut blob = Vec::new();
        blob.extend_from_slice(marshaled_code);
        blob.extend_from_slice(&toc);
        blob.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
        blob.extend_from_slice(&pkg_length.to_be_bytes());
        blob.extend_from_slice(&toc_offset.to_be_bytes());
        blob.extend_from_slice(&toc_length.to_be_bytes());
        blob.extend_from_slice(&311i32.to_be_bytes());
        // Append trailing non-pylib bytes (simulating Authenticode after 24B cookie)
        blob.extend_from_slice(&[0x30, 0x82, 0x01, 0x00, 0xFF, 0xAA, 0x55, 0x11]);
        blob.resize(blob.len() + 70, 0xFF);

        let mut out = Vec::new();
        extract_pyinstaller_carchive(&blob, &mut out).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, "main.pyc");
        assert!(out[0].1.starts_with(&[0xA7, 0x0D, 0x0D, 0x0A]));
        assert!(out[0].1.ends_with(marshaled_code));

        // 2. ulen = i32::MAX must return Err cleanly without OOM panic
        let mut bad_toc = Vec::new();
        bad_toc.extend_from_slice(&(entry_size as i32).to_be_bytes());
        bad_toc.extend_from_slice(&0i32.to_be_bytes());
        bad_toc.extend_from_slice(&16i32.to_be_bytes());
        bad_toc.extend_from_slice(&i32::MAX.to_be_bytes());
        bad_toc.push(1);
        bad_toc.push(b's');
        bad_toc.extend_from_slice(entry_name);
        bad_toc.resize(entry_size, 0);

        let mut bad_blob = vec![0u8; 16];
        let bad_toc_off = 16i32;
        let bad_toc_len = bad_toc.len() as i32;
        let bad_pkg_len = bad_toc_off + bad_toc_len + 24;
        bad_blob.extend_from_slice(&bad_toc);
        bad_blob.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
        bad_blob.extend_from_slice(&bad_pkg_len.to_be_bytes());
        bad_blob.extend_from_slice(&bad_toc_off.to_be_bytes());
        bad_blob.extend_from_slice(&bad_toc_len.to_be_bytes());
        bad_blob.extend_from_slice(&311i32.to_be_bytes());

        let mut bad_out = Vec::new();
        assert!(extract_pyinstaller_carchive(&bad_blob, &mut bad_out).is_err());
    }
}
