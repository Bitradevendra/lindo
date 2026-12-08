use std::collections::BTreeMap;
use std::path::Path;

use walkdir::WalkDir;

use crate::analyzer::pe::{compute_pe_checksum, patch_manifest_as_invoker};
use crate::engines::{
    ConvertOptions, app_toml_deb_entry, build_and_verify_deb_atomically,
    build_standard_metadata_files, make_control, normalize_runtime_slot, parse_com_port_spec,
    posix_single_quote, resolve_pkg_and_version, validate_uri_scheme, validate_virtual_desktop,
};
use crate::error::{Exe2DebError, Result};
use crate::model::{
    APP_MANIFEST_SCHEMA_VERSION, AppManifest, BinaryArch, CompatConfig, DebArtifact,
    DebBuildSummary, DebFileEntry, DebFileSource, DebVerifyReport, DxTier, EngineKind, ExecConfig,
    InspectionReport, PackageMeta, UacPatchOutcome,
};
use crate::unpacker::{
    RegEntrySpec, UnpackResult, decompress_upx_if_needed, render_install_reg, sanitize_rel_path,
};

#[allow(clippy::too_many_arguments)]
pub fn build_wine_overlay_deb(
    input_path: &Path,
    payload_root: &Path,
    entrypoint_rel: &Path,
    is_unpacked_tree: bool,
    report: &InspectionReport,
    unpack_info: Option<&UnpackResult>,
    opts: &ConvertOptions,
    out_path: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<(DebBuildSummary, DebVerifyReport)> {
    let (pkg, version, display_name, description) =
        resolve_pkg_and_version(input_path, report, unpack_info, opts)?;

    let engine = match report.recommended_engine {
        EngineKind::DosBox => EngineKind::DosBox,
        EngineKind::Otvdm => EngineKind::Otvdm,
        _ => EngineKind::WineOverlay,
    };

    // Prepare staged payload entries under `opt/exe2deb/apps/<pkg>/files/...`
    let mut staged_files: Vec<DebFileEntry> = Vec::new();
    let work_tmp = tempfile::TempDir::new()?;

    let ep_rel_clean = sanitize_rel_path(&entrypoint_rel.to_string_lossy()).ok_or_else(|| {
        Exe2DebError::Unpack {
            backend: "wine-overlay".to_string(),
            detail: format!("invalid entrypoint relative path '{}'", entrypoint_rel.display()),
        }
    })?;
    let ep_rel_fwd = ep_rel_clean.to_string_lossy().replace('\\', "/");

    let mut icon_source_bytes: Option<Vec<u8>> = None;
    let mut uac_patched_or_fallback = false;

    if is_unpacked_tree {
        for entry in WalkDir::new(payload_root).follow_links(false) {
            let entry = entry.map_err(|e| Exe2DebError::Unpack {
                backend: "wine-overlay".to_string(),
                detail: format!("failed walking '{}': {e}", payload_root.display()),
            })?;
            if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(payload_root)
                .map_err(|e| Exe2DebError::Unpack {
                    backend: "wine-overlay".to_string(),
                    detail: e.to_string(),
                })?;
            let Some(clean_rel) = sanitize_rel_path(&rel.to_string_lossy()) else {
                continue;
            };
            let rel_fwd = clean_rel.to_string_lossy().replace('\\', "/");
            let is_ep = rel_fwd.eq_ignore_ascii_case(&ep_rel_fwd);

            let mut bytes = if is_ep && report.is_upx_packed {
                if let Some(unpacked_upx) = decompress_upx_if_needed(entry.path(), work_tmp.path())? {
                    std::fs::read(&unpacked_upx)
                        .map_err(|e| Exe2DebError::io_path(&unpacked_upx, e))?
                } else {
                    std::fs::read(entry.path())
                        .map_err(|e| Exe2DebError::io_path(entry.path(), e))?
                }
            } else {
                std::fs::read(entry.path()).map_err(|e| Exe2DebError::io_path(entry.path(), e))?
            };

            let is_exe = rel_fwd.to_ascii_lowercase().ends_with(".exe");
            if is_exe
                && !opts.no_uac_patch
                && patch_staged_pe_uac(&mut bytes, opts.force_uac_patch, warnings)
            {
                uac_patched_or_fallback = true;
            }

            if is_ep {
                icon_source_bytes = Some(bytes.clone());
            }

            let mode = if is_exe || rel_fwd.to_ascii_lowercase().ends_with(".bat") {
                0o755
            } else {
                0o644
            };
            staged_files.push(DebFileEntry {
                package_path: format!("opt/exe2deb/apps/{pkg}/files/{rel_fwd}"),
                mode,
                contents: DebFileSource::Bytes(bytes),
            });
        }
    } else {
        let mut bytes = if report.is_upx_packed {
            if let Some(unpacked_upx) = decompress_upx_if_needed(input_path, work_tmp.path())? {
                std::fs::read(&unpacked_upx)
                    .map_err(|e| Exe2DebError::io_path(&unpacked_upx, e))?
            } else {
                std::fs::read(input_path).map_err(|e| Exe2DebError::io_path(input_path, e))?
            }
        } else {
            std::fs::read(input_path).map_err(|e| Exe2DebError::io_path(input_path, e))?
        };

        if !opts.no_uac_patch
            && patch_staged_pe_uac(&mut bytes, opts.force_uac_patch, warnings)
        {
            uac_patched_or_fallback = true;
        }
        icon_source_bytes = Some(bytes.clone());

        staged_files.push(DebFileEntry {
            package_path: format!("opt/exe2deb/apps/{pkg}/files/{ep_rel_fwd}"),
            mode: 0o755,
            contents: DebFileSource::Bytes(bytes),
        });
    }

    if icon_source_bytes.is_none() {
        icon_source_bytes = std::fs::read(input_path).ok();
    }

    // Apply mined shortcut args / working_dir when matching primary entrypoint
    let mut shortcut_args: Vec<String> = Vec::new();
    let mut working_dir: Option<String> = None;
    if let Some(unpack) = unpack_info
        && let Some(sc) = unpack.shortcuts.iter().find(|s| {
            let t = s.target_rel_path.replace('\\', "/");
            t.eq_ignore_ascii_case(&ep_rel_fwd)
                || t.rsplit('/')
                    .next()
                    .is_some_and(|fnm| ep_rel_fwd.rsplit('/').next().is_some_and(|e| fnm.eq_ignore_ascii_case(e)))
        })
    {
        shortcut_args = sc.args.clone();
        if let Some(ref wd) = sc.working_dir
            && let Some(clean_wd) = sanitize_rel_path(wd)
        {
            working_dir = Some(format!("files/{}", clean_wd.to_string_lossy().replace('\\', "/")));
        }
    }

    let uri_schemes: Vec<String> = opts
        .uri_schemes
        .iter()
        .filter_map(|s| validate_uri_scheme(s).ok())
        .collect();

    let mut com_ports = report.conversion_plan.suggested_manifest.execution.com_ports.clone();
    if !opts.com_ports.is_empty() {
        com_ports = opts.com_ports.clone();
    }

    let dx_tier = opts.dx_tier.unwrap_or(report.conversion_plan.dx_tier);
    let runtime_slot = match opts.runtime_slot.as_deref() {
        Some(raw) => normalize_runtime_slot(raw)?,
        None => {
            let fallback = report
                .conversion_plan
                .suggested_manifest
                .execution
                .runtime_slot
                .trim();
            if fallback.is_empty() {
                "default".to_string()
            } else {
                fallback.to_string()
            }
        }
    };

    let dll_overrides: BTreeMap<String, String> = report
        .conversion_plan
        .suggested_manifest
        .compatibility
        .dll_overrides
        .clone();

    let suppress_auto_update = if opts.no_auto_update {
        true
    } else {
        report
            .conversion_plan
            .suggested_manifest
            .compatibility
            .auto_update_suppress
    };

    let reg_entries: &[RegEntrySpec] = unpack_info
        .map(|u| u.registry_entries.as_slice())
        .unwrap_or(&[]);
    let install_reg_text = render_install_reg(
        reg_entries,
        opts.dpi,
        suppress_auto_update,
        Some(&display_name),
    );
    staged_files.push(DebFileEntry {
        package_path: format!("opt/exe2deb/apps/{pkg}/install.reg"),
        mode: 0o644,
        contents: DebFileSource::Bytes(install_reg_text.into_bytes()),
    });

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
            entrypoint: format!("files/{ep_rel_fwd}"),
            args: shortcut_args,
            working_dir,
            arch: report.arch,
            runtime_slot,
            virtual_desktop: opts.virtual_desktop.as_deref().and_then(|v| {
                validate_virtual_desktop(v)
                    .ok()
                    .map(|(w, h)| format!("{w}x{h}"))
            }),
            uri_schemes: uri_schemes.clone(),
            com_ports,
        },
        compatibility: CompatConfig {
            dll_overrides,
            dx_tier,
            needs_webview2: report
                .conversion_plan
                .suggested_manifest
                .compatibility
                .needs_webview2,
            needs_dotnet_framework: report
                .conversion_plan
                .suggested_manifest
                .compatibility
                .needs_dotnet_framework
                .clone(),
            needs_vcredist: report
                .conversion_plan
                .suggested_manifest
                .compatibility
                .needs_vcredist
                .clone(),
            needs_mfplat: report
                .conversion_plan
                .suggested_manifest
                .compatibility
                .needs_mfplat,
            run_as_invoker: if opts.no_uac_patch {
                report
                    .conversion_plan
                    .suggested_manifest
                    .compatibility
                    .run_as_invoker
            } else {
                uac_patched_or_fallback
            },
            dpi_aware: opts.dpi.is_some(),
            extra_reg_file: Some("install.reg".to_string()),
            auto_update_suppress: suppress_auto_update,
        },
    };
    staged_files.push(app_toml_deb_entry(&pkg, &manifest)?);

    let (wrapper_script, depends) = if opts.standalone {
        let script = build_standalone_wrapper(&pkg, &manifest);
        let deps = match engine {
            EngineKind::DosBox => vec!["dosbox".to_string()],
            _ => vec!["wine | wine-stable | wine64".to_string()],
        };
        (script, deps)
    } else {
        let app_toml_quoted = posix_single_quote(&format!("/opt/exe2deb/apps/{pkg}/app.toml"));
        let script = format!(
            "#!/bin/sh\nset -eu\nexec /usr/bin/exe2deb-run launch {app_toml_quoted} -- \"$@\"\n"
        );
        let deps = match engine {
            EngineKind::DosBox => vec!["exe2deb-core".to_string(), "dosbox".to_string()],
            EngineKind::Otvdm => vec!["exe2deb-core".to_string(), "wine".to_string()],
            _ => vec!["exe2deb-core".to_string()],
        };
        (script, deps)
    };

    staged_files.push(DebFileEntry {
        package_path: format!("usr/bin/{pkg}"),
        mode: 0o755,
        contents: DebFileSource::Bytes(wrapper_script.into_bytes()),
    });

    let wm_class = ep_rel_clean
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&pkg);
    let (meta_files, scripts, lintian_overrides) = build_standard_metadata_files(
        &pkg,
        &display_name,
        wm_class,
        &description,
        icon_source_bytes.as_deref(),
        &uri_schemes,
        report,
    )?;
    staged_files.extend(meta_files);

    let architecture = if let Some(ref raw_arch) = opts.arch_override {
        crate::deb::normalize::normalize_architecture(raw_arch)?
    } else {
        match engine {
            EngineKind::DosBox | EngineKind::Otvdm => "all".to_string(),
            _ => "amd64".to_string(), // WoW64 Wine runs both PE32 & PE32+ cleanly on amd64
        }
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

fn patch_staged_pe_uac(
    bytes: &mut [u8],
    force_if_signed: bool,
    warnings: &mut Vec<String>,
) -> bool {
    match patch_manifest_as_invoker(bytes, force_if_signed) {
        Ok(UacPatchOutcome::NotNeeded) => true,
        Ok(UacPatchOutcome::PatchedInPlace { .. }) => true,
        Ok(UacPatchOutcome::FallbackAppCompat { reason }) => {
            warnings.push(reason);
            true
        }
        Err(err) => {
            // Safe same-length fallback for malformed manifests containing `requireAdministrator`
            // (e.g. truncated/malformed XML in T2-UF12-05).
            let replaced = replace_ascii_token_same_len(
                bytes,
                b"requireAdministrator",
                b"asInvoker           ",
            ) | replace_ascii_token_same_len(
                bytes,
                b"highestAvailable",
                b"asInvoker       ",
            );
            if replaced {
                if bytes.len() >= 0x40 {
                    let e_lfanew = u32::from_le_bytes([
                        bytes[0x3C],
                        bytes[0x3D],
                        bytes[0x3E],
                        bytes[0x3F],
                    ]) as usize;
                    let csum_off = e_lfanew + 88;
                    if csum_off + 4 <= bytes.len()
                        && let Ok(new_sum) = compute_pe_checksum(bytes)
                    {
                        bytes[csum_off..csum_off + 4].copy_from_slice(&new_sum.to_le_bytes());
                    }
                }
                warnings.push(format!(
                    "XML manifest parser hit '{err}'; applied byte-level asInvoker fallback + RUNASINVOKER"
                ));
            } else {
                warnings.push(format!(
                    "UAC manifest patch fallback ({err}); using RUNASINVOKER compatibility layer"
                ));
            }
            true
        }
    }
}

fn replace_ascii_token_same_len(buf: &mut [u8], needle: &[u8], replacement: &[u8]) -> bool {
    if needle.len() != replacement.len() || buf.len() < needle.len() {
        return false;
    }
    let mut changed = false;
    let mut idx = 0usize;
    while idx + needle.len() <= buf.len() {
        if &buf[idx..idx + needle.len()] == needle {
            buf[idx..idx + needle.len()].copy_from_slice(replacement);
            changed = true;
            idx += needle.len();
        } else {
            idx += 1;
        }
    }
    changed
}

fn build_standalone_wrapper(pkg: &str, manifest: &AppManifest) -> String {
    let app_dir = format!("/opt/exe2deb/apps/{pkg}");
    let ep_q = posix_single_quote(&format!("{app_dir}/{}", manifest.execution.entrypoint));
    let reg_q = posix_single_quote(&format!("{app_dir}/install.reg"));

    if manifest.engine == EngineKind::DosBox {
        return format!(
            "#!/bin/sh\nset -eu\nexec dosbox {ep_q} \"$@\"\n"
        );
    }

    let mut env_lines = String::new();
    env_lines.push_str("export WINEDEBUG=\"${WINEDEBUG:--all}\"\n");
    if manifest.execution.arch == BinaryArch::X86_16
        || manifest.execution.runtime_slot.eq_ignore_ascii_case("legacy-i386")
    {
        env_lines.push_str("export WINEARCH=\"${WINEARCH:-win32}\"\n");
    }
    if manifest.compatibility.run_as_invoker {
        env_lines.push_str("export __COMPAT_LAYER=\"${__COMPAT_LAYER:-RunAsInvoker}\"\n");
    }

    let mut eff_overrides: BTreeMap<String, String> = BTreeMap::new();
    match manifest.compatibility.dx_tier {
        DxTier::Vkd3dProton => {
            env_lines.push_str("export VKD3D_CONFIG=\"${VKD3D_CONFIG:-dxr11}\"\n");
            for dll in ["d3d12", "d3d12core", "dxgi"] {
                eff_overrides.insert(dll.to_string(), "native,builtin".to_string());
            }
        }
        DxTier::Dxvk => {
            env_lines.push_str("export DXVK_LOG_LEVEL=\"${DXVK_LOG_LEVEL:-warn}\"\n");
            for dll in ["d3d9", "d3d10core", "d3d11", "dxgi"] {
                eff_overrides.insert(dll.to_string(), "native,builtin".to_string());
            }
        }
        DxTier::WineD3d => {
            for dll in ["d3d9", "d3d10core", "d3d11", "d3d12", "dxgi"] {
                eff_overrides.insert(dll.to_string(), "builtin".to_string());
            }
        }
        DxTier::SoftwareLlvmpipe => {
            env_lines.push_str("export LIBGL_ALWAYS_SOFTWARE=\"${LIBGL_ALWAYS_SOFTWARE:-1}\"\n");
            env_lines.push_str("export GALLIUM_DRIVER=\"${GALLIUM_DRIVER:-llvmpipe}\"\n");
            for dll in ["d3d9", "d3d10core", "d3d11", "d3d12", "dxgi"] {
                eff_overrides.insert(dll.to_string(), "builtin".to_string());
            }
        }
        DxTier::None => {}
    }
    if manifest.compatibility.needs_webview2 {
        env_lines.push_str("export WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=\"${WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS:---no-sandbox}\"\n");
    }
    if manifest.compatibility.auto_update_suppress {
        env_lines.push_str("export DISABLE_AUTO_UPDATE=\"${DISABLE_AUTO_UPDATE:-1}\"\n");
        env_lines.push_str("export NO_UPDATE_NOTIFIER=\"${NO_UPDATE_NOTIFIER:-1}\"\n");
        env_lines.push_str("export SQUIRREL_NO_UPDATE=\"${SQUIRREL_NO_UPDATE:-1}\"\n");
        eff_overrides.insert("updater.exe".to_string(), String::new());
        eff_overrides.insert("squirrel.exe".to_string(), String::new());
    }
    for (k, v) in &manifest.compatibility.dll_overrides {
        let clean_k = k.trim();
        if !clean_k.is_empty() {
            eff_overrides.insert(clean_k.to_string(), v.trim().to_string());
        }
    }
    if !eff_overrides.is_empty() {
        let pairs: Vec<String> = eff_overrides
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let ov_q = posix_single_quote(&pairs.join(";"));
        env_lines.push_str(&format!("export WINEDLLOVERRIDES={ov_q}\n"));
    }

    let mut com_setup = String::new();
    let mut com_lines = String::new();
    for spec in &manifest.execution.com_ports {
        if let Ok((port_num, dev)) = parse_com_port_spec(spec) {
            let dev_q = posix_single_quote(&dev);
            com_lines.push_str(&format!(
                "ln -sf {dev_q} \"$WINEPREFIX/dosdevices/com{port_num}\"\n"
            ));
        }
    }
    if !com_lines.is_empty() {
        com_setup.push_str("mkdir -p \"$WINEPREFIX/dosdevices\"\n");
        com_setup.push_str(&com_lines);
    }

    let mut default_args = String::new();
    for arg in &manifest.execution.args {
        default_args.push(' ');
        default_args.push_str(&posix_single_quote(arg));
    }

    let vdesk_prefix = if let Some(ref vdesk) = manifest.execution.virtual_desktop {
        let vd_q = posix_single_quote(&format!("{pkg},{vdesk}"));
        format!("explorer /desktop={vd_q} ")
    } else {
        String::new()
    };

    let default_cwd_rel = Path::new(&manifest.execution.entrypoint)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| "files".to_string());
    let cd_line = if let Some(ref wd) = manifest.execution.working_dir {
        format!("cd {}\n", posix_single_quote(&format!("{app_dir}/{wd}")))
    } else {
        format!(
            "cd {}\n",
            posix_single_quote(&format!("{app_dir}/{default_cwd_rel}"))
        )
    };

    format!(
        "#!/bin/sh\n\
         set -eu\n\
         DATA_HOME=\"${{XDG_DATA_HOME:-$HOME/.local/share}}\"\n\
         export WINEPREFIX=\"$DATA_HOME/exe2deb/prefixes/{pkg}\"\n\
         {env_lines}\
         WINE_BIN=\"$(command -v wine || command -v wine64 || true)\"\n\
         if [ -z \"$WINE_BIN\" ]; then\n\
             echo \"error: wine not found in PATH\" >&2\n\
             exit 1\n\
         fi\n\
         if [ ! -d \"$WINEPREFIX\" ]; then\n\
             mkdir -p \"$WINEPREFIX\"\n\
             \"$WINE_BIN\" wineboot --init >/dev/null 2>&1 || true\n\
         fi\n\
         {com_setup}\
         REG_MARKER=\"$WINEPREFIX/.exe2deb_reg_applied\"\n\
         if [ -f {reg_q} ] && [ ! -f \"$REG_MARKER\" ]; then\n\
             \"$WINE_BIN\" regedit /S {reg_q} >/dev/null 2>&1 || true\n\
             : > \"$REG_MARKER\"\n\
         fi\n\
         set --{default_args} \"$@\"\n\
         if [ \"$#\" -gt 0 ] && command -v winepath >/dev/null 2>&1; then\n\
             _n=\"$#\"\n\
             while [ \"$_n\" -gt 0 ]; do\n\
                 _a=\"$1\"\n\
                 shift\n\
                 if [ -e \"$_a\" ]; then\n\
                     if _wp=\"$(winepath -w -- \"$_a\" 2>/dev/null)\" && [ -n \"$_wp\" ]; then\n\
                         _a=\"$_wp\"\n\
                     fi\n\
                 fi\n\
                 set -- \"$@\" \"$_a\"\n\
                 _n=$((_n - 1))\n\
             done\n\
         fi\n\
         {cd_line}\
         exec \"$WINE_BIN\" {vdesk_prefix}{ep_q} \"$@\"\n"
    )
}
