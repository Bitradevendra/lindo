use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::analyzer::compat::scan_tree_for_kernel_drivers;
use crate::analyzer::inspect_path_with_options;
use crate::engines::{
    ConvertOptions, ConvertReport, EngineOverride, native_swap::build_native_swap_deb,
    validate_convert_options, vm_profile::build_vm_profile_deb, wine_overlay::build_wine_overlay_deb,
};
use crate::error::{Exe2DebError, Result};
use crate::model::{
    BinaryFormat, BundledRuntime, CompatTier, EngineKind, InstallerKind, KernelDriverHit,
};
use crate::unpacker::sandbox::{SandboxConfig, capture_in_sandbox};
use crate::unpacker::{UnpackResult, unpack_installer};

/// Full 4-Engine conversion cascade:
/// 1. Validate CLI/ConvertOptions
/// 2. Inspect input (`analyzer::inspect_path_with_options`)
/// 3. Handle `--vm-profile` / `--engine vm` (Engine 4) and `.sys`/anti-cheat guard
/// 4. If `--sandbox` (Engine 3) or installer/archive: capture via sandbox or unpack statically (`F8`),
///    mine `.lnk` shortcuts, re-inspect entrypoint, and promote Electron payloads
/// 5. Route to Engine 1 (`F9` Native Swap) or Engine 2 (`F10` Wine Overlay / DOSBox / OTVDM)
/// 6. Build and verify `.deb` atomically
pub fn convert_to_deb(
    input_path: &Path,
    out_path: Option<&Path>,
    opts: &ConvertOptions,
) -> Result<ConvertReport> {
    validate_convert_options(opts)?;

    if !input_path.is_file() {
        let err = std::fs::metadata(input_path)
            .err()
            .unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "not a file"));
        return Err(Exe2DebError::io_path(input_path, err));
    }

    let initial_inspection = inspect_path_with_options(input_path, false)?;
    let mut warnings = initial_inspection.warnings.clone();

    if let Some(ref native_alt) = initial_inspection.native_linux_alternative
        && !opts.no_native_check
    {
        warnings.push(format!(
            "Native Linux alternative exists: {} ({})",
            native_alt.display_name, native_alt.install_hint
        ));
    }

    let is_installer = !matches!(initial_inspection.installer_kind, InstallerKind::None);

    // Engine 4 VM RemoteApp profile handling
    if opts.vm_profile || opts.engine_override == EngineOverride::Vm {
        let mut temp_unpack_dir: Option<tempfile::TempDir> = None;
        let mut unpack_result: Option<UnpackResult> = None;
        let mut is_unpacked_tree = false;

        let (payload_root, entrypoint_rel) = if is_installer {
            let tmp = tempfile::TempDir::new()?;
            match unpack_installer(input_path, &initial_inspection, tmp.path()) {
                Ok(unpacked) => {
                    if let Some(ep_rel) = unpacked.primary_entrypoint.clone() {
                        warnings.extend(unpacked.warnings.clone());
                        let root_path = tmp.path().to_path_buf();
                        temp_unpack_dir = Some(tmp);
                        unpack_result = Some(unpacked);
                        is_unpacked_tree = true;
                        (root_path, ep_rel)
                    } else if matches!(
                        initial_inspection.binary_format,
                        BinaryFormat::Pe32 | BinaryFormat::Pe32Plus
                    ) {
                        warnings.push(format!(
                            "Static unpack of '{}' found no inner entrypoint; staging installer executable directly in Micro-VM profile",
                            input_path.display()
                        ));
                        single_file_root_and_rel(input_path)
                    } else {
                        return Err(Exe2DebError::Unpack {
                            backend: unpacked.backend_used,
                            detail: format!(
                                "no launchable .exe, .jar, or .asar found after unpacking '{}'",
                                input_path.display()
                            ),
                        });
                    }
                }
                Err(err)
                    if matches!(
                        initial_inspection.binary_format,
                        BinaryFormat::Pe32 | BinaryFormat::Pe32Plus
                    ) =>
                {
                    warnings.push(format!(
                        "Static unpack failed ({err}); staging PE installer directly in Micro-VM profile"
                    ));
                    single_file_root_and_rel(input_path)
                }
                Err(err) => return Err(err),
            }
        } else {
            single_file_root_and_rel(input_path)
        };

        let effective_inspection = if is_unpacked_tree {
            let ep_abs = payload_root.join(&entrypoint_rel);
            match inspect_path_with_options(&ep_abs, false) {
                Ok(mut rep) => {
                    if rep
                        .pe_metadata
                        .as_ref()
                        .and_then(|m| m.product_name.as_deref())
                        .is_none()
                        && let Some(hint) =
                            unpack_result.as_ref().and_then(|u| u.app_name_hint.as_ref())
                    {
                        rep.conversion_plan.suggested_manifest.package.display_name = hint.clone();
                    }
                    for hit in initial_inspection
                        .kernel_drivers
                        .iter()
                        .cloned()
                        .chain(scan_tree_for_kernel_drivers(&payload_root))
                    {
                        merge_kernel_driver_hit(&mut rep.kernel_drivers, &mut rep.score.blockers, hit);
                    }
                    rep
                }
                Err(e) => {
                    warnings.push(format!(
                        "Re-inspection of unpacked entrypoint '{}' failed ({e}); using outer report",
                        ep_abs.display()
                    ));
                    let mut rep = initial_inspection.clone();
                    for hit in scan_tree_for_kernel_drivers(&payload_root) {
                        merge_kernel_driver_hit(&mut rep.kernel_drivers, &mut rep.score.blockers, hit);
                    }
                    rep
                }
            }
        } else {
            initial_inspection.clone()
        };

        let (deb_summary, verify_report) = build_vm_profile_deb(
            input_path,
            &payload_root,
            &entrypoint_rel,
            is_unpacked_tree,
            &effective_inspection,
            unpack_result.as_ref(),
            opts,
            out_path,
            &mut warnings,
        )?;
        drop(temp_unpack_dir);

        return Ok(ConvertReport {
            deb_summary,
            verify_report,
            initial_inspection,
            effective_engine: EngineKind::VmRemoteApp,
            unpack_result,
            warnings,
        });
    }

    // Guard: .sys kernel driver / hard-block anti-cheat cannot silently run on WineOverlay
    if initial_inspection.recommended_engine == EngineKind::VmRemoteApp {
        return Err(Exe2DebError::Unsupported(
            "Ring-0 .sys kernel driver or kernel anti-cheat detected; Wine conversion is unsupported without --vm-profile or --engine vm"
                .to_string(),
        ));
    }

    let use_sandbox = opts.sandbox;
    let mut temp_unpack_dir: Option<tempfile::TempDir> = None;
    let mut unpack_result: Option<UnpackResult> = None;

    let (payload_root, entrypoint_rel, entrypoint_abs, effective_inspection) =
        if use_sandbox || is_installer {
            let mut tmp = tempfile::TempDir::new()?;
            let unpacked = if use_sandbox {
                let sb_cfg = SandboxConfig::from_convert_options(opts, &initial_inspection);
                capture_in_sandbox(input_path, &initial_inspection, tmp.path(), &sb_cfg)?
            } else {
                let can_interactive_fallback = opts.interactive
                    && matches!(
                        initial_inspection.binary_format,
                        BinaryFormat::Pe32 | BinaryFormat::Pe32Plus | BinaryFormat::MsiCfbf
                    );
                match unpack_installer(input_path, &initial_inspection, tmp.path()) {
                    Ok(u) if u.primary_entrypoint.is_some() || !can_interactive_fallback => u,
                    Ok(_) => {
                        warnings.push(
                            "Static unpack produced no launchable entrypoint; falling back to interactive sandbox capture"
                                .to_string(),
                        );
                        tmp = tempfile::TempDir::new()?;
                        let mut sb_cfg =
                            SandboxConfig::from_convert_options(opts, &initial_inspection);
                        sb_cfg.allow_interactive = true;
                        capture_in_sandbox(input_path, &initial_inspection, tmp.path(), &sb_cfg)?
                    }
                    Err(unpack_err) if can_interactive_fallback => {
                        warnings.push(format!(
                            "Static unpack failed ({unpack_err}); falling back to interactive sandbox capture"
                        ));
                        tmp = tempfile::TempDir::new()?;
                        let mut sb_cfg =
                            SandboxConfig::from_convert_options(opts, &initial_inspection);
                        sb_cfg.allow_interactive = true;
                        capture_in_sandbox(input_path, &initial_inspection, tmp.path(), &sb_cfg)?
                    }
                    Err(unpack_err) => return Err(unpack_err),
                }
            };
            warnings.extend(unpacked.warnings.clone());

            let ep_rel = unpacked
                .primary_entrypoint
                .clone()
                .ok_or_else(|| Exe2DebError::Unpack {
                    backend: unpacked.backend_used.clone(),
                    detail: format!(
                        "no launchable .exe, .jar, or .asar found after {} '{}'",
                        if use_sandbox {
                            "sandbox capture of"
                        } else {
                            "unpacking"
                        },
                        input_path.display()
                    ),
                })?;
            let ep_abs = tmp.path().join(&ep_rel);

            let re_inspected = match inspect_path_with_options(&ep_abs, false) {
                Ok(mut rep) => {
                    // Propagate unpacked app/version hints if PE lacks RT_VERSION
                    if rep
                        .pe_metadata
                        .as_ref()
                        .and_then(|m| m.product_name.as_deref())
                        .is_none()
                        && let Some(ref hint) = unpacked.app_name_hint
                    {
                        rep.conversion_plan.suggested_manifest.package.display_name = hint.clone();
                    }
                    rep
                }
                Err(e) => {
                    warnings.push(format!(
                        "Re-inspection of unpacked entrypoint '{}' failed ({e}); using outer report",
                        ep_abs.display()
                    ));
                    initial_inspection.clone()
                }
            };

            // Scan the entire unpacked tree recursively for Ring-0 *.sys drivers (GAP-01)
            let mut effective = re_inspected;
            let tree_drivers = scan_tree_for_kernel_drivers(tmp.path());
            for hit in initial_inspection
                .kernel_drivers
                .iter()
                .cloned()
                .chain(tree_drivers)
            {
                merge_kernel_driver_hit(
                    &mut effective.kernel_drivers,
                    &mut effective.score.blockers,
                    hit,
                );
            }
            if !effective.kernel_drivers.is_empty() {
                effective.recommended_engine = EngineKind::VmRemoteApp;
                if effective.score.tier != CompatTier::Unsupported {
                    effective.score.tier = CompatTier::VmRequired;
                }
                effective.score.numeric = effective.score.numeric.min(25);
            }

            // Check if unpacked tree contains Electron `resources/app.asar` or `resources/app/package.json`
            // Never overwrite EngineKind::VmRemoteApp (GAP-04).
            let needs_electron_payload = effective.recommended_engine != EngineKind::VmRemoteApp
                && (effective.recommended_engine != EngineKind::NativeElectron
                    || matches!(
                        effective.bundled_runtime,
                        BundledRuntime::Electron {
                            asar_path: None,
                            app_dir: None,
                            ..
                        }
                    ));
            if needs_electron_payload
                && let Some((asar_p, app_dir_p)) = find_electron_payload(tmp.path())
            {
                effective.recommended_engine = EngineKind::NativeElectron;
                effective.bundled_runtime = BundledRuntime::Electron {
                    asar_path: asar_p,
                    app_dir: app_dir_p,
                    detected_by_strings_only: false,
                };
            }

            let root_path = tmp.path().to_path_buf();
            temp_unpack_dir = Some(tmp);
            unpack_result = Some(unpacked);
            (root_path, ep_rel, ep_abs, effective)
        } else {
            let (root, file_name) = single_file_root_and_rel(input_path);
            (
                root,
                file_name,
                input_path.to_path_buf(),
                initial_inspection.clone(),
            )
        };

    if effective_inspection.recommended_engine == EngineKind::VmRemoteApp {
        return Err(Exe2DebError::Unsupported(
            "Unpacked payload requires a Ring-0 .sys kernel driver or anti-cheat; unsupported on Wine without --vm-profile"
                .to_string(),
        ));
    }

    let is_native_capable = matches!(
        effective_inspection.recommended_engine,
        EngineKind::NativeElectron
            | EngineKind::NativeJava
            | EngineKind::NativeDotnet
            | EngineKind::NativePython
    );

    let mut effective_engine = match opts.engine_override {
        EngineOverride::Auto => effective_inspection.recommended_engine,
        EngineOverride::Native => {
            if !is_native_capable {
                return Err(Exe2DebError::Unsupported(format!(
                    "--engine native requested, but '{}' was classified as {} (not a supported native Electron/Java/.NET 6+/Python runtime)",
                    input_path.display(),
                    effective_inspection.recommended_engine
                )));
            }
            effective_inspection.recommended_engine
        }
        EngineOverride::Wine => {
            if matches!(
                effective_inspection.recommended_engine,
                EngineKind::DosBox | EngineKind::Otvdm
            ) {
                effective_inspection.recommended_engine
            } else {
                EngineKind::WineOverlay
            }
        }
        EngineOverride::Vm => EngineKind::VmRemoteApp,
    };

    let is_unpacked_tree = unpack_result.is_some();

    let (deb_summary, verify_report) = match effective_engine {
        EngineKind::NativeElectron
        | EngineKind::NativeJava
        | EngineKind::NativeDotnet
        | EngineKind::NativePython => match build_native_swap_deb(
            input_path,
            &payload_root,
            &entrypoint_abs,
            &effective_inspection,
            unpack_result.as_ref(),
            opts,
            out_path,
        ) {
            Ok(res) => res,
            Err(err)
                if opts.engine_override == EngineOverride::Auto
                    && matches!(
                        err,
                        Exe2DebError::Unsupported(_) | Exe2DebError::Unpack { .. }
                    )
                    && matches!(
                        effective_inspection.binary_format,
                        BinaryFormat::Pe32 | BinaryFormat::Pe32Plus
                    ) =>
            {
                warnings.push(format!(
                    "Engine 1 ({effective_engine}) could not swap payload natively ({err}); falling back to Engine 2 (WineOverlay)"
                ));
                effective_engine = EngineKind::WineOverlay;
                let mut forced_report = effective_inspection.clone();
                forced_report.recommended_engine = EngineKind::WineOverlay;
                build_wine_overlay_deb(
                    input_path,
                    &payload_root,
                    &entrypoint_rel,
                    is_unpacked_tree,
                    &forced_report,
                    unpack_result.as_ref(),
                    opts,
                    out_path,
                    &mut warnings,
                )?
            }
            Err(err) => return Err(err),
        },
        EngineKind::WineOverlay | EngineKind::DosBox | EngineKind::Otvdm => {
            let mut forced_report = effective_inspection.clone();
            forced_report.recommended_engine = effective_engine;
            build_wine_overlay_deb(
                input_path,
                &payload_root,
                &entrypoint_rel,
                is_unpacked_tree,
                &forced_report,
                unpack_result.as_ref(),
                opts,
                out_path,
                &mut warnings,
            )?
        }
        EngineKind::VmRemoteApp => build_vm_profile_deb(
            input_path,
            &payload_root,
            &entrypoint_rel,
            is_unpacked_tree,
            &effective_inspection,
            unpack_result.as_ref(),
            opts,
            out_path,
            &mut warnings,
        )?,
    };

    drop(temp_unpack_dir);

    Ok(ConvertReport {
        deb_summary,
        verify_report,
        initial_inspection,
        effective_engine,
        unpack_result,
        warnings,
    })
}

fn merge_kernel_driver_hit(
    drivers: &mut Vec<KernelDriverHit>,
    blockers: &mut Vec<String>,
    hit: KernelDriverHit,
) {
    let already_present = drivers.iter().any(|existing| {
        existing.kind == hit.kind
            && existing.indicator.eq_ignore_ascii_case(&hit.indicator)
            && existing.detail == hit.detail
    });
    if !already_present {
        let blocker = format!("{}: {}", hit.indicator, hit.detail);
        if !blockers.contains(&blocker) {
            blockers.push(blocker);
        }
        drivers.push(hit);
    }
}

fn single_file_root_and_rel(input_path: &Path) -> (PathBuf, PathBuf) {
    let root = input_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let file_name = input_path
        .file_name()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("app.exe"));
    (root, file_name)
}

fn find_electron_payload(root: &Path) -> Option<(Option<PathBuf>, Option<PathBuf>)> {
    let mut app_dir_hit: Option<PathBuf> = None;
    for entry in WalkDir::new(root).max_depth(5).follow_links(false) {
        let Ok(entry) = entry else { continue };
        if entry.file_type().is_file()
            && entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("app.asar")
        {
            return Some((Some(entry.into_path()), None));
        }
        if app_dir_hit.is_none()
            && entry.file_type().is_dir()
            && entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("app")
            && entry
                .path()
                .parent()
                .and_then(|p| p.file_name())
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("resources"))
        {
            let pkg_json = entry.path().join("package.json");
            if std::fs::symlink_metadata(&pkg_json)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
            {
                app_dir_hit = Some(entry.into_path());
            }
        }
    }
    app_dir_hit.map(|dir| (None, Some(dir)))
}
