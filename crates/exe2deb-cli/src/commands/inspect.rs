use std::path::PathBuf;

use anyhow::Result;
use clap::Args;
use exe2deb_core::analyzer::inspect_path_with_options;
use exe2deb_core::model::{BundledRuntime, InspectionReport, InstallerKind, UacLevel};

#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Path to .exe, .msi, .zip, .7z, .cab, or .asar file
    pub file: PathBuf,

    /// Output full InspectionReport as JSON
    #[arg(long)]
    pub json: bool,

    /// Attempt to refresh the Native Linux App Index over HTTP (falls back to offline index on error)
    #[arg(long)]
    pub refresh_index: bool,
}

pub fn run(args: InspectArgs) -> Result<()> {
    let report = inspect_path_with_options(&args.file, args.refresh_index)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_human_report(&report);
    }

    Ok(())
}

fn print_human_report(r: &InspectionReport) {
    println!("=== exe2deb Inspection Report ===");
    println!("File:            {}", r.input_path.display());
    println!("Size:            {} bytes", r.file_size);
    println!("SHA-256:         {}", r.sha256);
    println!(
        "Debian Target:   {} ({})",
        r.conversion_plan.suggested_package_name, r.conversion_plan.suggested_version
    );
    println!();

    println!("--- Binary & Installer ---");
    println!("Format:          {}", r.binary_format);
    println!("Architecture:    {}", r.arch);
    println!("Installer:       {}", format_installer(&r.installer_kind));
    println!("Bundled Runtime: {}", format_runtime(&r.bundled_runtime));
    println!(
        "UPX Packed:      {}",
        if r.is_upx_packed {
            format!("yes ({})", r.packer.upx_sections.join(", "))
        } else {
            "no".to_string()
        }
    );

    if let Some(ref meta) = r.pe_metadata {
        println!();
        println!("--- PE Metadata ---");
        if let Some(ref v) = meta.product_name {
            println!("ProductName:     {v}");
        }
        if let Some(ref v) = meta.company_name {
            println!("CompanyName:     {v}");
        }
        if let Some(ref v) = meta.file_version {
            println!("FileVersion:     {v}");
        }
        if let Some(ref v) = meta.file_description {
            println!("Description:     {v}");
        }
        if let Some(subsys) = meta.subsystem {
            let label = match subsys {
                1 => "Native (1)",
                2 => "Windows GUI (2)",
                3 => "Windows CUI (3)",
                other => return_subsys_label(other),
            };
            if !label.is_empty() {
                println!("Subsystem:       {label}");
            }
        }
        println!("Authenticode:    {}", if meta.is_signed { "signed" } else { "unsigned" });
        println!(
            "UAC Level:       {}{}",
            meta.uac_level,
            if matches!(
                meta.uac_level,
                UacLevel::RequireAdministrator | UacLevel::HighestAvailable
            ) {
                " (patchable to asInvoker)"
            } else {
                ""
            }
        );
        println!("Icon Groups:     {}", meta.icon_count);
        println!(
            "Overlay:         {}",
            match meta.overlay_offset {
                Some(off) => format!("{} bytes @ 0x{off:x}", meta.overlay_size),
                None => "none".to_string(),
            }
        );
        println!("Imported DLLs:   {}", r.imports.len());
    }

    println!();
    println!("--- Compatibility & Recommendation ---");
    println!(
        "Compat Score:    {} ({}/100) — {}",
        r.score.tier, r.score.numeric, r.score.summary
    );
    println!("Engine:          {}", r.recommended_engine);

    let compat = &r.conversion_plan.suggested_manifest.compatibility;
    let mut deps = Vec::new();
    if !compat.needs_vcredist.is_empty() {
        deps.push(format!("VC++({})", compat.needs_vcredist.join(",")));
    }
    if let Some(ref dn) = compat.needs_dotnet_framework {
        deps.push(format!(".NET Framework({dn})"));
    }
    if compat.needs_webview2 {
        deps.push("WebView2".to_string());
    }
    if compat.needs_mfplat {
        deps.push("MediaFoundation".to_string());
    }
    if compat.dx_tier != exe2deb_core::model::DxTier::None {
        deps.push(format!("DirectX({:?})", compat.dx_tier));
    }
    if !deps.is_empty() {
        println!("Runtime Needs:   {}", deps.join(", "));
    }

    if !r.score.blockers.is_empty() {
        println!("Blockers:");
        for b in &r.score.blockers {
            println!("  - {b}");
        }
    }
    if !r.score.mitigations.is_empty() {
        println!("Mitigations:");
        for m in &r.score.mitigations {
            println!("  - {m}");
        }
    }

    if !r.kernel_drivers.is_empty() {
        println!();
        println!("--- Kernel Drivers & Anti-Cheat Alerts ---");
        for hit in &r.kernel_drivers {
            println!("  [{:?}] {}: {}", hit.kind, hit.indicator, hit.detail);
        }
    }

    if let Some(ref nat) = r.native_linux_alternative {
        println!();
        println!("--- Native Linux Alternative Available ---");
        println!("Application:     {}", nat.display_name);
        if let Some(ref pkg) = nat.apt_package {
            println!("APT Package:     {pkg}");
        }
        if let Some(ref fp) = nat.flatpak_id {
            println!("Flatpak ID:      {fp}");
        }
        println!("Install Hint:    {}", nat.install_hint);
        if let Some(ref note) = nat.notes {
            println!("Notes:           {note}");
        }
    }

    if !r.fallback_plan.is_empty() {
        println!();
        println!("--- Fallback Cascade Plan ---");
        for chain in &r.fallback_plan {
            let steps: Vec<String> = chain
                .steps
                .iter()
                .map(|s| format!("{} [{}]", s.strategy, s.tier))
                .collect();
            println!("  {:<10} {}", format!("{}:", chain.domain), steps.join(" -> "));
        }
    }

    if !r.warnings.is_empty() {
        println!();
        println!("--- Warnings ---");
        for w in &r.warnings {
            println!("  ! {w}");
        }
    }
}

fn return_subsys_label(subsys: u16) -> &'static str {
    match subsys {
        9 => "Windows CE GUI (9)",
        10 => "EFI Application (10)",
        _ => "Other",
    }
}

fn format_installer(kind: &InstallerKind) -> String {
    match kind {
        InstallerKind::None => "None (portable/standalone)".to_string(),
        InstallerKind::Nsis { version_hint, .. } => match version_hint {
            Some(v) => format!("NSIS ({v})"),
            None => "NSIS".to_string(),
        },
        InstallerKind::InnoSetup {
            version_hint,
            is_unicode,
        } => {
            let u = if *is_unicode { "Unicode" } else { "ANSI" };
            match version_hint {
                Some(v) => format!("Inno Setup {v} ({u})"),
                None => format!("Inno Setup ({u})"),
            }
        }
        InstallerKind::Msi => "Windows Installer (MSI)".to_string(),
        InstallerKind::WixBurn { .. } => "WiX Burn Bundle".to_string(),
        InstallerKind::InstallShield { .. } => "InstallShield".to_string(),
        InstallerKind::SevenZipSfx { has_config_block } => {
            if *has_config_block {
                "7-Zip SFX (with config)".to_string()
            } else {
                "7-Zip SFX".to_string()
            }
        }
        InstallerKind::ZipSfx => "ZIP SFX".to_string(),
        InstallerKind::RawArchive { format } => format!("Raw Archive ({format:?})"),
    }
}

fn format_runtime(rt: &BundledRuntime) -> String {
    match rt {
        BundledRuntime::None => "None (native Win32/Win64)".to_string(),
        BundledRuntime::DotnetFramework {
            clr_version,
            uses_winforms_or_wpf,
        } => {
            let ver = clr_version.as_deref().unwrap_or("unknown");
            let ui = if *uses_winforms_or_wpf {
                ", WinForms/WPF"
            } else {
                ""
            };
            format!(".NET Framework ({ver}{ui})")
        }
        BundledRuntime::DotnetSingleFile {
            bundle_major,
            bundle_minor,
            target_framework,
            is_pure_il,
            embedded_files_count,
            ..
        } => {
            let tfm = target_framework.as_deref().unwrap_or("unknown-tfm");
            let il = if *is_pure_il { "pure-IL" } else { "Windows-native" };
            format!(
                ".NET Single-File v{bundle_major}.{bundle_minor} ({tfm}, {il}, {embedded_files_count} files)"
            )
        }
        BundledRuntime::Electron {
            detected_by_strings_only,
            ..
        } => {
            if *detected_by_strings_only {
                "Electron (strings/PE only, missing local resources/app.asar)".to_string()
            } else {
                "Electron (local resources/app detected)".to_string()
            }
        }
        BundledRuntime::JavaWrapper {
            wrapper_kind,
            jar_offset,
        } => match jar_offset {
            Some(off) => format!("Java ({wrapper_kind:?}, embedded JAR @ 0x{off:x})"),
            None => format!("Java ({wrapper_kind:?})"),
        },
        BundledRuntime::PythonBundler {
            bundler,
            python_version,
            has_native_win_extensions,
        } => {
            let ver = python_version.as_deref().unwrap_or("unknown");
            let ext = if *has_native_win_extensions {
                "with native .pyd/.dll"
            } else {
                "pure-Python"
            };
            format!("Python ({bundler:?}, {ver}, {ext})")
        }
    }
}
