use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::Result;
use clap::Args;
use exe2deb_core::unpacker::sandbox::find_binary_in_path;
use serde::Serialize;

use crate::commands::build_core::probe_run_binary;

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Output diagnostic checks as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BuiltinCapabilities {
    pub pe_analyzer: bool,
    pub deb_builder: bool,
    pub static_unpackers: bool,
    pub native_swap: bool,
    pub vm_profile_generator: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostReadiness {
    pub dev_fuse: bool,
    pub dev_kvm: bool,
    pub dev_kvm_rw: bool,
    pub wsl_available: bool,
    pub wsl_ubuntu_available: bool,
    pub exe2deb_run_available: bool,
    pub exe2deb_run_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolProbe {
    pub name: String,
    pub category: String,
    pub available: bool,
    pub path: Option<String>,
    pub aliases_checked: Vec<String>,
    pub purpose: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineReadiness {
    pub engine1_native_swap: bool,
    pub engine2_wine_overlay: bool,
    pub engine3_dynamic_sandbox: bool,
    pub engine4_vm_profile: bool,
    pub build_core_ready: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub os: &'static str,
    pub arch: &'static str,
    pub exe2deb_version: &'static str,
    pub builtin_capabilities: BuiltinCapabilities,
    pub host_readiness: HostReadiness,
    pub tools: Vec<ToolProbe>,
    pub wsl_tools: Option<Vec<ToolProbe>>,
    pub engines: EngineReadiness,
    pub warnings: Vec<String>,
    pub note: &'static str,
}

struct ToolSpec {
    name: &'static str,
    category: &'static str,
    aliases: &'static [&'static str],
    purpose: &'static str,
}

const TOOL_SPECS: &[ToolSpec] = &[
    // Unpackers (6)
    ToolSpec {
        name: "7z",
        category: "unpacker",
        aliases: &["7z", "7zz", "7za"],
        purpose: "Fallback extraction for 7z SFX, NSIS, WiX Burn, and archives",
    },
    ToolSpec {
        name: "innoextract",
        category: "unpacker",
        aliases: &["innoextract"],
        purpose: "Fallback extraction for Inno Setup installers",
    },
    ToolSpec {
        name: "msiextract",
        category: "unpacker",
        aliases: &["msiextract"],
        purpose: "Fallback extraction for MSI/CFBF installers (msitools)",
    },
    ToolSpec {
        name: "cabextract",
        category: "unpacker",
        aliases: &["cabextract"],
        purpose: "Fallback extraction for Microsoft CAB and InstallShield cabinets",
    },
    ToolSpec {
        name: "unshield",
        category: "unpacker",
        aliases: &["unshield"],
        purpose: "Extraction for legacy InstallShield IScab data1.cab installers",
    },
    ToolSpec {
        name: "upx",
        category: "unpacker",
        aliases: &["upx"],
        purpose: "Decompress UPX-packed executables prior to .deb packaging",
    },
    // Runtimes & Sandbox (6)
    ToolSpec {
        name: "wine",
        category: "runtime",
        aliases: &["wine"],
        purpose: "Primary Windows compatibility runtime and Engine 3 sandbox execution",
    },
    ToolSpec {
        name: "wine64",
        category: "runtime",
        aliases: &["wine64"],
        purpose: "64-bit Wine binary for PE32+ / WoW64 execution",
    },
    ToolSpec {
        name: "wineserver",
        category: "runtime",
        aliases: &["wineserver"],
        purpose: "Wine prefix synchronization and sandbox child-process settle/kill",
    },
    ToolSpec {
        name: "winepath",
        category: "runtime",
        aliases: &["winepath"],
        purpose: "POSIX-to-Windows path translation for launcher CLI arguments",
    },
    ToolSpec {
        name: "dosbox",
        category: "runtime",
        aliases: &["dosbox", "dosbox-x", "dosbox-staging"],
        purpose: "DOS MZ 16-bit application execution runtime",
    },
    ToolSpec {
        name: "Xvfb",
        category: "sandbox",
        aliases: &["Xvfb"],
        purpose: "Headless virtual X11 display for Engine 3 dynamic sandbox capture",
    },
    // VM (2)
    ToolSpec {
        name: "qemu-system-x86_64",
        category: "vm",
        aliases: &["qemu-system-x86_64"],
        purpose: "Engine 4 Micro-VM hypervisor for Ring-0 .sys drivers and anti-cheat",
    },
    ToolSpec {
        name: "xfreerdp",
        category: "vm",
        aliases: &["xfreerdp", "xfreerdp3"],
        purpose: "Engine 4 RemoteApp RDP client connecting to Windows Micro-VM",
    },
    // Packaging / Overlay / Casefold (6)
    ToolSpec {
        name: "dpkg-deb",
        category: "packaging",
        aliases: &["dpkg-deb"],
        purpose: "Debian .deb archive verification and inspection",
    },
    ToolSpec {
        name: "lintian",
        category: "packaging",
        aliases: &["lintian"],
        purpose: "Debian policy and package quality validation",
    },
    ToolSpec {
        name: "desktop-file-validate",
        category: "packaging",
        aliases: &["desktop-file-validate"],
        purpose: "XDG .desktop entry validation",
    },
    ToolSpec {
        name: "fuse-overlayfs",
        category: "overlay",
        aliases: &["fuse-overlayfs"],
        purpose: "Unprivileged copy-on-write Wine prefix layering over shared base",
    },
    ToolSpec {
        name: "chattr",
        category: "casefold",
        aliases: &["chattr"],
        purpose: "Enable ext4/f2fs directory casefolding (+F) for native swaps",
    },
    ToolSpec {
        name: "ciopfs",
        category: "casefold",
        aliases: &["ciopfs"],
        purpose: "FUSE case-insensitive filesystem fallback for Windows-style paths",
    },
];

pub fn run(args: DoctorArgs) -> Result<()> {
    let report = collect_doctor_report();
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_human_report(&report);
    }
    Ok(())
}

fn collect_doctor_report() -> DoctorReport {
    let skip_wsl = std::env::var("EXE2DEB_DOCTOR_SKIP_WSL").as_deref() == Ok("1");
    let expected_deb_arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86" => "i386",
        _ => "amd64",
    };

    let run_bin = probe_run_binary(expected_deb_arch, !skip_wsl);

    let dev_fuse = Path::new("/dev/fuse").exists();
    let dev_kvm_path = Path::new("/dev/kvm");
    let dev_kvm = dev_kvm_path.exists();
    let dev_kvm_rw = dev_kvm
        && OpenOptions::new()
            .read(true)
            .write(true)
            .open(dev_kvm_path)
            .is_ok();

    let tools: Vec<ToolProbe> = TOOL_SPECS
        .iter()
        .map(|spec| {
            let found = find_binary_in_path(spec.aliases);
            ToolProbe {
                name: spec.name.to_string(),
                category: spec.category.to_string(),
                available: found.is_some(),
                path: found.map(|p| p.display().to_string()),
                aliases_checked: spec.aliases.iter().map(|s| (*s).to_string()).collect(),
                purpose: spec.purpose.to_string(),
            }
        })
        .collect();

    let (wsl_available, wsl_ubuntu_available, wsl_tools) = if cfg!(windows) && !skip_wsl {
        probe_wsl_environment()
    } else {
        (false, false, None)
    };

    let has_tool = |name: &str| {
        tools
            .iter()
            .find(|t| t.name == name)
            .is_some_and(|t| t.available)
    };
    let has_wine = has_tool("wine") || has_tool("wine64");
    let has_xvfb = has_tool("Xvfb");
    let engine3_ready = cfg!(target_os = "linux") && has_wine && has_xvfb;

    let mut warnings = Vec::new();
    if !cfg!(target_os = "linux") {
        warnings.push(format!(
            "Running on '{}' host: .deb generation (Engines 1, 2, 4) works natively; Engine 3 (--sandbox) requires Linux with Xvfb + wine.",
            std::env::consts::OS
        ));
    } else {
        if !has_wine {
            warnings.push("`wine` / `wine64` not found in PATH; converted Wine packages and --sandbox require Wine.".to_string());
        }
        if !has_xvfb {
            warnings.push("`Xvfb` not found in PATH; --sandbox (Engine 3) requires Xvfb.".to_string());
        }
        if !dev_fuse {
            warnings.push("/dev/fuse unavailable; exe2deb-run will fall back to reflink/hardlink/copy prefix cloning.".to_string());
        }
        if !dev_kvm_rw {
            warnings.push("/dev/kvm unavailable or not writable; Engine 4 Micro-VM scripts will fall back to QEMU TCG software emulation.".to_string());
        }
    }
    if run_bin.is_none() {
        warnings.push("Linux `exe2deb-run` ELF binary not found; pass `--run-bin <path>` or set `EXE2DEB_RUN_BIN` for `exe2deb build-core`.".to_string());
    }

    DoctorReport {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        exe2deb_version: env!("CARGO_PKG_VERSION"),
        builtin_capabilities: BuiltinCapabilities {
            pe_analyzer: true,
            deb_builder: true,
            static_unpackers: true,
            native_swap: true,
            vm_profile_generator: true,
        },
        host_readiness: HostReadiness {
            dev_fuse,
            dev_kvm,
            dev_kvm_rw,
            wsl_available,
            wsl_ubuntu_available,
            exe2deb_run_available: run_bin.is_some(),
            exe2deb_run_path: run_bin.as_ref().map(|p| p.display().to_string()),
        },
        tools,
        wsl_tools,
        engines: EngineReadiness {
            engine1_native_swap: true,
            engine2_wine_overlay: true,
            engine3_dynamic_sandbox: engine3_ready,
            engine4_vm_profile: true,
            build_core_ready: run_bin.is_some(),
        },
        warnings,
        note: "Built-in pure-Rust PE analyzer, static unpackers, Native Swap, and pure-Rust .deb builder work cross-platform; live Wine/Xvfb/QEMU runtime execution requires Linux.",
    }
}

fn probe_wsl_environment() -> (bool, bool, Option<Vec<ToolProbe>>) {
    let Some(wsl_bin) = find_binary_in_path(&["wsl"]) else {
        return (false, false, None);
    };

    // Build a single fast POSIX shell probe across all TOOL_SPECS aliases (bounded 4s timeout)
    let mut script = String::new();
    for spec in TOOL_SPECS {
        let alts = spec
            .aliases
            .iter()
            .map(|a| format!("command -v {a} 2>/dev/null"))
            .collect::<Vec<_>>()
            .join(" || ");
        script.push_str(&format!(
            "p=\"$({alts} || true)\"; printf '%s\\t%s\\n' '{}' \"$p\"; ",
            spec.name
        ));
    }

    let Ok(mut child) = Command::new(&wsl_bin)
        .args(["-d", "Ubuntu", "--exec", "sh", "-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return (true, false, None);
    };

    let start = Instant::now();
    let timeout = Duration::from_secs(4);
    let output = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return (true, false, None);
                }
                let mut stdout_str = String::new();
                if let Some(mut so) = child.stdout.take() {
                    use std::io::Read;
                    let _ = so.read_to_string(&mut stdout_str);
                }
                break stdout_str;
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return (true, false, None);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => return (true, false, None),
        }
    };

    let mut path_map: BTreeMap<String, Option<String>> = BTreeMap::new();
    for line in output.lines() {
        if let Some((name, path)) = line.split_once('\t') {
            let trimmed = path.trim();
            path_map.insert(
                name.to_string(),
                (!trimmed.is_empty()).then(|| trimmed.to_string()),
            );
        }
    }

    let wsl_probes: Vec<ToolProbe> = TOOL_SPECS
        .iter()
        .map(|spec| {
            let p = path_map.get(spec.name).cloned().flatten();
            ToolProbe {
                name: spec.name.to_string(),
                category: spec.category.to_string(),
                available: p.is_some(),
                path: p,
                aliases_checked: spec.aliases.iter().map(|s| (*s).to_string()).collect(),
                purpose: spec.purpose.to_string(),
            }
        })
        .collect();

    (true, true, Some(wsl_probes))
}

fn print_human_report(report: &DoctorReport) {
    println!("exe2deb Doctor Diagnostics (v{})", report.exe2deb_version);
    println!("Host: {} / {}", report.os, report.arch);
    println!();
    println!("Built-in Pure-Rust Capabilities:");
    println!(
        "  pe_analyzer={}  deb_builder={}  static_unpackers={}  native_swap={}  vm_profile_generator={}",
        report.builtin_capabilities.pe_analyzer,
        report.builtin_capabilities.deb_builder,
        report.builtin_capabilities.static_unpackers,
        report.builtin_capabilities.native_swap,
        report.builtin_capabilities.vm_profile_generator
    );
    println!();
    println!("Engine Readiness:");
    println!(
        "  Engine 1 (Native Swap):     {}",
        yes_no(report.engines.engine1_native_swap)
    );
    println!(
        "  Engine 2 (Wine Overlay):    {}",
        yes_no(report.engines.engine2_wine_overlay)
    );
    println!(
        "  Engine 3 (Dynamic Sandbox): {}",
        yes_no(report.engines.engine3_dynamic_sandbox)
    );
    println!(
        "  Engine 4 (Micro-VM):        {}",
        yes_no(report.engines.engine4_vm_profile)
    );
    println!(
        "  build-core (exe2deb-run):   {} ({})",
        yes_no(report.engines.build_core_ready),
        report
            .host_readiness
            .exe2deb_run_path
            .as_deref()
            .unwrap_or("not found")
    );
    println!();
    println!(
        "Kernel / Host Devices: /dev/fuse={}  /dev/kvm={} (rw={})  WSL2-Ubuntu={}",
        yes_no(report.host_readiness.dev_fuse),
        yes_no(report.host_readiness.dev_kvm),
        yes_no(report.host_readiness.dev_kvm_rw),
        yes_no(report.host_readiness.wsl_ubuntu_available),
    );
    println!();
    println!("External CLI Tools (Host PATH):");
    for t in &report.tools {
        let status = if t.available { "OK     " } else { "MISSING" };
        let loc = t.path.as_deref().unwrap_or("-");
        println!("  [{status}] {:<22} ({:<9}) {}", t.name, t.category, loc);
    }
    if let Some(ref wsl_tools) = report.wsl_tools {
        println!();
        println!("External CLI Tools (WSL2 Ubuntu):");
        for t in wsl_tools {
            let status = if t.available { "OK     " } else { "MISSING" };
            let loc = t.path.as_deref().unwrap_or("-");
            println!("  [{status}] {:<22} ({:<9}) {}", t.name, t.category, loc);
        }
    }
    if !report.warnings.is_empty() {
        println!();
        println!("Warnings:");
        for w in &report.warnings {
            println!("  - {w}");
        }
    }
    println!();
    println!("Note: {}", report.note);
}

fn yes_no(v: bool) -> &'static str {
    if v { "ready" } else { "unavailable" }
}
