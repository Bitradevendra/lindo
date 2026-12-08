mod casefold;
mod graphics;
mod launcher;
mod manifest;
mod prefix;
mod registry;
mod wine;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use tracing_subscriber::EnvFilter;

use crate::casefold::find_binary_in_path;
use crate::graphics::GraphicsCapabilities;
use crate::launcher::{LaunchOptions, build_and_maybe_execute};
use crate::manifest::AppManifest;
use crate::prefix::PrefixRoots;

#[derive(Debug, Parser)]
#[command(
    name = "exe2deb-run",
    version,
    about = "Lightweight pure-Rust runtime supervisor for exe2deb-packaged Windows apps"
)]
struct Cli {
    /// Enable verbose diagnostic logging
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Launch a converted application using its app.toml manifest
    Launch(LaunchArgs),
    /// Initialize or update a shared read-only Wine base prefix
    InitBase(InitBaseArgs),
    /// Inspect Linux host runtime capabilities (Wine, fuse-overlayfs, DOSBox, FreeRDP)
    Doctor(DoctorArgs),
    /// Show prefix/overlay status for installed exe2deb packages
    Status(StatusArgs),
    /// Reset the mutable per-app Wine prefix overlay for a package
    ResetPrefix(ResetPrefixArgs),
}

#[derive(Debug, Args)]
struct LaunchArgs {
    /// Path to app.toml manifest
    manifest_path: PathBuf,

    /// Parse manifest and print launch plan without executing
    #[arg(long)]
    dry_run: bool,

    /// Reset per-app writable prefix overlay before launch
    #[arg(long)]
    reset_prefix: bool,

    /// Override Wine Virtual Desktop dimensions (e.g. 1280x720)
    #[arg(long, value_name = "WxH")]
    virtual_desktop: Option<String>,

    /// Arguments forwarded to the Windows entrypoint
    #[arg(last = true)]
    args: Vec<String>,
}

#[derive(Debug, Args)]
struct InitBaseArgs {
    /// Path to Wine binary to initialize the shared base prefix
    #[arg(long)]
    wine_bin: Option<PathBuf>,

    /// Runtime slot name
    #[arg(long, default_value = "default")]
    slot: String,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Emit diagnostic report as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct StatusArgs {
    /// Optional Debian package name filter
    pkg: Option<String>,
}

#[derive(Debug, Args)]
struct ResetPrefixArgs {
    /// Debian package name whose mutable prefix overlay should be cleared
    pkg: String,
}

#[derive(Debug, Serialize)]
struct RunnerDoctorReport {
    os: &'static str,
    arch: &'static str,
    base_root: String,
    prefix_root: String,
    dev_fuse: bool,
    graphics: GraphicsCapabilities,
    tools: Vec<ToolProbe>,
    note: &'static str,
}

#[derive(Debug, Serialize)]
struct ToolProbe {
    name: &'static str,
    available: bool,
    path: Option<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    let default_level = if cli.verbose { "debug" } else { "warn" };
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .without_time()
        .try_init();

    match run_command(cli.command) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run_command(command: Commands) -> Result<ExitCode> {
    match command {
        Commands::Launch(args) => cmd_launch(args),
        Commands::InitBase(args) => {
            cmd_init_base(args)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Doctor(args) => {
            cmd_doctor(args)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Status(args) => {
            cmd_status(args)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::ResetPrefix(args) => {
            cmd_reset_prefix(args)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn cmd_launch(args: LaunchArgs) -> Result<ExitCode> {
    let manifest = AppManifest::from_path(&args.manifest_path)?;
    let roots = PrefixRoots::resolve();
    let opts = LaunchOptions {
        dry_run: args.dry_run,
        reset_prefix: args.reset_prefix,
        virtual_desktop: args.virtual_desktop,
        extra_args: args.args,
    };

    let (plan, exec_status) =
        build_and_maybe_execute(&manifest, &args.manifest_path, &opts, &roots)?;

    if opts.dry_run {
        println!("{}", plan.format_dry_run());
        return Ok(ExitCode::SUCCESS);
    }

    if let Some(status) = exec_status
        && !status.success()
    {
        let code = status
            .code()
            .and_then(|c| u8::try_from(c).ok())
            .filter(|&c| c != 0)
            .unwrap_or(1);
        return Ok(ExitCode::from(code));
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_init_base(args: InitBaseArgs) -> Result<()> {
    let roots = PrefixRoots::resolve();
    let report = prefix::init_base(args.wine_bin.as_deref(), &args.slot, &roots)?;
    println!(
        "initialized base prefix slot='{}' arch={} wine='{}' dir='{}'",
        report.slot,
        report.winearch,
        report.wine_bin.display(),
        report.base_dir.display()
    );
    Ok(())
}

fn cmd_doctor(args: DoctorArgs) -> Result<()> {
    let candidates = [
        "wine",
        "wine64",
        "winepath",
        "wineserver",
        "fuse-overlayfs",
        "ciopfs",
        "chattr",
        "cp",
        "dosbox",
        "otvdm",
        "xfreerdp",
        "vulkaninfo",
    ];
    let tools: Vec<ToolProbe> = candidates
        .into_iter()
        .map(|name| {
            let found = find_binary_in_path(name);
            ToolProbe {
                name,
                available: found.is_some(),
                path: found.map(|p| p.display().to_string()),
            }
        })
        .collect();

    let roots = PrefixRoots::resolve();
    let dev_fuse = {
        #[cfg(target_os = "linux")]
        {
            Path::new("/dev/fuse").exists()
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = Path::new("/dev/fuse");
            false
        }
    };
    let graphics = GraphicsCapabilities::probe();

    let report = RunnerDoctorReport {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        base_root: roots.base_root.display().to_string(),
        prefix_root: roots.prefix_root.display().to_string(),
        dev_fuse,
        graphics,
        tools,
        note: "exe2deb-run M4 runtime supervisor active (prefix overlay, casefold, graphics, registry, launcher)",
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("exe2deb-run doctor ({}/{})", report.os, report.arch);
        println!("  base_root:   {}", report.base_root);
        println!("  prefix_root: {}", report.prefix_root);
        println!("  /dev/fuse:   {}", report.dev_fuse);
        for t in &report.tools {
            let status = t.path.as_deref().unwrap_or("missing");
            println!("  {:<16} {}", t.name, status);
        }
        println!("Note: {}", report.note);
    }

    Ok(())
}

fn cmd_status(args: StatusArgs) -> Result<()> {
    let roots = PrefixRoots::resolve();
    let report = prefix::status(args.pkg.as_deref(), &roots)?;

    println!("base_root:   {}", report.base_root.display());
    println!("prefix_root: {}", report.prefix_root.display());
    if report.bases.is_empty() {
        println!("bases: (none)");
    } else {
        println!("bases:");
        for b in &report.bases {
            println!(
                "  slot={} initialized={} path={}",
                b.slot,
                b.initialized,
                b.path.display()
            );
        }
    }
    if report.prefixes.is_empty() {
        println!("prefixes: (none)");
    } else {
        println!("prefixes:");
        for p in &report.prefixes {
            let strat = p
                .strategy
                .map(|s| s.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let cf = p
                .casefold_strategy
                .map(|c| c.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            println!(
                "  pkg={} slot={} strategy={} casefold={} initialized={} mounted={} path={}",
                p.package,
                p.slot,
                strat,
                cf,
                p.initialized,
                p.mounted,
                p.path.display()
            );
        }
    }
    Ok(())
}

fn cmd_reset_prefix(args: ResetPrefixArgs) -> Result<()> {
    let roots = PrefixRoots::resolve();
    let report = prefix::reset_prefix(&args.pkg, &roots)?;
    println!(
        "reset prefix for '{}' (removed '{}', unmounted_fuse={})",
        report.package,
        report.removed_path.display(),
        report.unmounted_fuse
    );
    Ok(())
}
