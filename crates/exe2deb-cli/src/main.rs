mod commands;

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "exe2deb",
    version,
    about = "Convert Windows .exe/.msi/archive applications into Debian .deb packages"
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
    /// Inspect a Windows executable, installer, or archive and compute compatibility score
    Inspect(commands::inspect::InspectArgs),
    /// Convert a Windows executable/installer into a Debian .deb package
    Convert(commands::convert::ConvertArgs),
    /// Build the shared exe2deb-core.deb runtime package
    BuildCore(commands::build_core::BuildCoreArgs),
    /// Check host toolchain and Linux conversion/runtime readiness
    Doctor(commands::doctor::DoctorArgs),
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

    let result = match cli.command {
        Commands::Inspect(args) => commands::inspect::run(args),
        Commands::Convert(args) => commands::convert::run(args),
        Commands::BuildCore(args) => commands::build_core::run(args),
        Commands::Doctor(args) => commands::doctor::run(args),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
