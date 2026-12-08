use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, ValueEnum};
use exe2deb_core::engines::{ConvertOptions, EngineOverride, cascade::convert_to_deb};
use exe2deb_core::model::{CompressionKind, DxTier};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CompressionArg {
    Xz,
    Zstd,
    Gzip,
}

impl From<CompressionArg> for CompressionKind {
    fn from(arg: CompressionArg) -> Self {
        match arg {
            CompressionArg::Xz => Self::Xz,
            CompressionArg::Zstd => Self::Zstd,
            CompressionArg::Gzip => Self::Gzip,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum, Default)]
pub enum EngineArg {
    #[default]
    Auto,
    Native,
    Wine,
    Vm,
}

impl From<EngineArg> for EngineOverride {
    fn from(arg: EngineArg) -> Self {
        match arg {
            EngineArg::Auto => Self::Auto,
            EngineArg::Native => Self::Native,
            EngineArg::Wine => Self::Wine,
            EngineArg::Vm => Self::Vm,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DxTierArg {
    Dxvk,
    #[value(alias = "vkd3d-proton")]
    Vkd3d,
    Wined3d,
    #[value(alias = "software-llvmpipe")]
    Llvmpipe,
}

impl From<DxTierArg> for DxTier {
    fn from(arg: DxTierArg) -> Self {
        match arg {
            DxTierArg::Dxvk => Self::Dxvk,
            DxTierArg::Vkd3d => Self::Vkd3dProton,
            DxTierArg::Wined3d => Self::WineD3d,
            DxTierArg::Llvmpipe => Self::SoftwareLlvmpipe,
        }
    }
}

#[derive(Debug, Args)]
pub struct ConvertArgs {
    /// Path to .exe, .msi, or archive to convert
    pub file: PathBuf,

    /// Output .deb path or directory
    #[arg(short, long, visible_alias = "output")]
    pub out: Option<PathBuf>,

    /// Override Debian package name
    #[arg(long)]
    pub name: Option<String>,

    /// Override Debian package version
    #[arg(long)]
    pub version: Option<String>,

    /// Override Debian architecture (amd64, all, i386, arm64, armhf)
    #[arg(long)]
    pub arch: Option<String>,

    /// Force conversion engine (auto, native, wine, vm)
    #[arg(long, value_enum, default_value_t = EngineArg::Auto)]
    pub engine: EngineArg,

    /// Build a standalone .deb without depending on exe2deb-core
    #[arg(long)]
    pub standalone: bool,

    /// Allow interactive sandbox capture if silent extraction fails
    #[arg(long)]
    pub interactive: bool,

    /// Force in-place UAC manifest patching even on Authenticode-signed PEs
    #[arg(long)]
    pub force_uac_patch: bool,

    /// Disable in-place UAC manifest patching
    #[arg(long)]
    pub no_uac_patch: bool,

    /// Data archive compression format
    #[arg(long, value_enum, default_value_t = CompressionArg::Xz)]
    pub compression: CompressionArg,

    /// Skip Native Linux App Index warning lookup
    #[arg(long)]
    pub no_native_check: bool,

    /// Enable Wine Virtual Desktop resolution (e.g. 1280x720)
    #[arg(long, value_name = "WxH")]
    pub virtual_desktop: Option<String>,

    /// Register custom OAuth/URI scheme handler (e.g. myapp)
    #[arg(long = "uri-scheme", value_name = "SCHEME")]
    pub uri_schemes: Vec<String>,

    /// Override DirectX translation tier (dxvk, vkd3d, wined3d, llvmpipe)
    #[arg(long, value_enum)]
    pub dx_tier: Option<DxTierArg>,

    /// Select Wine/Proton runtime slot (e.g. default, wine-9, proton-ge)
    #[arg(long, value_name = "SLOT")]
    pub runtime_slot: Option<String>,

    /// Map serial COM ports into Wine dosdevices (e.g. COM1=/dev/ttyUSB0)
    #[arg(long = "com-ports", value_name = "SPEC")]
    pub com_ports: Vec<String>,

    /// Set Windows LogPixels DPI (48..=480, e.g. 144 for 150% scaling)
    #[arg(long, value_name = "DPI")]
    pub dpi: Option<u32>,

    /// Suppress in-app auto-updaters via registry/environment isolation
    #[arg(long)]
    pub no_auto_update: bool,

    /// Capture installation via dynamic Xvfb+Wine sandbox (Engine 3, Linux host required)
    #[arg(long)]
    pub sandbox: bool,

    /// Emit an Engine 4 QEMU/FreeRDP RemoteApp Micro-VM profile .deb
    #[arg(long)]
    pub vm_profile: bool,
}

pub fn run(args: ConvertArgs) -> Result<()> {
    let opts = ConvertOptions {
        package_name_override: args.name,
        version_override: args.version,
        arch_override: args.arch,
        engine_override: args.engine.into(),
        standalone: args.standalone,
        interactive: args.interactive,
        force_uac_patch: args.force_uac_patch,
        no_uac_patch: args.no_uac_patch,
        compression: args.compression.into(),
        no_native_check: args.no_native_check,
        virtual_desktop: args.virtual_desktop,
        uri_schemes: args.uri_schemes,
        dx_tier: args.dx_tier.map(Into::into),
        runtime_slot: args.runtime_slot,
        com_ports: args.com_ports,
        dpi: args.dpi,
        no_auto_update: args.no_auto_update,
        sandbox: args.sandbox,
        vm_profile: args.vm_profile,
    };

    let report = convert_to_deb(&args.file, args.out.as_deref(), &opts)?;
    let sum = &report.deb_summary;

    println!(
        "Built {} ({} {}, {}) -> {} ({} bytes, {} KiB installed, {} files, engine={})",
        sum.package,
        sum.version,
        sum.architecture,
        format!("{:?}", sum.compression).to_ascii_lowercase(),
        sum.output_path.display(),
        sum.deb_size_bytes,
        sum.installed_size_kib,
        sum.file_count,
        report.effective_engine
    );

    if let Some(ref unpack) = report.unpack_result {
        println!(
            "  unpacked via {}: {} files, {} shortcuts, {} reg entries",
            unpack.backend_used,
            unpack.extracted_files.len(),
            unpack.shortcuts.len(),
            unpack.registry_entries.len()
        );
    }

    for warn in &report.warnings {
        eprintln!("warning: {warn}");
    }

    Ok(())
}
