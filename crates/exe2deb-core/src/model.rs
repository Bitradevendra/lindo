use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub const APP_MANIFEST_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    APP_MANIFEST_SCHEMA_VERSION
}

fn default_runtime_slot() -> String {
    "default".to_string()
}

fn default_true() -> bool {
    true
}

fn default_section() -> String {
    "utils".to_string()
}

fn default_priority() -> String {
    "optional".to_string()
}

/// Top-level `app.toml` contract shared between `exe2deb-core` (emitter) and `exe2deb-run` (runner).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppManifest {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub package: PackageMeta,
    pub engine: EngineKind,
    pub execution: ExecConfig,
    #[serde(default)]
    pub compatibility: CompatConfig,
}

impl Default for AppManifest {
    fn default() -> Self {
        Self {
            schema_version: APP_MANIFEST_SCHEMA_VERSION,
            package: PackageMeta::default(),
            engine: EngineKind::WineOverlay,
            execution: ExecConfig::default(),
            compatibility: CompatConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PackageMeta {
    pub name: String,
    pub version: String,
    pub display_name: String,
    pub description: String,
    #[serde(default)]
    pub maintainer: Option<String>,
    #[serde(default)]
    pub homepage: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum EngineKind {
    NativeElectron,
    NativeJava,
    NativeDotnet,
    NativePython,
    WineOverlay,
    DosBox,
    Otvdm,
    VmRemoteApp,
}

impl fmt::Display for EngineKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::NativeElectron => "NativeElectron",
            Self::NativeJava => "NativeJava",
            Self::NativeDotnet => "NativeDotnet",
            Self::NativePython => "NativePython",
            Self::WineOverlay => "WineOverlay",
            Self::DosBox => "DosBox",
            Self::Otvdm => "Otvdm",
            Self::VmRemoteApp => "VmRemoteApp",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecConfig {
    pub entrypoint: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub arch: BinaryArch,
    #[serde(default = "default_runtime_slot")]
    pub runtime_slot: String,
    #[serde(default)]
    pub virtual_desktop: Option<String>,
    #[serde(default)]
    pub uri_schemes: Vec<String>,
    #[serde(default)]
    pub com_ports: Vec<String>,
}

impl Default for ExecConfig {
    fn default() -> Self {
        Self {
            entrypoint: String::new(),
            args: Vec::new(),
            working_dir: None,
            arch: BinaryArch::Unknown,
            runtime_slot: default_runtime_slot(),
            virtual_desktop: None,
            uri_schemes: Vec::new(),
            com_ports: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub enum DxTier {
    #[default]
    None,
    WineD3d,
    Dxvk,
    Vkd3dProton,
    SoftwareLlvmpipe,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompatConfig {
    #[serde(default)]
    pub dll_overrides: BTreeMap<String, String>,
    #[serde(default)]
    pub dx_tier: DxTier,
    #[serde(default)]
    pub needs_webview2: bool,
    #[serde(default)]
    pub needs_dotnet_framework: Option<String>,
    #[serde(default)]
    pub needs_vcredist: Vec<String>,
    #[serde(default)]
    pub needs_mfplat: bool,
    #[serde(default = "default_true")]
    pub run_as_invoker: bool,
    #[serde(default)]
    pub dpi_aware: bool,
    #[serde(default)]
    pub extra_reg_file: Option<String>,
    #[serde(default)]
    pub auto_update_suppress: bool,
}

impl Default for CompatConfig {
    fn default() -> Self {
        Self {
            dll_overrides: BTreeMap::new(),
            dx_tier: DxTier::None,
            needs_webview2: false,
            needs_dotnet_framework: None,
            needs_vcredist: Vec::new(),
            needs_mfplat: false,
            run_as_invoker: true,
            dpi_aware: false,
            extra_reg_file: None,
            auto_update_suppress: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub enum BinaryArch {
    X86,
    X86_64,
    Arm64,
    Arm32,
    X86_16,
    AnyCpu,
    #[default]
    Unknown,
}

impl fmt::Display for BinaryArch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Arm64 => "arm64",
            Self::Arm32 => "arm32",
            Self::X86_16 => "x86_16",
            Self::AnyCpu => "anycpu",
            Self::Unknown => "unknown",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub enum BinaryFormat {
    Pe32,
    Pe32Plus,
    Ne16,
    Le,
    Lx,
    DosMz,
    MsiCfbf,
    Zip,
    SevenZip,
    Cab,
    Asar,
    Elf,
    MachO,
    #[default]
    Unknown,
}

impl fmt::Display for BinaryFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Pe32 => "PE32",
            Self::Pe32Plus => "PE32+",
            Self::Ne16 => "NE16 (Win16)",
            Self::Le => "LE (Linear Executable)",
            Self::Lx => "LX (OS/2 Linear Executable)",
            Self::DosMz => "DOS MZ",
            Self::MsiCfbf => "MSI (CFBF)",
            Self::Zip => "ZIP",
            Self::SevenZip => "7z",
            Self::Cab => "CAB",
            Self::Asar => "ASAR",
            Self::Elf => "ELF",
            Self::MachO => "Mach-O",
            Self::Unknown => "Unknown",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum ArchiveKind {
    SevenZip,
    Zip,
    Cab,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum InstallerKind {
    #[default]
    None,
    Nsis {
        version_hint: Option<String>,
        silent_flags: Vec<String>,
    },
    InnoSetup {
        version_hint: Option<String>,
        is_unicode: bool,
    },
    Msi,
    WixBurn {
        has_wixburn_section: bool,
        has_burn_manifest: bool,
    },
    InstallShield {
        has_iscab: bool,
        has_mscf: bool,
    },
    SevenZipSfx {
        has_config_block: bool,
    },
    ZipSfx,
    RawArchive {
        format: ArchiveKind,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum JavaWrapperKind {
    Launch4j,
    JSmooth,
    Exe4j,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum PythonBundlerKind {
    PyInstaller,
    CxFreeze,
    Nuitka,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum BundledRuntime {
    #[default]
    None,
    DotnetFramework {
        clr_version: Option<String>,
        uses_winforms_or_wpf: bool,
    },
    DotnetSingleFile {
        bundle_major: u32,
        bundle_minor: u32,
        bundle_id: String,
        target_framework: Option<String>,
        is_pure_il: bool,
        windows_native_deps: Vec<String>,
        embedded_files_count: usize,
    },
    Electron {
        asar_path: Option<PathBuf>,
        app_dir: Option<PathBuf>,
        detected_by_strings_only: bool,
    },
    JavaWrapper {
        wrapper_kind: JavaWrapperKind,
        jar_offset: Option<usize>,
    },
    PythonBundler {
        bundler: PythonBundlerKind,
        python_version: Option<String>,
        has_native_win_extensions: bool,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackerFlags {
    pub is_upx: bool,
    pub upx_sections: Vec<String>,
    pub has_upx_magic: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub enum UacLevel {
    #[default]
    Unspecified,
    AsInvoker,
    HighestAvailable,
    RequireAdministrator,
}

impl fmt::Display for UacLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Unspecified => "unspecified",
            Self::AsInvoker => "asInvoker",
            Self::HighestAvailable => "highestAvailable",
            Self::RequireAdministrator => "requireAdministrator",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum UacPatchOutcome {
    NotNeeded,
    PatchedInPlace { patched_bytes: usize },
    FallbackAppCompat { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SectionSummary {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportEntry {
    pub dll: String,
    pub functions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PeMetadata {
    pub product_name: Option<String>,
    pub file_version: Option<String>,
    pub product_version: Option<String>,
    pub company_name: Option<String>,
    pub file_description: Option<String>,
    pub original_filename: Option<String>,
    pub legal_copyright: Option<String>,
    pub subsystem: Option<u16>,
    pub machine: Option<u16>,
    pub is_dll: bool,
    pub is_signed: bool,
    pub is_clr: bool,
    pub uac_level: UacLevel,
    pub manifest_xml: Option<String>,
    pub icon_count: usize,
    pub sections: Vec<SectionSummary>,
    pub exports: Vec<String>,
    pub overlay_offset: Option<u64>,
    pub overlay_size: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum KernelDriverKind {
    Ring0SysBinary,
    HardwareSysDriver,
    HardBlockAntiCheat,
    ProtonBridgeableAntiCheat,
    KernelServiceDriver,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelDriverHit {
    pub kind: KernelDriverKind,
    pub indicator: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeLinuxMatch {
    pub app_id: String,
    pub display_name: String,
    pub apt_package: Option<String>,
    pub flatpak_id: Option<String>,
    pub install_hint: String,
    pub url: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompatTier {
    Unsupported,
    VmRequired,
    Low,
    Medium,
    High,
    NativeSwap,
}

impl fmt::Display for CompatTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::NativeSwap => "NativeSwap",
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
            Self::VmRequired => "VmRequired",
            Self::Unsupported => "Unsupported",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompatScore {
    pub tier: CompatTier,
    pub numeric: u8,
    pub summary: String,
    pub blockers: Vec<String>,
    pub mitigations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FallbackStep {
    pub tier: String,
    pub strategy: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FallbackChain {
    pub domain: String,
    pub steps: Vec<FallbackStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConversionPlan {
    pub primary_engine: EngineKind,
    pub suggested_package_name: String,
    pub suggested_version: String,
    pub suggested_arch: BinaryArch,
    pub dx_tier: DxTier,
    pub needs_upx_decompress: bool,
    pub needs_uac_patch: bool,
    pub required_wine_tricks: Vec<String>,
    pub suggested_manifest: AppManifest,
    pub runtime_dependencies: Vec<String>,
    pub fallback_chains: Vec<FallbackChain>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InspectionReport {
    pub input_path: PathBuf,
    pub file_size: u64,
    pub sha256: String,
    pub binary_format: BinaryFormat,
    pub arch: BinaryArch,
    pub installer_kind: InstallerKind,
    pub bundled_runtime: BundledRuntime,
    pub packer: PackerFlags,
    pub is_upx_packed: bool,
    pub has_overlay: bool,
    pub overlay_size: u64,
    pub imports: Vec<ImportEntry>,
    pub pe_metadata: Option<PeMetadata>,
    pub kernel_drivers: Vec<KernelDriverHit>,
    pub native_linux_alternative: Option<NativeLinuxMatch>,
    pub score: CompatScore,
    pub recommended_engine: EngineKind,
    pub fallback_plan: Vec<FallbackChain>,
    pub conversion_plan: ConversionPlan,
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Debian Packaging Contracts (M2–M5)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub enum CompressionKind {
    #[default]
    Xz,
    Zstd,
    Gzip,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DebControl {
    pub package: String,
    pub version: String,
    pub architecture: String,
    pub maintainer: String,
    #[serde(default = "default_section")]
    pub section: String,
    #[serde(default = "default_priority")]
    pub priority: String,
    #[serde(default)]
    pub depends: Vec<String>,
    #[serde(default)]
    pub recommends: Vec<String>,
    #[serde(default)]
    pub suggests: Vec<String>,
    #[serde(default)]
    pub conflicts: Vec<String>,
    #[serde(default)]
    pub homepage: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DebFileSource {
    Bytes(Vec<u8>),
    FilePath(PathBuf),
    Symlink(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DebFileEntry {
    pub package_path: String,
    pub mode: u32,
    pub contents: DebFileSource,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct MaintainerScripts {
    pub preinst: Option<String>,
    pub postinst: Option<String>,
    pub prerm: Option<String>,
    pub postrm: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DebArtifact {
    pub control: DebControl,
    pub files: Vec<DebFileEntry>,
    #[serde(default)]
    pub scripts: MaintainerScripts,
    #[serde(default)]
    pub compression: CompressionKind,
    #[serde(default)]
    pub lintian_overrides: Vec<String>,
    #[serde(default)]
    pub conffiles: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DebBuildSummary {
    pub output_path: PathBuf,
    pub package: String,
    pub version: String,
    pub architecture: String,
    pub deb_size_bytes: u64,
    pub installed_size_kib: u64,
    pub file_count: usize,
    pub sha256: String,
    pub compression: CompressionKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DebVerifyReport {
    pub deb_path: PathBuf,
    pub ar_members: Vec<String>,
    pub debian_binary: String,
    pub control_compression: CompressionKind,
    pub data_compression: CompressionKind,
    pub package: String,
    pub version: String,
    pub architecture: String,
    pub installed_size_kib: u64,
    pub control_fields: BTreeMap<String, String>,
    pub control_files: Vec<String>,
    pub data_files: Vec<String>,
    pub data_dirs: Vec<String>,
    pub md5sums_count: usize,
    pub md5sums_verified: bool,
    pub warnings: Vec<String>,
}
