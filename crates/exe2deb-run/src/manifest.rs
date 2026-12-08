use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use anyhow::{Context, Result, bail};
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

/// Pure-Rust `app.toml` contract (`schema_version = 1`) matching `exe2deb_core::model::AppManifest`.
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

impl AppManifest {
    pub fn from_toml_str(input: &str) -> Result<Self> {
        let manifest: Self = toml::from_str(input).context("failed to parse app.toml manifest")?;
        if manifest.schema_version != APP_MANIFEST_SCHEMA_VERSION {
            bail!(
                "unsupported app.toml schema_version {} (expected {})",
                manifest.schema_version,
                APP_MANIFEST_SCHEMA_VERSION
            );
        }
        Ok(manifest)
    }

    #[allow(dead_code)]
    pub fn from_path(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read manifest at '{}'", path.display()))?;
        Self::from_toml_str(&content)
    }

    #[allow(dead_code)]
    pub fn to_toml_string(&self) -> Result<String> {
        toml::to_string_pretty(self).context("failed to serialize app.toml manifest")
    }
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
