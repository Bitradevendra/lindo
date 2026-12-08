pub mod cascade;
pub mod native_swap;
pub mod vm_profile;
pub mod wine_overlay;

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::analyzer::icons::{ExtractedIconSet, extract_icons_png};
use crate::deb::normalize::{
    normalize_architecture, normalize_package_name, normalize_version, validate_architecture,
    validate_package_name, validate_version,
};
use crate::deb::{
    CopyrightSpec, DebArtifact, DebBuilder, DebControl, DebFileEntry, DebFileSource,
    DesktopEntrySpec, ScriptHookOptions, build_maintainer_scripts, copyright_deb_entry,
    default_lintian_overrides, desktop_deb_entry, hicolor_icon_entries, verify_deb,
};
use crate::error::{Exe2DebError, Result};
use crate::model::{
    CompressionKind, DebBuildSummary, DebVerifyReport, DxTier, EngineKind, InspectionReport,
};
use crate::unpacker::UnpackResult;

static TMP_DEB_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum EngineOverride {
    #[default]
    Auto,
    Native,
    Wine,
    Vm,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvertOptions {
    pub package_name_override: Option<String>,
    pub version_override: Option<String>,
    pub arch_override: Option<String>,
    pub engine_override: EngineOverride,
    pub standalone: bool,
    pub interactive: bool,
    pub force_uac_patch: bool,
    pub no_uac_patch: bool,
    pub compression: CompressionKind,
    pub no_native_check: bool,
    pub virtual_desktop: Option<String>,
    pub uri_schemes: Vec<String>,
    pub dx_tier: Option<DxTier>,
    pub runtime_slot: Option<String>,
    pub com_ports: Vec<String>,
    pub dpi: Option<u32>,
    pub no_auto_update: bool,
    pub sandbox: bool,
    pub vm_profile: bool,
}

impl Default for ConvertOptions {
    fn default() -> Self {
        Self {
            package_name_override: None,
            version_override: None,
            arch_override: None,
            engine_override: EngineOverride::Auto,
            standalone: false,
            interactive: false,
            force_uac_patch: false,
            no_uac_patch: false,
            compression: CompressionKind::Xz,
            no_native_check: false,
            virtual_desktop: None,
            uri_schemes: Vec::new(),
            dx_tier: None,
            runtime_slot: None,
            com_ports: Vec::new(),
            dpi: None,
            no_auto_update: false,
            sandbox: false,
            vm_profile: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvertReport {
    pub deb_summary: DebBuildSummary,
    pub verify_report: DebVerifyReport,
    pub initial_inspection: InspectionReport,
    pub effective_engine: EngineKind,
    pub unpack_result: Option<UnpackResult>,
    pub warnings: Vec<String>,
}

/// Normalize and validate a Wine/Proton/VM runtime slot name.
pub fn normalize_runtime_slot(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid --runtime-slot '{raw}': allowed characters are [A-Za-z0-9._-] without '.' or '..'"
        )));
    }
    Ok(trimmed.to_string())
}

/// Strictly validate all `ConvertOptions` flags before performing binary conversion.
pub fn validate_convert_options(opts: &ConvertOptions) -> Result<()> {
    if opts.sandbox && (opts.vm_profile || opts.engine_override == EngineOverride::Vm) {
        return Err(Exe2DebError::Unsupported(
            "conflicting flags: --sandbox cannot be combined with --vm-profile or --engine vm"
                .to_string(),
        ));
    }

    if opts.vm_profile && opts.engine_override == EngineOverride::Native {
        return Err(Exe2DebError::Unsupported(
            "conflicting flags: --vm-profile cannot be combined with --engine native".to_string(),
        ));
    }

    if let Some(ref raw_arch) = opts.arch_override {
        let norm = normalize_architecture(raw_arch)?;
        validate_architecture(&norm)?;
    }

    if let Some(ref vdesk) = opts.virtual_desktop {
        validate_virtual_desktop(vdesk)?;
    }

    for scheme in &opts.uri_schemes {
        validate_uri_scheme(scheme)?;
    }

    if let Some(dpi) = opts.dpi
        && !(48..=480).contains(&dpi)
    {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid --dpi value {dpi}: must be between 48 and 480"
        )));
    }

    if let Some(ref slot) = opts.runtime_slot {
        normalize_runtime_slot(slot)?;
    }

    for spec in &opts.com_ports {
        validate_com_port_spec(spec)?;
    }

    Ok(())
}

pub fn validate_virtual_desktop(raw: &str) -> Result<(u32, u32)> {
    let lower = raw.trim().to_ascii_lowercase();
    let Some((w_s, h_s)) = lower.split_once('x') else {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid --virtual-desktop '{raw}': expected <WIDTH>x<HEIGHT> (e.g. 1280x720)"
        )));
    };
    if w_s.is_empty() || !w_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid --virtual-desktop width in '{raw}'"
        )));
    }
    if h_s.is_empty() || !h_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid --virtual-desktop height in '{raw}'"
        )));
    }
    let w: u32 = w_s.parse().map_err(|_| {
        Exe2DebError::DebBuild(format!("invalid --virtual-desktop width in '{raw}'"))
    })?;
    let h: u32 = h_s.parse().map_err(|_| {
        Exe2DebError::DebBuild(format!("invalid --virtual-desktop height in '{raw}'"))
    })?;
    if !(320..=7680).contains(&w) || !(240..=4320).contains(&h) {
        return Err(Exe2DebError::DebBuild(format!(
            "out-of-range --virtual-desktop dimensions '{raw}' (expected 320x240..=7680x4320)"
        )));
    }
    Ok((w, h))
}

pub fn validate_uri_scheme(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Exe2DebError::DebBuild(
            "invalid --uri-scheme: cannot be empty".to_string(),
        ));
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphabetic() {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid RFC 3986 --uri-scheme '{raw}': must start with an ASCII letter"
        )));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
    {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid RFC 3986 --uri-scheme '{raw}': illegal characters (allowed: [a-zA-Z0-9+.-])"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

pub(crate) fn parse_com_port_spec(raw: &str) -> Result<(u32, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid --com-ports spec '{raw}'"
        )));
    }

    let (port_raw, dev_raw) = match trimmed.split_once('=') {
        Some((p, d)) => (p.trim(), Some(d.trim())),
        None => (trimmed, None),
    };

    let com_upper = port_raw.to_ascii_uppercase();
    let Some(num_str) = com_upper.strip_prefix("COM") else {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid --com-ports port '{port_raw}' in '{raw}': expected COM1..COM32"
        )));
    };
    if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid --com-ports port number in '{raw}': expected COM1..COM32"
        )));
    }
    let port_num: u32 = num_str.parse().map_err(|_| {
        Exe2DebError::DebBuild(format!("invalid --com-ports port number in '{raw}'"))
    })?;
    if !(1..=32).contains(&port_num) {
        return Err(Exe2DebError::DebBuild(format!(
            "out-of-range --com-ports port COM{port_num} in '{raw}' (expected COM1..COM32)"
        )));
    }

    let device_path = match dev_raw {
        Some(d) => {
            let rel = d
                .strip_prefix("/dev/")
                .or_else(|| d.strip_prefix("/run/"))
                .ok_or_else(|| {
                    Exe2DebError::DebBuild(format!(
                        "invalid --com-ports device path '{d}': must start with /dev/ or /run/"
                    ))
                })?;
            if rel.is_empty()
                || rel.ends_with('/')
                || rel.contains('\\')
                || rel.contains('\0')
                || rel
                    .split('/')
                    .any(|seg| seg.is_empty() || seg == "." || seg == "..")
            {
                return Err(Exe2DebError::DebBuild(format!(
                    "invalid --com-ports device path '{d}': unsafe path segments"
                )));
            }
            d.to_string()
        }
        None => format!("/dev/ttyS{}", port_num - 1),
    };

    Ok((port_num, device_path))
}

pub fn validate_com_port_spec(raw: &str) -> Result<()> {
    parse_com_port_spec(raw).map(|_| ())
}

/// POSIX single-quote escaping (`'a'\''b'`), immune to `$VAR`, `;`, backticks, and quotes.
pub(crate) fn posix_single_quote(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| c != '\0' && c != '\r' && c != '\n')
        .collect();
    let escaped = cleaned.replace('\'', "'\\''");
    format!("'{escaped}'")
}

/// Sanitize a single-line string for `StartupWMClass` / metadata.
pub(crate) fn sanitize_wm_class(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c == '\r' || c == '\n' || c == '\t' || c == '\0' || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

pub(crate) fn resolve_pkg_and_version(
    input_path: &Path,
    report: &InspectionReport,
    unpack_info: Option<&UnpackResult>,
    opts: &ConvertOptions,
) -> Result<(String, String, String, String)> {
    let pkg = if let Some(ref raw_name) = opts.package_name_override {
        normalize_package_name(raw_name)?
    } else if let Some(hint) = unpack_info.and_then(|u| u.app_name_hint.as_deref()) {
        normalize_package_name(hint)
            .unwrap_or_else(|_| report.conversion_plan.suggested_package_name.clone())
    } else {
        report.conversion_plan.suggested_package_name.clone()
    };
    validate_package_name(&pkg)?;

    let version = if let Some(ref raw_ver) = opts.version_override {
        normalize_version(raw_ver)?
    } else if let Some(hint) = unpack_info.and_then(|u| u.version_hint.as_deref()) {
        normalize_version(hint)
            .unwrap_or_else(|_| report.conversion_plan.suggested_version.clone())
    } else {
        report.conversion_plan.suggested_version.clone()
    };
    validate_version(&version)?;

    let raw_display = unpack_info
        .and_then(|u| u.app_name_hint.clone())
        .or_else(|| {
            report
                .pe_metadata
                .as_ref()
                .and_then(|m| m.product_name.clone())
        })
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            input_path
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| pkg.clone())
        });
    let display_name = sanitize_wm_class(&raw_display, &pkg);

    let description = report
        .pe_metadata
        .as_ref()
        .and_then(|m| m.file_description.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{display_name} packaged via exe2deb"));

    Ok((pkg, version, display_name, description))
}

pub(crate) fn build_standard_metadata_files(
    pkg: &str,
    display_name: &str,
    startup_wm_class: &str,
    description: &str,
    icon_source_bytes: Option<&[u8]>,
    uri_schemes: &[String],
    report: &InspectionReport,
) -> Result<(Vec<DebFileEntry>, crate::model::MaintainerScripts, Vec<String>)> {
    let mut files = Vec::new();

    let icons: ExtractedIconSet = match icon_source_bytes {
        Some(bytes) => extract_icons_png(bytes)?,
        None => extract_icons_png(&[])?,
    };
    files.extend(hicolor_icon_entries(pkg, &icons)?);

    let mut desktop = DesktopEntrySpec::new(pkg, display_name, format!("/usr/bin/{pkg}"));
    desktop.comment = Some(description.to_string());
    desktop.startup_wm_class = Some(sanitize_wm_class(startup_wm_class, pkg));
    desktop.uri_schemes = uri_schemes.to_vec();
    files.push(desktop_deb_entry(&desktop)?);

    let mut copyright = CopyrightSpec::new(pkg);
    copyright.upstream_name = Some(display_name.to_string());
    if let Some(ref meta) = report.pe_metadata {
        if let Some(ref company) = meta.company_name
            && !company.trim().is_empty()
        {
            copyright.copyright_holder = Some(company.clone());
        }
        if let Some(ref legal) = meta.legal_copyright
            && !legal.trim().is_empty()
        {
            copyright.license_text = Some(legal.clone());
        }
    }
    files.push(copyright_deb_entry(&copyright)?);

    let mut script_opts = ScriptHookOptions::for_desktop_app(pkg);
    script_opts.app_state_dir = Some(format!("/var/lib/exe2deb/apps/{pkg}"));
    let scripts = build_maintainer_scripts(&script_opts)?;

    let overrides = default_lintian_overrides(pkg, true, &[])?;

    Ok((files, scripts, overrides))
}

/// Build and verify a `.deb` into a temporary file, then atomically rename to the final target path
/// so failed conversions never leave partial/broken `.deb` files in `-o`.
pub(crate) fn build_and_verify_deb_atomically(
    artifact: &DebArtifact,
    out_path: Option<&Path>,
) -> Result<(DebBuildSummary, DebVerifyReport)> {
    let default_name = format!(
        "{}_{}_{}.deb",
        artifact.control.package, artifact.control.version, artifact.control.architecture
    );

    let final_path = match out_path {
        Some(p) => {
            if p.is_dir() {
                p.join(&default_name)
            } else if p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("deb"))
            {
                p.to_path_buf()
            } else if p.is_file() {
                return Err(Exe2DebError::DebBuild(format!(
                    "output target '{}' exists and is not a directory or .deb path",
                    p.display()
                )));
            } else {
                std::fs::create_dir_all(p).map_err(|e| Exe2DebError::io_path(p, e))?;
                p.join(&default_name)
            }
        }
        None => PathBuf::from(&default_name),
    };

    let parent = final_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent.is_file() {
        return Err(Exe2DebError::DebBuild(format!(
            "output parent '{}' is a regular file, not a directory",
            parent.display()
        )));
    }
    if !parent.exists() {
        std::fs::create_dir_all(parent).map_err(|e| Exe2DebError::io_path(parent, e))?;
    }

    let seq = TMP_DEB_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".exe2deb-staging-{}-{}.tmp",
        std::process::id(),
        seq
    ));

    // Reserve temp file exclusively to ensure parent is writable
    {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| Exe2DebError::io_path(&tmp_path, e))?
            .flush()?;
    }

    let build_res = DebBuilder::build(artifact, &tmp_path);
    let mut summary = match build_res {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
    };

    let mut verify = match verify_deb(&tmp_path) {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
    };

    if final_path.exists() {
        let _ = std::fs::remove_file(&final_path);
    }
    if let Err(e) = std::fs::rename(&tmp_path, &final_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(Exe2DebError::io_path(&final_path, e));
    }

    summary.output_path = final_path.clone();
    verify.deb_path = final_path;
    Ok((summary, verify))
}

pub(crate) fn make_control(
    pkg: String,
    version: String,
    architecture: String,
    depends: Vec<String>,
    description: String,
    homepage: Option<String>,
) -> DebControl {
    DebControl {
        package: pkg,
        version,
        architecture,
        maintainer: "Exe2Deb Packager <exe2deb@localhost>".to_string(),
        section: "utils".to_string(),
        priority: "optional".to_string(),
        depends,
        recommends: Vec::new(),
        suggests: Vec::new(),
        conflicts: Vec::new(),
        homepage,
        description,
    }
}

pub(crate) fn app_toml_deb_entry(pkg: &str, manifest: &crate::model::AppManifest) -> Result<DebFileEntry> {
    let toml_text = toml::to_string_pretty(manifest)?;
    Ok(DebFileEntry {
        package_path: format!("opt/exe2deb/apps/{pkg}/app.toml"),
        mode: 0o644,
        contents: DebFileSource::Bytes(toml_text.into_bytes()),
    })
}
