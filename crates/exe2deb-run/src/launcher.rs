use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::casefold::{
    CasefoldLookup, CasefoldStrategy, detect_casefold_strategy, try_resolve_case_insensitive_path,
    validate_safe_relative_path,
};
use crate::graphics::{
    GraphicsCapabilities, GraphicsPlan, dx_tier_label, format_virtual_desktop_args,
    resolve_graphics_plan, validate_virtual_desktop,
};
use crate::manifest::{AppManifest, EngineKind};
use crate::prefix::{
    OverlayStrategy, PrefixLayout, PrefixRoots, PreparedPrefix,
    predict_overlay_strategy, prepare_prefix, validate_pkg_name,
};
use crate::registry::{
    apply_reg_idempotent, build_compat_env, build_dll_override_map, format_winedlloverrides,
    generate_compat_reg, resolve_extra_reg_path,
};
use crate::wine::{RuntimeResolution, RuntimeSlotKind, resolve_runtime};

#[derive(Debug, Clone, Default)]
pub struct LaunchOptions {
    pub dry_run: bool,
    pub reset_prefix: bool,
    pub virtual_desktop: Option<String>,
    pub extra_args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComPortMapping {
    pub port: String,
    pub device_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchPlan {
    pub package: String,
    pub version: String,
    pub engine: EngineKind,
    pub runtime: RuntimeResolution,
    pub prefix_dir: PathBuf,
    pub overlay_strategy: OverlayStrategy,
    pub casefold_strategy: CasefoldStrategy,
    pub graphics: GraphicsPlan,
    pub virtual_desktop: Option<String>,
    pub working_dir: PathBuf,
    pub entrypoint: PathBuf,
    pub wine_entrypoint: String,
    pub command_bin: String,
    pub command_args: Vec<String>,
    pub translated_args: Vec<String>,
    pub com_ports: Vec<ComPortMapping>,
    pub dll_overrides: BTreeMap<String, String>,
    pub env: BTreeMap<String, String>,
    pub compat_reg_preview: String,
    pub extra_reg_path: Option<PathBuf>,
    pub reset_prefix: bool,
}

impl LaunchPlan {
    /// Format `--dry-run` output preserving parity with `manifest_parity.rs` and E2E `UF13`/`T4-SC-06`.
    pub fn format_dry_run(&self) -> String {
        let vdesk = self.virtual_desktop.as_deref().unwrap_or("disabled");
        let dx_label = dx_tier_label(self.graphics.effective);
        let overrides = format_winedlloverrides(&self.dll_overrides);
        let run_as_invoker = self.env.contains_key("__COMPAT_LAYER");
        let coms = self
            .com_ports
            .iter()
            .map(|c| format!("{}={}", c.port, c.device_path))
            .collect::<Vec<_>>()
            .join(",");

        let mut lines = Vec::new();
        lines.push(format!(
            "dry-run: pkg={} version={} engine={} slot={} entrypoint={} vdesk={} reset_prefix={} prefix_backend={} casefold={} dx_tier={} run_as_invoker={} extra_args={:?}",
            self.package,
            self.version,
            self.engine,
            self.runtime.slot_name,
            self.wine_entrypoint,
            vdesk,
            self.reset_prefix,
            self.overlay_strategy,
            self.casefold_strategy,
            dx_label,
            run_as_invoker,
            self.translated_args,
        ));
        lines.push(format!(
            "cmd: {} {}",
            self.command_bin,
            self.command_args.join(" ")
        ));
        lines.push(format!("wine_prefix: {}", self.prefix_dir.display()));
        lines.push(format!("working_dir: {}", self.working_dir.display()));
        if !overrides.is_empty() {
            lines.push(format!("dll_overrides: {overrides}"));
        }
        if !coms.is_empty() {
            lines.push(format!("com_ports: {coms}"));
        }
        lines.join("\n")
    }
}

/// Convert a Unix path argument to a Windows-style path (`C:\...` or `Z:\...`),
/// trying `winepath -w` when available and falling back to pure-Rust deterministic translation.
pub fn translate_arg_to_windows(
    arg: &str,
    prefix_dir: &Path,
    winepath_bin: Option<&Path>,
    allow_subprocess: bool,
) -> String {
    #[cfg(windows)]
    if !arg.is_empty() && !arg.starts_with('-') && !arg.contains("://") {
        let abs = strip_windows_verbatim_prefix(&resolve_lexical_abs(Path::new(arg)));
        let drive_c = strip_windows_verbatim_prefix(&resolve_lexical_abs(&prefix_dir.join("drive_c")));
        if abs.starts_with(&drive_c) {
            return unix_path_to_windows_pure(Path::new(arg), prefix_dir);
        }
    }

    if !looks_like_unix_path(arg) {
        return arg.to_string();
    }

    if allow_subprocess
        && let Some(wp) = winepath_bin
    {
        // Run winepath with a 2-second timeout to prevent hangs
        let (tx, rx) = std::sync::mpsc::channel();
        let wp = wp.to_path_buf();
        let arg = arg.to_string();
        let prefix_dir = prefix_dir.to_path_buf();
        std::thread::spawn(move || {
            let out = Command::new(&wp)
                .args(["-w", "--", &arg])
                .env("WINEPREFIX", &prefix_dir)
                .output();
            let _ = tx.send(out);
        });
        match rx.recv_timeout(std::time::Duration::from_secs(2)) {
            Ok(Ok(out)) if out.status.success() => {
                let converted = String::from_utf8_lossy(&out.stdout)
                    .trim_end_matches(&['\r', '\n'][..])
                    .to_string();
                if !converted.is_empty() {
                    return converted;
                }
            }
            Ok(Ok(_)) | Ok(Err(_)) | Err(_) => {
                // Timeout or error - fall through to pure-Rust translation
            }
        }
    }

    unix_path_to_windows_pure(Path::new(arg), prefix_dir)
}

fn looks_like_unix_path(arg: &str) -> bool {
    if arg.is_empty() {
        return false;
    }
    // Already a Windows drive path or URI scheme or CLI flag.
    let bytes = arg.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    if arg.contains("://") || arg.starts_with('-') {
        return false;
    }
    if arg.starts_with("./") || arg.starts_with("../") || arg == "." || arg == ".." {
        return true;
    }
    if let Some(stripped) = arg.strip_prefix('/') {
        // Treat multi-segment `/foo/bar` or existing host paths as Unix paths; keep short `/S`-style Windows flags intact.
        return stripped.contains('/') || Path::new(arg).exists();
    }
    Path::new(arg).exists()
}

pub fn unix_path_to_windows_pure(path: &Path, prefix_dir: &Path) -> String {
    let abs = resolve_lexical_abs(path);
    let drive_c = resolve_lexical_abs(&prefix_dir.join("drive_c"));

    let abs_clean = strip_windows_verbatim_prefix(&abs);
    let drive_c_clean = strip_windows_verbatim_prefix(&drive_c);

    if let Ok(rel) = abs_clean.strip_prefix(&drive_c_clean) {
        let rel_str = rel.to_string_lossy().replace('/', "\\");
        if rel_str.is_empty() {
            return "C:\\".to_string();
        }
        return format!("C:\\{rel_str}");
    }

    let raw = abs_clean.to_string_lossy().replace('/', "\\");
    let trimmed = raw.trim_start_matches('\\');
    // If running unit tests on Windows where abs already starts with `C:\`, still map under `Z:\` when outside drive_c.
    if trimmed.is_empty() {
        "Z:\\".to_string()
    } else {
        format!("Z:\\{trimmed}")
    }
}

fn strip_windows_verbatim_prefix(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

fn resolve_lexical_abs(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

/// Parse and validate a `COMn=/dev/tty...` (or `comN`) specification.
pub fn parse_com_port_spec(raw: &str) -> Result<ComPortMapping> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\r') || trimmed.contains('\n')
    {
        bail!("invalid COM port specification '{}'", raw);
    }

    let (port_raw, dev_raw) = match trimmed.split_once('=') {
        Some((p, d)) => (p.trim(), Some(d.trim())),
        None => (trimmed, None),
    };

    let lower_port = port_raw.to_ascii_lowercase();
    let Some(num_str) = lower_port.strip_prefix("com") else {
        bail!(
            "invalid COM port name '{}' in '{}': expected COM1..COM32",
            port_raw,
            raw
        );
    };
    let port_num: u32 = num_str.parse().map_err(|_| {
        anyhow::anyhow!("invalid COM port number in '{}'", raw)
    })?;
    if !(1..=32).contains(&port_num) {
        bail!("COM port number {} out of range (1..=32)", port_num);
    }
    let normalized_port = format!("com{port_num}");

    let device_path = match dev_raw {
        Some(d) => {
            let rel = d
                .strip_prefix("/dev/")
                .or_else(|| d.strip_prefix("/run/"))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "invalid COM device path '{}' for '{}': must reside under /dev/ or /run/",
                        d,
                        normalized_port
                    )
                })?;
            if rel.is_empty()
                || rel.ends_with('/')
                || rel.contains('\\')
                || rel.contains('\0')
                || rel
                    .split('/')
                    .any(|seg| seg.is_empty() || seg == "." || seg == "..")
            {
                bail!(
                    "invalid COM device path '{}' for '{}': unsafe path segments",
                    d,
                    normalized_port
                );
            }
            if std::fs::symlink_metadata(d).is_ok() {
                let canon = std::fs::canonicalize(d).with_context(|| {
                    format!(
                        "COM device path '{}' for '{}' is a broken or unreadable symlink",
                        d, normalized_port
                    )
                })?;
                let canon_s = canon.to_string_lossy();
                if !canon_s.starts_with("/dev/") && !canon_s.starts_with("/run/") {
                    bail!(
                        "COM device path '{}' resolves to '{}' outside /dev/ and /run/",
                        d,
                        canon.display()
                    );
                }
            }
            d.to_string()
        }
        None => format!("/dev/ttyS{}", port_num - 1),
    };

    Ok(ComPortMapping {
        port: normalized_port,
        device_path,
    })
}

/// Wire validated COM port symlinks into `<prefix_dir>/dosdevices/comN`.
pub fn wire_com_ports(prefix_dir: &Path, specs: &[String]) -> Result<Vec<ComPortMapping>> {
    let mut mappings = Vec::with_capacity(specs.len());
    for raw in specs {
        mappings.push(parse_com_port_spec(raw)?);
    }

    if mappings.is_empty() {
        return Ok(mappings);
    }

    let dosdevices = prefix_dir.join("dosdevices");
    std::fs::create_dir_all(&dosdevices)
        .with_context(|| format!("failed to create '{}'", dosdevices.display()))?;

    for m in &mappings {
        let link_path = dosdevices.join(&m.port);
        if std::fs::symlink_metadata(&link_path).is_ok() {
            let _ = std::fs::remove_file(&link_path);
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&m.device_path, &link_path).with_context(|| {
                format!(
                    "failed to symlink COM port '{}' -> '{}'",
                    link_path.display(),
                    m.device_path
                )
            })?;
        }
        #[cfg(not(unix))]
        {
            // Non-Unix host builds (unit test host on Windows) record a safe placeholder file if symlink privileges are absent.
            std::fs::write(&link_path, format!("symlink -> {}\n", m.device_path))?;
        }
    }

    Ok(mappings)
}

/// Escape a single argument for Windows cmd.exe / xfreerdp command line.
fn escape_windows_cmd_arg(arg: &str) -> String {
    let cleaned: String = arg
        .chars()
        .filter(|&c| c != '\0' && c != '\r' && c != '\n')
        .collect();
    if cleaned.is_empty() {
        return String::new();
    }
    if cleaned.chars().any(|c| c.is_whitespace() || c == '"' || c == '%' || c == '^' || c == '&' || c == '|' || c == '<' || c == '>' || c == '(' || c == ')') {
        let escaped = cleaned.replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        cleaned
    }
}

fn parse_windows_drive_c_rel(raw: &str) -> Option<String> {
    let norm = raw.trim().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    if lower.starts_with("c:/") {
        return Some(norm[3..].to_string());
    }
    if lower == "c:" {
        return Some(String::new());
    }
    None
}

fn canonicalize_with_existing_ancestor(path: &Path) -> Result<PathBuf> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(s) => normalized.push(s),
        }
    }

    let mut cur = normalized.as_path();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if std::fs::symlink_metadata(cur).is_ok() {
            let mut resolved = std::fs::canonicalize(cur)
                .with_context(|| format!("failed to canonicalize path '{}'", cur.display()))?;
            for part in suffix.into_iter().rev() {
                resolved.push(part);
            }
            return Ok(resolved);
        }
        let Some(name) = cur.file_name() else {
            break;
        };
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }

    Ok(normalized)
}

pub fn resolve_working_dir(
    manifest: &AppManifest,
    manifest_path: &Path,
    prefix_dir: &Path,
) -> Result<PathBuf> {
    let app_root = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let Some(raw_wd) = manifest.execution.working_dir.as_deref() else {
        return Ok(default_working_dir_from_entrypoint(
            manifest,
            manifest_path,
            prefix_dir,
            app_root,
        ));
    };
    let trimmed = raw_wd.trim();
    if trimmed.is_empty() {
        return Ok(default_working_dir_from_entrypoint(
            manifest,
            manifest_path,
            prefix_dir,
            app_root,
        ));
    }
    if trimmed.contains('\0') || trimmed.contains('\r') || trimmed.contains('\n') {
        bail!("invalid working_dir: contains NUL or newline");
    }

    let p = Path::new(trimmed);
    #[cfg(windows)]
    if p.is_absolute() {
        if trimmed.split(['/', '\\']).any(|s| s == "..") {
            bail!("working_dir '{}' contains unsafe '..' traversal", trimmed);
        }
        let canon_app = canonicalize_with_existing_ancestor(app_root)?;
        let canon_pref = canonicalize_with_existing_ancestor(prefix_dir)?;
        let canon_wd = canonicalize_with_existing_ancestor(p)?;
        if canon_wd.starts_with(&canon_app) || canon_wd.starts_with(&canon_pref) {
            return Ok(canon_wd);
        }
        if let Some(rel) = parse_windows_drive_c_rel(trimmed) {
            let drive_c = prefix_dir.join("drive_c");
            if rel.is_empty() {
                return Ok(drive_c);
            }
            let segments = validate_safe_relative_path(&rel)?;
            if let CasefoldLookup::Found(resolved) =
                try_resolve_case_insensitive_path(&drive_c, &segments.join("/"))?
            {
                return Ok(resolved);
            }
            if std::fs::symlink_metadata(p).is_ok() {
                bail!(
                    "working_dir '{}' escapes app root '{}' and prefix '{}'",
                    trimmed,
                    app_root.display(),
                    prefix_dir.display()
                );
            }
            return Ok(segments.into_iter().fold(drive_c, |acc, s| acc.join(s)));
        }
        bail!(
            "working_dir '{}' escapes app root '{}' and prefix '{}'",
            trimmed,
            app_root.display(),
            prefix_dir.display()
        );
    }

    if let Some(rel) = parse_windows_drive_c_rel(trimmed) {
        let drive_c = prefix_dir.join("drive_c");
        if rel.is_empty() {
            return Ok(drive_c);
        }
        let segments = validate_safe_relative_path(&rel)?;
        return match try_resolve_case_insensitive_path(&drive_c, &segments.join("/"))? {
            CasefoldLookup::Found(resolved) => Ok(resolved),
            CasefoldLookup::NotFound => {
                Ok(segments.into_iter().fold(drive_c, |acc, s| acc.join(s)))
            }
        };
    }

    if p.is_absolute() {
        if trimmed.split(['/', '\\']).any(|s| s == "..") {
            bail!("working_dir '{}' contains unsafe '..' traversal", trimmed);
        }
        let canon_app = canonicalize_with_existing_ancestor(app_root)?;
        let canon_pref = canonicalize_with_existing_ancestor(prefix_dir)?;
        let canon_wd = canonicalize_with_existing_ancestor(p)?;
        if !canon_wd.starts_with(&canon_app) && !canon_wd.starts_with(&canon_pref) {
            bail!(
                "working_dir '{}' escapes app root '{}' and prefix '{}'",
                trimmed,
                app_root.display(),
                prefix_dir.display()
            );
        }
        return Ok(canon_wd);
    }

    let segments = validate_safe_relative_path(trimmed)?;
    match try_resolve_case_insensitive_path(app_root, &segments.join("/"))? {
        CasefoldLookup::Found(resolved) => Ok(resolved),
        CasefoldLookup::NotFound => Ok(segments
            .into_iter()
            .fold(app_root.to_path_buf(), |acc, s| acc.join(s))),
    }
}

pub fn resolve_entrypoint(
    manifest: &AppManifest,
    manifest_path: &Path,
    prefix_dir: &Path,
) -> Result<(PathBuf, String)> {
    let raw = manifest.execution.entrypoint.trim();
    if raw.is_empty() || raw.contains('\0') || raw.contains('\r') || raw.contains('\n') {
        bail!("invalid manifest execution.entrypoint '{}'", raw);
    }

    let app_root = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let ep_path = Path::new(raw);
    #[cfg(windows)]
    if ep_path.is_absolute() {
        if raw.split(['/', '\\']).any(|s| s == "..") {
            bail!("entrypoint '{}' contains '..' traversal", raw);
        }
        // Reject UNC paths (\\server\share)
        if raw.starts_with("\\\\") || raw.starts_with("//") {
            bail!("entrypoint '{}' must not be a UNC path", raw);
        }
        let canon_app = canonicalize_with_existing_ancestor(app_root)?;
        let canon_dc = canonicalize_with_existing_ancestor(&prefix_dir.join("drive_c"))?;
        let canon_ep = canonicalize_with_existing_ancestor(ep_path)?;
        if canon_ep.starts_with(&canon_app) || canon_ep.starts_with(&canon_dc) {
            let win_ep = if manifest.engine == EngineKind::WineOverlay {
                unix_path_to_windows_pure(&canon_ep, prefix_dir)
            } else {
                canon_ep.display().to_string()
            };
            return Ok((canon_ep, win_ep));
        }
        if let Some(rel) = parse_windows_drive_c_rel(raw) {
            let drive_c = prefix_dir.join("drive_c");
            if rel.is_empty() {
                bail!("entrypoint '{}' cannot point to drive root", raw);
            }
            let segments = validate_safe_relative_path(&rel)?;
            if let CasefoldLookup::Found(p) =
                try_resolve_case_insensitive_path(&drive_c, &segments.join("/"))?
            {
                let win = unix_path_to_windows_pure(&p, prefix_dir);
                return Ok((p, win));
            }
            if std::fs::symlink_metadata(ep_path).is_ok() {
                bail!(
                    "entrypoint '{}' escapes app root '{}' and prefix drive_c",
                    raw,
                    app_root.display()
                );
            }
            return Ok((
                segments.iter().fold(drive_c, |acc, s| acc.join(s)),
                format!("C:\\{}", segments.join("\\")),
            ));
        }
        bail!(
            "entrypoint '{}' escapes app root '{}' and prefix drive_c",
            raw,
            app_root.display()
        );
    }

    if let Some(rel) = parse_windows_drive_c_rel(raw) {
        let drive_c = prefix_dir.join("drive_c");
        if rel.is_empty() {
            bail!("entrypoint '{}' cannot point to drive root", raw);
        }
        let segments = validate_safe_relative_path(&rel)?;
        let (host, win_ep) =
            match try_resolve_case_insensitive_path(&drive_c, &segments.join("/"))? {
                CasefoldLookup::Found(p) => {
                    let win = unix_path_to_windows_pure(&p, prefix_dir);
                    (p, win)
                }
                CasefoldLookup::NotFound => (
                    segments.iter().fold(drive_c, |acc, s| acc.join(s)),
                    format!("C:\\{}", segments.join("\\")),
                ),
            };
        return Ok((host, win_ep));
    }

    if ep_path.is_absolute() {
        if raw.split(['/', '\\']).any(|s| s == "..") {
            bail!("entrypoint '{}' contains '..' traversal", raw);
        }
        let canon_app = canonicalize_with_existing_ancestor(app_root)?;
        let canon_dc = canonicalize_with_existing_ancestor(&prefix_dir.join("drive_c"))?;
        let canon_ep = canonicalize_with_existing_ancestor(ep_path)?;
        if !canon_ep.starts_with(&canon_app) && !canon_ep.starts_with(&canon_dc) {
            bail!(
                "entrypoint '{}' escapes app root '{}' and prefix drive_c",
                raw,
                app_root.display()
            );
        }
        let win_ep = if manifest.engine == EngineKind::WineOverlay {
            unix_path_to_windows_pure(&canon_ep, prefix_dir)
        } else {
            canon_ep.display().to_string()
        };
        return Ok((canon_ep, win_ep));
    }

    let segments = validate_safe_relative_path(raw)?;
    let joined_rel = segments.join("/");
    let host = match try_resolve_case_insensitive_path(app_root, &joined_rel)? {
        CasefoldLookup::Found(p) => p,
        CasefoldLookup::NotFound => {
            let dc = prefix_dir.join("drive_c");
            let dc_rel = if segments.len() > 1 && segments[0].eq_ignore_ascii_case("drive_c") {
                segments[1..].join("/")
            } else if segments.len() == 1 && segments[0].eq_ignore_ascii_case("drive_c") {
                bail!("entrypoint '{}' cannot point to drive_c root", raw);
            } else {
                joined_rel.clone()
            };
            match try_resolve_case_insensitive_path(&dc, &dc_rel)? {
                CasefoldLookup::Found(p) => p,
                CasefoldLookup::NotFound => segments
                    .iter()
                    .fold(app_root.to_path_buf(), |acc, s| acc.join(s)),
            }
        }
    };

    let win_ep = if manifest.engine == EngineKind::WineOverlay {
        unix_path_to_windows_pure(&host, prefix_dir)
    } else {
        host.display().to_string()
    };
    Ok((host, win_ep))
}

/// Build a complete `LaunchPlan` (and execute live prefix prep / process run when `opts.dry_run == false`).
pub fn build_and_maybe_execute(
    manifest: &AppManifest,
    manifest_path: &Path,
    opts: &LaunchOptions,
    roots: &PrefixRoots,
) -> Result<(LaunchPlan, Option<ExitStatus>)> {
    validate_pkg_name(&manifest.package.name)?;

    let effective_vdesk = opts
        .virtual_desktop
        .as_deref()
        .or(manifest.execution.virtual_desktop.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if let Some(ref vd) = effective_vdesk {
        validate_virtual_desktop(vd)?;
    }

    let runtime = resolve_runtime(manifest);
    let gfx_caps = GraphicsCapabilities::probe();
    let graphics = resolve_graphics_plan(
        manifest.compatibility.dx_tier,
        manifest.compatibility.dpi_aware,
        &gfx_caps,
    );

    let dll_overrides = build_dll_override_map(manifest, &graphics);
    let mut env = build_compat_env(manifest, &graphics, &dll_overrides);
    for (k, v) in &runtime.extra_env {
        env.entry(k.clone()).or_insert_with(|| v.clone());
    }

    let layout = PrefixLayout::for_pkg(
        &manifest.package.name,
        &runtime.slot_name,
        roots,
    )?;

    let needs_wine_prefix = matches!(manifest.engine, EngineKind::WineOverlay | EngineKind::Otvdm);
    
    let mut prepared: Option<PreparedPrefix> = None;
    let (overlay_strategy, casefold_strategy, machine_guid, pool) = if opts.dry_run {
        let strat = predict_overlay_strategy(&layout);
        let cf = detect_casefold_strategy(&layout.merged_dir);
        let pool_root = roots.cache_root.join("pool");
        let pool = crate::prefix::PoolPaths {
            dxvk_cache: pool_root.join("dxvk_cache"),
            mono: pool_root.join("mono"),
            gecko: pool_root.join("gecko"),
            fonts: pool_root.join("fonts"),
            root: pool_root,
        };
        (
            strat,
            cf,
            "00000000-0000-4000-8000-000000000000".to_string(),
            pool,
        )
    } else if needs_wine_prefix {
        let prep = prepare_prefix(
            &manifest.package.name,
            &runtime.slot_name,
            roots,
            opts.reset_prefix,
        )?;
        let strat = prep.meta.strategy;
        let cf = prep.meta.casefold_strategy;
        let guid = prep.meta.machine_guid.clone();
        let pool = prep.pool.clone();
        prepared = Some(prep);
        (strat, cf, guid, pool)
    } else {
        // Non-Wine engines don't need a Wine prefix
        let pool_root = roots.cache_root.join("pool");
        let pool = crate::prefix::PoolPaths {
            dxvk_cache: pool_root.join("dxvk_cache"),
            mono: pool_root.join("mono"),
            gecko: pool_root.join("gecko"),
            fonts: pool_root.join("fonts"),
            root: pool_root,
        };
        let strat = predict_overlay_strategy(&layout);
        let cf = detect_casefold_strategy(&layout.merged_dir);
        (
            strat,
            cf,
            "00000000-0000-4000-8000-000000000000".to_string(),
            pool,
        )
    };

    if matches!(
        manifest.engine,
        EngineKind::WineOverlay | EngineKind::Otvdm
    ) {
        env.insert(
            "WINEPREFIX".to_string(),
            layout.merged_dir.display().to_string(),
        );
        env.insert(
            "DXVK_STATE_CACHE_PATH".to_string(),
            pool.dxvk_cache.display().to_string(),
        );
        env.insert(
            "WINE_MONO_CACHE_DIR".to_string(),
            pool.mono.display().to_string(),
        );
        env.insert(
            "WINE_GECKO_CACHE_DIR".to_string(),
            pool.gecko.display().to_string(),
        );
    }

    let compat_reg_preview = generate_compat_reg(
        manifest,
        &machine_guid,
        graphics.display.dpi,
        &dll_overrides,
    );

    let app_root = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let extra_reg_path = match manifest.compatibility.extra_reg_file.as_deref() {
        Some(raw_reg) if !raw_reg.trim().is_empty() => {
            Some(resolve_extra_reg_path(app_root, raw_reg)?)
        }
        _ => None,
    };

    let com_ports = if opts.dry_run {
        manifest
            .execution
            .com_ports
            .iter()
            .map(|s| parse_com_port_spec(s))
            .collect::<Result<Vec<_>>>()?
    } else if needs_wine_prefix {
        wire_com_ports(&layout.merged_dir, &manifest.execution.com_ports)?
    } else {
        vec![]
    };

    // For Wine engines, use Wine prefix as base; for native engines, use app_root (package contents)
    let prefix_for_resolution = if needs_wine_prefix {
        &layout.merged_dir
    } else {
        app_root
    };

    let working_dir = resolve_working_dir(manifest, manifest_path, prefix_for_resolution)?;
    let (entrypoint, wine_entrypoint) =
        resolve_entrypoint(manifest, manifest_path, prefix_for_resolution)?;

    let mut raw_combined_args = manifest.execution.args.clone();
    raw_combined_args.extend(opts.extra_args.iter().cloned());

    let translated_args: Vec<String> = if matches!(
        manifest.engine,
        EngineKind::WineOverlay | EngineKind::Otvdm
    ) && runtime.slot_kind != RuntimeSlotKind::DosBox
    {
        raw_combined_args
            .iter()
            .map(|a| {
                translate_arg_to_windows(
                    a,
                    &layout.merged_dir,
                    runtime.winepath_bin.as_deref(),
                    !opts.dry_run,
                )
            })
            .collect()
    } else {
        raw_combined_args
    };

    let command_bin = runtime.effective_binary_str();
    let command_args = build_engine_command_args(
        manifest,
        runtime.slot_kind,
        &entrypoint,
        &wine_entrypoint,
        effective_vdesk.as_deref(),
        &translated_args,
    )?;

    let plan = LaunchPlan {
        package: manifest.package.name.clone(),
        version: manifest.package.version.clone(),
        engine: manifest.engine,
        runtime: runtime.clone(),
        prefix_dir: layout.merged_dir.clone(),
        overlay_strategy,
        casefold_strategy,
        graphics,
        virtual_desktop: effective_vdesk,
        working_dir: working_dir.clone(),
        entrypoint: entrypoint.clone(),
        wine_entrypoint,
        command_bin,
        command_args,
        translated_args,
        com_ports,
        dll_overrides,
        env,
        compat_reg_preview,
        extra_reg_path: extra_reg_path.clone(),
        reset_prefix: opts.reset_prefix,
    };

    if opts.dry_run {
        // Dry-run validates path resolution and plan generation, but doesn't require
        // the actual entrypoint file to exist (useful for planning/inspection).
        return Ok((plan, None));
    }

    // Live execution: require resolved runtime binary, apply registry patches idempotently, and run.
    let Some(ref bin_path) = runtime.binary_path else {
        if let Some(mut prep) = prepared {
            prep.teardown();
        }
        bail!(
            "runtime binary '{}' not found for engine {} (slot '{}'). Run `exe2deb-run doctor` for details.",
            runtime.fallback_binary_hint,
            manifest.engine,
            runtime.slot_name
        );
    };

    let uses_wine_reg = matches!(manifest.engine, EngineKind::WineOverlay | EngineKind::Otvdm)
        && runtime.slot_kind != RuntimeSlotKind::DosBox
        && !is_dosbox_binary(bin_path);

    if uses_wine_reg && let Some(ref mut prep) = prepared {
        let winearch = plan
            .env
            .get("WINEARCH")
            .map(String::as_str)
            .or(runtime.winearch.as_deref());
        if let Err(err) = apply_reg_idempotent(
            bin_path,
            &prep.layout.merged_dir,
            &mut prep.meta,
            &prep.layout.meta_path,
            "compat",
            &plan.compat_reg_preview,
            winearch,
        ) {
            prep.teardown();
            return Err(err);
        }
        if let Some(ref reg_file) = extra_reg_path {
            let content = std::fs::read_to_string(reg_file)
                .with_context(|| format!("failed to read '{}'", reg_file.display()))?;
            if let Err(err) = apply_reg_idempotent(
                bin_path,
                &prep.layout.merged_dir,
                &mut prep.meta,
                &prep.layout.meta_path,
                "install",
                &content,
                winearch,
            ) {
                prep.teardown();
                return Err(err);
            }
        }
    }

    let exec_res = Command::new(bin_path)
        .args(&plan.command_args)
        .current_dir(&plan.working_dir)
        .envs(&plan.env)
        .status()
        .with_context(|| format!("failed to execute '{}'", bin_path.display()));

    if uses_wine_reg && let Some(ref ws) = runtime.wineserver_bin {
        let _ = Command::new(ws)
            .arg("-w")
            .env("WINEPREFIX", &plan.prefix_dir)
            .output();
    }

    if let Some(mut prep) = prepared {
        prep.teardown();
    }

    let status = exec_res?;
    Ok((plan, Some(status)))
}

fn default_working_dir_from_entrypoint(
    manifest: &AppManifest,
    manifest_path: &Path,
    prefix_dir: &Path,
    app_root: &Path,
) -> PathBuf {
    resolve_entrypoint(manifest, manifest_path, prefix_dir)
        .ok()
        .and_then(|(ep_host, _)| ep_host.parent().map(Path::to_path_buf))
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| app_root.to_path_buf())
}

fn is_dosbox_binary(bin_path: &Path) -> bool {
    bin_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().starts_with("dosbox"))
}

fn build_engine_command_args(
    manifest: &AppManifest,
    slot_kind: RuntimeSlotKind,
    entrypoint: &Path,
    wine_entrypoint: &str,
    vdesk: Option<&str>,
    translated_args: &[String],
) -> Result<Vec<String>> {
    let mut args = Vec::new();
    match manifest.engine {
        EngineKind::WineOverlay => {
            if let Some(vd) = vdesk {
                args.extend(format_virtual_desktop_args(&manifest.package.name, vd)?);
            }
            args.push(wine_entrypoint.to_string());
            args.extend(translated_args.iter().cloned());
        }
        EngineKind::DosBox => {
            args.push("-exit".to_string());
            args.push(entrypoint.display().to_string());
            args.extend(translated_args.iter().cloned());
        }
        EngineKind::Otvdm => {
            if slot_kind == RuntimeSlotKind::DosBox {
                args.push("-exit".to_string());
                args.push(entrypoint.display().to_string());
            } else {
                args.push(wine_entrypoint.to_string());
            }
            args.extend(translated_args.iter().cloned());
        }
        EngineKind::VmRemoteApp => {
            args.push(format!("/app:program:{wine_entrypoint}"));
            // Properly escape args for Windows cmd.exe / xfreerdp
            for arg in translated_args {
                args.push(escape_windows_cmd_arg(&arg));
            }
        }
        EngineKind::NativeElectron | EngineKind::NativeDotnet | EngineKind::NativePython => {
            args.push(entrypoint.display().to_string());
            args.extend(translated_args.iter().cloned());
        }
        EngineKind::NativeJava => {
            args.push("-jar".to_string());
            args.push(entrypoint.display().to_string());
            args.extend(translated_args.iter().cloned());
        }
    }
    Ok(args)
}
