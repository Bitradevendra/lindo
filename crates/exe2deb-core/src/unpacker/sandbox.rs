use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::engines::ConvertOptions;
use crate::error::{Exe2DebError, Result};
use crate::model::{BinaryArch, BinaryFormat, InspectionReport, InstallerKind};
use crate::unpacker::{
    RegEntrySpec, RegValueKind, UnpackResult, UnpackedShortcut, lnk, sanitize_rel_path,
    select_primary_entrypoint, write_sanitized_file,
};

const DEFAULT_SILENT_TIMEOUT_SECS: u64 = 120;
const DEFAULT_INTERACTIVE_TIMEOUT_SECS: u64 = 600;
const MAX_CAPTURE_FILE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SandboxConfig {
    pub silent_timeout: Duration,
    pub interactive_timeout: Duration,
    pub allow_interactive: bool,
    pub arch: BinaryArch,
    pub xvfb_bin: Option<PathBuf>,
    pub wine_bin: Option<PathBuf>,
    pub wineserver_bin: Option<PathBuf>,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        let silent_secs = std::env::var("EXE2DEB_SANDBOX_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&s| s > 0)
            .unwrap_or(DEFAULT_SILENT_TIMEOUT_SECS);
        let interactive_secs = std::env::var("EXE2DEB_SANDBOX_INTERACTIVE_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&s| s > 0)
            .unwrap_or(DEFAULT_INTERACTIVE_TIMEOUT_SECS);

        Self {
            silent_timeout: Duration::from_secs(silent_secs),
            interactive_timeout: Duration::from_secs(interactive_secs),
            allow_interactive: false,
            arch: BinaryArch::X86_64,
            xvfb_bin: None,
            wine_bin: None,
            wineserver_bin: None,
        }
    }
}

impl SandboxConfig {
    pub fn from_convert_options(opts: &ConvertOptions, report: &InspectionReport) -> Self {
        let mut cfg = Self {
            allow_interactive: opts.interactive,
            arch: report.arch,
            ..Self::default()
        };
        if opts.runtime_slot.as_deref().is_some_and(|s| s.trim().eq_ignore_ascii_case("legacy-i386")) {
            cfg.arch = BinaryArch::X86;
        }
        cfg
    }
}

#[derive(Debug, Clone)]
pub struct SandboxToolPaths {
    pub xvfb: Option<PathBuf>,
    pub wine: PathBuf,
    pub wineserver: Option<PathBuf>,
}

pub trait XvfbSession {
    fn display(&self) -> u32;
}

#[derive(Debug, Clone)]
pub struct SandboxExecOutcome {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
}

pub trait SandboxRunner {
    fn start_xvfb(&self, xvfb_bin: &Path, display: u32) -> Result<Box<dyn XvfbSession>>;

    #[allow(clippy::too_many_arguments)]
    fn run_wine_command(
        &self,
        wine_bin: &Path,
        wineserver_bin: Option<&Path>,
        prefix_dir: &Path,
        display: Option<u32>,
        winearch: &str,
        args: &[String],
        timeout: Duration,
    ) -> Result<SandboxExecOutcome>;
}

pub struct OsSandboxRunner;

struct OsXvfbSession {
    display: u32,
    child: Child,
}

impl XvfbSession for OsXvfbSession {
    fn display(&self) -> u32 {
        self.display
    }
}

impl Drop for OsXvfbSession {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn is_shim_allowed() -> bool {
    std::env::var("EXE2DEB_SANDBOX_ALLOW_SHIM").as_deref() == Ok("1")
}

fn is_executable_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|m| (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn find_binary_in_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for name in names {
            let direct = dir.join(name);
            if is_executable_file(&direct) {
                return Some(direct);
            }
            #[cfg(windows)]
            if !name.to_ascii_lowercase().ends_with(".exe") {
                let with_exe = dir.join(format!("{name}.exe"));
                if is_executable_file(&with_exe) {
                    return Some(with_exe);
                }
            }
        }
    }
    None
}

pub fn discover_sandbox_tools(config: &SandboxConfig) -> Result<SandboxToolPaths> {
    if !cfg!(target_os = "linux") && !is_shim_allowed() {
        return Err(Exe2DebError::Unsupported(format!(
            "Dynamic sandbox capture (--sandbox) requires a Linux host with `Xvfb` and `wine` (current OS: {}); install `xvfb` and `wine` on Linux or run inside WSL2",
            std::env::consts::OS
        )));
    }

    let need_xvfb = !config.allow_interactive || std::env::var_os("DISPLAY").is_none();
    let xvfb = config
        .xvfb_bin
        .clone()
        .filter(|p| is_executable_file(p))
        .or_else(|| find_binary_in_path(&["Xvfb"]));
    if need_xvfb && xvfb.is_none() {
        return Err(Exe2DebError::ExternalTool {
            tool: "Xvfb".to_string(),
            detail: "Dynamic sandbox capture requires `Xvfb` and `wine` on Linux; `Xvfb` was not found in PATH (install via `sudo apt install xvfb wine`)".to_string(),
        });
    }

    let wine = config
        .wine_bin
        .clone()
        .filter(|p| is_executable_file(p))
        .or_else(|| find_binary_in_path(&["wine", "wine64"]))
        .ok_or_else(|| Exe2DebError::ExternalTool {
            tool: "wine".to_string(),
            detail: "Dynamic sandbox capture requires `wine` and `Xvfb` on Linux; `wine` was not found in PATH (install via `sudo apt install xvfb wine`)".to_string(),
        })?;

    let wineserver = config
        .wineserver_bin
        .clone()
        .filter(|p| is_executable_file(p))
        .or_else(|| find_binary_in_path(&["wineserver"]));

    Ok(SandboxToolPaths {
        xvfb,
        wine,
        wineserver,
    })
}

fn find_free_x_display() -> u32 {
    for d in 99..=299u32 {
        let lock = PathBuf::from(format!("/tmp/.X{d}-lock"));
        let sock = PathBuf::from(format!("/tmp/.X11-unix/X{d}"));
        if !lock.exists() && !sock.exists() {
            return d;
        }
    }
    199
}

impl SandboxRunner for OsSandboxRunner {
    fn start_xvfb(&self, xvfb_bin: &Path, display: u32) -> Result<Box<dyn XvfbSession>> {
        let disp_arg = format!(":{display}");
        let mut child = Command::new(xvfb_bin)
            .args([&disp_arg, "-screen", "0", "1280x1024x24", "-nolisten", "tcp"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| Exe2DebError::ExternalTool {
                tool: "Xvfb".to_string(),
                detail: format!("failed to spawn '{}': {e}", xvfb_bin.display()),
            })?;

        let sock_path = PathBuf::from(format!("/tmp/.X11-unix/X{display}"));
        let shim_mode = is_shim_allowed();
        let start = Instant::now();
        let deadline = start + Duration::from_secs(3);

        loop {
            if let Some(status) = child.try_wait().map_err(|e| Exe2DebError::ExternalTool {
                tool: "Xvfb".to_string(),
                detail: format!("failed polling Xvfb: {e}"),
            })? {
                let mut err_text = String::new();
                if let Some(mut se) = child.stderr.take() {
                    let _ = se.read_to_string(&mut err_text);
                }
                return Err(Exe2DebError::ExternalTool {
                    tool: "Xvfb".to_string(),
                    detail: format!(
                        "Xvfb :{display} exited prematurely ({status}): {}",
                        err_text.trim()
                    ),
                });
            }

            if sock_path.exists() {
                return Ok(Box::new(OsXvfbSession { display, child }));
            }

            if shim_mode && start.elapsed() >= Duration::from_millis(150) {
                // Re-check child liveness right before accepting shim session to avoid cold-start exit races
                if let Some(status) = child.try_wait().map_err(|e| Exe2DebError::ExternalTool {
                    tool: "Xvfb".to_string(),
                    detail: format!("failed polling Xvfb: {e}"),
                })? {
                    let mut err_text = String::new();
                    if let Some(mut se) = child.stderr.take() {
                        let _ = se.read_to_string(&mut err_text);
                    }
                    return Err(Exe2DebError::ExternalTool {
                        tool: "Xvfb".to_string(),
                        detail: format!(
                            "Xvfb :{display} exited prematurely ({status}): {}",
                            err_text.trim()
                        ),
                    });
                }
                return Ok(Box::new(OsXvfbSession { display, child }));
            }

            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Exe2DebError::ExternalTool {
                    tool: "Xvfb".to_string(),
                    detail: format!(
                        "timed out waiting for Xvfb display :{display} socket '{}'",
                        sock_path.display()
                    ),
                });
            }

            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn run_wine_command(
        &self,
        wine_bin: &Path,
        wineserver_bin: Option<&Path>,
        prefix_dir: &Path,
        display: Option<u32>,
        winearch: &str,
        args: &[String],
        timeout: Duration,
    ) -> Result<SandboxExecOutcome> {
        std::fs::create_dir_all(prefix_dir).map_err(|e| Exe2DebError::io_path(prefix_dir, e))?;
        let sandbox_home = prefix_dir
            .parent()
            .unwrap_or(prefix_dir)
            .join("sandbox_home");
        let xdg_data = sandbox_home.join("data");
        let xdg_config = sandbox_home.join("config");
        let xdg_cache = sandbox_home.join("cache");
        for d in [&sandbox_home, &xdg_data, &xdg_config, &xdg_cache] {
            std::fs::create_dir_all(d).map_err(|e| Exe2DebError::io_path(d, e))?;
        }

        let stdout_log_path = sandbox_home.join("last_stdout.log");
        let stderr_log_path = sandbox_home.join("last_stderr.log");
        let stdout_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&stdout_log_path)
            .map_err(|e| Exe2DebError::io_path(&stdout_log_path, e))?;
        let stderr_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&stderr_log_path)
            .map_err(|e| Exe2DebError::io_path(&stderr_log_path, e))?;

        let mut cmd = Command::new(wine_bin);
        cmd.args(args)
            .env("WINEPREFIX", prefix_dir)
            .env("WINEARCH", winearch)
            .env("WINEDEBUG", "-all")
            .env("WINEDLLOVERRIDES", "mscoree,mshtml=,winemenubuilder.exe=")
            .env("__COMPAT_LAYER", "RunAsInvoker")
            .env("WINETRICKS_SUPER_QUIET", "1")
            .env("HOME", &sandbox_home)
            .env("XDG_DATA_HOME", &xdg_data)
            .env("XDG_CONFIG_HOME", &xdg_config)
            .env("XDG_CACHE_HOME", &xdg_cache)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file));

        if let Some(disp) = display {
            cmd.env("DISPLAY", format!(":{disp}"));
        }

        let mut child = cmd.spawn().map_err(|e| Exe2DebError::ExternalTool {
            tool: "wine".to_string(),
            detail: format!("failed to spawn '{}': {e}", wine_bin.display()),
        })?;

        let start = Instant::now();
        let mut timed_out = false;
        let mut exit_code: Option<i32> = None;

        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    exit_code = status.code();
                    break;
                }
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        timed_out = true;
                        let _ = child.kill();
                        let _ = child.wait();
                        if let Some(ws) = wineserver_bin {
                            let _ = Command::new(ws)
                                .arg("-k")
                                .env("WINEPREFIX", prefix_dir)
                                .env("WINEARCH", winearch)
                                .env("HOME", &sandbox_home)
                                .stdin(Stdio::null())
                                .stdout(Stdio::null())
                                .stderr(Stdio::null())
                                .status();
                        }
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Exe2DebError::ExternalTool {
                        tool: "wine".to_string(),
                        detail: format!("failed waiting on wine process: {e}"),
                    });
                }
            }
        }

        // Wait for stub/web-installer child processes via `wineserver -w`
        if !timed_out
            && let Some(ws) = wineserver_bin
        {
            let remaining = timeout.saturating_sub(start.elapsed());
            let settle_budget = remaining.max(Duration::from_secs(5).min(timeout));
            if let Ok(mut ws_child) = Command::new(ws)
                .arg("-w")
                .env("WINEPREFIX", prefix_dir)
                .env("WINEARCH", winearch)
                .env("HOME", &sandbox_home)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                let ws_start = Instant::now();
                loop {
                    match ws_child.try_wait() {
                        Ok(Some(_)) => break,
                        Ok(None) => {
                            if ws_start.elapsed() >= settle_budget {
                                timed_out = true;
                                let _ = ws_child.kill();
                                let _ = ws_child.wait();
                                let _ = Command::new(ws)
                                    .arg("-k")
                                    .env("WINEPREFIX", prefix_dir)
                                    .env("WINEARCH", winearch)
                                    .env("HOME", &sandbox_home)
                                    .stdin(Stdio::null())
                                    .stdout(Stdio::null())
                                    .stderr(Stdio::null())
                                    .status();
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        let stdout = read_truncated_log(&stdout_log_path, 64 * 1024);
        let stderr = read_truncated_log(&stderr_log_path, 64 * 1024);

        Ok(SandboxExecOutcome {
            exit_code,
            timed_out,
            stdout,
            stderr,
        })
    }
}

fn read_truncated_log(path: &Path, max_bytes: usize) -> String {
    let Ok(mut f) = std::fs::File::open(path) else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = f.by_ref().take(max_bytes as u64).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).to_string()
}

pub fn to_wine_z_path(path: &Path) -> String {
    let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = abs.to_string_lossy();
    let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    if trimmed.starts_with('/') {
        format!("Z:{}", trimmed.replace('/', "\\"))
    } else if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
        trimmed.replace('/', "\\")
    } else {
        format!("Z:\\{}", trimmed.replace('/', "\\"))
    }
}

pub fn silent_flag_candidates(
    installer_kind: &InstallerKind,
    input_path: &Path,
) -> Vec<Vec<String>> {
    let is_msi = matches!(installer_kind, InstallerKind::Msi)
        || input_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("msi"));

    if is_msi {
        return vec![
            vec!["/qn".to_string(), "/norestart".to_string()],
            vec!["/quiet".to_string(), "/norestart".to_string()],
            vec!["/passive".to_string(), "/norestart".to_string()],
        ];
    }

    let mut raw: Vec<Vec<String>> = match installer_kind {
        InstallerKind::Nsis { silent_flags, .. } => {
            let mut v = Vec::new();
            if !silent_flags.is_empty() {
                v.push(silent_flags.clone());
            } else {
                v.push(vec!["/S".to_string()]);
            }
            v.extend([
                vec![
                    "/VERYSILENT".to_string(),
                    "/SUPPRESSMSGBOXES".to_string(),
                    "/NORESTART".to_string(),
                    "/SP-".to_string(),
                ],
                vec![
                    "/SILENT".to_string(),
                    "/SUPPRESSMSGBOXES".to_string(),
                    "/NORESTART".to_string(),
                ],
                vec!["/quiet".to_string(), "/norestart".to_string()],
                vec!["/qn".to_string(), "/norestart".to_string()],
            ]);
            v
        }
        InstallerKind::InnoSetup { .. } => vec![
            vec![
                "/VERYSILENT".to_string(),
                "/SUPPRESSMSGBOXES".to_string(),
                "/NORESTART".to_string(),
                "/SP-".to_string(),
            ],
            vec![
                "/SILENT".to_string(),
                "/SUPPRESSMSGBOXES".to_string(),
                "/NORESTART".to_string(),
            ],
            vec!["/S".to_string()],
            vec!["/quiet".to_string(), "/norestart".to_string()],
            vec!["/qn".to_string(), "/norestart".to_string()],
        ],
        InstallerKind::WixBurn { .. } => vec![
            vec!["/quiet".to_string(), "/norestart".to_string()],
            vec!["/passive".to_string(), "/norestart".to_string()],
            vec!["/S".to_string()],
            vec![
                "/VERYSILENT".to_string(),
                "/SUPPRESSMSGBOXES".to_string(),
                "/NORESTART".to_string(),
                "/SP-".to_string(),
            ],
            vec!["/qn".to_string(), "/norestart".to_string()],
        ],
        InstallerKind::InstallShield { .. } => vec![
            vec!["/s".to_string(), r#"/v"/qn""#.to_string()],
            vec!["/s".to_string()],
            vec!["/S".to_string()],
            vec!["/SILENT".to_string(), "/NORESTART".to_string()],
            vec!["/quiet".to_string(), "/norestart".to_string()],
        ],
        _ => vec![
            vec!["/S".to_string()],
            vec![
                "/VERYSILENT".to_string(),
                "/SUPPRESSMSGBOXES".to_string(),
                "/NORESTART".to_string(),
                "/SP-".to_string(),
            ],
            vec!["/SILENT".to_string(), "/NORESTART".to_string()],
            vec!["/quiet".to_string(), "/norestart".to_string()],
            vec!["/qn".to_string(), "/norestart".to_string()],
        ],
    };

    let mut deduped = Vec::new();
    let mut seen = BTreeSet::new();
    for cand in raw.drain(..) {
        if seen.insert(cand.clone()) {
            deduped.push(cand);
        }
    }
    deduped
}

fn build_installer_wine_args(
    installer_kind: &InstallerKind,
    input_path: &Path,
    flags: &[String],
) -> Vec<String> {
    let win_input = to_wine_z_path(input_path);
    let is_msi = matches!(installer_kind, InstallerKind::Msi)
        || input_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("msi"));

    if is_msi {
        let mut args = vec!["msiexec".to_string(), "/i".to_string(), win_input];
        args.extend(flags.iter().cloned());
        args
    } else {
        let mut args = vec![win_input];
        args.extend(flags.iter().cloned());
        args
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsFileFingerprint {
    pub size: u64,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, Default)]
pub struct FsSnapshot {
    pub files: BTreeMap<PathBuf, FsFileFingerprint>,
}

const WATCHED_TOP_DIRS: &[&str] = &[
    "program files",
    "program files (x86)",
    "programdata",
    "users",
    "appdata",
];

fn is_sandbox_noise_rel(rel_fwd_lower: &str) -> bool {
    let fname = rel_fwd_lower.rsplit('/').next().unwrap_or(rel_fwd_lower);
    if fname.ends_with(".tmp") || fname == "thumbs.db" || fname == "desktop.ini" {
        return true;
    }
    let anchored = format!("/{rel_fwd_lower}");
    anchored.contains("/appdata/local/temp/")
        || anchored.contains("/windows/temp/")
        || anchored.contains("/inetcache/")
        || anchored.contains("/cryptneturlcache/")
        || anchored.contains("/appdata/roaming/microsoft/windows/recent/")
        || anchored.contains("/programdata/microsoft/windows/wer/")
}

fn has_symlink_ancestor(root: &Path, target: &Path) -> bool {
    let Ok(rel) = target.strip_prefix(root) else {
        return true;
    };
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => return true,
            Err(_) => return true,
            _ => {}
        }
    }
    false
}

fn hash_file_bounded(path: &Path) -> Result<FsFileFingerprint> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| Exe2DebError::io_path(path, e))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Exe2DebError::Unpack {
            backend: "sandbox".to_string(),
            detail: format!("refusing to read non-regular or symlink file '{}'", path.display()),
        });
    }
    let size = meta.len();
    if size > MAX_CAPTURE_FILE_BYTES {
        return Err(Exe2DebError::Unpack {
            backend: "sandbox".to_string(),
            detail: format!("captured file '{}' exceeds {} bytes", path.display(), MAX_CAPTURE_FILE_BYTES),
        });
    }
    let mut file = std::fs::File::open(path).map_err(|e| Exe2DebError::io_path(path, e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| Exe2DebError::io_path(path, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(FsFileFingerprint { size, sha256: digest })
}

pub fn snapshot_drive_c(drive_c: &Path) -> Result<FsSnapshot> {
    let mut files = BTreeMap::new();
    if !drive_c.is_dir() {
        return Ok(FsSnapshot { files });
    }

    let entries = std::fs::read_dir(drive_c).map_err(|e| Exe2DebError::io_path(drive_c, e))?;
    let mut top_dirs: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| {
            e.file_type().is_ok_and(|ft| !ft.is_symlink() && ft.is_dir())
                && WATCHED_TOP_DIRS
                    .iter()
                    .any(|w| e.file_name().to_string_lossy().eq_ignore_ascii_case(w))
        })
        .map(|e| e.path())
        .collect();
    top_dirs.sort();

    for top in top_dirs {
        for entry in WalkDir::new(&top).follow_links(false) {
            let Ok(entry) = entry else { continue };
            if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                continue;
            }
            if has_symlink_ancestor(drive_c, entry.path()) {
                continue;
            }
            let Ok(rel_raw) = entry.path().strip_prefix(drive_c) else {
                continue;
            };
            let Some(clean_rel) = sanitize_rel_path(&rel_raw.to_string_lossy()) else {
                continue;
            };
            let rel_fwd_lower = clean_rel.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
            if is_sandbox_noise_rel(&rel_fwd_lower) {
                continue;
            }
            if let Ok(fp) = hash_file_bounded(entry.path()) {
                files.insert(clean_rel, fp);
            }
        }
    }

    Ok(FsSnapshot { files })
}

#[derive(Debug, Clone)]
struct RawCapturedLnk {
    name: String,
    lnk_rel_dir: Option<PathBuf>,
    parsed: lnk::ParsedLnk,
}

#[derive(Debug, Clone)]
pub struct SandboxFsCollect {
    pub extracted_files: Vec<PathBuf>,
    pub shortcuts: Vec<UnpackedShortcut>,
    pub primary_entrypoint: Option<PathBuf>,
    pub folder_name_hint: Option<String>,
    pub payload_count: usize,
    pub warnings: Vec<String>,
}

fn detect_common_install_prefix(payload_rels: &[PathBuf]) -> Option<(usize, String)> {
    if payload_rels.is_empty() {
        return None;
    }

    let first_comps: Vec<String> = payload_rels[0]
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();

    let (prefix_len, folder_idx) = if first_comps.len() >= 3
        && (first_comps[0].eq_ignore_ascii_case("program files")
            || first_comps[0].eq_ignore_ascii_case("program files (x86)")
            || first_comps[0].eq_ignore_ascii_case("programdata"))
        && !first_comps[1].eq_ignore_ascii_case("microsoft")
    {
        (2usize, 1usize)
    } else if first_comps.len() >= 6
        && first_comps[0].eq_ignore_ascii_case("users")
        && first_comps[2].eq_ignore_ascii_case("appdata")
        && first_comps[3].eq_ignore_ascii_case("local")
        && first_comps[4].eq_ignore_ascii_case("programs")
        && !first_comps[5].eq_ignore_ascii_case("common")
    {
        (6usize, 5usize)
    } else if first_comps.len() >= 5
        && first_comps[0].eq_ignore_ascii_case("users")
        && first_comps[2].eq_ignore_ascii_case("appdata")
        && (first_comps[3].eq_ignore_ascii_case("local")
            || first_comps[3].eq_ignore_ascii_case("roaming"))
        && !first_comps[4].eq_ignore_ascii_case("microsoft")
    {
        (5usize, 4usize)
    } else {
        return None;
    };

    if first_comps.len() <= prefix_len {
        return None;
    }
    let expected_prefix = &first_comps[..prefix_len];
    for rel in payload_rels {
        let comps: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .collect();
        if comps.len() <= prefix_len {
            return None;
        }
        for (a, b) in comps[..prefix_len].iter().zip(expected_prefix.iter()) {
            if !a.eq_ignore_ascii_case(b) {
                return None;
            }
        }
    }

    Some((prefix_len, first_comps[folder_idx].clone()))
}

pub fn diff_and_collect_drive_c(
    drive_c: &Path,
    baseline: &FsSnapshot,
    dest_dir: &Path,
    app_name_hint: Option<&str>,
) -> Result<SandboxFsCollect> {
    if !dest_dir.exists() {
        std::fs::create_dir_all(dest_dir).map_err(|e| Exe2DebError::io_path(dest_dir, e))?;
    }

    let post = snapshot_drive_c(drive_c)?;
    let mut changed_payloads: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut captured_lnks: Vec<RawCapturedLnk> = Vec::new();
    let mut warnings = Vec::new();

    for (rel, fp) in &post.files {
        let is_new_or_changed = match baseline.files.get(rel) {
            None => true,
            Some(prev) => prev != fp,
        };
        if !is_new_or_changed {
            continue;
        }

        let abs = drive_c.join(rel);
        if has_symlink_ancestor(drive_c, &abs) {
            warnings.push(format!("Skipped symlink-backed path '{}'", rel.display()));
            continue;
        }

        let is_lnk = rel
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));

        if is_lnk {
            if let Ok(bytes) = std::fs::read(&abs)
                && let Ok(parsed) = lnk::parse_lnk_bytes(&bytes)
            {
                let name = rel
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Shortcut")
                    .to_string();
                let lnk_rel_dir = rel.parent().filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf);
                captured_lnks.push(RawCapturedLnk {
                    name,
                    lnk_rel_dir,
                    parsed,
                });
            }
        } else {
            changed_payloads.push((rel.clone(), abs));
        }
    }

    let payload_rels: Vec<PathBuf> = changed_payloads.iter().map(|(r, _)| r.clone()).collect();
    let common_root = detect_common_install_prefix(&payload_rels);
    let strip_count = common_root.as_ref().map(|(n, _)| *n).unwrap_or(0);
    let folder_name_hint = common_root.map(|(_, folder)| folder);

    let mut extracted_files = Vec::new();
    for (orig_rel, abs) in changed_payloads {
        let target_rel: PathBuf = if strip_count > 0 {
            orig_rel.components().skip(strip_count).collect()
        } else {
            orig_rel.clone()
        };
        let Some(clean_rel) = sanitize_rel_path(&target_rel.to_string_lossy()) else {
            warnings.push(format!(
                "Skipped unsafe relative path '{}'",
                orig_rel.display()
            ));
            continue;
        };
        let bytes = std::fs::read(&abs).map_err(|e| Exe2DebError::io_path(&abs, e))?;
        write_sanitized_file(dest_dir, &clean_rel, &bytes)?;
        extracted_files.push(clean_rel);
    }
    extracted_files.sort();

    let mut shortcuts = Vec::new();
    for raw_lnk in captured_lnks {
        let candidates = [
            raw_lnk.parsed.local_base_path.as_deref(),
            raw_lnk.parsed.relative_path.as_deref(),
            raw_lnk.parsed.env_target.as_deref(),
        ];
        let mut resolved_existing: Option<String> = None;
        let mut fallback_target: Option<String> = None;
        for cand in candidates.into_iter().flatten() {
            if let Some(rel_str) =
                lnk::normalize_shortcut_target(cand, raw_lnk.lnk_rel_dir.as_deref(), dest_dir)
            {
                if dest_dir.join(&rel_str).is_file() {
                    resolved_existing = Some(rel_str);
                    break;
                }
                if fallback_target.is_none() {
                    fallback_target = Some(rel_str);
                }
            }
        }
        let Some(target_rel_path) = resolved_existing.or(fallback_target) else {
            continue;
        };
        let args = raw_lnk
            .parsed
            .arguments
            .as_deref()
            .map(lnk::split_windows_args)
            .unwrap_or_default();
        let working_dir = raw_lnk
            .parsed
            .working_dir
            .as_deref()
            .and_then(|wd| {
                let cleaned = wd.trim().trim_matches('"').replace('\\', "/");
                let parts: Vec<&str> = cleaned
                    .split('/')
                    .filter(|s| !s.is_empty() && *s != ".")
                    .collect();
                for start in 0..parts.len() {
                    let cand = parts[start..].join("/");
                    if let Some(rel) = sanitize_rel_path(&cand)
                        && dest_dir.join(&rel).is_dir()
                    {
                        return Some(rel.to_string_lossy().replace('\\', "/"));
                    }
                }
                None
            });
        let icon_rel_path = raw_lnk
            .parsed
            .icon_location
            .as_deref()
            .or(raw_lnk.parsed.env_icon.as_deref())
            .and_then(|ic| {
                let stripped = ic.rsplit_once(',').map_or(ic, |(p, idx)| {
                    let t = idx.trim();
                    let digits = t.strip_prefix('-').unwrap_or(t);
                    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                        p
                    } else {
                        ic
                    }
                });
                lnk::normalize_shortcut_target(stripped, raw_lnk.lnk_rel_dir.as_deref(), dest_dir)
            });

        shortcuts.push(UnpackedShortcut {
            name: raw_lnk.name,
            target_rel_path,
            args,
            working_dir,
            icon_rel_path,
            description: raw_lnk.parsed.description,
        });
    }
    shortcuts.sort_by(|a, b| a.name.cmp(&b.name));

    let effective_hint = app_name_hint.or(folder_name_hint.as_deref());
    let primary_entrypoint = select_primary_entrypoint(
        dest_dir,
        &extracted_files,
        &shortcuts,
        effective_hint,
    );

    let payload_count = extracted_files.len();
    Ok(SandboxFsCollect {
        extracted_files,
        shortcuts,
        primary_entrypoint,
        folder_name_hint,
        payload_count,
        warnings,
    })
}

#[derive(Debug, Clone, Default)]
pub struct RegSnapshot {
    pub entries: BTreeMap<(String, String, String), RegEntrySpec>,
}

fn unescape_wine_reg_str_inner(raw: &str, preserve_nul: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push(' '),
                Some('r') => out.push(' '),
                Some('t') => out.push('\t'),
                Some('0') => {
                    if preserve_nul {
                        out.push('\0');
                    }
                }
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => break,
            }
        } else if (preserve_nul || ch != '\0') && ch != '\r' && ch != '\n' {
            out.push(ch);
        }
    }
    out
}

fn unescape_wine_reg_str(raw: &str) -> String {
    unescape_wine_reg_str_inner(raw, false)
}

fn parse_quoted_name_and_rhs(line: &str) -> Option<(Option<String>, &str)> {
    if let Some(rhs) = line.strip_prefix("@=") {
        return Some((None, rhs.trim()));
    }
    let rest = line.strip_prefix('"')?;
    let bytes = rest.as_bytes();
    let mut idx = 0usize;
    let mut escaped = false;
    let mut close_idx: Option<usize> = None;
    while idx < bytes.len() {
        if escaped {
            escaped = false;
        } else if bytes[idx] == b'\\' {
            escaped = true;
        } else if bytes[idx] == b'"' {
            close_idx = Some(idx);
            break;
        }
        idx += 1;
    }
    let close = close_idx?;
    let name_raw = &rest[..close];
    let after = rest[close + 1..].trim_start();
    let rhs = after.strip_prefix('=')?.trim();
    let unescaped_name = unescape_wine_reg_str(name_raw);
    if unescaped_name.contains(['\0', '\r', '\n']) {
        return None;
    }
    Some((Some(unescaped_name), rhs))
}

fn decode_hex_bytes_csv(csv: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for part in csv.split(',') {
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(b) = u8::from_str_radix(t, 16) {
            out.push(b);
        }
    }
    out
}

fn decode_utf16le_bytes(raw: &[u8]) -> String {
    let mut units = Vec::with_capacity(raw.len() / 2);
    for chunk in raw.chunks_exact(2) {
        units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    while units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16_lossy(&units)
}

fn decode_utf16le_multisz(raw: &[u8]) -> String {
    let mut units = Vec::with_capacity(raw.len() / 2);
    for chunk in raw.chunks_exact(2) {
        units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    let mut strings = Vec::new();
    let mut cur = Vec::new();
    for u in units {
        if u == 0 {
            if cur.is_empty() {
                break;
            }
            strings.push(String::from_utf16_lossy(&cur));
            cur.clear();
        } else {
            cur.push(u);
        }
    }
    if !cur.is_empty() {
        strings.push(String::from_utf16_lossy(&cur));
    }
    strings.join("\n")
}

fn decode_wine_reg_value(rhs: &str) -> Option<(RegValueKind, String)> {
    let t = rhs.trim();
    if t == "-" {
        return None;
    }
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        let inner = &t[1..t.len() - 1];
        return Some((RegValueKind::Sz, unescape_wine_reg_str(inner)));
    }
    if let Some(hex_val) = t.strip_prefix("dword:").or_else(|| t.strip_prefix("DWORD:")) {
        let cleaned: String = hex_val
            .trim()
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        if cleaned.is_empty() {
            return None;
        }
        return Some((RegValueKind::Dword, format!("0x{cleaned}")));
    }
    if let Some(rest) = t.strip_prefix("str(2):") {
        let inner = rest.trim().strip_prefix('"')?.strip_suffix('"')?;
        return Some((RegValueKind::ExpandSz, unescape_wine_reg_str(inner)));
    }
    if let Some(rest) = t.strip_prefix("str(7):") {
        let inner = rest.trim().strip_prefix('"')?.strip_suffix('"')?;
        let unescaped = unescape_wine_reg_str_inner(inner, true);
        let mut items = Vec::new();
        for seg in unescaped.split('\0') {
            if seg.is_empty() {
                break;
            }
            items.push(seg);
        }
        return Some((RegValueKind::MultiSz, items.join("\n")));
    }
    if let Some(rest) = t.strip_prefix("hex(b):").or_else(|| t.strip_prefix("hex(B):")) {
        let bytes = decode_hex_bytes_csv(rest);
        let mut arr = [0u8; 8];
        for (i, b) in bytes.iter().take(8).enumerate() {
            arr[i] = *b;
        }
        let val = u64::from_le_bytes(arr);
        return Some((RegValueKind::Qword, format!("0x{val:x}")));
    }
    if let Some(rest) = t.strip_prefix("hex(1):") {
        let bytes = decode_hex_bytes_csv(rest);
        return Some((RegValueKind::Sz, decode_utf16le_bytes(&bytes)));
    }
    if let Some(rest) = t.strip_prefix("hex(2):") {
        let bytes = decode_hex_bytes_csv(rest);
        return Some((RegValueKind::ExpandSz, decode_utf16le_bytes(&bytes)));
    }
    if let Some(rest) = t.strip_prefix("hex(7):") {
        let bytes = decode_hex_bytes_csv(rest);
        return Some((RegValueKind::MultiSz, decode_utf16le_multisz(&bytes)));
    }
    if let Some(rest) = t.strip_prefix("hex(3):").or_else(|| t.strip_prefix("hex:")) {
        let bytes = decode_hex_bytes_csv(rest);
        let hex_str = hex::encode(bytes);
        return Some((RegValueKind::Binary, hex_str));
    }
    None
}

pub fn parse_wine_reg_hive(hive_name: &str, content: &str) -> Vec<RegEntrySpec> {
    let mut logical_lines: Vec<String> = Vec::new();
    let mut continuation = String::new();
    let mut in_continuation = false;

    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        if in_continuation {
            let trimmed = line.trim_start();
            if let Some(stripped) = trimmed.strip_suffix('\\') {
                continuation.push_str(stripped);
            } else {
                continuation.push_str(trimmed);
                logical_lines.push(std::mem::take(&mut continuation));
                in_continuation = false;
            }
            continue;
        }

        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with(';')
            || trimmed.starts_with('#')
            || trimmed.starts_with("WINE REGISTRY")
            || trimmed.starts_with("Windows Registry Editor")
        {
            continue;
        }

        if !trimmed.starts_with('[') && let Some(stripped) = line.trim_end().strip_suffix('\\') {
            continuation.push_str(stripped);
            in_continuation = true;
            continue;
        }

        logical_lines.push(trimmed.to_string());
    }
    if in_continuation && !continuation.is_empty() {
        logical_lines.push(continuation);
    }

    let mut entries = Vec::new();
    let mut current_subkey: Option<String> = None;
    let is_userdef = hive_name.eq_ignore_ascii_case("HKU");

    for line in logical_lines {
        if line.starts_with('[') {
            if let Some(end_bracket) = line.rfind(']') {
                let raw_key = &line[1..end_bracket];
                let unescaped = raw_key.replace("\\\\", "\\").trim_matches('\\').to_string();
                if unescaped.is_empty()
                    || unescaped.contains(['[', ']', '\0', '\r', '\n'])
                    || unescaped.chars().any(|c| c.is_control())
                {
                    current_subkey = None;
                    continue;
                }
                let final_key = if is_userdef && !unescaped.to_ascii_uppercase().starts_with(".DEFAULT") {
                    format!(".DEFAULT\\{unescaped}")
                } else {
                    unescaped
                };
                current_subkey = Some(final_key);
            } else {
                current_subkey = None;
            }
            continue;
        }

        let Some(ref subkey) = current_subkey else {
            continue;
        };
        let Some((value_name, rhs)) = parse_quoted_name_and_rhs(&line) else {
            continue;
        };
        let Some((value_type, data)) = decode_wine_reg_value(rhs) else {
            continue;
        };

        entries.push(RegEntrySpec {
            hive: hive_name.to_string(),
            subkey: subkey.clone(),
            value_name,
            value_type,
            data,
        });
    }

    entries
}

pub fn snapshot_wine_registry(prefix_dir: &Path) -> Result<RegSnapshot> {
    let mut entries = BTreeMap::new();
    let hives = [
        ("system.reg", "HKLM"),
        ("user.reg", "HKCU"),
        ("userdef.reg", "HKU"),
    ];
    for (file_name, hive_name) in hives {
        let p = prefix_dir.join(file_name);
        if !p.is_file() {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&p)
            && meta.file_type().is_symlink()
        {
            continue;
        }
        let raw_bytes = std::fs::read(&p).map_err(|e| Exe2DebError::io_path(&p, e))?;
        let text = String::from_utf8_lossy(&raw_bytes);
        for spec in parse_wine_reg_hive(hive_name, &text) {
            let key = (
                spec.hive.to_ascii_uppercase(),
                spec.subkey.to_ascii_lowercase(),
                spec.value_name
                    .as_deref()
                    .unwrap_or("@")
                    .to_ascii_lowercase(),
            );
            entries.insert(key, spec);
        }
    }
    Ok(RegSnapshot { entries })
}

fn is_wine_noise_reg_entry(spec: &RegEntrySpec) -> bool {
    let mut sub_lower = spec.subkey.to_ascii_lowercase();
    if let Some(rest) = sub_lower.strip_prefix(".default\\") {
        sub_lower = rest.to_string();
    }
    let val_lower = spec
        .value_name
        .as_deref()
        .unwrap_or("@")
        .to_ascii_lowercase();

    const NOISE_PREFIXES: &[&str] = &[
        "software\\wine\\temporary",
        "software\\wine\\fileopenhistory",
        "software\\wine\\debug",
        "software\\wine\\drivers",
        "software\\wine\\fonts",
        "software\\microsoft\\cryptography",
        "software\\microsoft\\windows nt\\currentversion\\fontsubstitutes",
        "software\\microsoft\\windows\\currentversion\\explorer\\recentdocs",
        "volatile environment",
        "control\\session manager",
    ];
    if NOISE_PREFIXES
        .iter()
        .any(|p| sub_lower == *p || sub_lower.starts_with(&format!("{p}\\")))
    {
        return true;
    }

    if sub_lower == "control panel\\desktop" && val_lower == "logpixels" {
        return true;
    }

    false
}

pub fn diff_wine_registry(
    baseline: &RegSnapshot,
    post: &RegSnapshot,
) -> (Vec<RegEntrySpec>, Option<String>, Option<String>) {
    let mut delta = Vec::new();
    let mut uninstall_name: Option<String> = None;
    let mut uninstall_version: Option<String> = None;

    for (key, spec) in &post.entries {
        if baseline.entries.get(key) == Some(spec) {
            continue;
        }
        if is_wine_noise_reg_entry(spec) {
            continue;
        }

        let sub_lower = spec.subkey.to_ascii_lowercase();
        if sub_lower.contains("\\microsoft\\windows\\currentversion\\uninstall\\")
            && let Some(ref vname) = spec.value_name
        {
            if vname.eq_ignore_ascii_case("DisplayName") && uninstall_name.is_none() {
                let t = spec.data.trim();
                if !t.is_empty() {
                    uninstall_name = Some(t.to_string());
                }
            } else if vname.eq_ignore_ascii_case("DisplayVersion") && uninstall_version.is_none() {
                let t = spec.data.trim();
                if !t.is_empty() {
                    uninstall_version = Some(t.to_string());
                }
            }
        }

        delta.push(spec.clone());
    }

    (delta, uninstall_name, uninstall_version)
}

fn copy_dir_no_symlinks(src: &Path, dst: &Path, recreate_root: bool) -> Result<()> {
    if recreate_root && dst.exists() {
        std::fs::remove_dir_all(dst).map_err(|e| Exe2DebError::io_path(dst, e))?;
    }
    std::fs::create_dir_all(dst).map_err(|e| Exe2DebError::io_path(dst, e))?;
    for entry in WalkDir::new(src).follow_links(false) {
        let entry = entry.map_err(|e| Exe2DebError::Unpack {
            backend: "sandbox".to_string(),
            detail: format!("failed cloning prefix '{}': {e}", src.display()),
        })?;
        if entry.file_type().is_symlink() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(src) else {
            continue;
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            std::fs::create_dir_all(&target).map_err(|e| Exe2DebError::io_path(&target, e))?;
        } else if entry.file_type().is_file() {
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p).map_err(|e| Exe2DebError::io_path(p, e))?;
            }
            std::fs::copy(entry.path(), &target).map_err(|e| Exe2DebError::io_path(&target, e))?;
        }
    }
    Ok(())
}

pub fn capture_in_sandbox(
    input_path: &Path,
    report: &InspectionReport,
    dest_dir: &Path,
    config: &SandboxConfig,
) -> Result<UnpackResult> {
    let tools = discover_sandbox_tools(config)?;
    let runner = OsSandboxRunner;
    capture_in_sandbox_with_runner(input_path, report, dest_dir, config, &tools, &runner)
}

pub fn capture_in_sandbox_with_runner(
    input_path: &Path,
    report: &InspectionReport,
    dest_dir: &Path,
    config: &SandboxConfig,
    tools: &SandboxToolPaths,
    runner: &dyn SandboxRunner,
) -> Result<UnpackResult> {
    if matches!(
        report.installer_kind,
        InstallerKind::RawArchive { .. }
    ) || report.binary_format == BinaryFormat::Asar
    {
        return Err(Exe2DebError::Unsupported(
            "Dynamic sandbox capture (--sandbox) only applies to PE/MSI installers and executables, not raw archives".to_string(),
        ));
    }

    if !dest_dir.exists() {
        std::fs::create_dir_all(dest_dir).map_err(|e| Exe2DebError::io_path(dest_dir, e))?;
    }

    let sandbox_tmp = tempfile::TempDir::new()?;
    let base_prefix = sandbox_tmp.path().join("prefix_base");
    let work_prefix = sandbox_tmp.path().join("prefix_work");
    std::fs::create_dir_all(&base_prefix).map_err(|e| Exe2DebError::io_path(&base_prefix, e))?;

    let winearch = if config.arch == BinaryArch::X86_16 || config.arch == BinaryArch::X86 {
        "win32"
    } else {
        "win64"
    };

    let xvfb_session: Option<Box<dyn XvfbSession>> = if let Some(ref xvfb_bin) = tools.xvfb {
        if config.allow_interactive && std::env::var_os("DISPLAY").is_some() {
            None
        } else {
            let disp = find_free_x_display();
            Some(runner.start_xvfb(xvfb_bin, disp)?)
        }
    } else {
        None
    };
    let display_num = xvfb_session.as_ref().map(|s| s.display());

    // Initialize clean Wine prefix and snapshot baseline
    let boot_args = vec!["wineboot".to_string(), "--init".to_string()];
    let boot_outcome = runner.run_wine_command(
        &tools.wine,
        tools.wineserver.as_deref(),
        &base_prefix,
        display_num,
        winearch,
        &boot_args,
        config.silent_timeout,
    )?;
    if boot_outcome.timed_out {
        return Err(Exe2DebError::ExternalTool {
            tool: "wine".to_string(),
            detail: "Wine sandbox initialization (`wineboot --init`) timed out".to_string(),
        });
    }

    let base_drive_c = base_prefix.join("drive_c");
    if !base_drive_c.is_dir() {
        return Err(Exe2DebError::Unpack {
            backend: "sandbox".to_string(),
            detail: format!(
                "Wine sandbox initialization failed to create drive_c under '{}'",
                base_prefix.display()
            ),
        });
    }

    let baseline_fs = snapshot_drive_c(&base_drive_c)?;
    let baseline_reg = snapshot_wine_registry(&base_prefix)?;

    let mut warnings = Vec::new();
    let mut attempt_errors = Vec::new();
    let candidates = silent_flag_candidates(&report.installer_kind, input_path);
    let mut chosen_collect: Option<SandboxFsCollect> = None;
    let mut chosen_reg: Vec<RegEntrySpec> = Vec::new();
    let mut uninstall_name: Option<String> = None;
    let mut uninstall_version: Option<String> = None;
    let mut backend_used = String::from("sandbox");

    let mut attempt_stage = tempfile::TempDir::new()?;

    for (idx, flags) in candidates.iter().enumerate() {
        copy_dir_no_symlinks(&base_prefix, &work_prefix, true)?;
        let args = build_installer_wine_args(&report.installer_kind, input_path, flags);
        let outcome = runner.run_wine_command(
            &tools.wine,
            tools.wineserver.as_deref(),
            &work_prefix,
            display_num,
            winearch,
            &args,
            config.silent_timeout,
        )?;

        let status_ok = !outcome.timed_out
            && matches!(outcome.exit_code, Some(0) | Some(3010));
        if outcome.exit_code == Some(3010) {
            warnings.push(
                "Sandbox installer returned exit code 3010 (reboot requested, treated as success)"
                    .to_string(),
            );
        }

        if status_ok {
            let stage_dir = attempt_stage.path().join(format!("attempt_{idx}"));
            let collected = diff_and_collect_drive_c(
                &work_prefix.join("drive_c"),
                &baseline_fs,
                &stage_dir,
                report
                    .pe_metadata
                    .as_ref()
                    .and_then(|m| m.product_name.as_deref()),
            )?;
            if collected.payload_count > 0 {
                let post_reg = snapshot_wine_registry(&work_prefix)?;
                let (reg_delta, u_name, u_ver) = diff_wine_registry(&baseline_reg, &post_reg);
                chosen_reg = reg_delta;
                uninstall_name = u_name;
                uninstall_version = u_ver;
                // Copy staged files into dest_dir without removing dest_dir itself
                copy_dir_no_symlinks(&stage_dir, dest_dir, false)?;
                chosen_collect = Some(collected);
                backend_used = format!("sandbox({})", flags.join(" "));
                break;
            }
            attempt_errors.push(format!("flags {:?} produced 0 payload files", flags));
        } else if outcome.timed_out {
            attempt_errors.push(format!("flags {:?} timed out", flags));
        } else {
            attempt_errors.push(format!(
                "flags {:?} exited with {:?}",
                flags, outcome.exit_code
            ));
        }

        // Fresh temp stage for next attempt
        attempt_stage = tempfile::TempDir::new()?;
    }

    if chosen_collect.is_none() && config.allow_interactive {
        copy_dir_no_symlinks(&base_prefix, &work_prefix, true)?;
        if let Some(disp) = display_num {
            eprintln!(
                "Interactive sandbox capture active on DISPLAY=:{disp}. Complete installation and close the installer window..."
            );
        } else {
            eprintln!(
                "Interactive sandbox capture active on host DISPLAY. Complete installation and close the installer window..."
            );
        }
        let args = build_installer_wine_args(&report.installer_kind, input_path, &[]);
        let outcome = runner.run_wine_command(
            &tools.wine,
            tools.wineserver.as_deref(),
            &work_prefix,
            display_num,
            winearch,
            &args,
            config.interactive_timeout,
        )?;
        if !outcome.timed_out {
            let collected = diff_and_collect_drive_c(
                &work_prefix.join("drive_c"),
                &baseline_fs,
                dest_dir,
                report
                    .pe_metadata
                    .as_ref()
                    .and_then(|m| m.product_name.as_deref()),
            )?;
            if collected.payload_count > 0 {
                let post_reg = snapshot_wine_registry(&work_prefix)?;
                let (reg_delta, u_name, u_ver) = diff_wine_registry(&baseline_reg, &post_reg);
                chosen_reg = reg_delta;
                uninstall_name = u_name;
                uninstall_version = u_ver;
                chosen_collect = Some(collected);
                backend_used = "sandbox(interactive)".to_string();
            }
        } else {
            attempt_errors.push("interactive capture timed out".to_string());
        }
    }

    drop(xvfb_session);

    let collected = chosen_collect.ok_or_else(|| Exe2DebError::Unpack {
        backend: "sandbox".to_string(),
        detail: format!(
            "silent sandbox capture produced no installed application files (tried /S, /VERYSILENT, /SILENT, /quiet, /qn; details: {}); re-run with --interactive for GUI-only or web/stub installers",
            attempt_errors.join("; ")
        ),
    })?;

    warnings.extend(collected.warnings);

    let app_name_hint = uninstall_name
        .or(collected.folder_name_hint)
        .or_else(|| {
            report
                .pe_metadata
                .as_ref()
                .and_then(|m| m.product_name.clone())
        })
        .filter(|s| !s.trim().is_empty());

    let version_hint = uninstall_version
        .or_else(|| {
            report
                .pe_metadata
                .as_ref()
                .and_then(|m| m.file_version.clone().or_else(|| m.product_version.clone()))
        })
        .filter(|s| !s.trim().is_empty());

    // Re-run primary_entrypoint with the resolved app_name_hint if needed
    let primary_entrypoint = collected.primary_entrypoint.or_else(|| {
        select_primary_entrypoint(
            dest_dir,
            &collected.extracted_files,
            &collected.shortcuts,
            app_name_hint.as_deref(),
        )
    });

    Ok(UnpackResult {
        output_dir: dest_dir.to_path_buf(),
        backend_used,
        extracted_files: collected.extracted_files,
        shortcuts: collected.shortcuts,
        registry_entries: chosen_reg,
        app_name_hint,
        version_hint,
        primary_entrypoint,
        warnings,
    })
}
