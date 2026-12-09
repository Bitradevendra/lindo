use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::casefold::{
    CasefoldStrategy, apply_kernel_chattr_f, configure_casefold, detect_casefold_strategy,
    find_binary_in_path, unmount_fuse_dir,
};

pub const PREFIX_META_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OverlayStrategy {
    FuseOverlayFs,
    CiopfsOverlay,
    ReflinkCopy,
    HardlinkTree,
    FullCopy,
}

impl fmt::Display for OverlayStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::FuseOverlayFs => "fuse-overlayfs",
            Self::CiopfsOverlay => "ciopfs-overlay",
            Self::ReflinkCopy => "reflink-copy",
            Self::HardlinkTree => "hardlink-tree",
            Self::FullCopy => "full-copy",
        };
        f.write_str(label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixRoots {
    pub base_root: PathBuf,
    pub prefix_root: PathBuf,
    pub cache_root: PathBuf,
}

impl PrefixRoots {
    pub fn resolve() -> Self {
        let data_dir = resolve_user_data_dir();
        let base_root = std::env::var_os("EXE2DEB_BASE_ROOT")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let system_bases = PathBuf::from("/opt/exe2deb-core/bases");
                if system_bases.is_dir() && is_dir_writable(&system_bases) {
                    system_bases
                } else {
                    data_dir.join("bases")
                }
            });

        let prefix_root = std::env::var_os("EXE2DEB_PREFIX_ROOT")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("prefixes"));

        let cache_root = std::env::var_os("EXE2DEB_CACHE_ROOT")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(resolve_user_cache_dir);

        Self {
            base_root,
            prefix_root,
            cache_root,
        }
    }

    /// Resolve the shared base prefix path for `slot`, falling back to `/opt/exe2deb-core/bases/<slot>`
    /// as a read-only base if present and the user base does not exist.
    pub fn resolve_base_dir_for_read(&self, slot: &str) -> PathBuf {
        let primary = self.base_root.join(slot);
        if primary.is_dir() {
            return primary;
        }
        if std::env::var_os("EXE2DEB_BASE_ROOT").is_none() {
            let system_ro = PathBuf::from("/opt/exe2deb-core/bases").join(slot);
            if system_ro.is_dir() {
                return system_ro;
            }
        }
        primary
    }

    pub fn alternate_prefix_roots(&self) -> Vec<PathBuf> {
        let mut out = vec![self.prefix_root.clone()];
        if std::env::var_os("EXE2DEB_PREFIX_ROOT").is_none() {
            let sys = PathBuf::from("/var/lib/exe2deb/prefixes");
            if sys != self.prefix_root && sys.is_dir() {
                out.push(sys);
            }
        }
        out
    }
}

fn resolve_user_data_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("exe2deb");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".local/share/exe2deb");
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(local).join("exe2deb");
    }
    std::env::temp_dir().join("exe2deb-data")
}

fn resolve_user_cache_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("exe2deb");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".cache/exe2deb");
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(local).join("exe2deb/cache");
    }
    std::env::temp_dir().join("exe2deb-cache")
}

fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".exe2deb_write_probe_{}", std::process::id()));
    if std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&probe)
        .is_ok()
    {
        let _ = std::fs::remove_file(&probe);
        true
    } else {
        false
    }
}

/// Validate a Debian package name (`^[a-z0-9][a-z0-9+.-]+$`, len >= 2, no `/`, `\`, `..`).
pub fn validate_pkg_name(name: &str) -> Result<()> {
    if name.contains('\0') || name.contains('/') || name.contains('\\') || name.contains("..") {
        bail!("invalid package name '{}': path separators or '..' forbidden", name);
    }
    let bytes = name.as_bytes();
    if bytes.len() < 2 {
        bail!(
            "invalid package name '{}': must be at least 2 characters",
            name
        );
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        bail!(
            "invalid package name '{}': must start with [a-z0-9]",
            name
        );
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')) {
            bail!(
                "invalid package name '{}': illegal character '{}'",
                name,
                b as char
            );
        }
    }
    Ok(())
}

/// Validate a runtime slot name (`[A-Za-z0-9._-]+`, no `/`, `\`, `..`).
pub fn validate_slot_name(slot: &str) -> Result<()> {
    if slot.is_empty()
        || slot.contains('\0')
        || slot.contains('/')
        || slot.contains('\\')
        || slot.contains("..")
    {
        bail!("invalid runtime slot name '{}'", slot);
    }
    if !slot
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!("invalid runtime slot name '{}': illegal characters", slot);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolPaths {
    pub root: PathBuf,
    pub dxvk_cache: PathBuf,
    pub mono: PathBuf,
    pub gecko: PathBuf,
    pub fonts: PathBuf,
}

/// Ensure shared profile pooling directories exist (`dxvk_cache`, `mono`, `gecko`, `fonts`).
pub fn ensure_profile_pool(roots: &PrefixRoots) -> Result<PoolPaths> {
    let root = roots.cache_root.join("pool");
    let dxvk_cache = root.join("dxvk_cache");
    let mono = root.join("mono");
    let gecko = root.join("gecko");
    let fonts = root.join("fonts");
    for d in [&dxvk_cache, &mono, &gecko, &fonts] {
        std::fs::create_dir_all(d)
            .with_context(|| format!("failed to create pool directory '{}'", d.display()))?;
    }
    Ok(PoolPaths {
        root,
        dxvk_cache,
        mono,
        gecko,
        fonts,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixMeta {
    pub schema_version: u32,
    pub package: String,
    pub slot: String,
    pub strategy: OverlayStrategy,
    pub casefold_strategy: CasefoldStrategy,
    pub machine_guid: String,
    pub dpapi_seed: String,
    #[serde(default)]
    pub applied_reg_checksums: BTreeMap<String, String>,
    #[serde(default)]
    pub mounted_by_runner: bool,
}

impl PrefixMeta {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read prefix metadata '{}'", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("corrupt prefix metadata '{}'", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)
            .with_context(|| format!("failed to write prefix metadata '{}'", path.display()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixLayout {
    pub pkg: String,
    pub slot: String,
    pub base_dir: PathBuf,
    pub app_root: PathBuf,
    pub upper_dir: PathBuf,
    pub work_dir: PathBuf,
    pub merged_dir: PathBuf,
    pub casefold_shadow_dir: PathBuf,
    pub meta_path: PathBuf,
}

impl PrefixLayout {
    pub fn for_pkg(pkg: &str, slot: &str, roots: &PrefixRoots) -> Result<Self> {
        validate_pkg_name(pkg)?;
        validate_slot_name(slot)?;
        let base_dir = roots.resolve_base_dir_for_read(slot);
        let app_root = roots.prefix_root.join(pkg);
        Ok(Self {
            pkg: pkg.to_string(),
            slot: slot.to_string(),
            base_dir,
            upper_dir: app_root.join("upper"),
            work_dir: app_root.join("work"),
            merged_dir: app_root.join("prefix"),
            casefold_shadow_dir: app_root.join("casefold_shadow"),
            meta_path: app_root.join("prefix_meta.json"),
            app_root,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedPrefix {
    pub layout: PrefixLayout,
    pub meta: PrefixMeta,
    pub pool: PoolPaths,
    pub mounted_now: bool,
}

impl PreparedPrefix {
    /// Cleanly unmount FUSE layers (if mounted during this session) on teardown.
    pub fn teardown(&mut self) {
        self.teardown_with(unmount_fuse_dir, is_mountpoint);
    }

    pub fn teardown_with<U, M>(&mut self, unmount_fn: U, is_mountpoint_fn: M)
    where
        U: FnOnce(&Path) -> Result<()>,
        M: FnOnce(&Path) -> bool,
    {
        if self.mounted_now && is_mountpoint_fn(&self.layout.merged_dir) {
            let _ = unmount_fn(&self.layout.merged_dir);
            self.mounted_now = false;
            self.meta.mounted_by_runner = false;
            let _ = self.meta.save(&self.layout.meta_path);
        }
    }
}

impl Drop for PreparedPrefix {
    fn drop(&mut self) {
        // Best-effort unmount on drop (panic, SIGKILL, early return)
        if self.mounted_now {
            let _ = unmount_fuse_dir(&self.layout.merged_dir);
            self.mounted_now = false;
            self.meta.mounted_by_runner = false;
            let _ = self.meta.save(&self.layout.meta_path);
        }
    }
}

/// Generate a cryptographically random UUIDv4-formatted MachineGuid & DPAPI seed for a newly created prefix.
pub fn generate_machine_identity(_pkg: &str) -> (String, String) {
    // Use getrandom for cryptographic entropy (falls back to /dev/urandom on Unix)
    let mut guid_bytes = [0u8; 16];
    let mut seed_bytes = [0u8; 16];
    getrandom::getrandom(&mut guid_bytes).unwrap_or_else(|_| {
        // Fallback: use system time + PID as last resort
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let pid = std::process::id() as u64;
        let h = nanos ^ (pid as u128);
        for i in 0..16 {
            guid_bytes[i] = (h >> (i * 8)) as u8;
            seed_bytes[i] = (h.rotate_left(13) >> (i * 8)) as u8;
        }
    });
    getrandom::getrandom(&mut seed_bytes).ok(); // best effort

    // Set UUIDv4 version (4) and variant (RFC 4122)
    guid_bytes[6] = (guid_bytes[6] & 0x0f) | 0x40; // version 4
    guid_bytes[8] = (guid_bytes[8] & 0x3f) | 0x80; // variant 10

    let guid = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid_bytes[0], guid_bytes[1], guid_bytes[2], guid_bytes[3],
        guid_bytes[4], guid_bytes[5], guid_bytes[6], guid_bytes[7],
        guid_bytes[8], guid_bytes[9], guid_bytes[10], guid_bytes[11],
        guid_bytes[12], guid_bytes[13], guid_bytes[14], guid_bytes[15]
    );
    let seed = hex::encode(seed_bytes);
    (guid, seed)
}

/// Returns `true` when `rel_path` inside a Wine prefix is a mutable hive/user directory
/// that MUST NEVER be hardlinked to the shared read-only base.
pub fn is_mutable_wine_path(rel_path: &Path) -> bool {
    let normalized = rel_path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    if matches!(
        normalized.as_str(),
        "system.reg" | "user.reg" | "userdef.reg" | ".update-timestamp"
    ) {
        return true;
    }
    normalized == "drive_c/users"
        || normalized.starts_with("drive_c/users/")
        || normalized == "dosdevices"
        || normalized.starts_with("dosdevices/")
}

fn has_dev_fuse() -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new("/dev/fuse").exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuseMountOutcome {
    MountedNow,
    AlreadyMounted,
    Unavailable,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn unescape_proc_mounts_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'3').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let decoded = ((bytes[i + 1] - b'0') << 6)
                | ((bytes[i + 2] - b'0') << 3)
                | (bytes[i + 3] - b'0');
            out.push(decoded);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_proc_mounts_contains(mounts_text: &str, target: &Path) -> bool {
    let target_canon = std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let target_str = target_canon.to_string_lossy();
    mounts_text
        .lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .any(|mp| unescape_proc_mounts_field(mp) == target_str.as_ref())
}

pub fn is_mountpoint(dir: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(mounts) = std::fs::read_to_string("/proc/self/mounts") else {
            return false;
        };
        parse_proc_mounts_contains(&mounts, dir)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
        false
    }
}

pub fn try_fuse_overlayfs_inner<F, M>(
    layout: &PrefixLayout,
    has_dev_fuse_fn: F,
    is_mountpoint_fn: M,
) -> Result<FuseMountOutcome>
where
    F: FnOnce() -> bool,
    M: FnOnce(&Path) -> bool,
{
    if std::env::var("EXE2DEB_DISABLE_FUSE_OVERLAYFS").as_deref() == Ok("1") {
        return Ok(FuseMountOutcome::Unavailable);
    }
    if !layout.base_dir.is_dir() || !has_dev_fuse_fn() {
        return Ok(FuseMountOutcome::Unavailable);
    }
    let Some(fuse_bin) = find_binary_in_path("fuse-overlayfs") else {
        return Ok(FuseMountOutcome::Unavailable);
    };

    std::fs::create_dir_all(&layout.upper_dir)?;
    std::fs::create_dir_all(&layout.work_dir)?;
    std::fs::create_dir_all(&layout.merged_dir)?;

    if is_mountpoint_fn(&layout.merged_dir) {
        return Ok(FuseMountOutcome::AlreadyMounted);
    }

    let opts = format!(
        "lowerdir={},upperdir={},workdir={}",
        layout.base_dir.display(),
        layout.upper_dir.display(),
        layout.work_dir.display()
    );
    let out = Command::new(&fuse_bin)
        .arg("-o")
        .arg(&opts)
        .arg(&layout.merged_dir)
        .output()
        .with_context(|| format!("failed to run '{}'", fuse_bin.display()))?;

    if out.status.success() {
        Ok(FuseMountOutcome::MountedNow)
    } else {
        Ok(FuseMountOutcome::Unavailable)
    }
}

fn try_fuse_overlayfs(layout: &PrefixLayout) -> Result<FuseMountOutcome> {
    try_fuse_overlayfs_inner(layout, has_dev_fuse, is_mountpoint)
}

fn try_ciopfs_overlay(layout: &PrefixLayout) -> Result<FuseMountOutcome> {
    if std::env::var("EXE2DEB_DISABLE_CIOPFS").as_deref() == Ok("1") {
        return Ok(FuseMountOutcome::Unavailable);
    }
    if !layout.base_dir.is_dir() || !has_dev_fuse() {
        return Ok(FuseMountOutcome::Unavailable);
    }
    let Some(ciopfs_bin) = find_binary_in_path("ciopfs") else {
        return Ok(FuseMountOutcome::Unavailable);
    };

    std::fs::create_dir_all(&layout.upper_dir)?;
    std::fs::create_dir_all(&layout.work_dir)?;
    std::fs::create_dir_all(&layout.merged_dir)?;

    // ciopfs needs a dedicated backing directory (separate from overlayfs upper/work)
    // This directory holds the actual files; ciopfs presents a case-insensitive view at merged_dir
    let ciopfs_backing = layout.app_root.join("ciopfs_backing");
    
    // Check if already initialized (persistent across launches)
    let already_initialized = ciopfs_backing.join("drive_c").is_dir();

    if is_mountpoint(&layout.merged_dir) {
        return Ok(FuseMountOutcome::AlreadyMounted);
    }

    // Initialize backing dir with base_dir contents ONLY on first mount
    // Don't copy mutable Wine registry hives (system.reg, user.reg, userdef.reg) from base_dir
    if !already_initialized {
        std::fs::create_dir_all(&ciopfs_backing)?;
        if layout.base_dir.is_dir() {
            copy_dir_no_symlinks_filtered(&layout.base_dir, &ciopfs_backing)?;
        }
    }

    let out = Command::new(&ciopfs_bin)
        .arg(&ciopfs_backing)
        .arg(&layout.merged_dir)
        .output()
        .with_context(|| format!("failed to run '{}'", ciopfs_bin.display()))?;

    if out.status.success() {
        Ok(FuseMountOutcome::MountedNow)
    } else {
        Ok(FuseMountOutcome::Unavailable)
    }
}

/// Copy directory tree without following symlinks, skipping mutable Wine registry hives
fn copy_dir_no_symlinks_filtered(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in WalkDir::new(src).follow_links(false) {
        let entry = entry?;
        if entry.file_type().is_symlink() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(src) else {
            continue;
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        
        // Skip mutable Wine registry hives and user data directories
        let rel_str = rel.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        if rel_str == "system.reg" 
            || rel_str == "user.reg" 
            || rel_str == "userdef.reg"
            || rel_str == ".update-timestamp"
            || rel_str.starts_with("drive_c/users/") {
            continue;
        }
        
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            std::fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p)?;
            }
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn probe_reflink_support(dir: &Path) -> bool {
    if std::env::var("EXE2DEB_DISABLE_REFLINK").as_deref() == Ok("1") {
        return false;
    }
    let Some(cp_bin) = find_binary_in_path("cp") else {
        return false;
    };
    let src = dir.join(format!(".exe2deb_reflink_src_{}", std::process::id()));
    let dst = dir.join(format!(".exe2deb_reflink_dst_{}", std::process::id()));
    if std::fs::write(&src, b"reflink-probe").is_err() {
        return false;
    }
    let ok = Command::new(&cp_bin)
        .args(["--reflink=always"])
        .arg(&src)
        .arg(&dst)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&dst);
    ok
}

fn try_reflink_copy(layout: &PrefixLayout) -> Result<bool> {
    if !layout.base_dir.is_dir() {
        return Ok(false);
    }
    std::fs::create_dir_all(&layout.app_root)?;
    if !probe_reflink_support(&layout.app_root) {
        return Ok(false);
    }
    let Some(cp_bin) = find_binary_in_path("cp") else {
        return Ok(false);
    };
    std::fs::create_dir_all(&layout.merged_dir)?;
    let src_dot = layout.base_dir.join(".");
    let out = Command::new(&cp_bin)
        .args(["--reflink=auto", "-a"])
        .arg(&src_dot)
        .arg(&layout.merged_dir)
        .output()
        .with_context(|| format!("failed to invoke '{}'", cp_bin.display()))?;
    Ok(out.status.success())
}

/// Pure-Rust hardlink tree materializer: hardlinks immutable base files while ALWAYS copying
/// mutable Wine registry hives and `drive_c/users` as independent writable files.
pub fn materialize_hardlink_tree(base_dir: &Path, merged_dir: &Path) -> Result<bool> {
    materialize_hardlink_tree_with(base_dir, merged_dir, |src, dst| {
        std::fs::hard_link(src, dst)
    })
}

pub fn materialize_hardlink_tree_with<F>(
    base_dir: &Path,
    merged_dir: &Path,
    mut hard_link_fn: F,
) -> Result<bool>
where
    F: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    if std::env::var("EXE2DEB_DISABLE_HARDLINK").as_deref() == Ok("1") {
        return Ok(false);
    }
    if !base_dir.is_dir() {
        return Ok(false);
    }
    std::fs::create_dir_all(merged_dir)?;

    let mut any_hardlinks = false;
    for entry_res in WalkDir::new(base_dir).follow_links(false) {
        let entry = entry_res.context("failed walking base prefix for hardlink tree")?;
        let rel = entry.path().strip_prefix(base_dir)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let dst = merged_dir.join(rel);
        if entry.file_type().is_dir() {
            std::fs::create_dir_all(&dst)?;
            continue;
        }
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if entry.file_type().is_symlink() {
            if !dst.exists() && std::fs::symlink_metadata(&dst).is_err() {
                copy_symlink_or_file(entry.path(), &dst)?;
            }
            continue;
        }
        if dst.exists() || std::fs::symlink_metadata(&dst).is_ok() {
            continue;
        }
        if is_mutable_wine_path(rel) {
            std::fs::copy(entry.path(), &dst).with_context(|| {
                format!(
                    "failed to copy mutable Wine file '{}' -> '{}'",
                    entry.path().display(),
                    dst.display()
                )
            })?;
        } else {
            match hard_link_fn(entry.path(), &dst) {
                Ok(()) => { any_hardlinks = true; }
                Err(e) => {
                    // If first hardlink fails with EXDEV (cross-device), abort entire tree for FullCopy fallback
                    // After at least one hardlink succeeds, fall back per-file
                    let is_exdev = e.raw_os_error() == Some(libc::EXDEV);
                    if is_exdev && !any_hardlinks {
                        return Ok(false);
                    }
                    if is_exdev {
                        std::fs::copy(entry.path(), &dst)?;
                    } else {
                        // Other error (permission, etc.) - propagate
                        return Err(e.into());
                    }
                }
            }
        }
    }

    Ok(true)
}

/// Pure-Rust recursive full-copy fallback from `base_dir` (if present) into `merged_dir`.
pub fn materialize_full_copy(base_dir: Option<&Path>, merged_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(merged_dir)?;
    let Some(base) = base_dir else {
        return Ok(());
    };
    if !base.is_dir() {
        return Ok(());
    }
    for entry_res in WalkDir::new(base).follow_links(false) {
        let entry = entry_res.context("failed walking base prefix for full copy")?;
        let rel = entry.path().strip_prefix(base)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let dst = merged_dir.join(rel);
        if entry.file_type().is_dir() {
            std::fs::create_dir_all(&dst)?;
        } else if entry.file_type().is_symlink() {
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if !dst.exists() && std::fs::symlink_metadata(&dst).is_err() {
                copy_symlink_or_file(entry.path(), &dst)?;
            }
        } else {
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if std::fs::symlink_metadata(&dst).is_err() {
                std::fs::copy(entry.path(), &dst).with_context(|| {
                    format!(
                        "failed copying '{}' -> '{}'",
                        entry.path().display(),
                        dst.display()
                    )
                })?;
            }
        }
    }
    Ok(())
}

/// Copy directory tree without following symlinks (skips symlinks entirely).
/// Used for initializing ciopfs backing directory from base prefix.
fn copy_dir_no_symlinks(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in WalkDir::new(src).follow_links(false) {
        let entry = entry?;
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
            std::fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p)?;
            }
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn copy_symlink_or_file(src: &Path, dst: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let target = std::fs::read_link(src)?;
        std::os::unix::fs::symlink(target, dst)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        if src.is_file() {
            std::fs::copy(src, dst)?;
        }
        Ok(())
    }
}

fn ensure_wine_prefix_skeleton(merged_dir: &Path) -> Result<()> {
    for rel in [
        "drive_c/windows/system32",
        "drive_c/windows/Temp",
        "drive_c/Program Files",
        "drive_c/users/Public",
        "dosdevices",
    ] {
        std::fs::create_dir_all(merged_dir.join(rel))?;
    }
    #[cfg(unix)]
    {
        let c_drive = merged_dir.join("dosdevices/c:");
        if std::fs::symlink_metadata(&c_drive).is_err() {
            let _ = std::os::unix::fs::symlink("../drive_c", &c_drive);
        }
        let z_drive = merged_dir.join("dosdevices/z:");
        if std::fs::symlink_metadata(&z_drive).is_err() {
            let _ = std::os::unix::fs::symlink("/", &z_drive);
        }
    }
    Ok(())
}

/// Detect the highest-priority available overlay strategy for `layout` without mutating state (for `--dry-run`).
pub fn predict_overlay_strategy(layout: &PrefixLayout) -> OverlayStrategy {
    if let Ok(forced) = std::env::var("EXE2DEB_OVERLAY_STRATEGY") {
        match forced.trim().to_ascii_lowercase().as_str() {
            "fuse-overlayfs" | "fuse" => return OverlayStrategy::FuseOverlayFs,
            "ciopfs" | "ciopfs-overlay" => return OverlayStrategy::CiopfsOverlay,
            "reflink" | "reflink-copy" => return OverlayStrategy::ReflinkCopy,
            "hardlink" | "hardlink-tree" => return OverlayStrategy::HardlinkTree,
            "copy" | "full-copy" => return OverlayStrategy::FullCopy,
            _ => {}
        }
    }

    if std::env::var("EXE2DEB_DISABLE_FUSE_OVERLAYFS").as_deref() != Ok("1")
        && layout.base_dir.is_dir()
        && has_dev_fuse()
        && find_binary_in_path("fuse-overlayfs").is_some()
    {
        return OverlayStrategy::FuseOverlayFs;
    }

    if std::env::var("EXE2DEB_DISABLE_CIOPFS").as_deref() != Ok("1")
        && layout.base_dir.is_dir()
        && has_dev_fuse()
        && find_binary_in_path("ciopfs").is_some()
    {
        return OverlayStrategy::CiopfsOverlay;
    }

    let reflink_probe_dir = if layout.app_root.is_dir() {
        Some(layout.app_root.as_path())
    } else {
        layout.app_root.parent().filter(|p| p.is_dir())
    };
    if layout.base_dir.is_dir()
        && find_binary_in_path("cp").is_some()
        && std::env::var("EXE2DEB_DISABLE_REFLINK").as_deref() != Ok("1")
        && reflink_probe_dir.is_some_and(probe_reflink_support)
    {
        return OverlayStrategy::ReflinkCopy;
    }

    if layout.base_dir.is_dir()
        && std::env::var("EXE2DEB_DISABLE_HARDLINK").as_deref() != Ok("1")
    {
        return OverlayStrategy::HardlinkTree;
    }

    OverlayStrategy::FullCopy
}

fn precreate_empty_drive_c_with_casefold(merged_dir: &Path) -> Result<Option<CasefoldStrategy>> {
    let drive_c = merged_dir.join("drive_c");
    
    // Ensure parent directory exists
    std::fs::create_dir_all(merged_dir)?;
    
    // Create drive_c if it doesn't exist
    if !drive_c.exists() {
        std::fs::create_dir(&drive_c)
            .with_context(|| format!("failed to create '{}'", drive_c.display()))?;
    }
    
    // Probe and apply chattr +F directly on drive_c if empty and supported
    if drive_c.is_dir() && std::fs::read_dir(&drive_c)?.next().is_none()
        && detect_casefold_strategy(&drive_c) == CasefoldStrategy::KernelChattrF
        && apply_kernel_chattr_f(&drive_c)?
    {
        return Ok(Some(CasefoldStrategy::KernelChattrF));
    }
    
    Ok(None)
}

/// Prepare (or reuse) a per-app isolated Wine prefix overlay and casefold configuration.
pub fn prepare_prefix(
    pkg: &str,
    slot: &str,
    roots: &PrefixRoots,
    reset_first: bool,
) -> Result<PreparedPrefix> {
    let layout = PrefixLayout::for_pkg(pkg, slot, roots)?;
    if reset_first && layout.app_root.exists() {
        reset_prefix(pkg, roots)?;
    }

    std::fs::create_dir_all(&layout.app_root)
        .with_context(|| format!("failed to create prefix root '{}'", layout.app_root.display()))?;
    let pool = ensure_profile_pool(roots)?;

    let existing_meta = if layout.meta_path.is_file() {
        PrefixMeta::load(&layout.meta_path).ok()
    } else {
        None
    };

    let mut mounted_now = false;
    let mut early_casefold: Option<CasefoldStrategy> = None;
    let forced = std::env::var("EXE2DEB_OVERLAY_STRATEGY")
        .ok()
        .map(|v| v.trim().to_ascii_lowercase());

    let strategy = if let Some(ref mode) = forced {
        match mode.as_str() {
            "fuse-overlayfs" | "fuse" => match try_fuse_overlayfs(&layout)? {
                FuseMountOutcome::MountedNow => {
                    mounted_now = true;
                    OverlayStrategy::FuseOverlayFs
                }
                FuseMountOutcome::AlreadyMounted => OverlayStrategy::FuseOverlayFs,
                FuseMountOutcome::Unavailable => {
                    early_casefold = precreate_empty_drive_c_with_casefold(&layout.merged_dir)?;
                    match try_ciopfs_overlay(&layout)? {
                        FuseMountOutcome::MountedNow => {
                            mounted_now = true;
                            OverlayStrategy::CiopfsOverlay
                        }
                        FuseMountOutcome::AlreadyMounted => OverlayStrategy::CiopfsOverlay,
                        FuseMountOutcome::Unavailable => {
                            materialize_full_copy(Some(&layout.base_dir), &layout.merged_dir)?;
                            OverlayStrategy::FullCopy
                        }
                    }
                }
            },
            "ciopfs" | "ciopfs-overlay" => {
                early_casefold = precreate_empty_drive_c_with_casefold(&layout.merged_dir)?;
                match try_ciopfs_overlay(&layout)? {
                    FuseMountOutcome::MountedNow => {
                        mounted_now = true;
                        OverlayStrategy::CiopfsOverlay
                    }
                    FuseMountOutcome::AlreadyMounted => OverlayStrategy::CiopfsOverlay,
                    FuseMountOutcome::Unavailable => {
                        materialize_full_copy(Some(&layout.base_dir), &layout.merged_dir)?;
                        OverlayStrategy::FullCopy
                    }
                }
            },
            "reflink" | "reflink-copy" => {
                early_casefold = precreate_empty_drive_c_with_casefold(&layout.merged_dir)?;
                if try_reflink_copy(&layout)? {
                    OverlayStrategy::ReflinkCopy
                } else {
                    materialize_full_copy(Some(&layout.base_dir), &layout.merged_dir)?;
                    OverlayStrategy::FullCopy
                }
            }
            "hardlink" | "hardlink-tree" => {
                early_casefold = precreate_empty_drive_c_with_casefold(&layout.merged_dir)?;
                if materialize_hardlink_tree(&layout.base_dir, &layout.merged_dir)? {
                    OverlayStrategy::HardlinkTree
                } else {
                    materialize_full_copy(Some(&layout.base_dir), &layout.merged_dir)?;
                    OverlayStrategy::FullCopy
                }
            }
            _ => {
                early_casefold = precreate_empty_drive_c_with_casefold(&layout.merged_dir)?;
                materialize_full_copy(Some(&layout.base_dir), &layout.merged_dir)?;
                OverlayStrategy::FullCopy
            }
        }
    } else if existing_meta
        .as_ref()
        .is_some_and(|m| m.strategy == OverlayStrategy::FullCopy && layout.merged_dir.is_dir())
    {
        early_casefold = precreate_empty_drive_c_with_casefold(&layout.merged_dir)?;
        materialize_full_copy(Some(&layout.base_dir), &layout.merged_dir)?;
        OverlayStrategy::FullCopy
    } else {
        match try_fuse_overlayfs(&layout)? {
            FuseMountOutcome::MountedNow => {
                mounted_now = true;
                OverlayStrategy::FuseOverlayFs
            }
            FuseMountOutcome::AlreadyMounted => OverlayStrategy::FuseOverlayFs,
            FuseMountOutcome::Unavailable => {
                early_casefold = precreate_empty_drive_c_with_casefold(&layout.merged_dir)?;
                match try_ciopfs_overlay(&layout)? {
                    FuseMountOutcome::MountedNow => {
                        mounted_now = true;
                        OverlayStrategy::CiopfsOverlay
                    }
                    FuseMountOutcome::AlreadyMounted => OverlayStrategy::CiopfsOverlay,
                    FuseMountOutcome::Unavailable => {
                        if (existing_meta.as_ref().is_some_and(|m| {
                            m.strategy == OverlayStrategy::ReflinkCopy && layout.merged_dir.is_dir()
                        })) || try_reflink_copy(&layout)?
                        {
                            OverlayStrategy::ReflinkCopy
                        } else if (existing_meta.as_ref().is_some_and(|m| {
                            m.strategy == OverlayStrategy::HardlinkTree && layout.merged_dir.is_dir()
                        })) || materialize_hardlink_tree(&layout.base_dir, &layout.merged_dir)?
                        {
                            OverlayStrategy::HardlinkTree
                        } else {
                            materialize_full_copy(Some(&layout.base_dir), &layout.merged_dir)?;
                            OverlayStrategy::FullCopy
                        }
                    }
                }
            }
        }
    };

    ensure_wine_prefix_skeleton(&layout.merged_dir)?;

    let drive_c = layout.merged_dir.join("drive_c");
    let casefold_strategy = if let Some(cf) = early_casefold {
        cf
    } else if existing_meta
        .as_ref()
        .is_some_and(|m| m.casefold_strategy == CasefoldStrategy::KernelChattrF)
        && drive_c.is_dir()
    {
        CasefoldStrategy::KernelChattrF
    } else {
        configure_casefold(&drive_c, Some(&layout.casefold_shadow_dir), None)?.strategy
    };

    let meta = match existing_meta {
        Some(mut m) => {
            m.strategy = strategy;
            m.slot = slot.to_string();
            m.casefold_strategy = casefold_strategy;
            m.mounted_by_runner = if strategy == OverlayStrategy::FuseOverlayFs || strategy == OverlayStrategy::CiopfsOverlay {
                m.mounted_by_runner || mounted_now
            } else {
                false
            };
            m
        }
        None => {
            let (machine_guid, dpapi_seed) = generate_machine_identity(pkg);
            PrefixMeta {
                schema_version: PREFIX_META_SCHEMA_VERSION,
                package: pkg.to_string(),
                slot: slot.to_string(),
                strategy,
                casefold_strategy,
                machine_guid,
                dpapi_seed,
                applied_reg_checksums: BTreeMap::new(),
                mounted_by_runner: mounted_now,
            }
        }
    };

    // Ensure mounted_by_runner is tracked for CiopfsOverlay too
    let mut meta = meta;
    if strategy == OverlayStrategy::CiopfsOverlay {
        meta.mounted_by_runner = mounted_now;
    }
    meta.save(&layout.meta_path)?;

    Ok(PreparedPrefix {
        layout,
        meta,
        pool,
        mounted_now,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseInitReport {
    pub slot: String,
    pub base_dir: PathBuf,
    pub wine_bin: PathBuf,
    pub winearch: String,
    pub initialized: bool,
}

/// Initialize or update a shared read-only Wine base prefix for `slot`.
pub fn init_base(
    wine_bin_override: Option<&Path>,
    slot: &str,
    roots: &PrefixRoots,
) -> Result<BaseInitReport> {
    validate_slot_name(slot)?;

    let wine_bin = resolve_wine_bin_for_init(wine_bin_override, slot)?;
    let base_dir = roots.base_root.join(slot);
    std::fs::create_dir_all(&base_dir)
        .with_context(|| format!("failed to create base prefix dir '{}'", base_dir.display()))?;

    let winearch = if slot == "legacy-i386" {
        "win32"
    } else {
        "win64"
    };

    let status = Command::new(&wine_bin)
        .args(["wineboot", "--init"])
        .env("WINEPREFIX", &base_dir)
        .env("WINEARCH", winearch)
        .env("WINEDEBUG", "-all")
        .output()
        .with_context(|| format!("failed to run '{}' wineboot --init", wine_bin.display()))?;

    if !status.status.success() {
        let stderr = String::from_utf8_lossy(&status.stderr);
        bail!(
            "wineboot --init failed for slot '{}' ({}): {}",
            slot,
            status.status,
            stderr.trim()
        );
    }

    if let Some(wineserver) = wine_bin.parent().map(|p| p.join("wineserver"))
        && wineserver.is_file()
    {
        let _ = Command::new(wineserver)
            .arg("-w")
            .env("WINEPREFIX", &base_dir)
            .output();
    }

    let report = BaseInitReport {
        slot: slot.to_string(),
        base_dir: base_dir.clone(),
        wine_bin,
        winearch: winearch.to_string(),
        initialized: true,
    };
    let meta_json = serde_json::to_string_pretty(&report)?;
    std::fs::write(base_dir.join("base.json"), meta_json)?;

    Ok(report)
}

fn resolve_wine_bin_for_init(override_path: Option<&Path>, slot: &str) -> Result<PathBuf> {
    if let Some(p) = override_path {
        if !p.is_file() {
            bail!(
                "specified --wine-bin '{}' does not exist or is not a file",
                p.display()
            );
        }
        return Ok(p.to_path_buf());
    }
    if let Some(env_bin) = std::env::var_os("EXE2DEB_WINE_BIN").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(env_bin);
        if p.is_file() {
            return Ok(p);
        }
        bail!(
            "EXE2DEB_WINE_BIN '{}' does not exist or is not a file",
            p.display()
        );
    }
    let slot_candidate = PathBuf::from(format!("/opt/exe2deb-core/slots/{slot}/bin/wine"));
    if slot_candidate.is_file() {
        return Ok(slot_candidate);
    }
    for cand in ["wine", "wine64"] {
        if let Some(found) = find_binary_in_path(cand) {
            return Ok(found);
        }
    }
    bail!(
        "Wine binary not found for slot '{}' (checked /opt/exe2deb-core/slots/{}/bin/wine, EXE2DEB_WINE_BIN, and PATH for wine/wine64). Install wine or pass --wine-bin <path>.",
        slot,
        slot
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixStatusEntry {
    pub package: String,
    pub path: PathBuf,
    pub slot: String,
    pub strategy: Option<OverlayStrategy>,
    pub casefold_strategy: Option<CasefoldStrategy>,
    pub machine_guid: Option<String>,
    pub initialized: bool,
    pub mounted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseSlotStatus {
    pub slot: String,
    pub path: PathBuf,
    pub initialized: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    pub base_root: PathBuf,
    pub prefix_root: PathBuf,
    pub bases: Vec<BaseSlotStatus>,
    pub prefixes: Vec<PrefixStatusEntry>,
}

/// Inspect initialized base slots and per-app prefix states.
/// If `pkg` is `Some`, validates `pkg` and returns an error if the prefix is not found.
pub fn status(pkg: Option<&str>, roots: &PrefixRoots) -> Result<StatusReport> {
    if let Some(name) = pkg {
        validate_pkg_name(name)?;
    }

    let mut bases = Vec::new();
    for base_parent in collect_base_roots(roots) {
        if let Ok(rd) = std::fs::read_dir(&base_parent) {
            for entry in rd.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let slot = entry.file_name().to_string_lossy().to_string();
                    let initialized = path.join("base.json").is_file()
                        || path.join("system.reg").is_file()
                        || path.join("drive_c").is_dir();
                    bases.push(BaseSlotStatus {
                        slot,
                        path,
                        initialized,
                    });
                }
            }
        }
    }
    bases.sort_by(|a, b| a.slot.cmp(&b.slot));

    let mut prefixes = Vec::new();
    for pref_root in roots.alternate_prefix_roots() {
        if let Ok(rd) = std::fs::read_dir(&pref_root) {
            for entry in rd.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with('.') {
                    continue;
                }
                if let Some(filter) = pkg
                    && name != filter
                {
                    continue;
                }
                let meta = PrefixMeta::load(&path.join("prefix_meta.json")).ok();
                let merged = path.join("prefix");
                let initialized =
                    meta.is_some() || merged.join("drive_c").is_dir() || path.join("upper").is_dir();
                prefixes.push(PrefixStatusEntry {
                    package: name,
                    slot: meta
                        .as_ref()
                        .map(|m| m.slot.clone())
                        .unwrap_or_else(|| "default".to_string()),
                    strategy: meta.as_ref().map(|m| m.strategy),
                    casefold_strategy: meta.as_ref().map(|m| m.casefold_strategy),
                    machine_guid: meta.as_ref().map(|m| m.machine_guid.clone()),
                    mounted: is_mountpoint(&merged),
                    initialized,
                    path,
                });
            }
        }
    }
    prefixes.sort_by(|a, b| a.package.cmp(&b.package));

    if let Some(target) = pkg
        && prefixes.is_empty()
    {
        bail!("prefix for package '{}' not found", target);
    }

    Ok(StatusReport {
        base_root: roots.base_root.clone(),
        prefix_root: roots.prefix_root.clone(),
        bases,
        prefixes,
    })
}

fn collect_base_roots(roots: &PrefixRoots) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if roots.base_root.is_dir() {
        out.push(roots.base_root.clone());
    }
    if std::env::var_os("EXE2DEB_BASE_ROOT").is_none() {
        let sys = PathBuf::from("/opt/exe2deb-core/bases");
        if sys != roots.base_root && sys.is_dir() {
            out.push(sys);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetReport {
    pub package: String,
    pub removed_path: PathBuf,
    pub unmounted_fuse: bool,
}

/// Reset (delete) ONLY the per-app mutable overlay/prefix directory for `pkg`.
/// Never touches any shared base prefix or `/opt/exe2deb-core`.
pub fn reset_prefix(pkg: &str, roots: &PrefixRoots) -> Result<ResetReport> {
    validate_pkg_name(pkg)?;

    let mut target_app_root = None;
    for root in roots.alternate_prefix_roots() {
        let cand = root.join(pkg);
        if cand.exists() {
            target_app_root = Some((root, cand));
            break;
        }
    }

    let Some((chosen_root, app_root)) = target_app_root else {
        bail!("prefix for package '{}' not found", pkg);
    };

    // Strict containment safety checks: never delete shared base or /opt/exe2deb-core.
    let canon_root = std::fs::canonicalize(&chosen_root).unwrap_or(chosen_root);
    let canon_target = std::fs::canonicalize(&app_root).unwrap_or_else(|_| app_root.clone());
    let canon_base = std::fs::canonicalize(&roots.base_root)
        .unwrap_or_else(|_| roots.base_root.clone());

    if !canon_target.starts_with(&canon_root) || canon_target == canon_root {
        bail!(
            "refusing to reset '{}': outside prefix root '{}'",
            canon_target.display(),
            canon_root.display()
        );
    }
    if canon_target == canon_base || canon_target.starts_with(&canon_base) {
        bail!(
            "refusing to reset '{}': overlaps shared base prefix '{}'",
            canon_target.display(),
            canon_base.display()
        );
    }
    let target_str = canon_target.to_string_lossy();
    if target_str == "/opt/exe2deb-core" || target_str.starts_with("/opt/exe2deb-core/") {
        bail!(
            "refusing to reset '{}': shared /opt/exe2deb-core is protected",
            canon_target.display()
        );
    }

    let merged_dir = app_root.join("prefix");
    let mut unmounted_fuse = false;
    if merged_dir.is_dir() && is_mountpoint(&merged_dir) {
        unmount_fuse_dir(&merged_dir)?;
        unmounted_fuse = true;
    }

    std::fs::remove_dir_all(&app_root)
        .with_context(|| format!("failed to remove per-app prefix '{}'", app_root.display()))?;

    Ok(ResetReport {
        package: pkg.to_string(),
        removed_path: app_root,
        unmounted_fuse,
    })
}
