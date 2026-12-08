use std::collections::BTreeSet;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CasefoldStrategy {
    KernelChattrF,
    SymlinkProjection,
    Ciopfs,
    UserspaceResolver,
}

impl fmt::Display for CasefoldStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::KernelChattrF => "chattr+F",
            Self::SymlinkProjection => "symlink-projection",
            Self::Ciopfs => "ciopfs",
            Self::UserspaceResolver => "userspace-resolver",
        };
        f.write_str(label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymlinkProjectionReport {
    pub source_dir: PathBuf,
    pub shadow_dir: PathBuf,
    pub dirs_created: usize,
    pub links_created: usize,
    pub collisions_skipped: usize,
    #[serde(default)]
    pub symlinks_skipped: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CasefoldLookup {
    Found(PathBuf),
    NotFound,
}

pub fn unicode_eq_ignore_case(a: &str, b: &str) -> bool {
    if a.is_ascii() && b.is_ascii() {
        a.eq_ignore_ascii_case(b)
    } else {
        a.to_lowercase() == b.to_lowercase()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasefoldSetupReport {
    pub strategy: CasefoldStrategy,
    pub target_dir: PathBuf,
    pub shadow_dir: Option<PathBuf>,
    pub mounted_ciopfs: bool,
    pub notes: String,
}

pub fn find_binary_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe_cand = dir.join(format!("{bin}.exe"));
            if exe_cand.is_file() {
                return Some(exe_cand);
            }
        }
    }
    None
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

/// Probe whether `chattr +F` (ext4/f2fs kernel casefold) works on an empty directory under `parent_dir`.
pub fn probe_kernel_chattr_f(parent_dir: &Path) -> bool {
    if std::env::var("EXE2DEB_DISABLE_CHATTR_F").as_deref() == Ok("1") {
        return false;
    }
    let Some(chattr_bin) = find_binary_in_path("chattr") else {
        return false;
    };
    if !parent_dir.is_dir() {
        return false;
    }
    let probe = parent_dir.join(format!(".exe2deb_casefold_probe_{}", std::process::id()));
    if std::fs::create_dir(&probe).is_err() {
        return false;
    }
    let ok = Command::new(&chattr_bin)
        .arg("+F")
        .arg(&probe)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let _ = std::fs::remove_dir_all(&probe);
    ok
}

/// Apply `chattr +F` to an existing empty directory.
pub fn apply_kernel_chattr_f(empty_dir: &Path) -> Result<bool> {
    let Some(chattr_bin) = find_binary_in_path("chattr") else {
        return Ok(false);
    };
    let out = Command::new(&chattr_bin)
        .arg("+F")
        .arg(empty_dir)
        .output()
        .with_context(|| format!("failed to invoke '{}'", chattr_bin.display()))?;
    Ok(out.status.success())
}

/// Detect the best available case-insensitivity strategy for `target_dir` along the 4-tier cascade:
/// 1. `KernelChattrF` (`chattr +F` on ext4/f2fs)
/// 2. `SymlinkProjection` (case-normalized shadow symlink tree)
/// 3. `Ciopfs` (FUSE case-insensitive overlay)
/// 4. `UserspaceResolver` (pure-Rust segment-by-segment case-insensitive path resolver)
pub fn detect_casefold_strategy(target_dir: &Path) -> CasefoldStrategy {
    if let Ok(raw) = std::env::var("EXE2DEB_CASEFOLD_STRATEGY") {
        match raw.trim().to_ascii_lowercase().as_str() {
            "chattr" | "chattr+f" | "kernel" => return CasefoldStrategy::KernelChattrF,
            "symlink" | "symlink-projection" => return CasefoldStrategy::SymlinkProjection,
            "ciopfs" => return CasefoldStrategy::Ciopfs,
            "userspace" | "userspace-resolver" => return CasefoldStrategy::UserspaceResolver,
            _ => {}
        }
    }

    if probe_kernel_chattr_f(target_dir) {
        return CasefoldStrategy::KernelChattrF;
    }

    // Prefer ciopfs over symlink projection when available (more robust, handles renames)
    if find_binary_in_path("ciopfs").is_some() && has_dev_fuse() {
        return CasefoldStrategy::Ciopfs;
    }

    if symlinks_supported() && std::env::var("EXE2DEB_DISABLE_SYMLINK_CASEFOLD").as_deref() != Ok("1")
    {
        return CasefoldStrategy::SymlinkProjection;
    }

    CasefoldStrategy::UserspaceResolver
}

fn symlinks_supported() -> bool {
    #[cfg(unix)]
    {
        true
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Configure case-insensitivity for `source_dir` using the 4-tier cascade, returning the chosen tier.
pub fn configure_casefold(
    source_dir: &Path,
    shadow_dir: Option<&Path>,
    ciopfs_mount_dir: Option<&Path>,
) -> Result<CasefoldSetupReport> {
    let strategy = detect_casefold_strategy(source_dir);
    match strategy {
        CasefoldStrategy::KernelChattrF => {
            if apply_kernel_chattr_f(source_dir)? {
                return Ok(CasefoldSetupReport {
                    strategy: CasefoldStrategy::KernelChattrF,
                    target_dir: source_dir.to_path_buf(),
                    shadow_dir: None,
                    mounted_ciopfs: false,
                    notes: "kernel ext4/f2fs casefold (+F) enabled".to_string(),
                });
            }
            // Fall through to symlink projection if directory wasn't empty or chattr failed.
            if symlinks_supported()
                && let Some(shadow) = shadow_dir
                && source_dir.is_dir()
            {
                let report = build_symlink_projection(source_dir, shadow)?;
                return Ok(CasefoldSetupReport {
                    strategy: CasefoldStrategy::SymlinkProjection,
                    target_dir: source_dir.to_path_buf(),
                    shadow_dir: Some(shadow.to_path_buf()),
                    mounted_ciopfs: false,
                    notes: format!(
                        "symlink projection built ({} links, {} dirs)",
                        report.links_created, report.dirs_created
                    ),
                });
            }
            Ok(CasefoldSetupReport {
                strategy: CasefoldStrategy::UserspaceResolver,
                target_dir: source_dir.to_path_buf(),
                shadow_dir: None,
                mounted_ciopfs: false,
                notes: "userspace case-insensitive path resolver active".to_string(),
            })
        }
        CasefoldStrategy::SymlinkProjection => {
            if let Some(shadow) = shadow_dir
                && source_dir.is_dir()
            {
                let report = build_symlink_projection(source_dir, shadow)?;
                return Ok(CasefoldSetupReport {
                    strategy: CasefoldStrategy::SymlinkProjection,
                    target_dir: source_dir.to_path_buf(),
                    shadow_dir: Some(shadow.to_path_buf()),
                    mounted_ciopfs: false,
                    notes: format!(
                        "symlink projection built ({} links, {} dirs)",
                        report.links_created, report.dirs_created
                    ),
                });
            }
            Ok(CasefoldSetupReport {
                strategy: CasefoldStrategy::SymlinkProjection,
                target_dir: source_dir.to_path_buf(),
                shadow_dir: shadow_dir.map(Path::to_path_buf),
                mounted_ciopfs: false,
                notes: "symlink projection ready".to_string(),
            })
        }
        CasefoldStrategy::Ciopfs => {
            if let Some(mount_dir) = ciopfs_mount_dir
                && mount_ciopfs(source_dir, mount_dir).is_ok()
            {
                return Ok(CasefoldSetupReport {
                    strategy: CasefoldStrategy::Ciopfs,
                    target_dir: mount_dir.to_path_buf(),
                    shadow_dir: None,
                    mounted_ciopfs: true,
                    notes: format!("ciopfs mounted at '{}'", mount_dir.display()),
                });
            }
            Ok(CasefoldSetupReport {
                strategy: CasefoldStrategy::UserspaceResolver,
                target_dir: source_dir.to_path_buf(),
                shadow_dir: None,
                mounted_ciopfs: false,
                notes: "ciopfs unavailable; fell back to userspace case-insensitive resolver"
                    .to_string(),
            })
        }
        CasefoldStrategy::UserspaceResolver => Ok(CasefoldSetupReport {
            strategy: CasefoldStrategy::UserspaceResolver,
            target_dir: source_dir.to_path_buf(),
            shadow_dir: None,
            mounted_ciopfs: false,
            notes: "userspace case-insensitive path resolver active".to_string(),
        }),
    }
}

/// Mount `ciopfs` FUSE layer over `backing_dir` at `mount_dir`.
pub fn mount_ciopfs(backing_dir: &Path, mount_dir: &Path) -> Result<()> {
    let Some(ciopfs_bin) = find_binary_in_path("ciopfs") else {
        bail!("ciopfs binary not found in PATH");
    };
    if !has_dev_fuse() {
        bail!("/dev/fuse is not available for ciopfs mount");
    }
    std::fs::create_dir_all(backing_dir)
        .with_context(|| format!("failed to create ciopfs backing dir '{}'", backing_dir.display()))?;
    std::fs::create_dir_all(mount_dir)
        .with_context(|| format!("failed to create ciopfs mount dir '{}'", mount_dir.display()))?;

    let out = Command::new(&ciopfs_bin)
        .arg(backing_dir)
        .arg(mount_dir)
        .output()
        .with_context(|| format!("failed to execute '{}'", ciopfs_bin.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "ciopfs mount failed ({}): {}",
            out.status,
            stderr.trim()
        );
    }
    Ok(())
}

/// Unmount a `ciopfs` (or FUSE) mount point cleanly if mounted.
pub fn unmount_fuse_dir(mount_dir: &Path) -> Result<()> {
    for tool in ["fusermount3", "fusermount", "umount"] {
        if let Some(bin) = find_binary_in_path(tool) {
            let mut cmd = Command::new(&bin);
            if tool != "umount" {
                cmd.arg("-u");
            }
            cmd.arg(mount_dir);
            if let Ok(out) = cmd.output()
                && out.status.success()
            {
                return Ok(());
            }
        }
    }
    bail!("failed to unmount FUSE directory '{}'", mount_dir.display());
}

/// Validate a relative path string, rejecting absolute paths, drive prefixes, NUL bytes, and `..` traversal.
pub fn validate_safe_relative_path(raw: &str) -> Result<Vec<String>> {
    if raw.contains('\0') || raw.contains('\r') || raw.contains('\n') {
        bail!("invalid relative path: contains NUL or control characters");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("relative path cannot be empty");
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        bail!("path '{}' must be relative (leading slash rejected)", raw);
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        bail!("path '{}' must not contain a Windows drive prefix", raw);
    }

    let normalized = trimmed.replace('\\', "/");
    let mut segments = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            bail!("path traversal '..' rejected in '{}'", raw);
        }
        segments.push(seg.to_string());
    }
    if segments.is_empty() {
        bail!("relative path '{}' resolves to empty path", raw);
    }
    Ok(segments)
}

/// Tier 2: Build a lowercase shadow symlink projection tree of `source_dir` inside `shadow_dir`.
/// Rejects path traversal and ensures `shadow_dir` is distinct from `source_dir`.
pub fn build_symlink_projection(
    source_dir: &Path,
    shadow_dir: &Path,
) -> Result<SymlinkProjectionReport> {
    if !source_dir.is_dir() {
        bail!(
            "cannot build symlink projection: source '{}' is not a directory",
            source_dir.display()
        );
    }

    let canon_src = std::fs::canonicalize(source_dir)
        .with_context(|| format!("failed to canonicalize '{}'", source_dir.display()))?;
    std::fs::create_dir_all(shadow_dir)
        .with_context(|| format!("failed to create shadow dir '{}'", shadow_dir.display()))?;
    let canon_shadow = std::fs::canonicalize(shadow_dir)
        .with_context(|| format!("failed to canonicalize '{}'", shadow_dir.display()))?;

    if canon_shadow == canon_src || canon_shadow.starts_with(&canon_src) || canon_src.starts_with(&canon_shadow) {
        bail!(
            "shadow directory '{}' must be disjoint from source directory '{}'",
            shadow_dir.display(),
            source_dir.display()
        );
    }

    let mut dirs_created = 0usize;
    let mut links_created = 0usize;
    let mut collisions_skipped = 0usize;
    let mut symlinks_skipped = 0usize;
    let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();

    for entry_res in WalkDir::new(&canon_src).follow_links(false).sort_by_file_name() {
        let entry = entry_res.context("failed walking source tree for symlink projection")?;
        let rel = entry
            .path()
            .strip_prefix(&canon_src)
            .context("entry escaped source root")?;
        if rel.as_os_str().is_empty() {
            continue;
        }

        if entry.file_type().is_symlink() {
            match std::fs::canonicalize(entry.path()) {
                Ok(resolved) if resolved.starts_with(&canon_src) => {}
                Ok(resolved) => {
                    tracing::warn!(
                        path = %entry.path().display(),
                        target = %resolved.display(),
                        "skipping escaping symlink in casefold projection"
                    );
                    symlinks_skipped += 1;
                    continue;
                }
                Err(err) => {
                    tracing::warn!(
                        path = %entry.path().display(),
                        error = %err,
                        "skipping broken symlink in casefold projection"
                    );
                    symlinks_skipped += 1;
                    continue;
                }
            }
        }

        let mut lower_rel = PathBuf::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(os) => {
                    let s = os
                        .to_str()
                        .ok_or_else(|| anyhow::anyhow!("non-UTF8 filename in '{}'", rel.display()))?;
                    if s == ".." {
                        bail!("unsafe '..' component in '{}'", rel.display());
                    }
                    lower_rel.push(s.to_lowercase());
                }
                Component::CurDir => {}
                _ => bail!("unsafe path component in '{}'", rel.display()),
            }
        }

        let dst = canon_shadow.join(&lower_rel);
        if entry.file_type().is_dir() {
            if !dst.exists() {
                std::fs::create_dir_all(&dst)
                    .with_context(|| format!("failed to create shadow dir '{}'", dst.display()))?;
                dirs_created += 1;
            }
            continue;
        }

        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if !seen_paths.insert(lower_rel) {
            collisions_skipped += 1;
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&dst) {
            if meta.file_type().is_symlink() {
                let stale = !dst.exists()
                    || std::fs::canonicalize(&dst).ok().as_ref()
                        != std::fs::canonicalize(entry.path()).ok().as_ref();
                if stale {
                    let _ = std::fs::remove_file(&dst);
                } else {
                    collisions_skipped += 1;
                    continue;
                }
            } else {
                collisions_skipped += 1;
                continue;
            }
        }

        create_casefold_link(entry.path(), &dst)?;
        links_created += 1;
    }

    // Cleanup pass: remove orphaned symlinks in shadow_dir that no longer have corresponding source files
    for entry_res in WalkDir::new(&canon_shadow).follow_links(false) {
        let entry = entry_res?;
        if !entry.file_type().is_symlink() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(&canon_shadow) else { continue };
        if rel.as_os_str().is_empty() { continue; }
        // Check if corresponding source exists (case-insensitive)
        let source_exists = WalkDir::new(&canon_src).follow_links(false).into_iter().any(|e| {
            e.ok().map(|e| {
                e.path().strip_prefix(&canon_src).ok().map(|r| {
                    let src_lower: Vec<String> = r.components().filter_map(|c| match c {
                        Component::Normal(os) => os.to_str().map(|s| s.to_lowercase()),
                        _ => None,
                    }).collect();
                    let rel_lower: Vec<String> = rel.components().filter_map(|c| match c {
                        Component::Normal(os) => os.to_str().map(|s| s.to_lowercase()),
                        _ => None,
                    }).collect();
                    src_lower == rel_lower
                }).unwrap_or(false)
            }).unwrap_or(false)
        });
        if !source_exists {
            let _ = std::fs::remove_file(entry.path());
        }
    }

    Ok(SymlinkProjectionReport {
        source_dir: canon_src,
        shadow_dir: canon_shadow,
        dirs_created,
        links_created,
        collisions_skipped,
        symlinks_skipped,
    })
}

fn create_casefold_link(src: &Path, dst: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst).with_context(|| {
            format!(
                "failed to create symlink '{}' -> '{}'",
                dst.display(),
                src.display()
            )
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        if std::fs::hard_link(src, dst).is_err() {
            std::fs::copy(src, dst).with_context(|| {
                format!(
                    "failed to project '{}' -> '{}'",
                    src.display(),
                    dst.display()
                )
            })?;
        }
        Ok(())
    }
}

/// Tier 4: Pure-Rust case-insensitive path resolver under `root`, distinguishing
/// legitimately missing paths (`Ok(CasefoldLookup::NotFound)`) from path-traversal,
/// broken-symlink, or symlink-escape errors (`Err`).
pub fn try_resolve_case_insensitive_path(root: &Path, rel_path: &str) -> Result<CasefoldLookup> {
    let segments = validate_safe_relative_path(rel_path)?;
    if std::fs::symlink_metadata(root).is_err() {
        return Ok(CasefoldLookup::NotFound);
    }
    if !root.is_dir() {
        bail!("root directory '{}' is not a directory", root.display());
    }
    let canon_root = std::fs::canonicalize(root)
        .with_context(|| format!("failed to canonicalize root '{}'", root.display()))?;

    let mut cur = canon_root.clone();
    for seg in &segments {
        if !cur.is_dir() {
            return Ok(CasefoldLookup::NotFound);
        }
        let exact = cur.join(seg);
        let next = if exact.exists() || std::fs::symlink_metadata(&exact).is_ok() {
            exact
        } else {
            let mut entries: Vec<String> = Vec::new();
            let rd = std::fs::read_dir(&cur)
                .with_context(|| format!("failed to read directory '{}'", cur.display()))?;
            for item in rd {
                let item = item?;
                if let Some(name) = item.file_name().to_str() {
                    entries.push(name.to_string());
                }
            }
            entries.sort();
            let Some(matched) = entries
                .into_iter()
                .find(|n| unicode_eq_ignore_case(n, seg))
            else {
                return Ok(CasefoldLookup::NotFound);
            };
            cur.join(matched)
        };

        // Guard against symlink escapes outside `canon_root`.
        let meta = std::fs::symlink_metadata(&next)
            .with_context(|| format!("failed to stat '{}'", next.display()))?;
        if meta.file_type().is_symlink() {
            let resolved = std::fs::canonicalize(&next).with_context(|| {
                format!("broken or unreadable symlink '{}'", next.display())
            })?;
            if !resolved.starts_with(&canon_root) {
                bail!(
                    "symlink traversal outside root '{}' rejected at '{}'",
                    root.display(),
                    next.display()
                );
            }
            cur = resolved;
        } else {
            cur = next;
        }
    }

    let final_canon = std::fs::canonicalize(&cur)
        .with_context(|| format!("failed to canonicalize resolved path '{}'", cur.display()))?;
    if !final_canon.starts_with(&canon_root) {
        bail!(
            "resolved path '{}' escaped root '{}'",
            final_canon.display(),
            canon_root.display()
        );
    }

    Ok(CasefoldLookup::Found(final_canon))
}

/// Tier 4: Pure-Rust case-insensitive path resolver under `root`.
/// Safely walks segment by segment, canonicalizing and rejecting `..` traversal and symlink escapes.
pub fn resolve_case_insensitive_path(root: &Path, rel_path: &str) -> Result<PathBuf> {
    match try_resolve_case_insensitive_path(root, rel_path)? {
        CasefoldLookup::Found(p) => Ok(p),
        CasefoldLookup::NotFound => bail!(
            "case-insensitive path '{}' not found under '{}'",
            rel_path,
            root.display()
        ),
    }
}
