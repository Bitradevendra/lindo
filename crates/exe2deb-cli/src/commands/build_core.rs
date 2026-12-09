use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use clap::Args;
use exe2deb_core::deb::{
    CopyrightSpec, DebBuilder, ScriptHookOptions, build_maintainer_scripts, copyright_deb_entry,
    normalize_architecture, normalize_version, verify_deb,
};
use exe2deb_core::model::{
    CompressionKind, DebArtifact, DebControl, DebFileEntry, DebFileSource,
};

use crate::commands::convert::CompressionArg;

#[derive(Debug, Args)]
pub struct BuildCoreArgs {
    /// Output directory or path for exe2deb-core.deb
    #[arg(short, long, visible_alias = "output")]
    pub out: Option<PathBuf>,

    /// Path to prebuilt Linux ELF64 exe2deb-run binary
    #[arg(long)]
    pub run_bin: Option<PathBuf>,

    /// Target Debian architecture
    #[arg(long, default_value = "amd64")]
    pub arch: String,

    /// Package version for exe2deb-core.deb
    #[arg(long, default_value = env!("CARGO_PKG_VERSION"))]
    pub version: String,

    /// Default Wine runtime slot name
    #[arg(long, default_value = "default")]
    pub wine_slot: String,

    /// Data archive compression format
    #[arg(long, value_enum, default_value_t = CompressionArg::Xz)]
    pub compression: CompressionArg,

    /// Emit build summary as JSON
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: BuildCoreArgs) -> Result<()> {
    let target_arch = normalize_architecture(&args.arch)
        .context("invalid --arch for exe2deb-core")?;
    if target_arch == "all" {
        bail!("--arch 'all' is invalid for exe2deb-core.deb because it bundles the ELF binary exe2deb-run");
    }

    let version = normalize_version(&args.version)
        .context("invalid --version for exe2deb-core")?;
    let wine_slot = validate_wine_slot(&args.wine_slot)?;

    let run_bin_path = discover_run_binary(args.run_bin.as_deref(), &target_arch)?;
    
    // Validate that exe2deb-run binary version matches CLI version
    validate_run_binary_version(&run_bin_path, &version)?;
    
    let out_deb = resolve_output_deb_path(args.out.as_deref())?;
    let compression = compression_from_arg(args.compression);

    let core_toml = format!(
        "schema_version = 1\ndefault_wine_slot = \"{}\"\nbases_dir = \"/opt/exe2deb-core/bases\"\nprefixes_dir = \"/var/lib/exe2deb/prefixes\"\n",
        wine_slot
    );
    let init_base_sh = format!(
        "#!/bin/sh\nset -e\nSLOT=\"${{1:-{}}}\"\nexec /usr/bin/exe2deb-run init-base --slot \"$SLOT\"\n",
        wine_slot
    );

    let mut files = vec![
        DebFileEntry {
            package_path: "usr/bin/exe2deb-run".to_string(),
            mode: 0o755,
            contents: DebFileSource::FilePath(run_bin_path.clone()),
        },
        DebFileEntry {
            package_path: "opt/exe2deb-core/core.toml".to_string(),
            mode: 0o644,
            contents: DebFileSource::Bytes(core_toml.into_bytes()),
        },
        DebFileEntry {
            package_path: "opt/exe2deb-core/share/init-base.sh".to_string(),
            mode: 0o755,
            contents: DebFileSource::Bytes(init_base_sh.into_bytes()),
        },
    ];
    files.push(copyright_deb_entry(&CopyrightSpec::new("exe2deb-core"))?);

    let scripts = build_maintainer_scripts(&ScriptHookOptions {
        package_name: "exe2deb-core".to_string(),
        update_desktop_db: false,
        update_icon_cache: false,
        update_mime_db: false,
        app_state_dir: None,
        extra_postinst: Some(
            "mkdir -p /opt/exe2deb-core/bases /var/lib/exe2deb/prefixes".to_string(),
        ),
        extra_prerm: None,
        extra_postrm: None,
    })?;

    let artifact = DebArtifact {
        control: DebControl {
            package: "exe2deb-core".to_string(),
            version,
            architecture: target_arch,
            maintainer: "Exe2Deb Packager <exe2deb@localhost>".to_string(),
            section: "utils".to_string(),
            priority: "optional".to_string(),
            depends: Vec::new(),
            recommends: vec![
                "wine | wine64".to_string(),
                "fuse-overlayfs".to_string(),
                "fontconfig".to_string(),
            ],
            suggests: vec![
                "dosbox".to_string(),
                "freerdp2-x11".to_string(),
                "ciopfs".to_string(),
            ],
            conflicts: Vec::new(),
            homepage: None,
            description: "Lightweight shared runtime supervisor for exe2deb packages\n Provides exe2deb-run, shared Wine base prefix overlay management,\n case-insensitivity fallbacks, and DirectX/graphics compatibility routing."
                .to_string(),
        },
        files,
        scripts,
        compression,
        lintian_overrides: vec![
            "exe2deb-core binary: binary-without-manpage".to_string(),
            "exe2deb-core binary: dir-or-file-in-opt".to_string(),
            "exe2deb-core binary: statically-linked-binary".to_string(),
        ],
        conffiles: vec!["/opt/exe2deb-core/core.toml".to_string()],
    };

    let summary = DebBuilder::build(&artifact, &out_deb)
        .with_context(|| format!("failed to build exe2deb-core.deb at '{}'", out_deb.display()))?;
    let verify = verify_deb(&out_deb)
        .with_context(|| format!("built '{}' failed deb(5) self-verification", out_deb.display()))?;

    if args.json {
        let payload = serde_json::json!({
            "package": summary.package,
            "version": summary.version,
            "architecture": summary.architecture,
            "output_path": summary.output_path.display().to_string(),
            "run_bin": run_bin_path.display().to_string(),
            "deb_size_bytes": summary.deb_size_bytes,
            "installed_size_kib": summary.installed_size_kib,
            "file_count": summary.file_count,
            "sha256": summary.sha256,
            "md5sums_verified": verify.md5sums_verified,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "Built {} ({}_{}_{}) -> {} ({} bytes, Installed-Size: {} KiB, run_bin: {})",
            summary.package,
            summary.package,
            summary.version,
            summary.architecture,
            summary.output_path.display(),
            summary.deb_size_bytes,
            summary.installed_size_kib,
            run_bin_path.display()
        );
    }

    Ok(())
}

fn compression_from_arg(arg: CompressionArg) -> CompressionKind {
    match arg {
        CompressionArg::Xz => CompressionKind::Xz,
        CompressionArg::Zstd => CompressionKind::Zstd,
        CompressionArg::Gzip => CompressionKind::Gzip,
    }
}

fn validate_wine_slot(slot: &str) -> Result<String> {
    let trimmed = slot.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed.contains('\0')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        bail!("invalid --wine-slot '{}'", slot);
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!("invalid --wine-slot '{}': illegal characters", slot);
    }
    Ok(trimmed.to_string())
}

/// Validate that `path` is a regular Linux ELF executable matching `expected_deb_arch`.
pub fn validate_elf_binary(path: &Path, expected_deb_arch: &str) -> Result<String> {
    let meta = std::fs::symlink_metadata(path).with_context(|| {
        format!(
            "exe2deb-run binary '{}' does not exist or is unreadable",
            path.display()
        )
    })?;
    if !meta.is_file() {
        bail!(
            "exe2deb-run path '{}' is not a regular file",
            path.display()
        );
    }

    let mut file = std::fs::File::open(path)
        .with_context(|| format!("failed to open exe2deb-run binary '{}'", path.display()))?;
    let mut hdr = [0u8; 64];
    let mut n = 0usize;
    while n < hdr.len() {
        match file.read(&mut hdr[n..])? {
            0 => break,
            read => n += read,
        }
    }

    if n >= 2 && &hdr[0..2] == b"MZ" {
        bail!(
            "file '{}' is a Windows PE executable (MZ), expected a Linux ELF binary for exe2deb-run",
            path.display()
        );
    }
    if n >= 2 && &hdr[0..2] == b"#!" {
        bail!(
            "file '{}' is a script (#!), expected a compiled Linux ELF binary for exe2deb-run",
            path.display()
        );
    }
    if n < 4 {
        bail!(
            "file '{}' is too small ({} bytes) to be a valid ELF executable",
            path.display(),
            n
        );
    }
    if &hdr[0..4] != b"\x7fELF" {
        bail!(
            "file '{}' is not a valid Linux ELF binary (missing \\x7fELF magic)",
            path.display()
        );
    }
    if n < 16 {
        bail!(
            "file '{}' is too small ({} bytes) to contain a valid ELF e_ident header",
            path.display(),
            n
        );
    }

    let ei_class = hdr[4];
    let ei_data = hdr[5];
    if ei_data != 1 {
        bail!(
            "ELF binary '{}' is not little-endian (EI_DATA={})",
            path.display(),
            ei_data
        );
    }

    let (min_hdr_size, min_phentsize) = match ei_class {
        1 => (52usize, 32u16),
        2 => (64usize, 56u16),
        _ => {
            bail!(
                "unsupported ELF class in '{}' (EI_CLASS={})",
                path.display(),
                ei_class
            );
        }
    };

    if n < min_hdr_size {
        bail!(
            "ELF binary '{}' has truncated ELF header ({} bytes, expected at least {} bytes for EI_CLASS={})",
            path.display(),
            n,
            min_hdr_size,
            ei_class
        );
    }

    let e_type = u16::from_le_bytes([hdr[16], hdr[17]]);
    if !matches!(e_type, 2 | 3) {
        bail!(
            "ELF binary '{}' has unsupported e_type={} (expected ET_EXEC=2 or ET_DYN=3; ET_NONE=0, ET_REL=1, ET_CORE=4 are not executables)",
            path.display(),
            e_type
        );
    }

    let e_machine = u16::from_le_bytes([hdr[18], hdr[19]]);
    let elf_arch = match (ei_class, e_machine) {
        (2, 62) => "amd64",
        (2, 183) => "arm64",
        (1, 3) => "i386",
        (1, 40) => "armhf",
        _ => {
            bail!(
                "unsupported ELF architecture in '{}' (EI_CLASS={}, e_machine={})",
                path.display(),
                ei_class,
                e_machine
            );
        }
    };

    let (e_ehsize, e_phoff, e_phentsize, e_phnum) = if ei_class == 2 {
        (
            u16::from_le_bytes([hdr[52], hdr[53]]),
            u64::from_le_bytes([
                hdr[32], hdr[33], hdr[34], hdr[35], hdr[36], hdr[37], hdr[38], hdr[39],
            ]),
            u16::from_le_bytes([hdr[54], hdr[55]]),
            u16::from_le_bytes([hdr[56], hdr[57]]),
        )
    } else {
        (
            u16::from_le_bytes([hdr[40], hdr[41]]),
            u64::from(u32::from_le_bytes([hdr[28], hdr[29], hdr[30], hdr[31]])),
            u16::from_le_bytes([hdr[42], hdr[43]]),
            u16::from_le_bytes([hdr[44], hdr[45]]),
        )
    };

    if e_ehsize != 0 && usize::from(e_ehsize) != min_hdr_size {
        bail!(
            "ELF binary '{}' has invalid e_ehsize={} (expected {} for EI_CLASS={})",
            path.display(),
            e_ehsize,
            min_hdr_size,
            ei_class
        );
    }

    if e_phnum > 0 {
        if e_phoff < u64::try_from(min_hdr_size).unwrap_or(u64::MAX) {
            bail!(
                "ELF binary '{}' has invalid e_phoff={} (overlaps {}-byte ELF header)",
                path.display(),
                e_phoff,
                min_hdr_size
            );
        }
        if e_phentsize < min_phentsize {
            bail!(
                "ELF binary '{}' has invalid e_phentsize={} (expected >= {} for EI_CLASS={})",
                path.display(),
                e_phentsize,
                min_phentsize,
                ei_class
            );
        }
        let ph_table_bytes = u64::from(e_phnum)
            .checked_mul(u64::from(e_phentsize))
            .ok_or_else(|| anyhow::anyhow!("ELF binary '{}' program header table size overflow", path.display()))?;
        let ph_end = e_phoff
            .checked_add(ph_table_bytes)
            .ok_or_else(|| anyhow::anyhow!("ELF binary '{}' program header offset overflow", path.display()))?;
        if ph_end > meta.len() {
            bail!(
                "ELF binary '{}' is truncated: program headers end at {} bytes, file size is {} bytes",
                path.display(),
                ph_end,
                meta.len()
            );
        }
    }

    if elf_arch != expected_deb_arch {
        bail!(
            "ELF binary '{}' has architecture '{}', which does not match target --arch '{}'",
            path.display(),
            elf_arch,
            expected_deb_arch
        );
    }

    Ok(elf_arch.to_string())
}

pub(crate) fn probe_run_binary(expected_arch: &str, allow_wsl: bool) -> Option<PathBuf> {
    if let Some(env_val) = std::env::var_os("EXE2DEB_RUN_BIN").filter(|v| !v.is_empty()) {
        let env_path = PathBuf::from(env_val);
        if validate_elf_binary(&env_path, expected_arch).is_ok() {
            return Some(env_path);
        }
    }

    let mut candidates = collect_run_binary_candidates(
        std::env::current_exe().ok().as_deref().and_then(|p| p.parent()),
        std::env::current_dir().ok().as_deref(),
        std::env::var_os("CARGO_TARGET_DIR")
            .filter(|v| !v.is_empty())
            .as_deref()
            .map(Path::new),
    );

    candidates.push(PathBuf::from("/usr/bin/exe2deb-run"));
    candidates.push(PathBuf::from("/opt/exe2deb-core/bin/exe2deb-run"));

    for cand in &candidates {
        if cand.is_file() && validate_elf_binary(cand, expected_arch).is_ok() {
            return Some(cand.clone());
        }
    }

    #[cfg(windows)]
    if allow_wsl
        && expected_arch == "amd64"
        && let Some(wsl_bin) = probe_wsl_exe2deb_run(expected_arch)
    {
        return Some(wsl_bin);
    }
    #[cfg(not(windows))]
    let _ = allow_wsl;

    None
}

fn discover_run_binary(explicit: Option<&Path>, expected_arch: &str) -> Result<PathBuf> {
    if let Some(p) = explicit {
        validate_elf_binary(p, expected_arch)?;
        return Ok(p.to_path_buf());
    }

    if let Some(env_val) = std::env::var_os("EXE2DEB_RUN_BIN").filter(|v| !v.is_empty()) {
        let env_path = PathBuf::from(env_val);
        validate_elf_binary(&env_path, expected_arch).with_context(|| {
            format!(
                "invalid EXE2DEB_RUN_BIN '{}'",
                env_path.display()
            )
        })?;
        return Ok(env_path);
    }

    if let Some(found) = probe_run_binary(expected_arch, true) {
        return Ok(found);
    }

    bail!(
        "could not locate a valid Linux ELF64 ({}) `exe2deb-run` binary. \
         Build it with `cargo build --release -p exe2deb-run --target x86_64-unknown-linux-musl` \
         or pass `--run-bin <path>` / set `EXE2DEB_RUN_BIN`.",
        expected_arch
    )
}

fn collect_run_binary_candidates(
    exe_dir: Option<&Path>,
    cwd: Option<&Path>,
    cargo_target_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(dir) = exe_dir {
        candidates.push(dir.join("exe2deb-run"));
    }

    let target_rels = [
        "x86_64-unknown-linux-musl/release/exe2deb-run",
        "x86_64-unknown-linux-musl/debug/exe2deb-run",
        "x86_64-unknown-linux-gnu/release/exe2deb-run",
        "x86_64-unknown-linux-gnu/debug/exe2deb-run",
        "aarch64-unknown-linux-musl/release/exe2deb-run",
        "aarch64-unknown-linux-musl/debug/exe2deb-run",
        "i686-unknown-linux-musl/release/exe2deb-run",
        "i686-unknown-linux-musl/debug/exe2deb-run",
        "release/exe2deb-run",
        "debug/exe2deb-run",
    ];

    if let Some(target_dir) = cargo_target_dir {
        for rel in target_rels {
            candidates.push(target_dir.join(rel));
        }
    }

    if let Some(cwd_path) = cwd {
        let mut cursor = Some(cwd_path);
        for _ in 0..5 {
            let Some(base) = cursor else { break };
            for rel in target_rels {
                candidates.push(base.join("target").join(rel));
            }
            cursor = base.parent();
        }
    }

    candidates
}

#[cfg(windows)]
fn probe_wsl_exe2deb_run(expected_arch: &str) -> Option<PathBuf> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let wsl_bin = exe2deb_core::unpacker::sandbox::find_binary_in_path(&["wsl"])?;
    let mut child = Command::new(wsl_bin)
        .args([
            "-d",
            "Ubuntu",
            "--exec",
            "sh",
            "-c",
            "p=\"$(command -v exe2deb-run 2>/dev/null || true)\"; [ -n \"$p\" ] && wslpath -w \"$p\"",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let start = Instant::now();
    let timeout = Duration::from_secs(4);
    let out_str = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let mut stdout_str = String::new();
                if let Some(mut so) = child.stdout.take() {
                    let _ = so.read_to_string(&mut stdout_str);
                }
                break stdout_str;
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => return None,
        }
    };

    let win_path = PathBuf::from(out_str.trim());
    if !out_str.trim().is_empty() && win_path.is_file() && validate_elf_binary(&win_path, expected_arch).is_ok() {
        Some(win_path)
    } else {
        None
    }
}

/// Validate that the exe2deb-run binary version matches the expected version.
/// Skips validation if binary cannot be executed on current architecture (e.g., cross-compiled, Windows host).
fn validate_run_binary_version(bin_path: &Path, expected_version: &str) -> Result<()> {
    // First, check if we're on a compatible platform to execute the binary
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("warning: exe2deb-run binary '{}' cannot be executed on non-Linux host (current: {}), skipping version check", 
            bin_path.display(), std::env::consts::OS);
        return Ok(());
    }
    
    #[cfg(target_os = "linux")]
    {
        // On Linux, check if the binary architecture matches the host
        use std::fs::File;
        use std::io::Read;
        let mut file = match File::open(bin_path) {
            Ok(f) => f,
            Err(_) => {
                eprintln!("warning: exe2deb-run binary '{}' cannot be opened, skipping version check", bin_path.display());
                return Ok(());
            }
        };
        let mut hdr = [0u8; 20];
        let _ = file.read(&mut hdr);
        if hdr.len() >= 20 && &hdr[0..4] == b"\x7fELF" {
            let ei_class = hdr[4];
            let e_machine = u16::from_le_bytes([hdr[18], hdr[19]]);
            let binary_arch = match (ei_class, e_machine) {
                (2, 62) => "amd64",
                (2, 183) => "arm64",
                (1, 3) => "i386",
                (1, 40) => "armhf",
                _ => "unknown",
            };
            let host_arch = std::env::consts::ARCH;
            if binary_arch != "unknown" && binary_arch != host_arch {
                eprintln!("warning: exe2deb-run binary '{}' is for {} but host is {}, skipping version check (cross-compiled)", 
                    bin_path.display(), binary_arch, host_arch);
                return Ok(());
            }
        }
        
        // Try to execute the binary for version check
        let output = Command::new(bin_path)
            .arg("--version")
            .output();
        
        match output {
            Ok(output) if output.status.success() => {
                let version_output = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let run_version = version_output
                    .strip_prefix("exe2deb-run ")
                    .unwrap_or(&version_output)
                    .trim();
                
                if run_version != expected_version {
                    bail!(
                        "exe2deb-run binary version mismatch: binary reports '{}', expected '{}'. Rebuild exe2deb-run with matching version.",
                        run_version,
                        expected_version
                    );
                }
                Ok(())
            }
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if stderr.contains("Exec format error") || stderr.contains("exec format error") {
                    eprintln!("warning: exe2deb-run binary '{}' appears to be cross-compiled (Exec format error), skipping version check", bin_path.display());
                    Ok(())
                } else {
                    bail!("exe2deb-run binary '{}' failed to report version: {}", bin_path.display(), stderr.trim());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!("warning: exe2deb-run binary '{}' cannot be executed (PermissionDenied - likely cross-compiled), skipping version check", bin_path.display());
                Ok(())
            }
            Err(e) => {
                Err(e).with_context(|| format!("failed to run '{} --version'", bin_path.display()))
            }
        }
    }
}

fn resolve_output_deb_path(out: Option<&Path>) -> Result<PathBuf> {
    let Some(raw) = out else {
        return Ok(PathBuf::from("exe2deb-core.deb"));
    };

    // Check every existing ancestor so e.g. `blocker_file/core.deb` fails cleanly without panic.
    for ancestor in raw.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(ancestor)
            && !meta.is_dir()
        {
            bail!(
                "cannot write output '{}': ancestor '{}' exists and is not a directory",
                raw.display(),
                ancestor.display()
            );
        }
    }

    if raw.is_dir() {
        return Ok(raw.join("exe2deb-core.deb"));
    }

    let has_deb_ext = raw
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("deb"));

    if has_deb_ext {
        if let Ok(meta) = std::fs::symlink_metadata(raw)
            && meta.is_dir()
        {
            return Ok(raw.join("exe2deb-core.deb"));
        }
        if let Some(parent) = raw.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create output directory '{}'",
                    parent.display()
                )
            })?;
        }
        return Ok(raw.to_path_buf());
    }

    if let Ok(meta) = std::fs::symlink_metadata(raw)
        && !meta.is_dir()
    {
        bail!(
            "output path '{}' exists and is not a directory or .deb file",
            raw.display()
        );
    }

    std::fs::create_dir_all(raw).with_context(|| {
        format!("failed to create output directory '{}'", raw.display())
    })?;
    Ok(raw.join("exe2deb-core.deb"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn synthetic_elf64(e_type: u16, e_machine: u16, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        if len >= 20 {
            buf[0..4].copy_from_slice(b"\x7fELF");
            buf[4] = 2; // EI_CLASS = ELFCLASS64
            buf[5] = 1; // EI_DATA = ELFDATA2LSB
            buf[6] = 1; // EV_CURRENT
            buf[16..18].copy_from_slice(&e_type.to_le_bytes());
            buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        }
        buf
    }

    fn synthetic_elf32(e_type: u16, e_machine: u16, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        if len >= 20 {
            buf[0..4].copy_from_slice(b"\x7fELF");
            buf[4] = 1; // EI_CLASS = ELFCLASS32
            buf[5] = 1; // EI_DATA = ELFDATA2LSB
            buf[6] = 1; // EV_CURRENT
            buf[16..18].copy_from_slice(&e_type.to_le_bytes());
            buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        }
        buf
    }

    #[test]
    fn elf_validation_accepts_valid_arches_and_rejects_truncated_or_non_exec() {
        let dir = TempDir::new().unwrap();
        let good = dir.path().join("exe2deb-run");
        std::fs::write(&good, synthetic_elf64(3, 62, 64)).unwrap();
        assert_eq!(validate_elf_binary(&good, "amd64").unwrap(), "amd64");
        assert!(validate_elf_binary(&good, "arm64").is_err());

        let arm64 = dir.path().join("exe2deb-run-arm64");
        std::fs::write(&arm64, synthetic_elf64(3, 183, 64)).unwrap();
        assert_eq!(validate_elf_binary(&arm64, "arm64").unwrap(), "arm64");
        assert!(validate_elf_binary(&arm64, "amd64").is_err());

        let i386 = dir.path().join("exe2deb-run-i386");
        std::fs::write(&i386, synthetic_elf32(2, 3, 52)).unwrap();
        assert_eq!(validate_elf_binary(&i386, "i386").unwrap(), "i386");
        assert!(validate_elf_binary(&i386, "amd64").is_err());

        for (name, bytes) in [
            ("trunc20.elf", synthetic_elf64(3, 62, 20)),
            ("trunc32.elf", synthetic_elf32(3, 3, 32)),
            ("trunc51.elf", synthetic_elf32(3, 3, 51)),
            ("trunc63.elf", synthetic_elf64(3, 62, 63)),
            ("et_none64.elf", synthetic_elf64(0, 62, 64)),
            ("et_rel64.elf", synthetic_elf64(1, 62, 64)),
            ("et_core64.elf", synthetic_elf64(4, 62, 64)),
        ] {
            let p = dir.path().join(name);
            std::fs::write(&p, bytes).unwrap();
            let target = if name.contains("32") || name.contains("51") {
                "i386"
            } else {
                "amd64"
            };
            assert!(
                validate_elf_binary(&p, target).is_err(),
                "{name} should be rejected"
            );
        }

        // Truncated real-style ELF64 claiming 2 program headers past EOF
        let mut trunc_ph = synthetic_elf64(3, 62, 64);
        trunc_ph[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        trunc_ph[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        trunc_ph[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        trunc_ph[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
        let p_ph = dir.path().join("trunc_ph.elf");
        std::fs::write(&p_ph, trunc_ph).unwrap();
        assert!(validate_elf_binary(&p_ph, "amd64").is_err());

        // Crafted 64-byte ELF64 / 52-byte ELF32 with e_phoff overlapping ELF header (e_phnum > 0)
        for (name, phoff, arch, is_64) in [
            ("overlap_ph0_64.elf", 0u64, "amd64", true),
            ("overlap_ph32_64.elf", 32u64, "amd64", true),
            ("overlap_ph0_32.elf", 0u64, "i386", false),
        ] {
            let bad_ph = if is_64 {
                let mut b = synthetic_elf64(3, 62, 64);
                b[32..40].copy_from_slice(&phoff.to_le_bytes());
                b[52..54].copy_from_slice(&64u16.to_le_bytes());
                b[54..56].copy_from_slice(&56u16.to_le_bytes());
                b[56..58].copy_from_slice(&1u16.to_le_bytes());
                b
            } else {
                let mut b = synthetic_elf32(2, 3, 52);
                b[28..32].copy_from_slice(&(phoff as u32).to_le_bytes());
                b[40..42].copy_from_slice(&52u16.to_le_bytes());
                b[42..44].copy_from_slice(&32u16.to_le_bytes());
                b[44..46].copy_from_slice(&1u16.to_le_bytes());
                b
            };
            let p = dir.path().join(name);
            std::fs::write(&p, &bad_ph).unwrap();
            let err = validate_elf_binary(&p, arch).unwrap_err().to_string();
            assert!(err.contains("e_phoff"), "{name}: {err}");
        }

        // 18-byte #! script hits script (#!) diagnostic rather than generic small file error
        let script = dir.path().join("script.sh");
        std::fs::write(&script, b"#!/bin/sh\necho hi\n").unwrap();
        let script_err = validate_elf_binary(&script, "amd64").unwrap_err().to_string();
        assert!(script_err.contains("script (#!)"), "{script_err}");

        let pe = dir.path().join("fake.exe");
        std::fs::write(&pe, b"MZ\x90\x00PE\x00\x00padding_bytes_for_length").unwrap();
        let err = validate_elf_binary(&pe, "amd64").unwrap_err().to_string();
        assert!(err.contains("Windows PE"));

        let empty = dir.path().join("empty");
        std::fs::write(&empty, b"").unwrap();
        assert!(validate_elf_binary(&empty, "amd64").is_err());

        let missing = dir.path().join("missing");
        assert!(validate_elf_binary(&missing, "amd64").is_err());
    }

    #[test]
    fn wine_slot_validation_trims_and_rejects_dot_and_traversal() {
        assert_eq!(validate_wine_slot(" default ").unwrap(), "default");
        assert_eq!(validate_wine_slot("wine-9").unwrap(), "wine-9");
        assert!(validate_wine_slot(".").is_err());
        assert!(validate_wine_slot("..").is_err());
        assert!(validate_wine_slot("../base").is_err());
        assert!(validate_wine_slot("   ").is_err());
    }

    #[test]
    fn output_path_resolution_handles_dirs_deb_files_and_blockers() {
        let dir = TempDir::new().unwrap();
        let out_dir = dir.path().join("out");
        std::fs::create_dir(&out_dir).unwrap();
        assert_eq!(
            resolve_output_deb_path(Some(&out_dir)).unwrap(),
            out_dir.join("exe2deb-core.deb")
        );

        let deb_file = dir.path().join("nested/custom-core.deb");
        assert_eq!(resolve_output_deb_path(Some(&deb_file)).unwrap(), deb_file);
        assert!(dir.path().join("nested").is_dir());

        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        assert!(resolve_output_deb_path(Some(&blocker.join("core.deb"))).is_err());
    }

    #[test]
    fn candidate_discovery_includes_cargo_target_dir_musl_release() {
        let target_dir = Path::new("F:/lindo_target_m4");
        let cands = collect_run_binary_candidates(None, None, Some(target_dir));
        assert!(
            cands.contains(&target_dir.join("x86_64-unknown-linux-musl/release/exe2deb-run"))
        );
    }
}
