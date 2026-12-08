use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{Cursor, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::GzBuilder;
use flate2::Compression as GzCompression;
use flate2::read::GzDecoder;
use md5::{Digest as Md5Digest, Md5};
use sha2::Sha256;

use crate::deb::normalize::{
    normalize_architecture, parse_control, serialize_control, validate_architecture,
    validate_package_name, validate_version,
};
use crate::deb::scripts::{lintian_override_deb_entry, validate_maintainer_script};
use crate::error::{Exe2DebError, Result};
use crate::model::{
    CompressionKind, DebArtifact, DebBuildSummary, DebControl, DebFileSource, DebVerifyReport,
};

const AR_MAGIC: &[u8] = b"!<arch>\n";
const DEBIAN_BINARY_CONTENT: &[u8] = b"2.0\n";
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub struct DebBuilder;

enum ResolvedContent {
    Regular { mode: u32, bytes: Vec<u8> },
    Symlink { target: String },
}

impl DebBuilder {
    /// Build a Debian Policy & `deb(5)`-compliant `.deb` package at `out_path`.
    pub fn build(artifact: &DebArtifact, out_path: &Path) -> Result<DebBuildSummary> {
        let normalized_control = validate_and_normalize_control(&artifact.control)?;

        let mut resolved_files: BTreeMap<String, ResolvedContent> = BTreeMap::new();
        for entry in &artifact.files {
            let rel_path = normalize_rel_deb_path(&entry.package_path)?;
            if resolved_files.contains_key(&rel_path) {
                return Err(Exe2DebError::DebBuild(format!(
                    "duplicate package path '{rel_path}'"
                )));
            }

            let resolved = match &entry.contents {
                DebFileSource::Bytes(bytes) => {
                    let mode = normalize_file_mode(entry.mode);
                    check_desktop_mode(&rel_path, mode)?;
                    ResolvedContent::Regular {
                        mode,
                        bytes: bytes.clone(),
                    }
                }
                DebFileSource::FilePath(src_path) => {
                    let meta = std::fs::symlink_metadata(src_path)
                        .map_err(|e| Exe2DebError::io_path(src_path, e))?;
                    if !meta.is_file() {
                        return Err(Exe2DebError::DebBuild(format!(
                            "source path '{}' for '{rel_path}' is not a regular file",
                            src_path.display()
                        )));
                    }
                    let bytes =
                        std::fs::read(src_path).map_err(|e| Exe2DebError::io_path(src_path, e))?;
                    let mode = normalize_file_mode(entry.mode);
                    check_desktop_mode(&rel_path, mode)?;
                    ResolvedContent::Regular { mode, bytes }
                }
                DebFileSource::Symlink(target) => {
                    validate_symlink_target(target)?;
                    ResolvedContent::Symlink {
                        target: target.clone(),
                    }
                }
            };

            resolved_files.insert(rel_path, resolved);
        }

        // Materialize lintian overrides when provided and not already explicitly supplied.
        if !artifact.lintian_overrides.is_empty() {
            let override_entry = lintian_override_deb_entry(
                &normalized_control.package,
                &artifact.lintian_overrides,
            )?;
            let rel_path = normalize_rel_deb_path(&override_entry.package_path)?;
            if !resolved_files.contains_key(&rel_path)
                && let DebFileSource::Bytes(bytes) = override_entry.contents
            {
                resolved_files.insert(
                    rel_path,
                    ResolvedContent::Regular {
                        mode: normalize_file_mode(override_entry.mode),
                        bytes,
                    },
                );
            }
        }

        // Collect all ancestor directories and check for file/directory path collisions.
        let mut ancestor_dirs: BTreeSet<String> = BTreeSet::new();
        for path in resolved_files.keys() {
            let mut cursor = path.as_str();
            while let Some((parent, _)) = cursor.rsplit_once('/') {
                if resolved_files.contains_key(parent) {
                    return Err(Exe2DebError::DebBuild(format!(
                        "path collision: '{parent}' is both a file/symlink and a parent directory of '{path}'"
                    )));
                }
                ancestor_dirs.insert(parent.to_string());
                cursor = parent;
            }
        }

        // Compute md5sums and Installed-Size over regular data files only.
        let mut total_data_bytes: u64 = 0;
        let mut md5sums = String::new();
        for (rel_path, content) in &resolved_files {
            if let ResolvedContent::Regular { bytes, .. } = content {
                total_data_bytes += bytes.len() as u64;
                let digest = hex::encode(Md5::digest(bytes));
                md5sums.push_str(&format!("{digest}  {rel_path}\n"));
            }
        }

        let installed_size_kib = if total_data_bytes == 0 {
            0
        } else {
            total_data_bytes.div_ceil(1024).max(1)
        };

        // Serialize DEBIAN/control and validate scripts + conffiles before emitting archives.
        let control_text = serialize_control(&normalized_control, installed_size_kib)?;
        let conffiles_text = serialize_conffiles(&artifact.conffiles)?;

        let mut control_entries: BTreeMap<&'static str, (u32, Vec<u8>)> = BTreeMap::new();
        control_entries.insert("control", (0o644, control_text.into_bytes()));
        if !md5sums.is_empty() {
            control_entries.insert("md5sums", (0o644, md5sums.into_bytes()));
        }
        if !conffiles_text.is_empty() {
            control_entries.insert("conffiles", (0o644, conffiles_text.into_bytes()));
        }

        for (name, opt_script) in [
            ("preinst", &artifact.scripts.preinst),
            ("postinst", &artifact.scripts.postinst),
            ("prerm", &artifact.scripts.prerm),
            ("postrm", &artifact.scripts.postrm),
        ] {
            if let Some(script) = opt_script {
                validate_maintainer_script(name, script)?;
                control_entries.insert(name, (0o755, script.as_bytes().to_vec()));
            }
        }

        // Build deterministic control.tar and data.tar.
        let control_tar = build_control_tar(&control_entries)?;
        let data_tar = build_data_tar(&ancestor_dirs, &resolved_files)?;

        let ext = compression_ext(artifact.compression);
        let control_compressed = compress_tar(&control_tar, artifact.compression)?;
        let data_compressed = compress_tar(&data_tar, artifact.compression)?;

        // Assemble Common ar archive in strict deb(5) order.
        let mut ar_builder = ar::Builder::new(Vec::new());
        append_ar_member(&mut ar_builder, "debian-binary", DEBIAN_BINARY_CONTENT)?;
        append_ar_member(
            &mut ar_builder,
            &format!("control.tar.{ext}"),
            &control_compressed,
        )?;
        append_ar_member(
            &mut ar_builder,
            &format!("data.tar.{ext}"),
            &data_compressed,
        )?;
        let deb_bytes = ar_builder.into_inner()?;

        let sha256 = hex::encode(Sha256::digest(&deb_bytes));
        let deb_size_bytes = deb_bytes.len() as u64;
        let file_count = resolved_files.len();

        atomic_write(out_path, &deb_bytes)?;

        Ok(DebBuildSummary {
            output_path: out_path.to_path_buf(),
            package: normalized_control.package,
            version: normalized_control.version,
            architecture: normalized_control.architecture,
            deb_size_bytes,
            installed_size_kib,
            file_count,
            sha256,
            compression: artifact.compression,
        })
    }
}

/// Pure-Rust verifier checking `deb(5)` framing, tar ownership/paths, control fields, `md5sums`,
/// maintainer scripts, and `.desktop` entries.
pub fn verify_deb(deb_path: &Path) -> Result<DebVerifyReport> {
    let raw = std::fs::read(deb_path).map_err(|e| Exe2DebError::io_path(deb_path, e))?;
    if !raw.starts_with(AR_MAGIC) {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid ar magic in '{}': expected '!<arch>\\n'",
            deb_path.display()
        )));
    }

    let mut ar_members = Vec::new();
    let mut member_payloads: Vec<(String, Vec<u8>)> = Vec::new();
    let mut expected_ar_len = AR_MAGIC.len();

    let mut cursor = Cursor::new(raw.as_slice());
    let mut archive = ar::Archive::new(&mut cursor);
    while let Some(entry_res) = archive.next_entry() {
        let mut entry = entry_res.map_err(|e| {
            Exe2DebError::DebBuild(format!(
                "corrupt ar entry in '{}': {e}",
                deb_path.display()
            ))
        })?;
        let raw_ident = entry.header().identifier();
        let ident = std::str::from_utf8(raw_ident)
            .map_err(|_| Exe2DebError::DebBuild("non-UTF8 ar member identifier".to_string()))?
            .to_string();

        if ident.starts_with('/') || ident.starts_with("//") || ident.starts_with("#1/") {
            return Err(Exe2DebError::DebBuild(format!(
                "non-Common ar member identifier '{ident}' in .deb"
            )));
        }

        let declared_size = entry.header().size() as usize;
        let mut payload = Vec::with_capacity(declared_size);
        entry.read_to_end(&mut payload)?;
        if payload.len() != declared_size {
            return Err(Exe2DebError::DebBuild(format!(
                "truncated ar member '{ident}': expected {declared_size} bytes, got {}",
                payload.len()
            )));
        }
        let member_end = expected_ar_len + 60 + declared_size;
        if declared_size % 2 == 1 {
            if raw.get(member_end) != Some(&b'\n') {
                return Err(Exe2DebError::DebBuild(format!(
                    "missing or invalid ar even-byte padding '\\n' after odd-sized member '{ident}' in '{}'",
                    deb_path.display()
                )));
            }
            expected_ar_len = member_end + 1;
        } else {
            expected_ar_len = member_end;
        }
        ar_members.push(ident.clone());
        member_payloads.push((ident, payload));
    }

    if archive.variant() != ar::Variant::Common {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid ar variant {:?}: Debian .deb requires Common ar format",
            archive.variant()
        )));
    }

    if raw.len() != expected_ar_len {
        return Err(Exe2DebError::DebBuild(format!(
            "unexpected trailing bytes ({}) after ar members in '{}'",
            raw.len().saturating_sub(expected_ar_len),
            deb_path.display()
        )));
    }

    if member_payloads.len() != 3 {
        return Err(Exe2DebError::DebBuild(format!(
            "expected exactly 3 ar members in .deb, found {}: {:?}",
            member_payloads.len(),
            ar_members
        )));
    }

    if member_payloads[0].0 != "debian-binary" {
        return Err(Exe2DebError::DebBuild(format!(
            "first ar member must be 'debian-binary', found '{}'",
            member_payloads[0].0
        )));
    }
    let debian_binary = String::from_utf8(member_payloads[0].1.clone())
        .map_err(|_| Exe2DebError::DebBuild("debian-binary is not valid UTF-8".to_string()))?;
    if debian_binary.as_bytes() != DEBIAN_BINARY_CONTENT {
        return Err(Exe2DebError::DebBuild(format!(
            "debian-binary must be '2.0\\n', found {debian_binary:?}"
        )));
    }

    let control_compression = compression_from_member_name(&member_payloads[1].0, "control.tar.")?;
    let data_compression = compression_from_member_name(&member_payloads[2].0, "data.tar.")?;

    let control_tar_bytes = decompress_tar(&member_payloads[1].1, control_compression)?;
    let data_tar_bytes = decompress_tar(&member_payloads[2].1, data_compression)?;

    // Inspect control.tar
    let mut control_files = Vec::new();
    let mut control_raw: Option<String> = None;
    let mut md5sums_raw: Option<String> = None;

    {
        let mut tar_arch = tar::Archive::new(Cursor::new(control_tar_bytes.as_slice()));
        for entry_res in tar_arch.entries()? {
            let mut entry = entry_res?;
            verify_tar_ownership(&entry)?;

            let raw_path = entry
                .path()?
                .to_str()
                .ok_or_else(|| Exe2DebError::DebBuild("non-UTF8 path in control.tar".to_string()))?
                .to_string();
            let clean_path = clean_tar_relpath(&raw_path)?;
            if clean_path.is_empty() {
                // Skip root "." directory entry if produced by external tools.
                continue;
            }

            let etype = entry.header().entry_type();
            if etype.is_symlink() || etype.is_hard_link() {
                return Err(Exe2DebError::DebBuild(format!(
                    "symlinks/hardlinks are not allowed in control.tar ('{clean_path}')"
                )));
            }
            if etype.is_dir() {
                continue;
            }

            let mode = entry.header().mode()?;
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf)?;
            control_files.push(clean_path.clone());

            match clean_path.as_str() {
                "control" => {
                    let s = String::from_utf8(buf).map_err(|_| {
                        Exe2DebError::DebBuild("DEBIAN/control is not valid UTF-8".to_string())
                    })?;
                    control_raw = Some(s);
                }
                "md5sums" => {
                    let s = String::from_utf8(buf).map_err(|_| {
                        Exe2DebError::DebBuild("DEBIAN/md5sums is not valid UTF-8".to_string())
                    })?;
                    md5sums_raw = Some(s);
                }
                "preinst" | "postinst" | "prerm" | "postrm" => {
                    if (mode & 0o111) == 0 {
                        return Err(Exe2DebError::DebBuild(format!(
                            "maintainer script '{clean_path}' is not executable (mode {mode:#o})"
                        )));
                    }
                    let s = String::from_utf8(buf).map_err(|_| {
                        Exe2DebError::DebBuild(format!(
                            "maintainer script '{clean_path}' is not valid UTF-8"
                        ))
                    })?;
                    validate_maintainer_script(&clean_path, &s)?;
                }
                _ => {}
            }
        }
    }

    let control_str = control_raw.ok_or_else(|| {
        Exe2DebError::DebBuild("control.tar is missing mandatory 'control' file".to_string())
    })?;
    let control_fields = parse_control(&control_str)?;

    for required in [
        "Package",
        "Version",
        "Architecture",
        "Maintainer",
        "Installed-Size",
        "Description",
    ] {
        let val = control_fields.get(required).ok_or_else(|| {
            Exe2DebError::DebBuild(format!("DEBIAN/control missing mandatory field '{required}'"))
        })?;
        if val.trim().is_empty() {
            return Err(Exe2DebError::DebBuild(format!(
                "DEBIAN/control field '{required}' cannot be empty"
            )));
        }
    }

    let package = control_fields["Package"].clone();
    let version = control_fields["Version"].clone();
    let architecture = control_fields["Architecture"].clone();
    validate_package_name(&package)?;
    validate_version(&version)?;
    validate_architecture(&architecture)?;

    let installed_size_kib: u64 = control_fields["Installed-Size"].parse().map_err(|_| {
        Exe2DebError::DebBuild(format!(
            "invalid Installed-Size '{}' in DEBIAN/control",
            control_fields["Installed-Size"]
        ))
    })?;

    // Inspect data.tar
    let mut data_files = Vec::new();
    let mut data_dirs = Vec::new();
    let mut actual_md5s: BTreeMap<String, String> = BTreeMap::new();
    let mut total_data_bytes: u64 = 0;
    let mut warnings = Vec::new();

    {
        let mut tar_arch = tar::Archive::new(Cursor::new(data_tar_bytes.as_slice()));
        for entry_res in tar_arch.entries()? {
            let mut entry = entry_res?;
            verify_tar_ownership(&entry)?;

            let raw_path = entry
                .path()?
                .to_str()
                .ok_or_else(|| Exe2DebError::DebBuild("non-UTF8 path in data.tar".to_string()))?
                .to_string();
            let clean_path = clean_tar_relpath(&raw_path)?;
            if clean_path.is_empty() {
                continue;
            }

            let etype = entry.header().entry_type();
            if etype.is_symlink() || etype.is_hard_link() {
                if let Some(link_name) = entry.link_name()? {
                    let target = link_name.to_str().ok_or_else(|| {
                        Exe2DebError::DebBuild(format!(
                            "non-UTF8 link target for '{clean_path}' in data.tar"
                        ))
                    })?;
                    validate_symlink_target(target)?;
                } else {
                    return Err(Exe2DebError::DebBuild(format!(
                        "symlink/hardlink '{clean_path}' in data.tar is missing target"
                    )));
                }
                data_files.push(clean_path);
                continue;
            }

            if etype.is_dir() {
                data_dirs.push(clean_path);
                continue;
            }

            if etype.is_file() {
                let mode = entry.header().mode()?;
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf)?;
                total_data_bytes += buf.len() as u64;

                if clean_path.starts_with("usr/share/applications/")
                    && clean_path.ends_with(".desktop")
                {
                    verify_desktop_entry(&clean_path, mode, &buf, &mut warnings)?;
                }

                let digest = hex::encode(Md5::digest(&buf));
                actual_md5s.insert(clean_path.clone(), digest);
                data_files.push(clean_path);
            }
        }
    }

    if total_data_bytes > 0 {
        let expected_kib = total_data_bytes.div_ceil(1024).max(1);
        let min_kib = (expected_kib * 7) / 10;
        let max_kib = (expected_kib + 128).max(expected_kib * 2);
        if installed_size_kib < min_kib || installed_size_kib > max_kib {
            return Err(Exe2DebError::DebBuild(format!(
                "Installed-Size {installed_size_kib} KiB out of expected range [{min_kib}, {max_kib}] for {total_data_bytes} data bytes"
            )));
        }
    }

    // Verify md5sums 1-to-1 against regular files in data.tar
    let mut parsed_md5s: BTreeMap<String, String> = BTreeMap::new();
    if let Some(ref raw_sums) = md5sums_raw {
        for (idx, line) in raw_sums.lines().enumerate() {
            if line.is_empty() {
                continue;
            }
            let Some((hex_sum, path)) = line.split_once("  ") else {
                return Err(Exe2DebError::DebBuild(format!(
                    "DEBIAN/md5sums:{}: expected '<32-hex>  <path>'",
                    idx + 1
                )));
            };
            if hex_sum.len() != 32
                || !hex_sum
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(Exe2DebError::DebBuild(format!(
                    "DEBIAN/md5sums:{}: invalid MD5 hex '{hex_sum}'",
                    idx + 1
                )));
            }
            if path.starts_with("./") || path.starts_with('/') || path.is_empty() {
                return Err(Exe2DebError::DebBuild(format!(
                    "DEBIAN/md5sums:{}: path '{path}' must not start with './' or '/'",
                    idx + 1
                )));
            }
            if parsed_md5s
                .insert(path.to_string(), hex_sum.to_string())
                .is_some()
            {
                return Err(Exe2DebError::DebBuild(format!(
                    "DEBIAN/md5sums:{}: duplicate entry '{path}'",
                    idx + 1
                )));
            }
        }
    }

    if !actual_md5s.is_empty() {
        if md5sums_raw.is_none() {
            return Err(Exe2DebError::DebBuild(
                "control.tar is missing DEBIAN/md5sums for non-empty data.tar".to_string(),
            ));
        }
        if parsed_md5s != actual_md5s {
            return Err(Exe2DebError::DebBuild(
                "DEBIAN/md5sums does not match regular files in data.tar".to_string(),
            ));
        }
    } else if !parsed_md5s.is_empty() {
        return Err(Exe2DebError::DebBuild(
            "DEBIAN/md5sums contains entries for empty data.tar".to_string(),
        ));
    }

    let md5sums_count = parsed_md5s.len();

    Ok(DebVerifyReport {
        deb_path: deb_path.to_path_buf(),
        ar_members,
        debian_binary,
        control_compression,
        data_compression,
        package,
        version,
        architecture,
        installed_size_kib,
        control_fields,
        control_files,
        data_files,
        data_dirs,
        md5sums_count,
        md5sums_verified: true,
        warnings,
    })
}

fn validate_and_normalize_control(control: &DebControl) -> Result<DebControl> {
    validate_package_name(&control.package)?;
    validate_version(&control.version)?;
    let normalized_arch = normalize_architecture(&control.architecture)?;
    validate_architecture(&normalized_arch)?;

    let mut out = control.clone();
    out.architecture = normalized_arch;
    Ok(out)
}

fn normalize_file_mode(mode: u32) -> u32 {
    if mode == 0 {
        0o644
    } else {
        mode & 0o7777
    }
}

fn check_desktop_mode(rel_path: &str, mode: u32) -> Result<()> {
    if rel_path.starts_with("usr/share/applications/")
        && rel_path.ends_with(".desktop")
        && (mode & 0o111) != 0
    {
        return Err(Exe2DebError::DebBuild(format!(
            "desktop file '{rel_path}' must not be executable (mode {mode:#o})"
        )));
    }
    Ok(())
}

fn normalize_rel_deb_path(raw: &str) -> Result<String> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(Exe2DebError::DebBuild(
            "package file path cannot be empty".to_string(),
        ));
    }
    if raw.contains('\0') || raw.contains('\r') || raw.contains('\n') {
        return Err(Exe2DebError::DebBuild(format!(
            "package file path '{raw}' contains NUL or newline"
        )));
    }
    if raw.contains('\\') {
        return Err(Exe2DebError::DebBuild(format!(
            "package file path '{raw}' must not contain backslashes"
        )));
    }
    if raw.starts_with('/') {
        return Err(Exe2DebError::DebBuild(format!(
            "package file path '{raw}' must be relative (no leading '/')"
        )));
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(Exe2DebError::DebBuild(format!(
            "package file path '{raw}' must not contain a Windows drive prefix"
        )));
    }

    let mut trimmed = raw;
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    if trimmed.is_empty() || trimmed == "." || trimmed.ends_with('/') {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid package file path '{raw}'"
        )));
    }

    let mut clean_segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Exe2DebError::DebBuild(format!(
                "unsafe or malformed segment '{seg}' in package file path '{raw}'"
            )));
        }
        clean_segments.push(seg);
    }

    Ok(clean_segments.join("/"))
}

fn validate_symlink_target(target: &str) -> Result<()> {
    if target.is_empty() {
        return Err(Exe2DebError::DebBuild(
            "symlink target cannot be empty".to_string(),
        ));
    }
    if target.contains('\0') || target.contains('\r') || target.contains('\n') {
        return Err(Exe2DebError::DebBuild(
            "symlink target contains NUL or newline".to_string(),
        ));
    }
    if target.contains('\\') {
        return Err(Exe2DebError::DebBuild(format!(
            "symlink target '{target}' must not contain backslashes"
        )));
    }
    // Reject UNC paths (\\server\share or //server/share)
    if target.starts_with("//") || target.starts_with("\\\\") {
        return Err(Exe2DebError::DebBuild(format!(
            "symlink target '{target}' must not be a UNC path"
        )));
    }
    if target.starts_with('/') {
        return Err(Exe2DebError::DebBuild(format!(
            "symlink target '{target}' must not be absolute"
        )));
    }
    let bytes = target.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(Exe2DebError::DebBuild(format!(
            "symlink target '{target}' must not contain a drive prefix"
        )));
    }
    if target.split('/').any(|seg| seg == "..") {
        return Err(Exe2DebError::DebBuild(format!(
            "symlink target '{target}' must not contain '..' traversal"
        )));
    }
    Ok(())
}

fn serialize_conffiles(conffiles: &[String]) -> Result<String> {
    if conffiles.is_empty() {
        return Ok(String::new());
    }
    let mut set = BTreeSet::new();
    for raw in conffiles {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains('\0')
            || trimmed.contains('\r')
            || trimmed.contains('\n')
            || trimmed.contains('\\')
            || !trimmed.starts_with('/')
            || trimmed.split('/').any(|seg| seg == "..")
        {
            return Err(Exe2DebError::DebBuild(format!(
                "invalid conffile path '{raw}': must be a safe absolute path"
            )));
        }
        set.insert(trimmed.to_string());
    }
    if set.is_empty() {
        return Ok(String::new());
    }
    let mut out = set.into_iter().collect::<Vec<_>>().join("\n");
    out.push('\n');
    Ok(out)
}

fn new_deterministic_tar_header(
    entry_type: tar::EntryType,
    mode: u32,
    size: u64,
) -> Result<tar::Header> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(entry_type);
    header.set_mode(mode);
    header.set_uid(0);
    header.set_gid(0);
    header.set_username("root")?;
    header.set_groupname("root")?;
    header.set_mtime(0);
    header.set_size(size);
    Ok(header)
}

fn build_control_tar(entries: &BTreeMap<&'static str, (u32, Vec<u8>)>) -> Result<Vec<u8>> {
    let mut builder = tar::Builder::new(Vec::new());
    builder.follow_symlinks(false);
    for (name, (mode, bytes)) in entries {
        let mut header =
            new_deterministic_tar_header(tar::EntryType::Regular, *mode, bytes.len() as u64)?;
        builder.append_data(&mut header, name, bytes.as_slice())?;
    }
    Ok(builder.into_inner()?)
}

fn build_data_tar(
    ancestor_dirs: &BTreeSet<String>,
    files: &BTreeMap<String, ResolvedContent>,
) -> Result<Vec<u8>> {
    let mut builder = tar::Builder::new(Vec::new());
    builder.follow_symlinks(false);

    for dir in ancestor_dirs {
        let mut header = new_deterministic_tar_header(tar::EntryType::Directory, 0o755, 0)?;
        let dir_with_slash = format!("{dir}/");
        builder.append_data(&mut header, dir_with_slash, std::io::empty())?;
    }

    for (rel_path, content) in files {
        match content {
            ResolvedContent::Regular { mode, bytes } => {
                let mut header = new_deterministic_tar_header(
                    tar::EntryType::Regular,
                    *mode,
                    bytes.len() as u64,
                )?;
                builder.append_data(&mut header, rel_path, bytes.as_slice())?;
            }
            ResolvedContent::Symlink { target } => {
                let mut header = new_deterministic_tar_header(tar::EntryType::Symlink, 0o777, 0)?;
                builder.append_link(&mut header, rel_path, target)?;
            }
        }
    }

    Ok(builder.into_inner()?)
}

fn compression_ext(kind: CompressionKind) -> &'static str {
    match kind {
        CompressionKind::Xz => "xz",
        CompressionKind::Zstd => "zst",
        CompressionKind::Gzip => "gz",
    }
}

fn compression_from_member_name(name: &str, expected_prefix: &str) -> Result<CompressionKind> {
    let Some(ext) = name.strip_prefix(expected_prefix) else {
        return Err(Exe2DebError::DebBuild(format!(
            "expected ar member starting with '{expected_prefix}', found '{name}'"
        )));
    };
    match ext {
        "xz" => Ok(CompressionKind::Xz),
        "zst" => Ok(CompressionKind::Zstd),
        "gz" => Ok(CompressionKind::Gzip),
        _ => Err(Exe2DebError::DebBuild(format!(
            "unsupported tar compression extension '{ext}' in '{name}'"
        ))),
    }
}

fn compress_tar(raw_tar: &[u8], kind: CompressionKind) -> Result<Vec<u8>> {
    match kind {
        CompressionKind::Xz => {
            let mut encoder = xz2::write::XzEncoder::new(Vec::new(), 6);
            encoder.write_all(raw_tar)?;
            Ok(encoder.finish()?)
        }
        CompressionKind::Zstd => {
            let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3)?;
            encoder.write_all(raw_tar)?;
            Ok(encoder.finish()?)
        }
        CompressionKind::Gzip => {
            let mut encoder = GzBuilder::new()
                .mtime(0)
                .write(Vec::new(), GzCompression::default());
            encoder.write_all(raw_tar)?;
            Ok(encoder.finish()?)
        }
    }
}

fn decompress_tar(compressed: &[u8], kind: CompressionKind) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match kind {
        CompressionKind::Xz => {
            let mut dec = xz2::read::XzDecoder::new(compressed);
            dec.read_to_end(&mut out)?;
        }
        CompressionKind::Zstd => {
            let mut dec = zstd::stream::read::Decoder::new(compressed)?;
            dec.read_to_end(&mut out)?;
        }
        CompressionKind::Gzip => {
            let mut dec = GzDecoder::new(compressed);
            dec.read_to_end(&mut out)?;
        }
    }
    Ok(out)
}

fn append_ar_member(builder: &mut ar::Builder<Vec<u8>>, name: &str, data: &[u8]) -> Result<()> {
    let mut header = ar::Header::new(name.as_bytes().to_vec(), data.len() as u64);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_mode(0o100644);
    builder.append(&header, data)?;
    Ok(())
}

fn atomic_write(out_path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| Exe2DebError::io_path(parent, e))?;

    let base_name = out_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "package.deb".to_string());
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{base_name}.{}.{seq}.tmp", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.flush()?;
        drop(file);
        std::fs::rename(&tmp_path, out_path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(Exe2DebError::io_path(out_path, err));
    }
    Ok(())
}

fn verify_tar_ownership<R: Read>(entry: &tar::Entry<'_, R>) -> Result<()> {
    let header = entry.header();
    let uid = header.uid()?;
    let gid = header.gid()?;
    if uid != 0 || gid != 0 {
        return Err(Exe2DebError::DebBuild(format!(
            "tar entry '{}' has non-root ownership {uid}:{gid} (expected 0:0)",
            entry.path()?.display()
        )));
    }
    if let Some(uname) = header
        .username()
        .map_err(|_| Exe2DebError::DebBuild("tar entry has non-UTF8 username".to_string()))?
        && !uname.is_empty()
        && uname != "root"
    {
        return Err(Exe2DebError::DebBuild(format!(
            "tar entry '{}' has non-root username '{uname}'",
            entry.path()?.display()
        )));
    }
    if let Some(gname) = header
        .groupname()
        .map_err(|_| Exe2DebError::DebBuild("tar entry has non-UTF8 groupname".to_string()))?
        && !gname.is_empty()
        && gname != "root"
    {
        return Err(Exe2DebError::DebBuild(format!(
            "tar entry '{}' has non-root groupname '{gname}'",
            entry.path()?.display()
        )));
    }
    Ok(())
}

fn clean_tar_relpath(raw: &str) -> Result<String> {
    if raw.contains('\0') || raw.contains('\\') {
        return Err(Exe2DebError::DebBuild(format!(
            "unsafe character in tar path '{raw}'"
        )));
    }
    if raw.starts_with('/') {
        return Err(Exe2DebError::DebBuild(format!(
            "absolute path '{raw}' not permitted in .deb tar"
        )));
    }
    let mut trimmed = raw.trim_end_matches('/');
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    if trimmed == "." || trimmed.is_empty() {
        return Ok(String::new());
    }
    let segments: Vec<&str> = trimmed.split('/').collect();
    for seg in &segments {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return Err(Exe2DebError::DebBuild(format!(
                "unsafe path segment '{seg}' in tar path '{raw}'"
            )));
        }
    }
    Ok(segments.join("/"))
}

fn verify_desktop_entry(
    rel_path: &str,
    mode: u32,
    bytes: &[u8],
    warnings: &mut Vec<String>,
) -> Result<()> {
    if (mode & 0o111) != 0 {
        return Err(Exe2DebError::DebBuild(format!(
            "desktop file '{rel_path}' must not be executable (mode {mode:#o})"
        )));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| {
        Exe2DebError::DebBuild(format!("desktop file '{rel_path}' is not valid UTF-8"))
    })?;
    if text.contains('\r') {
        return Err(Exe2DebError::DebBuild(format!(
            "desktop file '{rel_path}' must use Unix LF endings"
        )));
    }

    let mut has_header = false;
    let mut has_type_app = false;
    let mut has_name = false;
    let mut has_exec = false;
    let mut has_wmclass = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "[Desktop Entry]" {
            has_header = true;
        } else if let Some(val) = trimmed.strip_prefix("Type=") {
            if val.trim() == "Application" {
                has_type_app = true;
            }
        } else if let Some(val) = trimmed.strip_prefix("Name=") {
            if !val.trim().is_empty() {
                has_name = true;
            }
        } else if let Some(val) = trimmed.strip_prefix("Exec=") {
            let exec_val = val.trim();
            if !exec_val.is_empty() {
                validate_xdg_exec(rel_path, exec_val)?;
                has_exec = true;
            }
        } else if let Some(val) = trimmed.strip_prefix("StartupWMClass=") {
            if val.trim().is_empty() {
                return Err(Exe2DebError::DebBuild(format!(
                    "desktop file '{rel_path}' has empty StartupWMClass="
                )));
            }
            has_wmclass = true;
        }
    }

    if !has_header || !has_type_app || !has_name || !has_exec {
        return Err(Exe2DebError::DebBuild(format!(
            "desktop file '{rel_path}' missing required keys ([Desktop Entry], Type=Application, Name=, Exec=)"
        )));
    }
    if !has_wmclass {
        warnings.push(format!(
            "desktop file '{rel_path}' omits StartupWMClass="
        ));
    }
    Ok(())
}

fn unescape_xdg_string(raw: &str) -> std::result::Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(next) = chars.next() else {
            return Err("dangling trailing backslash in XDG string".to_string());
        };
        match next {
            's' => out.push(' '),
            'n' => out.push('\n'),
            't' => out.push('\t'),
            'r' => out.push('\r'),
            '\\' => out.push('\\'),
            other => {
                return Err(format!("invalid XDG string escape '\\{other}'"));
            }
        }
    }
    Ok(out)
}

fn is_valid_xdg_field_code(code: char) -> bool {
    matches!(
        code,
        'f' | 'F' | 'u' | 'U' | 'd' | 'D' | 'n' | 'N' | 'i' | 'c' | 'k' | '%'
    )
}

fn validate_xdg_exec(rel_path: &str, raw_exec: &str) -> Result<()> {
    let unescaped = unescape_xdg_string(raw_exec).map_err(|reason| {
        Exe2DebError::DebBuild(format!(
            "desktop file '{rel_path}' has invalid Exec= string escaping: {reason}"
        ))
    })?;

    let mut chars = unescaped.chars();
    let mut in_quotes = false;
    let mut just_closed_quote = false;
    let mut args: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_token = false;

    while let Some(ch) = chars.next() {
        if ch == '\0' || ch == '\n' || ch == '\r' {
            return Err(Exe2DebError::DebBuild(format!(
                "desktop file '{rel_path}' Exec= contains forbidden control character"
            )));
        }

        if in_quotes {
            match ch {
                '"' => {
                    in_quotes = false;
                    just_closed_quote = true;
                }
                '\\' => {
                    let Some(escaped) = chars.next() else {
                        return Err(Exe2DebError::DebBuild(format!(
                            "desktop file '{rel_path}' Exec= has trailing backslash inside quotes"
                        )));
                    };
                    if !matches!(escaped, '"' | '`' | '$' | '\\') {
                        return Err(Exe2DebError::DebBuild(format!(
                            "desktop file '{rel_path}' Exec= has invalid quoted escape '\\{escaped}'"
                        )));
                    }
                    current.push(escaped);
                }
                '`' | '$' => {
                    return Err(Exe2DebError::DebBuild(format!(
                        "desktop file '{rel_path}' Exec= contains unescaped '{ch}' inside quotes"
                    )));
                }
                '%' => {
                    let Some(code) = chars.next() else {
                        return Err(Exe2DebError::DebBuild(format!(
                            "desktop file '{rel_path}' Exec= has trailing '%' inside quotes"
                        )));
                    };
                    if !is_valid_xdg_field_code(code) {
                        return Err(Exe2DebError::DebBuild(format!(
                            "desktop file '{rel_path}' Exec= has unknown field code '%{code}'"
                        )));
                    }
                    current.push('%');
                    current.push(code);
                }
                _ => current.push(ch),
            }
        } else {
            if just_closed_quote && ch != ' ' {
                return Err(Exe2DebError::DebBuild(format!(
                    "desktop file '{rel_path}' Exec= has unexpected character '{ch}' immediately after closing quote"
                )));
            }
            just_closed_quote = false;

            match ch {
                ' ' => {
                    if in_token {
                        args.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                '"' => {
                    if in_token {
                        return Err(Exe2DebError::DebBuild(format!(
                            "desktop file '{rel_path}' Exec= has quote mid-argument"
                        )));
                    }
                    in_quotes = true;
                    in_token = true;
                }
                '\t'
                | '\''
                | '\\'
                | '>'
                | '<'
                | '~'
                | '|'
                | '&'
                | ';'
                | '$'
                | '*'
                | '?'
                | '#'
                | '('
                | ')'
                | '`' => {
                    return Err(Exe2DebError::DebBuild(format!(
                        "desktop file '{rel_path}' Exec= contains unescaped reserved character '{ch}' outside quotes"
                    )));
                }
                '%' => {
                    let Some(code) = chars.next() else {
                        return Err(Exe2DebError::DebBuild(format!(
                            "desktop file '{rel_path}' Exec= has trailing '%'"
                        )));
                    };
                    if !is_valid_xdg_field_code(code) {
                        return Err(Exe2DebError::DebBuild(format!(
                            "desktop file '{rel_path}' Exec= has unknown field code '%{code}'"
                        )));
                    }
                    in_token = true;
                    current.push('%');
                    current.push(code);
                }
                _ => {
                    in_token = true;
                    current.push(ch);
                }
            }
        }
    }

    if in_quotes {
        return Err(Exe2DebError::DebBuild(format!(
            "desktop file '{rel_path}' Exec= contains an unclosed quote"
        )));
    }
    if in_token {
        args.push(current);
    }

    if args.is_empty() || args[0].is_empty() {
        return Err(Exe2DebError::DebBuild(format!(
            "desktop file '{rel_path}' Exec= has empty executable command"
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::DebFileEntry;
    use tempfile::TempDir;

    fn minimal_artifact(compression: CompressionKind) -> DebArtifact {
        DebArtifact {
            control: DebControl {
                package: "hello-win".to_string(),
                version: "1.0.0".to_string(),
                architecture: "amd64".to_string(),
                maintainer: "Exe2Deb Test <test@example.org>".to_string(),
                section: "utils".to_string(),
                priority: "optional".to_string(),
                depends: vec!["exe2deb-core".to_string()],
                recommends: Vec::new(),
                suggests: Vec::new(),
                conflicts: Vec::new(),
                homepage: None,
                description: "Hello Windows Test".to_string(),
            },
            files: vec![DebFileEntry {
                package_path: "usr/bin/hello-win".to_string(),
                mode: 0o755,
                contents: DebFileSource::Bytes(b"#!/bin/sh\necho hi\n".to_vec()),
            }],
            scripts: Default::default(),
            compression,
            lintian_overrides: Vec::new(),
            conffiles: Vec::new(),
        }
    }

    #[test]
    fn builds_and_verifies_all_three_compressions_deterministically() {
        let tmp = TempDir::new().unwrap();
        for kind in [
            CompressionKind::Xz,
            CompressionKind::Zstd,
            CompressionKind::Gzip,
        ] {
            let p1 = tmp.path().join(format!("a_{kind:?}.deb"));
            let p2 = tmp.path().join(format!("b_{kind:?}.deb"));
            let art = minimal_artifact(kind);

            let s1 = DebBuilder::build(&art, &p1).unwrap();
            let s2 = DebBuilder::build(&art, &p2).unwrap();
            assert_eq!(s1.sha256, s2.sha256);
            assert_eq!(std::fs::read(&p1).unwrap(), std::fs::read(&p2).unwrap());

            let rep = verify_deb(&p1).unwrap();
            assert_eq!(rep.package, "hello-win");
            assert_eq!(rep.control_compression, kind);
            assert_eq!(rep.data_compression, kind);
            assert!(rep.md5sums_verified);
            assert_eq!(rep.md5sums_count, 1);
            assert_eq!(rep.data_files, vec!["usr/bin/hello-win"]);
        }
    }

    #[test]
    fn rejects_invalid_paths_symlinks_and_exec_desktop() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("bad.deb");

        for bad_path in [
            "",
            "/etc/passwd",
            "../etc/passwd",
            "usr/../etc/passwd",
            "C:\\Windows\\system32\\evil.dll",
            "usr\\bin\\app",
            "usr/bin/bad\0name",
        ] {
            let mut art = minimal_artifact(CompressionKind::Xz);
            art.files[0].package_path = bad_path.to_string();
            assert!(
                DebBuilder::build(&art, &out).is_err(),
                "path '{bad_path}' should be rejected"
            );
            assert!(!out.exists());
        }

        for bad_target in ["/etc/passwd", "../../etc/shadow", "a\\b", "bad\0"] {
            let mut art = minimal_artifact(CompressionKind::Xz);
            art.files.push(DebFileEntry {
                package_path: "usr/bin/alias".to_string(),
                mode: 0o777,
                contents: DebFileSource::Symlink(bad_target.to_string()),
            });
            assert!(
                DebBuilder::build(&art, &out).is_err(),
                "symlink target '{bad_target}' should be rejected"
            );
        }

        let mut exec_desktop = minimal_artifact(CompressionKind::Xz);
        exec_desktop.files.push(DebFileEntry {
            package_path: "usr/share/applications/hello-win.desktop".to_string(),
            mode: 0o755,
            contents: DebFileSource::Bytes(
                b"[Desktop Entry]\nType=Application\nName=Hello\nExec=/usr/bin/hello-win\n"
                    .to_vec(),
            ),
        });
        assert!(DebBuilder::build(&exec_desktop, &out).is_err());
    }
}
