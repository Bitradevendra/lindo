use std::collections::BTreeMap;

use crate::error::{Exe2DebError, Result};
use crate::model::{BinaryArch, DebControl};

const DEFAULT_MAINTAINER: &str = "Exe2Deb Packager <exe2deb@localhost>";
const DEFAULT_SECTION: &str = "utils";
const DEFAULT_PRIORITY: &str = "optional";
const DEFAULT_DESCRIPTION: &str = "Windows application packaged by exe2deb.";

/// Validate a Debian binary package name per Debian Policy §5.6.1 (`^[a-z0-9][a-z0-9+.-]+$`, len >= 2).
pub fn validate_package_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.len() < 2 {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid Debian package name '{name}': must be at least 2 characters"
        )));
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid Debian package name '{name}': must start with [a-z0-9]"
        )));
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')) {
            return Err(Exe2DebError::DebBuild(format!(
                "invalid Debian package name '{name}': illegal character '{}'",
                b as char
            )));
        }
    }
    Ok(())
}

/// Normalize an arbitrary string into a strict Debian binary package name (`^[a-z0-9][a-z0-9+.-]+$`).
pub fn normalize_package_name(raw: &str) -> Result<String> {
    let mut out = String::new();
    let mut prev_dash = false;

    for ch in raw.trim().chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() || ((c == '+' || c == '.') && !out.is_empty()) {
            out.push(c);
            prev_dash = false;
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }

    while out.starts_with('-') || out.starts_with('.') || out.starts_with('+') {
        out.remove(0);
    }
    while out.ends_with('-') || out.ends_with('.') {
        out.pop();
    }

    validate_package_name(&out)?;
    Ok(out)
}

/// Validate a Debian package version per Debian Policy §5.6.12 (`^(?:[0-9]+:)?[0-9][A-Za-z0-9.+~:-]*$`).
pub fn validate_version(version: &str) -> Result<()> {
    if version.is_empty() {
        return Err(Exe2DebError::DebBuild(
            "invalid Debian version: cannot be empty".to_string(),
        ));
    }

    let rest = if let Some((epoch, tail)) = version.split_once(':') {
        if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Exe2DebError::DebBuild(format!(
                "invalid Debian version '{version}': invalid epoch"
            )));
        }
        tail
    } else {
        version
    };

    let bytes = rest.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid Debian version '{version}': missing upstream version after epoch"
        )));
    };
    if !first.is_ascii_digit() {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid Debian version '{version}': upstream version must start with an ASCII digit"
        )));
    }
    for &b in bytes {
        if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'~' | b':' | b'-')) {
            return Err(Exe2DebError::DebBuild(format!(
                "invalid Debian version '{version}': illegal character '{}'",
                b as char
            )));
        }
    }
    if rest.ends_with('-') || rest.ends_with(':') {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid Debian version '{version}': cannot end with '-' or ':'"
        )));
    }
    Ok(())
}

/// Normalize an arbitrary version string into a Debian-compliant version.
/// Strips a leading `v`/`V` before a digit, cleans invalid characters, and falls back to `"1.0.0"` on empty.
pub fn normalize_version(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(Exe2DebError::DebBuild(
            "invalid version: NUL byte not permitted".to_string(),
        ));
    }

    let mut trimmed = raw.trim();
    if let Some(after_v) = trimmed.strip_prefix('v').or_else(|| trimmed.strip_prefix('V'))
        && after_v.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        trimmed = after_v;
    }

    if trimmed.is_empty() {
        return Ok("1.0.0".to_string());
    }

    let mut cleaned = String::new();
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '+' | '~' | '-' | ':') {
            cleaned.push(ch);
        } else if matches!(ch, ',' | '_') || ch.is_whitespace() {
            cleaned.push('.');
        }
    }

    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", ".");
    }

    let cleaned = cleaned.trim_matches(|c| matches!(c, '.' | '-' | ':'));
    if cleaned.is_empty() {
        return Ok("1.0.0".to_string());
    }

    let candidate = if let Some((epoch, tail)) = cleaned.split_once(':') {
        if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) {
            let tail_trimmed = tail.trim_matches(|c| matches!(c, '.' | '-' | ':'));
            if tail_trimmed.is_empty() {
                "1.0.0".to_string()
            } else if tail_trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                format!("{epoch}:{tail_trimmed}")
            } else {
                format!("{epoch}:0~{tail_trimmed}")
            }
        } else {
            let no_colon = cleaned.replace(':', ".");
            let no_colon = no_colon.trim_matches(|c| matches!(c, '.' | '-'));
            if no_colon.is_empty() {
                "1.0.0".to_string()
            } else if no_colon.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                no_colon.to_string()
            } else {
                format!("0~{no_colon}")
            }
        }
    } else if cleaned.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        cleaned.to_string()
    } else {
        format!("0~{cleaned}")
    };

    validate_version(&candidate)?;
    Ok(candidate)
}

/// Validate a Debian binary architecture supported by `exe2deb`.
pub fn validate_architecture(arch: &str) -> Result<()> {
    match arch {
        "amd64" | "i386" | "arm64" | "armhf" | "all" => Ok(()),
        _ => Err(Exe2DebError::DebBuild(format!(
            "unsupported Debian architecture '{arch}' (supported: amd64, i386, arm64, armhf, all)"
        ))),
    }
}

/// Normalize a host/PE/CLI architecture string into a supported Debian architecture.
pub fn normalize_architecture(raw: &str) -> Result<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let mapped = match lower.as_str() {
        "amd64" | "x86_64" | "x64" | "x86-64" | "pe32+" | "pe32plus" => "amd64",
        "i386" | "x86" | "i686" | "i586" | "i486" | "pe32" | "win32" => "i386",
        "arm64" | "aarch64" => "arm64",
        "armhf" | "arm32" | "armv7" | "armv7l" => "armhf",
        "all" | "anycpu" | "noarch" => "all",
        _ => {
            return Err(Exe2DebError::DebBuild(format!(
                "unsupported Debian architecture '{raw}' (supported: amd64, i386, arm64, armhf, all)"
            )));
        }
    };
    Ok(mapped.to_string())
}

/// Map a `BinaryArch` enum value to a Debian architecture string.
pub fn debian_arch_from_binary(arch: BinaryArch) -> &'static str {
    match arch {
        BinaryArch::X86_64 => "amd64",
        BinaryArch::X86 => "i386",
        BinaryArch::Arm64 => "arm64",
        BinaryArch::Arm32 => "armhf",
        BinaryArch::AnyCpu | BinaryArch::X86_16 | BinaryArch::Unknown => "all",
    }
}

fn validate_single_line_field(field_name: &str, value: &str) -> Result<String> {
    if value.contains('\r') || value.contains('\n') || value.contains('\0') {
        return Err(Exe2DebError::DebBuild(format!(
            "deb822 header injection rejected in '{field_name}': newlines and NUL bytes are not allowed"
        )));
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid control character in Debian control field '{field_name}'"
        )));
    }
    Ok(value.trim().to_string())
}

fn format_dep_list(field_name: &str, items: &[String]) -> Result<Option<String>> {
    let mut cleaned = Vec::new();
    for item in items {
        let s = validate_single_line_field(field_name, item)?;
        if !s.is_empty() {
            cleaned.push(s);
        }
    }
    if cleaned.is_empty() {
        Ok(None)
    } else {
        Ok(Some(cleaned.join(", ")))
    }
}

fn format_description(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(Exe2DebError::DebBuild(
            "invalid Description: NUL byte not permitted".to_string(),
        ));
    }
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<String> = normalized
        .lines()
        .map(|l| {
            l.chars()
                .map(|c| if c.is_control() && c != '\t' { ' ' } else { c })
                .collect::<String>()
                .trim_end()
                .to_string()
        })
        .collect();

    let Some(first_non_empty_idx) = lines.iter().position(|l| !l.trim().is_empty()) else {
        return Ok(DEFAULT_DESCRIPTION.to_string());
    };

    let synopsis = lines[first_non_empty_idx].trim().to_string();
    let mut out = synopsis;

    let remaining = &lines[first_non_empty_idx + 1..];
    // Trim trailing completely-blank continuation lines so we don't leave trailing " ." noise.
    let end_idx = remaining
        .iter()
        .rposition(|l| !l.trim().is_empty())
        .map_or(0, |i| i + 1);

    for line in &remaining[..end_idx] {
        out.push('\n');
        if line.trim().is_empty() {
            out.push_str(" .");
        } else {
            out.push(' ');
            out.push_str(line.trim_start());
        }
    }

    Ok(out)
}

/// Serialize a `DebControl` struct into a compliant single-stanza `deb822` `DEBIAN/control` document.
pub fn serialize_control(control: &DebControl, installed_size_kib: u64) -> Result<String> {
    validate_package_name(&control.package)?;
    validate_version(&control.version)?;
    validate_architecture(&control.architecture)?;

    let maintainer = {
        let m = validate_single_line_field("Maintainer", &control.maintainer)?;
        if m.is_empty() {
            DEFAULT_MAINTAINER.to_string()
        } else {
            m
        }
    };
    let section = {
        let s = validate_single_line_field("Section", &control.section)?;
        if s.is_empty() {
            DEFAULT_SECTION.to_string()
        } else {
            s
        }
    };
    let priority = {
        let p = validate_single_line_field("Priority", &control.priority)?;
        if p.is_empty() {
            DEFAULT_PRIORITY.to_string()
        } else {
            p
        }
    };

    let mut out = String::new();
    out.push_str(&format!("Package: {}\n", control.package));
    out.push_str(&format!("Version: {}\n", control.version));
    out.push_str(&format!("Architecture: {}\n", control.architecture));
    out.push_str(&format!("Maintainer: {maintainer}\n"));
    out.push_str(&format!("Installed-Size: {installed_size_kib}\n"));
    out.push_str(&format!("Section: {section}\n"));
    out.push_str(&format!("Priority: {priority}\n"));

    if let Some(depends) = format_dep_list("Depends", &control.depends)? {
        out.push_str(&format!("Depends: {depends}\n"));
    }
    if let Some(recommends) = format_dep_list("Recommends", &control.recommends)? {
        out.push_str(&format!("Recommends: {recommends}\n"));
    }
    if let Some(suggests) = format_dep_list("Suggests", &control.suggests)? {
        out.push_str(&format!("Suggests: {suggests}\n"));
    }
    if let Some(conflicts) = format_dep_list("Conflicts", &control.conflicts)? {
        out.push_str(&format!("Conflicts: {conflicts}\n"));
    }
    if let Some(homepage) = control.homepage.as_deref() {
        let hp = validate_single_line_field("Homepage", homepage)?;
        if !hp.is_empty() {
            out.push_str(&format!("Homepage: {hp}\n"));
        }
    }

    let description = format_description(&control.description)?;
    out.push_str(&format!("Description: {description}\n"));
    Ok(out)
}

fn is_valid_deb822_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphabetic()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Parse a single-stanza `deb822` `DEBIAN/control` file into a sorted field map.
pub fn parse_control(raw: &str) -> Result<BTreeMap<String, String>> {
    if raw.contains('\r') {
        return Err(Exe2DebError::DebBuild(
            "DEBIAN/control must use Unix LF line endings (CR found)".to_string(),
        ));
    }

    let trimmed = raw.trim_end_matches('\n');
    if trimmed.is_empty() {
        return Err(Exe2DebError::DebBuild(
            "DEBIAN/control is empty".to_string(),
        ));
    }

    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let mut current_key: Option<String> = None;

    for (idx, line) in trimmed.lines().enumerate() {
        let line_no = idx + 1;
        if line.is_empty() {
            return Err(Exe2DebError::DebBuild(format!(
                "DEBIAN/control:{line_no}: unexpected blank line inside single-stanza control file"
            )));
        }
        if let Some(cont) = line.strip_prefix(' ').or_else(|| line.strip_prefix('\t')) {
            let Some(ref key) = current_key else {
                return Err(Exe2DebError::DebBuild(format!(
                    "DEBIAN/control:{line_no}: orphan continuation line before any field"
                )));
            };
            let entry = fields.get_mut(key).expect("current_key present in map");
            entry.push('\n');
            if cont != "." {
                entry.push_str(cont);
            }
        } else {
            let Some((raw_key, raw_val)) = line.split_once(':') else {
                return Err(Exe2DebError::DebBuild(format!(
                    "DEBIAN/control:{line_no}: expected 'Key: Value' line"
                )));
            };
            if !is_valid_deb822_key(raw_key) {
                return Err(Exe2DebError::DebBuild(format!(
                    "DEBIAN/control:{line_no}: invalid deb822 field name '{raw_key}'"
                )));
            }
            if fields.contains_key(raw_key) {
                return Err(Exe2DebError::DebBuild(format!(
                    "DEBIAN/control:{line_no}: duplicate field '{raw_key}'"
                )));
            }
            fields.insert(raw_key.to_string(), raw_val.trim().to_string());
            current_key = Some(raw_key.to_string());
        }
    }

    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_control() -> DebControl {
        DebControl {
            package: "acme-app".to_string(),
            version: "1.2.3".to_string(),
            architecture: "amd64".to_string(),
            maintainer: "Acme Corp <pkg@acme.example>".to_string(),
            section: "utils".to_string(),
            priority: "optional".to_string(),
            depends: vec!["exe2deb-core".to_string()],
            recommends: Vec::new(),
            suggests: Vec::new(),
            conflicts: Vec::new(),
            homepage: Some("https://acme.example".to_string()),
            description: "Acme Windows App\nRuns cleanly via exe2deb.".to_string(),
        }
    }

    #[test]
    fn package_name_validation_and_normalization() {
        assert!(validate_package_name("a").is_err());
        assert!(validate_package_name("Acme").is_err());
        assert!(validate_package_name("-acme").is_err());
        assert!(validate_package_name("acme_app").is_err());
        assert!(validate_package_name("7zip").is_ok());
        assert!(validate_package_name("notepad++").is_ok());

        assert_eq!(
            normalize_package_name("___App!!@@2026").unwrap(),
            "app-2026"
        );
        assert_eq!(normalize_package_name("Notepad++").unwrap(), "notepad++");
        assert_eq!(
            normalize_package_name("My Ünicode App").unwrap(),
            "my-nicode-app"
        );
        assert!(normalize_package_name("!!!").is_err());
        assert!(normalize_package_name("a").is_err());
    }

    #[test]
    fn version_validation_and_normalization() {
        assert!(validate_version("1.0.0").is_ok());
        assert!(validate_version("2:1.0.0-1~bpo12+1").is_ok());
        assert!(validate_version("").is_err());
        assert!(validate_version("v1.0.0").is_err());
        assert!(validate_version("1.0.0-").is_err());

        assert_eq!(normalize_version("").unwrap(), "1.0.0");
        assert_eq!(normalize_version("   ").unwrap(), "1.0.0");
        assert_eq!(normalize_version("v1.2.3").unwrap(), "1.2.3");
        assert_eq!(
            normalize_version("V1.2.3_beta+build 4").unwrap(),
            "1.2.3.beta+build.4"
        );
        assert_eq!(normalize_version("alpha1").unwrap(), "0~alpha1");
    }

    #[test]
    fn arch_mapping_and_rejection() {
        assert_eq!(normalize_architecture("x86_64").unwrap(), "amd64");
        assert_eq!(normalize_architecture("x64").unwrap(), "amd64");
        assert_eq!(normalize_architecture("pe32").unwrap(), "i386");
        assert_eq!(normalize_architecture("i686").unwrap(), "i386");
        assert_eq!(normalize_architecture("aarch64").unwrap(), "arm64");
        assert_eq!(normalize_architecture("armhf").unwrap(), "armhf");
        assert_eq!(normalize_architecture("AnyCPU").unwrap(), "all");
        assert_eq!(normalize_architecture("noarch").unwrap(), "all");
        assert!(normalize_architecture("mips64el").is_err());
        assert!(validate_architecture("mips64el").is_err());
    }

    #[test]
    fn control_rejects_header_injection_and_folds_description() {
        let mut bad = sample_control();
        bad.maintainer = "Good\nDepends: evil-pkg".to_string();
        assert!(serialize_control(&bad, 42).is_err());

        let mut multiline = sample_control();
        multiline.maintainer = String::new();
        multiline.section = String::new();
        multiline.priority = String::new();
        multiline.description =
            "Line1\nDepends: evil-pkg\n\nMaintainer: Hacker".to_string();

        let serialized = serialize_control(&multiline, 64).unwrap();
        let parsed = parse_control(&serialized).unwrap();
        assert_eq!(parsed["Maintainer"], DEFAULT_MAINTAINER);
        assert_eq!(parsed["Section"], "utils");
        assert_eq!(parsed["Priority"], "optional");
        assert_eq!(parsed["Installed-Size"], "64");
        assert_eq!(parsed["Depends"], "exe2deb-core");
        assert_eq!(
            parsed["Description"],
            "Line1\nDepends: evil-pkg\n\nMaintainer: Hacker"
        );
    }
}
