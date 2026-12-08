use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::analyzer::icons::ExtractedIconSet;
use crate::deb::normalize::validate_package_name;
use crate::error::{Exe2DebError, Result};
use crate::model::{DebFileEntry, DebFileSource};

const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DesktopEntrySpec {
    pub package_name: String,
    pub display_name: String,
    #[serde(default)]
    pub generic_name: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
    pub exec: String,
    #[serde(default)]
    pub exec_args: Vec<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub mime_types: Vec<String>,
    #[serde(default)]
    pub uri_schemes: Vec<String>,
    #[serde(default)]
    pub startup_wm_class: Option<String>,
    #[serde(default)]
    pub terminal: bool,
    #[serde(default)]
    pub no_display: bool,
    #[serde(default)]
    pub keywords: Vec<String>,
}

impl DesktopEntrySpec {
    pub fn new(
        package_name: impl Into<String>,
        display_name: impl Into<String>,
        exec: impl Into<String>,
    ) -> Self {
        Self {
            package_name: package_name.into(),
            display_name: display_name.into(),
            generic_name: None,
            comment: None,
            exec: exec.into(),
            exec_args: Vec::new(),
            icon: None,
            categories: vec!["Utility".to_string()],
            mime_types: Vec::new(),
            uri_schemes: Vec::new(),
            startup_wm_class: None,
            terminal: false,
            no_display: false,
            keywords: Vec::new(),
        }
    }
}

fn sanitize_single_line(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(Exe2DebError::DebBuild(
            "desktop entry field cannot contain NUL byte".to_string(),
        ));
    }
    let mut out = String::new();
    let mut prev_space = false;
    for ch in raw.chars() {
        if ch == ' ' || ch == '\r' || ch == '\n' || ch == '\t' || ch.is_control() {
            if !out.is_empty() && !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    Ok(out.trim().to_string())
}

fn escape_xdg_string(value: &str) -> String {
    value.replace('\\', "\\\\")
}

/// Escape and quote a single `Exec=` token per the XDG Desktop Entry Specification.
fn format_exec_token(raw_token: &str) -> Result<String> {
    let clean = sanitize_single_line(raw_token)?;
    if clean.is_empty() {
        return Err(Exe2DebError::DebBuild(
            "desktop Exec token cannot be empty".to_string(),
        ));
    }
    // Literal `%` in paths/args must be doubled as `%%` so it is not interpreted as a field code.
    let pct_escaped = clean.replace('%', "%%");

    let needs_quotes = pct_escaped.chars().any(|c| {
        matches!(
            c,
            ' ' | '\t'
                | '"'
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
                | '`'
        )
    });

    if !needs_quotes {
        return Ok(pct_escaped);
    }

    // Inside `"..."`, XDG Exec quoting requires escaping `"`, `` ` ``, `$`, and `\`,
    // and then XDG string-level escaping requires doubling `\` as `\\`.
    let mut inner = String::with_capacity(pct_escaped.len() + 8);
    for ch in pct_escaped.chars() {
        match ch {
            '"' | '`' | '$' => {
                inner.push_str("\\\\");
                inner.push(ch);
            }
            '\\' => {
                inner.push_str("\\\\\\\\");
            }
            _ => inner.push(ch),
        }
    }
    Ok(format!("\"{inner}\""))
}

fn sanitize_uri_scheme(raw: &str) -> Result<Option<String>> {
    let trimmed = raw
        .trim()
        .trim_end_matches("://")
        .trim_end_matches(':')
        .to_ascii_lowercase();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.contains('\0') || trimmed.contains('\r') || trimmed.contains('\n') {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid URI scheme '{raw}'"
        )));
    }
    let clean: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '.' | '-'))
        .collect();
    if clean.is_empty() || !clean.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid URI scheme '{raw}': must start with [a-z]"
        )));
    }
    Ok(Some(clean))
}

/// Render an XDG-compliant `.desktop` file string.
pub fn render_desktop_entry(spec: &DesktopEntrySpec) -> Result<String> {
    validate_package_name(&spec.package_name)?;

    let name = {
        let s = sanitize_single_line(&spec.display_name)?;
        if s.is_empty() {
            spec.package_name.clone()
        } else {
            s
        }
    };

    let mut exec_tokens = Vec::with_capacity(1 + spec.exec_args.len() + 1);
    exec_tokens.push(format_exec_token(&spec.exec)?);
    for arg in &spec.exec_args {
        let trimmed = arg.trim();
        if !trimmed.is_empty() {
            exec_tokens.push(format_exec_token(trimmed)?);
        }
    }

    let mut mime_list = Vec::new();
    let mut seen_mimes = BTreeSet::new();
    for mime in &spec.mime_types {
        let clean = sanitize_single_line(mime)?.trim_end_matches(';').to_string();
        if !clean.is_empty() && !clean.contains(';') && seen_mimes.insert(clean.clone()) {
            mime_list.push(clean);
        }
    }
    let mut has_uri_scheme = false;
    for scheme in &spec.uri_schemes {
        if let Some(clean_scheme) = sanitize_uri_scheme(scheme)? {
            has_uri_scheme = true;
            let handler = format!("x-scheme-handler/{clean_scheme}");
            if seen_mimes.insert(handler.clone()) {
                mime_list.push(handler);
            }
        }
    }

    if has_uri_scheme {
        exec_tokens.push("%u".to_string());
    }

    let icon = match spec.icon.as_deref() {
        Some(raw) => {
            let clean = sanitize_single_line(raw)?;
            if clean.is_empty() {
                spec.package_name.clone()
            } else {
                clean
            }
        }
        None => spec.package_name.clone(),
    };

    let mut categories = Vec::new();
    let mut seen_cats = BTreeSet::new();
    for cat in &spec.categories {
        let clean = sanitize_single_line(cat)?.trim_end_matches(';').to_string();
        if !clean.is_empty() && !clean.contains(';') && seen_cats.insert(clean.clone()) {
            categories.push(clean);
        }
    }
    if categories.is_empty() {
        categories.push("Utility".to_string());
    }

    let mut out = String::new();
    out.push_str("[Desktop Entry]\n");
    out.push_str("Version=1.0\n");
    out.push_str("Type=Application\n");
    out.push_str(&format!("Name={}\n", escape_xdg_string(&name)));

    if let Some(generic) = spec.generic_name.as_deref() {
        let clean = sanitize_single_line(generic)?;
        if !clean.is_empty() && !clean.eq_ignore_ascii_case(&name) {
            out.push_str(&format!("GenericName={}\n", escape_xdg_string(&clean)));
        }
    }

    // Omit Comment when identical to Name so desktop-file-validate emits 0 warnings.
    if let Some(comment) = spec.comment.as_deref() {
        let clean = sanitize_single_line(comment)?;
        if !clean.is_empty() && !clean.eq_ignore_ascii_case(&name) {
            out.push_str(&format!("Comment={}\n", escape_xdg_string(&clean)));
        }
    }

    out.push_str(&format!("Exec={}\n", exec_tokens.join(" ")));
    out.push_str(&format!("Icon={}\n", escape_xdg_string(&icon)));

    if let Some(wm) = spec.startup_wm_class.as_deref() {
        let clean = sanitize_single_line(wm)?;
        if !clean.is_empty() {
            out.push_str(&format!("StartupWMClass={}\n", escape_xdg_string(&clean)));
        }
    }

    out.push_str(&format!(
        "Terminal={}\n",
        if spec.terminal { "true" } else { "false" }
    ));
    if spec.no_display {
        out.push_str("NoDisplay=true\n");
    }
    out.push_str(&format!("Categories={};\n", categories.join(";")));

    if !mime_list.is_empty() {
        out.push_str(&format!("MimeType={};\n", mime_list.join(";")));
    }

    let mut keywords = Vec::new();
    let mut seen_kw = BTreeSet::new();
    for kw in &spec.keywords {
        let clean = sanitize_single_line(kw)?.trim_end_matches(';').to_string();
        if !clean.is_empty() && !clean.contains(';') && seen_kw.insert(clean.clone()) {
            keywords.push(escape_xdg_string(&clean));
        }
    }
    if !keywords.is_empty() {
        out.push_str(&format!("Keywords={};\n", keywords.join(";")));
    }

    Ok(out)
}

/// Render a `.desktop` file into a `0644` `DebFileEntry` under `usr/share/applications/<pkg>.desktop`.
pub fn desktop_deb_entry(spec: &DesktopEntrySpec) -> Result<DebFileEntry> {
    let rendered = render_desktop_entry(spec)?;
    Ok(DebFileEntry {
        package_path: format!("usr/share/applications/{}.desktop", spec.package_name),
        mode: 0o644,
        contents: DebFileSource::Bytes(rendered.into_bytes()),
    })
}

/// Convert an `ExtractedIconSet` into `usr/share/icons/hicolor/<N>x<N>/apps/<pkg>.png` entries (`0644`).
pub fn hicolor_icon_entries(pkg: &str, icons: &ExtractedIconSet) -> Result<Vec<DebFileEntry>> {
    hicolor_icon_entries_from_pngs(pkg, &icons.pngs)
}

/// Convert raw `(size, png_bytes)` pairs into `usr/share/icons/hicolor/<N>x<N>/apps/<pkg>.png` entries (`0644`).
pub fn hicolor_icon_entries_from_pngs(
    pkg: &str,
    pngs: &[(u32, Vec<u8>)],
) -> Result<Vec<DebFileEntry>> {
    validate_package_name(pkg)?;

    let mut seen_sizes = BTreeSet::new();
    let mut entries = Vec::with_capacity(pngs.len());

    for (size, bytes) in pngs {
        if *size == 0 || *size > 1024 {
            return Err(Exe2DebError::DebBuild(format!(
                "invalid hicolor icon size {size} for package '{pkg}'"
            )));
        }
        if !seen_sizes.insert(*size) {
            return Err(Exe2DebError::DebBuild(format!(
                "duplicate hicolor icon size {size}x{size} for package '{pkg}'"
            )));
        }
        if bytes.len() < 24 || !bytes.starts_with(PNG_MAGIC) {
            return Err(Exe2DebError::DebBuild(format!(
                "invalid PNG payload for {size}x{size} icon of package '{pkg}'"
            )));
        }
        if &bytes[12..16] == b"IHDR" {
            let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            if width != *size || height != *size {
                return Err(Exe2DebError::DebBuild(format!(
                    "PNG IHDR dimensions {width}x{height} do not match declared {size}x{size} for package '{pkg}'"
                )));
            }
        }

        entries.push(DebFileEntry {
            package_path: format!("usr/share/icons/hicolor/{size}x{size}/apps/{pkg}.png"),
            mode: 0o644,
            contents: DebFileSource::Bytes(bytes.clone()),
        });
    }

    Ok(entries)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CopyrightSpec {
    pub package_name: String,
    #[serde(default)]
    pub upstream_name: Option<String>,
    #[serde(default)]
    pub copyright_holder: Option<String>,
    #[serde(default)]
    pub year: Option<String>,
    #[serde(default)]
    pub license_name: Option<String>,
    #[serde(default)]
    pub license_text: Option<String>,
}

impl CopyrightSpec {
    pub fn new(package_name: impl Into<String>) -> Self {
        Self {
            package_name: package_name.into(),
            upstream_name: None,
            copyright_holder: None,
            year: None,
            license_name: None,
            license_text: None,
        }
    }
}

/// Render a DEP-5 Debian `copyright` file.
pub fn render_copyright(spec: &CopyrightSpec) -> Result<String> {
    validate_package_name(&spec.package_name)?;

    let upstream = spec
        .upstream_name
        .as_deref()
        .map(sanitize_single_line)
        .transpose()?
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| spec.package_name.clone());

    let year = spec
        .year
        .as_deref()
        .map(sanitize_single_line)
        .transpose()?
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "2026".to_string());

    let holder = spec
        .copyright_holder
        .as_deref()
        .map(sanitize_single_line)
        .transpose()?
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Original Software Authors".to_string());

    let license_name = spec
        .license_name
        .as_deref()
        .map(sanitize_single_line)
        .transpose()?
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Proprietary".to_string());

    let license_body = spec
        .license_text
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Packaged for local Linux deployment by exe2deb.");
    if license_body.contains('\0') {
        return Err(Exe2DebError::DebBuild(
            "copyright license_text cannot contain NUL byte".to_string(),
        ));
    }

    let mut out = String::new();
    out.push_str("Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n");
    out.push_str(&format!("Upstream-Name: {upstream}\n\n"));
    out.push_str("Files: *\n");
    out.push_str(&format!("Copyright: {year} {holder}\n"));
    out.push_str(&format!("License: {license_name}\n"));
    for line in license_body.replace("\r\n", "\n").lines() {
        let cleaned: String = line
            .chars()
            .filter(|&c| !c.is_control() || c == '\t')
            .collect();
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            out.push_str(" .\n");
        } else {
            out.push_str(&format!(" {trimmed}\n"));
        }
    }
    Ok(out)
}

/// Build `usr/share/doc/<pkg>/copyright` (`0644`).
pub fn copyright_deb_entry(spec: &CopyrightSpec) -> Result<DebFileEntry> {
    let rendered = render_copyright(spec)?;
    Ok(DebFileEntry {
        package_path: format!("usr/share/doc/{}/copyright", spec.package_name),
        mode: 0o644,
        contents: DebFileSource::Bytes(rendered.into_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::icons::generate_fallback_icon;

    #[test]
    fn desktop_escapes_special_chars_and_omits_duplicate_comment() {
        let mut spec = DesktopEntrySpec::new(
            "acme-app",
            "Acme %U; $HOME \"Quote\"",
            "/opt/Acme %U/app.exe",
        );
        spec.comment = Some("Acme %U; $HOME \"Quote\"".to_string());
        spec.startup_wm_class = Some("Line1\nLine2".to_string());
        spec.uri_schemes = vec!["acmeauth://".to_string(), "ACMEAUTH".to_string()];

        let rendered = render_desktop_entry(&spec).unwrap();
        assert!(rendered.contains("[Desktop Entry]\n"));
        assert!(rendered.contains("Version=1.0\n"));
        assert!(rendered.contains("Type=Application\n"));
        assert!(rendered.contains("Name=Acme %U; $HOME \"Quote\"\n"));
        assert!(!rendered.contains("Comment="));
        assert!(rendered.contains("StartupWMClass=Line1 Line2\n"));
        assert!(rendered.contains("MimeType=x-scheme-handler/acmeauth;\n"));
        assert!(rendered.ends_with("Categories=Utility;\nMimeType=x-scheme-handler/acmeauth;\n"));
        assert!(rendered.contains("Exec=\"/opt/Acme %%U/app.exe\" %u\n"));
    }

    #[test]
    fn hicolor_icons_and_copyright_emit_0644_entries() {
        let png = generate_fallback_icon(48).unwrap();
        let entries = hicolor_icon_entries_from_pngs("acme-app", &[(48, png)]).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].package_path,
            "usr/share/icons/hicolor/48x48/apps/acme-app.png"
        );
        assert_eq!(entries[0].mode, 0o644);

        let bad = hicolor_icon_entries_from_pngs("acme-app", &[(48, b"not-a-png".to_vec())]);
        assert!(bad.is_err());

        let mismatch_png = generate_fallback_icon(32).unwrap();
        let mismatch = hicolor_icon_entries_from_pngs("acme-app", &[(48, mismatch_png)]);
        assert!(mismatch.is_err());

        let cp = copyright_deb_entry(&CopyrightSpec::new("acme-app")).unwrap();
        assert_eq!(cp.package_path, "usr/share/doc/acme-app/copyright");
        assert_eq!(cp.mode, 0o644);
    }

    #[test]
    fn exec_backslash_and_keywords_escaping_emit_four_backslashes() {
        let mut spec = DesktopEntrySpec::new(
            "acme-probe",
            "Acme \\ Display",
            "/opt/Acme %U; $HOME \"Quote\" \\ path/app.exe",
        );
        spec.exec_args = vec![
            r"foo\bar".to_string(),
            r"a\\b".to_string(),
            r"C:\App\app.exe".to_string(),
            r"C:\App\$test\".to_string(),
        ];
        spec.keywords = vec![r"win\app".to_string(), "wine".to_string()];

        let rendered = render_desktop_entry(&spec).unwrap();
        assert!(rendered.contains("Name=Acme \\\\ Display\n"));
        assert!(rendered.contains("Keywords=win\\\\app;wine;\n"));
        assert!(rendered.contains(
            "Exec=\"/opt/Acme %%U; \\\\$HOME \\\\\"Quote\\\\\" \\\\\\\\ path/app.exe\" \"foo\\\\\\\\bar\" \"a\\\\\\\\\\\\\\\\b\" \"C:\\\\\\\\App\\\\\\\\app.exe\" \"C:\\\\\\\\App\\\\\\\\\\\\$test\\\\\\\\\"\n"
        ));
    }
}
