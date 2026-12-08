use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::deb::normalize::validate_package_name;
use crate::error::{Exe2DebError, Result};
use crate::model::{DebFileEntry, DebFileSource, MaintainerScripts};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ScriptHookOptions {
    pub package_name: String,
    pub update_desktop_db: bool,
    pub update_icon_cache: bool,
    pub update_mime_db: bool,
    #[serde(default)]
    pub app_state_dir: Option<String>,
    #[serde(default)]
    pub extra_postinst: Option<String>,
    #[serde(default)]
    pub extra_prerm: Option<String>,
    #[serde(default)]
    pub extra_postrm: Option<String>,
}

impl ScriptHookOptions {
    pub fn for_desktop_app(package_name: impl Into<String>) -> Self {
        Self {
            package_name: package_name.into(),
            update_desktop_db: true,
            update_icon_cache: true,
            update_mime_db: true,
            app_state_dir: None,
            extra_postinst: None,
            extra_prerm: None,
            extra_postrm: None,
        }
    }
}

fn rm_root_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\brm(?:\s+-[A-Za-z0-9_-]+)+\s+/(?:\*?(?:$|[;\s#&|]))")
            .expect("valid RM_ROOT regex")
    })
}

fn has_unsafe_rm_target(line: &str) -> bool {
    if rm_root_regex().is_match(line) {
        return true;
    }
    for segment in line.split([';', '&', '|']) {
        let mut tokens = segment.split_whitespace().peekable();
        while let Some(&tok) = tokens.peek() {
            let stripped = tok.trim_start_matches(['(', '{']);
            if stripped.is_empty() || matches!(stripped, "then" | "else" | "elif" | "do" | "!") {
                tokens.next();
            } else {
                break;
            }
        }
        let Some(first_raw) = tokens.next() else {
            continue;
        };
        let first = first_raw.trim_start_matches(['(', '{']);
        if first != "rm" && !first.ends_with("/rm") {
            continue;
        }
        for raw_arg in tokens {
            if raw_arg.starts_with('-') {
                continue;
            }
            if raw_arg.starts_with('#') {
                break;
            }
            let unquoted = raw_arg
                .trim_end_matches([')', '}'])
                .trim_matches(|c| c == '"' || c == '\'');
            if unquoted.is_empty() {
                continue;
            }
            if unquoted.split('/').any(|seg| seg == "..") {
                return true;
            }
            let canonical = if unquoted.starts_with('/') {
                let parts: Vec<&str> = unquoted
                    .split('/')
                    .filter(|seg| !seg.is_empty() && *seg != ".")
                    .collect();
                format!("/{}", parts.join("/"))
            } else {
                unquoted.to_string()
            };
            let normalized = canonical.trim_end_matches('*').trim_end_matches('/');
            let normalized = if normalized.is_empty() && canonical.starts_with('/') {
                "/"
            } else {
                normalized
            };
            if matches!(
                normalized,
                "/" | "/opt"
                    | "/opt/exe2deb-core"
                    | "/usr"
                    | "/etc"
                    | "/var"
                    | "/var/lib"
                    | "/bin"
                    | "/sbin"
                    | "/lib"
                    | "/lib64"
                    | "/boot"
                    | "/home"
                    | "/root"
            ) || normalized.starts_with("/opt/exe2deb-core/")
            {
                return true;
            }
        }
    }
    false
}

/// Validate a Debian maintainer script for POSIX `/bin/sh` safety, `set -e`, LF-only endings, and safe cleanup.
pub fn validate_maintainer_script(name: &str, script: &str) -> Result<()> {
    if script.trim().is_empty() {
        return Err(Exe2DebError::DebBuild(format!(
            "maintainer script '{name}' cannot be empty"
        )));
    }
    if script.contains('\0') {
        return Err(Exe2DebError::DebBuild(format!(
            "maintainer script '{name}' contains NUL byte"
        )));
    }
    if script.contains('\r') {
        return Err(Exe2DebError::DebBuild(format!(
            "maintainer script '{name}' must use Unix LF line endings (CR found)"
        )));
    }

    let first_line = script.lines().next().unwrap_or_default().trim_end();
    if !(first_line == "#!/bin/sh" || first_line.starts_with("#!/bin/sh ")) {
        return Err(Exe2DebError::DebBuild(format!(
            "maintainer script '{name}' must start with '#!/bin/sh' (got '{first_line}')"
        )));
    }

    let has_shebang_e = first_line
        .split_whitespace()
        .skip(1)
        .take_while(|&t| t != "--")
        .any(|t| t.starts_with('-') && !t.starts_with("--") && t[1..].contains('e'));
    let has_errexit = has_shebang_e
        || script.lines().any(|line| {
            let trimmed = line.trim();
            !trimmed.starts_with('#')
                && (trimmed.contains("set -e") || trimmed.contains("set -o errexit"))
        });
    if !has_errexit {
        return Err(Exe2DebError::DebBuild(format!(
            "maintainer script '{name}' must enable 'set -e' (or 'set -o errexit')"
        )));
    }

    if script.contains("[[") || script.contains("function ") {
        return Err(Exe2DebError::DebBuild(format!(
            "maintainer script '{name}' contains bashisms ('[[' or 'function ')"
        )));
    }

    for line in script.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if has_unsafe_rm_target(trimmed) {
            return Err(Exe2DebError::DebBuild(format!(
                "maintainer script '{name}' contains unsafe rm target (root or shared system/exe2deb-core prefix)"
            )));
        }
    }

    Ok(())
}

fn validate_safe_app_state_dir(raw: &str, pkg: &str) -> Result<String> {
    let dir = raw.trim().trim_end_matches('/');
    if dir.is_empty()
        || !dir.starts_with('/')
        || dir.contains('\0')
        || dir.contains('\r')
        || dir.contains('\n')
    {
        return Err(Exe2DebError::DebBuild(format!(
            "invalid app_state_dir '{raw}' for package '{pkg}'"
        )));
    }
    if dir.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                ';' | '&' | '|' | '$' | '`' | '\'' | '"' | '*' | '?' | '[' | ']' | '<' | '>' | '\\'
            )
    }) {
        return Err(Exe2DebError::DebBuild(format!(
            "unsafe characters in app_state_dir '{raw}'"
        )));
    }

    let segments: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
    if segments.iter().any(|&s| s == "." || s == "..") || segments.len() < 3 {
        return Err(Exe2DebError::DebBuild(format!(
            "app_state_dir '{raw}' must be an isolated directory path (depth >= 3, no '..')"
        )));
    }
    if dir == "/opt/exe2deb-core" || dir.starts_with("/opt/exe2deb-core/") {
        return Err(Exe2DebError::DebBuild(
            "app_state_dir cannot point inside shared /opt/exe2deb-core prefix".to_string(),
        ));
    }

    Ok(dir.to_string())
}

fn validate_extra_snippet(name: &str, snippet: &str) -> Result<String> {
    if snippet.contains('\0') || snippet.contains('\r') {
        return Err(Exe2DebError::DebBuild(format!(
            "extra script snippet for '{name}' must use LF only and contain no NUL bytes"
        )));
    }
    if snippet.contains("[[") || snippet.contains("function ") {
        return Err(Exe2DebError::DebBuild(format!(
            "extra script snippet for '{name}' contains bashisms"
        )));
    }
    Ok(snippet.trim().to_string())
}

fn push_guarded_refresh_hooks(out: &mut String, opts: &ScriptHookOptions) {
    if opts.update_desktop_db {
        out.push_str(
            "        if command -v update-desktop-database >/dev/null 2>&1; then\n\
             \x20           update-desktop-database -q /usr/share/applications || true\n\
             \x20       fi\n",
        );
    }
    if opts.update_icon_cache {
        out.push_str(
            "        if command -v gtk-update-icon-cache >/dev/null 2>&1; then\n\
             \x20           gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true\n\
             \x20       fi\n",
        );
    }
    if opts.update_mime_db {
        out.push_str(
            "        if command -v update-mime-database >/dev/null 2>&1; then\n\
             \x20           update-mime-database /usr/share/mime >/dev/null 2>&1 || true\n\
             \x20       fi\n",
        );
    }
    if !opts.update_desktop_db && !opts.update_icon_cache && !opts.update_mime_db {
        out.push_str("        :\n");
    }
}

/// Generate policy-compliant POSIX `/bin/sh` `postinst`, `prerm`, and `postrm` scripts.
pub fn build_maintainer_scripts(opts: &ScriptHookOptions) -> Result<MaintainerScripts> {
    validate_package_name(&opts.package_name)?;

    let validated_state_dir = opts
        .app_state_dir
        .as_deref()
        .map(|d| validate_safe_app_state_dir(d, &opts.package_name))
        .transpose()?;

    // postinst
    let mut postinst = String::from(
        "#!/bin/sh\nset -e\n\ncase \"$1\" in\n    configure|abort-upgrade|abort-remove|abort-deconfigure)\n",
    );
    push_guarded_refresh_hooks(&mut postinst, opts);
    if let Some(extra) = opts.extra_postinst.as_deref() {
        let snippet = validate_extra_snippet("postinst", extra)?;
        if !snippet.is_empty() {
            for line in snippet.lines() {
                postinst.push_str("        ");
                postinst.push_str(line);
                postinst.push('\n');
            }
        }
    }
    postinst.push_str("        ;;\nesac\n\nexit 0\n");
    validate_maintainer_script("postinst", &postinst)?;

    // prerm
    let mut prerm = String::from(
        "#!/bin/sh\nset -e\n\ncase \"$1\" in\n    remove|upgrade|deconfigure)\n        :\n",
    );
    if let Some(extra) = opts.extra_prerm.as_deref() {
        let snippet = validate_extra_snippet("prerm", extra)?;
        if !snippet.is_empty() {
            for line in snippet.lines() {
                prerm.push_str("        ");
                prerm.push_str(line);
                prerm.push('\n');
            }
        }
    }
    prerm.push_str("        ;;\nesac\n\nexit 0\n");
    validate_maintainer_script("prerm", &prerm)?;

    // postrm
    let mut postrm = String::from(
        "#!/bin/sh\nset -e\n\ncase \"$1\" in\n    remove|purge|upgrade|failed-upgrade|abort-install|abort-upgrade|disappear)\n",
    );
    push_guarded_refresh_hooks(&mut postrm, opts);
    if let Some(extra) = opts.extra_postrm.as_deref() {
        let snippet = validate_extra_snippet("postrm", extra)?;
        if !snippet.is_empty() {
            for line in snippet.lines() {
                postrm.push_str("        ");
                postrm.push_str(line);
                postrm.push('\n');
            }
        }
    }
    postrm.push_str("        ;;\nesac\n");
    if let Some(ref state_dir) = validated_state_dir {
        postrm.push_str(&format!(
            "\nif [ \"$1\" = \"purge\" ]; then\n    rm -rf \"{state_dir}\"\nfi\n"
        ));
    }
    postrm.push_str("\nexit 0\n");
    validate_maintainer_script("postrm", &postrm)?;

    Ok(MaintainerScripts {
        preinst: None,
        postinst: Some(postinst),
        prerm: Some(prerm),
        postrm: Some(postrm),
    })
}

/// Build standard Lintian override lines for a converted Windows-application `.deb` package.
pub fn default_lintian_overrides(
    pkg: &str,
    has_opt_files: bool,
    extra_tags: &[String],
) -> Result<Vec<String>> {
    validate_package_name(pkg)?;
    let mut lines = vec![
        format!("{pkg} binary: binary-without-manpage"),
        format!("{pkg} binary: executable-not-elf-or-script"),
    ];
    if has_opt_files {
        lines.push(format!("{pkg} binary: dir-or-file-in-opt"));
    }
    for raw in extra_tags {
        let clean = raw.trim();
        if clean.is_empty() {
            continue;
        }
        if clean.contains('\r') || clean.contains('\n') || clean.contains('\0') {
            return Err(Exe2DebError::DebBuild(
                "lintian override entry cannot contain newlines or NUL bytes".to_string(),
            ));
        }
        if clean.starts_with(pkg) {
            lines.push(clean.to_string());
        } else {
            lines.push(format!("{pkg} binary: {clean}"));
        }
    }
    Ok(lines)
}

/// Materialize Lintian overrides into `usr/share/lintian/overrides/<pkg>` (`0644`).
pub fn lintian_override_deb_entry(pkg: &str, overrides: &[String]) -> Result<DebFileEntry> {
    validate_package_name(pkg)?;
    let mut cleaned = Vec::new();
    for line in overrides {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains('\r') || trimmed.contains('\n') || trimmed.contains('\0') {
            return Err(Exe2DebError::DebBuild(
                "lintian override line cannot contain newlines or NUL bytes".to_string(),
            ));
        }
        cleaned.push(trimmed);
    }
    if cleaned.is_empty() {
        return Err(Exe2DebError::DebBuild(
            "lintian override list cannot be empty".to_string(),
        ));
    }
    let mut body = cleaned.join("\n");
    body.push('\n');

    Ok(DebFileEntry {
        package_path: format!("usr/share/lintian/overrides/{pkg}"),
        mode: 0o644,
        contents: DebFileSource::Bytes(body.into_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_posix_maintainer_scripts() {
        let mut opts = ScriptHookOptions::for_desktop_app("acme-app");
        opts.app_state_dir = Some("/var/lib/exe2deb/apps/acme-app".to_string());

        let scripts = build_maintainer_scripts(&opts).unwrap();
        let postinst = scripts.postinst.unwrap();
        let prerm = scripts.prerm.unwrap();
        let postrm = scripts.postrm.unwrap();

        for s in [&postinst, &prerm, &postrm] {
            assert!(s.starts_with("#!/bin/sh\nset -e\n"));
            assert!(!s.contains('\r'));
            assert!(!s.contains("[["));
            assert!(!s.contains("function "));
        }
        assert!(postinst.contains("update-desktop-database"));
        assert!(postinst.contains("gtk-update-icon-cache"));
        assert!(postinst.contains("update-mime-database"));
        assert!(postrm.contains("rm -rf \"/var/lib/exe2deb/apps/acme-app\""));
    }

    #[test]
    fn rejects_unsafe_scripts_and_prefix_deletions() {
        assert!(validate_maintainer_script("postinst", "#!/bin/bash\nset -e\n").is_err());
        assert!(validate_maintainer_script("postinst", "#!/bin/sh\necho hi\n").is_err());
        assert!(validate_maintainer_script("postinst", "#!/bin/sh\r\nset -e\n").is_err());
        assert!(validate_maintainer_script("postinst", "#!/bin/sh\nset -e\n[[ -d /tmp ]]\n").is_err());
        assert!(validate_maintainer_script("postrm", "#!/bin/sh\nset -e\nrm -rf /\n").is_err());
        assert!(
            validate_maintainer_script(
                "postrm",
                "#!/bin/sh\nset -e\nrm -rf /opt/exe2deb-core\n"
            )
            .is_err()
        );

        let mut bad_opts = ScriptHookOptions::for_desktop_app("acme-app");
        bad_opts.app_state_dir = Some("/opt/exe2deb-core".to_string());
        assert!(build_maintainer_scripts(&bad_opts).is_err());

        // Control-keyword prefixes and '..' traversal in rm targets
        for unsafe_script in [
            "#!/bin/sh\nset -e\nif true; then rm -rf /opt/exe2deb-core; fi\n",
            "#!/bin/sh\nset -e\nif false; then :; else rm -rf /; fi\n",
            "#!/bin/sh\nset -e\nwhile false; do rm -rf /opt/exe2deb-core; done\n",
            "#!/bin/sh\nset -e\n{ rm -rf /opt/exe2deb-core; }\n",
            "#!/bin/sh\nset -e\n(rm -rf /opt/exe2deb-core)\n",
            "#!/bin/sh\nset -e\nrm -rf /opt/exe2deb-core/..\n",
            "#!/bin/sh\nset -e\nrm -rf /opt/exe2deb-core/base/..\n",
            "#!/bin/sh\nset -e\nrm -rf /opt/foo/../exe2deb-core\n",
            "#!/bin/sh\nset -e\nrm -rf /var/../\n",
            "#!/bin/sh\nset -e\nrm -rf ../../\n",
            "#!/bin/sh\nset -e\nrm -rf //opt//exe2deb-core\n",
        ] {
            assert!(
                validate_maintainer_script("postrm", unsafe_script).is_err(),
                "script should be rejected: {unsafe_script}"
            );
        }

        // Combined short shebang flags containing 'e'
        assert!(validate_maintainer_script("postinst", "#!/bin/sh -eu\necho ok\n").is_ok());
        assert!(validate_maintainer_script("postinst", "#!/bin/sh -xe\necho ok\n").is_ok());
        assert!(validate_maintainer_script("postinst", "#!/bin/sh -u\necho ok\n").is_err());
        assert!(validate_maintainer_script("postinst", "#!/bin/sh -u -- -e\necho ok\n").is_err());
    }
}
