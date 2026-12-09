use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::casefold::resolve_case_insensitive_path;
use crate::graphics::GraphicsPlan;
use crate::manifest::AppManifest;
use crate::prefix::PrefixMeta;

/// Pure-Rust SHA-256 implementation (FIPS 180-4) for idempotent `.reg` checksum tracking.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

/// Build the merged `WINEDLLOVERRIDES` key-value map from graphics, compat flags, and manifest overrides.
pub fn build_dll_override_map(
    manifest: &AppManifest,
    gfx: &GraphicsPlan,
) -> BTreeMap<String, String> {
    let mut map = gfx.dll_overrides.clone();

    if manifest.compatibility.needs_webview2 {
        map.entry("WebView2Loader".to_string())
            .or_insert_with(|| "native,builtin".to_string());
    }
    if manifest.compatibility.needs_mfplat {
        map.entry("mfplat".to_string())
            .or_insert_with(|| "native,builtin".to_string());
        map.entry("mfreadwrite".to_string())
            .or_insert_with(|| "native,builtin".to_string());
        map.entry("winegstreamer".to_string())
            .or_insert_with(|| "builtin".to_string());
    }
    if manifest.compatibility.needs_dotnet_framework.is_some() {
        map.entry("mscoree".to_string())
            .or_insert_with(|| "builtin".to_string());
    }
    if !manifest.compatibility.needs_vcredist.is_empty() {
        for dll in ["vcruntime140", "msvcp140", "ucrtbase"] {
            map.entry(dll.to_string())
                .or_insert_with(|| "native,builtin".to_string());
        }
    }
    if manifest.compatibility.auto_update_suppress {
        // Empty override disables updater helper executables inside Wine.
        map.insert("updater.exe".to_string(), String::new());
        map.insert("squirrel.exe".to_string(), String::new());
    }

    // Explicit manifest overrides take final precedence, except when DirectX fallback
    // downgraded DXVK/VKD3D to WineD3d/SoftwareLlvmpipe — preserve builtin DX overrides.
    let dx_fallback_active = gfx.fallback_reason.is_some()
        && matches!(
            gfx.effective,
            crate::manifest::DxTier::WineD3d | crate::manifest::DxTier::SoftwareLlvmpipe
        );
    for (k, v) in &manifest.compatibility.dll_overrides {
        let clean_k = k.trim();
        if clean_k.is_empty() {
            continue;
        }
        let lower_k = clean_k.to_ascii_lowercase();
        let is_dx_dll = matches!(
            lower_k.as_str(),
            "d3d9" | "d3d10" | "d3d10_1" | "d3d10core" | "d3d11" | "d3d12" | "d3d12core" | "dxgi"
        );
        if dx_fallback_active && is_dx_dll && gfx.dll_overrides.contains_key(lower_k.as_str()) {
            continue;
        }
        map.insert(clean_k.to_string(), v.trim().to_string());
    }

    map
}

pub fn format_winedlloverrides(map: &BTreeMap<String, String>) -> String {
    map.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(";")
}

/// Build runtime compatibility environment variables (`__COMPAT_LAYER`, `WINEDLLOVERRIDES`, updater suppression, WebView2).
pub fn build_compat_env(
    manifest: &AppManifest,
    gfx: &GraphicsPlan,
    dll_overrides: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut env = gfx.env.clone();

    if manifest.compatibility.run_as_invoker {
        env.insert("__COMPAT_LAYER".to_string(), "RunAsInvoker".to_string());
    }

    let overrides_str = format_winedlloverrides(dll_overrides);
    if !overrides_str.is_empty() {
        env.insert("WINEDLLOVERRIDES".to_string(), overrides_str);
    }

    if manifest.compatibility.needs_webview2 {
        env.insert(
            "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS".to_string(),
            "--no-sandbox".to_string(),
        );
    }

    if manifest.compatibility.auto_update_suppress {
        env.insert("DISABLE_AUTO_UPDATE".to_string(), "1".to_string());
        env.insert("NO_UPDATE_NOTIFIER".to_string(), "1".to_string());
        env.insert("SQUIRREL_NO_UPDATE".to_string(), "1".to_string());
    }

    env
}

fn reg_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Generate a Windows Registry Editor v5.00 `.reg` patch covering `MachineGuid`, `FontSubstitutes`,
/// `LogPixels` DPI, WebView2, Media Foundation (`mfplat`), and auto-update suppression.
pub fn generate_compat_reg(
    manifest: &AppManifest,
    machine_guid: &str,
    dpi: u32,
    dll_overrides: &BTreeMap<String, String>,
) -> String {
    let mut out = String::from("Windows Registry Editor Version 5.00\r\n\r\n");

    // 1. Persistent MachineGuid for DPAPI / CryptProtectData / machine-bound licensing.
    out.push_str("[HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Cryptography]\r\n");
    out.push_str(&format!("\"MachineGuid\"=\"{}\"\r\n\r\n", reg_escape(machine_guid)));

    // 2. Metric-compatible Linux font substitutions.
    out.push_str(
        "[HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes]\r\n",
    );
    for (win_font, linux_font) in [
        ("Arial", "Liberation Sans"),
        ("Times New Roman", "Liberation Serif"),
        ("Courier New", "Liberation Mono"),
        ("Segoe UI", "Noto Sans"),
        ("Tahoma", "DejaVu Sans"),
        ("MS Sans Serif", "DejaVu Sans"),
        ("Consolas", "DejaVu Sans Mono"),
        ("Verdana", "DejaVu Sans"),
    ] {
        out.push_str(&format!("\"{win_font}\"=\"{linux_font}\"\r\n"));
    }
    out.push_str("\r\n");

    // 3. DPI / LogPixels.
    out.push_str("[HKEY_CURRENT_USER\\Control Panel\\Desktop]\r\n");
    out.push_str(&format!("\"LogPixels\"=dword:{dpi:08x}\r\n\r\n"));

    // 4. WebView2 EdgeUpdate Evergreen stub metadata if requested.
    if manifest.compatibility.needs_webview2 {
        out.push_str(
            "[HKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}]\r\n",
        );
        out.push_str("\"pv\"=\"120.0.0.0\"\r\n");
        out.push_str("\"name\"=\"Microsoft Edge WebView2 Runtime\"\r\n\r\n");
    }

    // 5. Media Foundation hints if requested.
    if manifest.compatibility.needs_mfplat {
        out.push_str("[HKEY_CURRENT_USER\\Software\\Wine\\DirectShow]\r\n");
        out.push_str("\"PreferredDecoder\"=\"winegstreamer\"\r\n\r\n");
    }

    // 6. Auto-updater suppression policy keys.
    if manifest.compatibility.auto_update_suppress {
        out.push_str(
            "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU]\r\n",
        );
        out.push_str("\"NoAutoUpdate\"=dword:00000001\r\n\r\n");
        out.push_str("[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Update]\r\n");
        out.push_str("\"AutoUpdateCheckPeriodMinutes\"=dword:00000000\r\n\r\n");
    }

    // 7. Wine DLL overrides persisted in registry.
    if !dll_overrides.is_empty() {
        out.push_str("[HKEY_CURRENT_USER\\Software\\Wine\\DllOverrides]\r\n");
        for (dll, mode) in dll_overrides {
            out.push_str(&format!(
                "\"{}\"=\"{}\"\r\n",
                reg_escape(dll),
                reg_escape(mode)
            ));
        }
        out.push_str("\r\n");
    }

    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegApplyOutcome {
    Applied,
    SkippedUnchanged,
}

/// Resolve `manifest.compatibility.extra_reg_file` safely relative to `app_root` without allowing `..` escapes.
pub fn resolve_extra_reg_path(app_root: &Path, extra_reg: &str) -> Result<PathBuf> {
    let trimmed = extra_reg.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\r') || trimmed.contains('\n') {
        bail!("extra_reg_file cannot be empty or contain control characters");
    }
    if Path::new(trimmed).is_absolute() {
        let canon_root = std::fs::canonicalize(app_root).with_context(|| {
            format!("failed to canonicalize app root '{}'", app_root.display())
        })?;
        let canon_reg = std::fs::canonicalize(trimmed)
            .with_context(|| format!("extra_reg_file '{}' not found", trimmed))?;
        if !canon_reg.starts_with(&canon_root) {
            bail!(
                "extra_reg_file '{}' is outside app root '{}'",
                trimmed,
                app_root.display()
            );
        }
        return Ok(canon_reg);
    }
    resolve_case_insensitive_path(app_root, trimmed)
}

/// Apply a `.reg` payload idempotently to `prefix_dir` using `wine regedit /S`.
/// Tracks SHA-256 checksums inside `meta.applied_reg_checksums`.
/// Pre-validates .reg syntax to catch errors that `regedit /S` would silently ignore.
pub fn apply_reg_idempotent(
    wine_bin: &Path,
    prefix_dir: &Path,
    meta: &mut PrefixMeta,
    meta_path: &Path,
    reg_key: &str,
    reg_content: &str,
    winearch: Option<&str>,
) -> Result<RegApplyOutcome> {
    let digest = sha256_hex(reg_content.as_bytes());
    if meta.applied_reg_checksums.get(reg_key) == Some(&digest) {
        return Ok(RegApplyOutcome::SkippedUnchanged);
    }

    // Pre-validate .reg syntax: check for required header and basic structure
    validate_reg_syntax(reg_content)?;

    let temp_dir = prefix_dir.join("drive_c/windows/Temp");
    std::fs::create_dir_all(&temp_dir)?;
    let safe_key: String = reg_key
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    let host_reg_path = temp_dir.join(format!("exe2deb_{safe_key}.reg"));
    std::fs::write(&host_reg_path, reg_content.as_bytes())
        .with_context(|| format!("failed to write reg file '{}'", host_reg_path.display()))?;

    let win_reg_path = format!("C:\\windows\\Temp\\exe2deb_{safe_key}.reg");
    let mut cmd = Command::new(wine_bin);
    cmd.args(["regedit", "/S", &win_reg_path])
        .env("WINEPREFIX", prefix_dir)
        .env("WINEDEBUG", "-all");
    if let Some(arch) = winearch.map(str::trim).filter(|a| !a.is_empty()) {
        cmd.env("WINEARCH", arch);
    }
    let out = cmd
        .output()
        .with_context(|| format!("failed to invoke '{}' regedit", wine_bin.display()))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "wine regedit /S failed for '{}' ({}): {}",
            reg_key,
            out.status,
            stderr.trim()
        );
    }

    meta.applied_reg_checksums.insert(reg_key.to_string(), digest);
    meta.save(meta_path)?;
    Ok(RegApplyOutcome::Applied)
}

/// Validate .reg file syntax to catch errors that `regedit /S` would silently ignore.
fn validate_reg_syntax(content: &str) -> Result<()> {
    let mut lines = content.lines().peekable();
    
    // Check for required header
    let first_line = lines.next().ok_or_else(|| anyhow::anyhow!("empty .reg file"))?;
    let first_trimmed = first_line.trim();
    if !first_trimmed.eq_ignore_ascii_case("Windows Registry Editor Version 5.00")
        && !first_trimmed.eq_ignore_ascii_case("REGEDIT4")
    {
        return Err(anyhow::anyhow!(
            "invalid .reg header: expected 'Windows Registry Editor Version 5.00' or 'REGEDIT4', got '{}'",
            first_trimmed
        ));
    }
    
    // Validate each remaining line
    let mut in_key = false;
    for (line_num, line) in lines.enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            // Registry key path - multiple keys at same level are allowed
            in_key = true;
            let key_path = &line[1..line.len()-1];
            if key_path.is_empty() {
                return Err(anyhow::anyhow!("line {}: empty key path", line_num + 2));
            }
        } else if in_key {
            // Value assignment: "name"=type:value
            // Need to find the first unquoted '='
            let eq_pos = find_unquoted_eq(line);
            if eq_pos.is_none() {
                continue; // Not a value assignment, could be continuation
            }
            let eq_pos = eq_pos.unwrap();
            let name = line[..eq_pos].trim();
            let value = line[eq_pos+1..].trim();
            
            // Validate name
            if name != "@" && !name.starts_with('"') {
                return Err(anyhow::anyhow!("line {}: value name must be quoted or '@'", line_num + 2));
            }
            if name.starts_with('"') && !name.ends_with('"') {
                return Err(anyhow::anyhow!("line {}: unclosed quote in value name", line_num + 2));
            }
            
            // Validate value type
            if value.starts_with("dword:") {
                let hex = &value[6..];
                if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(anyhow::anyhow!("line {}: invalid dword hex", line_num + 2));
                }
            } else if value.starts_with("hex(") {
                // hex(N): format - find closing )
                if let Some(paren_end) = value.find(')') {
                    let type_num = &value[4..paren_end];
                    if type_num.is_empty() || !type_num.chars().all(|c| c.is_ascii_digit()) {
                        return Err(anyhow::anyhow!("line {}: invalid hex type number", line_num + 2));
                    }
                    // The rest after ) should be the hex data
                    let hex_data = &value[paren_end+1..];
                    if !hex_data.is_empty() {
                        validate_hex_data(hex_data, line_num + 2)?;
                    }
                } else {
                    return Err(anyhow::anyhow!("line {}: malformed hex(N): value", line_num + 2));
                }
            } else if value.starts_with("hex:") {
                let hex_data = &value[4..];
                if !hex_data.is_empty() {
                    validate_hex_data(hex_data, line_num + 2)?;
                }
            } else if value.starts_with('"') && !value.ends_with('"') {
                return Err(anyhow::anyhow!("line {}: unclosed quote in string value", line_num + 2));
            }
        }
    }
    
    Ok(())
}

/// Find the first '=' that is not inside quoted strings
fn find_unquoted_eq(line: &str) -> Option<usize> {
    let mut in_quote = false;
    let mut escape_next = false;
    for (i, ch) in line.char_indices() {
        if escape_next {
            escape_next = false;
            continue;
        }
        if ch == '\\' {
            escape_next = true;
            continue;
        }
        if ch == '"' && !escape_next {
            in_quote = !in_quote;
            continue;
        }
        if ch == '=' && !in_quote {
            return Some(i);
        }
    }
    None
}

/// Validate hex data (handles commas, whitespace, and line continuations)
fn validate_hex_data(hex_data: &str, line_num: usize) -> Result<()> {
    // Remove whitespace and line continuations
    let cleaned: String = hex_data
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    
    // Handle line continuations (backslash at end of line)
    // Already handled by removing whitespace
    
    if cleaned.is_empty() {
        return Ok(());
    }
    
    // Split by comma
    for chunk in cleaned.split(',') {
        if chunk.len() != 2 || !chunk.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(anyhow::anyhow!("line {}: invalid hex byte '{}'", line_num, chunk));
        }
    }
    Ok(())
}
