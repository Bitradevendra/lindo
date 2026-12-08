use std::path::{Path, PathBuf};

use parselnk::Lnk;
use walkdir::WalkDir;

use crate::error::{Exe2DebError, Result};
use crate::unpacker::{UnpackedShortcut, sanitize_rel_path};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedLnk {
    pub local_base_path: Option<String>,
    pub relative_path: Option<String>,
    pub working_dir: Option<String>,
    pub arguments: Option<String>,
    pub icon_location: Option<String>,
    pub description: Option<String>,
    pub env_target: Option<String>,
    pub env_icon: Option<String>,
}

/// Parse an MS-SHLLINK (`.lnk`) byte buffer using `parselnk` supplemented by a raw MS-SHLLINK
/// ExtraData / LinkInfo-Unicode / CP1252 StringData parser.
pub fn parse_lnk_bytes(bytes: &[u8]) -> Result<ParsedLnk> {
    if bytes.len() < 76 {
        return Err(Exe2DebError::Unpack {
            backend: "lnk".to_string(),
            detail: format!("too short for MS-SHLLINK header ({} bytes)", bytes.len()),
        });
    }

    let header_size = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if header_size != 0x4C {
        return Err(Exe2DebError::Unpack {
            backend: "lnk".to_string(),
            detail: format!("invalid MS-SHLLINK HeaderSize 0x{header_size:x}"),
        });
    }

    let mut out = ParsedLnk::default();

    if let Ok(lnk) = Lnk::try_from(bytes) {
        out.description = lnk
            .string_data
            .name_string
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        out.relative_path = lnk
            .string_data
            .relative_path
            .as_ref()
            .map(|p| p.to_string_lossy().trim().to_string())
            .filter(|s| !s.is_empty());
        out.working_dir = lnk
            .string_data
            .working_dir
            .as_ref()
            .map(|p| p.to_string_lossy().trim().to_string())
            .filter(|s| !s.is_empty());
        out.arguments = lnk
            .string_data
            .command_line_arguments
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        out.icon_location = lnk
            .string_data
            .icon_location
            .as_ref()
            .map(|p| p.to_string_lossy().trim().to_string())
            .filter(|s| !s.is_empty());

        let li = &lnk.link_info;
        {
            let base = li
                .local_base_path_unicode
                .as_deref()
                .or(li.local_base_path.as_deref())
                .unwrap_or("")
                .trim_matches('\0');
            let suffix = li
                .common_path_suffix_unicode
                .as_deref()
                .or(li.common_path_suffix.as_deref())
                .unwrap_or("")
                .trim_matches('\0');
            let combined = join_win_path(base, suffix);
            if !combined.is_empty() {
                out.local_base_path = Some(combined);
            }
        }
    }

    // Supplement with raw MS-SHLLINK parsing for:
    // - EnvironmentVariableDataBlock (0xA0000001) & IconEnvironmentDataBlock (0xA0000007)
    // - LinkInfo Unicode offset fix
    // - Lossy CP1252 StringData if parselnk failed on non-UTF8 ANSI bytes
    augment_from_raw_shllink(bytes, &mut out);

    Ok(out)
}

fn join_win_path(base: &str, suffix: &str) -> String {
    let b = base.trim_end_matches(['\\', '/']);
    let s = suffix.trim_start_matches(['\\', '/']);
    if b.is_empty() {
        s.to_string()
    } else if s.is_empty() {
        b.to_string()
    } else {
        format!("{b}\\{s}")
    }
}

fn read_u16_le(bytes: &[u8], pos: usize) -> Option<u16> {
    let s = bytes.get(pos..pos + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(bytes: &[u8], pos: usize) -> Option<u32> {
    let s = bytes.get(pos..pos + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn decode_cp1252_byte(b: u8) -> char {
    match b {
        0x80 => '\u{20AC}',
        0x82 => '\u{201A}',
        0x83 => '\u{0192}',
        0x84 => '\u{201E}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02C6}',
        0x89 => '\u{2030}',
        0x8A => '\u{0160}',
        0x8B => '\u{2039}',
        0x8C => '\u{0152}',
        0x8E => '\u{017D}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02DC}',
        0x99 => '\u{2122}',
        0x9A => '\u{0161}',
        0x9B => '\u{203A}',
        0x9C => '\u{0153}',
        0x9E => '\u{017E}',
        0x9F => '\u{0178}',
        _ => char::from(b),
    }
}

fn read_c_ansi_lossy(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let raw = &slice[..end];
    if let Ok(utf8) = std::str::from_utf8(raw) {
        return utf8.trim().to_string();
    }
    raw.iter()
        .map(|&b| decode_cp1252_byte(b))
        .collect::<String>()
        .trim()
        .to_string()
}

fn read_c_utf16_le(slice: &[u8]) -> String {
    let mut units = Vec::new();
    let mut i = 0;
    while i + 1 < slice.len() {
        let u = u16::from_le_bytes([slice[i], slice[i + 1]]);
        if u == 0 {
            break;
        }
        units.push(u);
        i += 2;
    }
    String::from_utf16_lossy(&units).trim().to_string()
}

fn augment_from_raw_shllink(bytes: &[u8], out: &mut ParsedLnk) {
    let Some(link_flags) = read_u32_le(bytes, 20) else {
        return;
    };
    let has_link_target_id_list = (link_flags & 0x01) != 0;
    let has_link_info = (link_flags & 0x02) != 0;
    let has_name = (link_flags & 0x04) != 0;
    let has_relative_path = (link_flags & 0x08) != 0;
    let has_working_dir = (link_flags & 0x10) != 0;
    let has_arguments = (link_flags & 0x20) != 0;
    let has_icon_location = (link_flags & 0x40) != 0;
    let is_unicode = (link_flags & 0x80) != 0;

    let mut pos = 76usize;

    if has_link_target_id_list {
        let Some(id_list_size) = read_u16_le(bytes, pos) else {
            return;
        };
        pos = pos.saturating_add(2).saturating_add(id_list_size as usize);
    }

    if has_link_info {
        let Some(li_size) = read_u32_le(bytes, pos) else {
            return;
        };
        let li_size = li_size as usize;
        if li_size < 28 || pos.checked_add(li_size).is_none_or(|end| end > bytes.len()) {
            return;
        }
        let li = &bytes[pos..pos + li_size];
        let hdr_size = read_u32_le(li, 4).unwrap_or(0) as usize;
        let li_flags = read_u32_le(li, 8).unwrap_or(0);
        if (li_flags & 0x01) != 0 {
            let local_base_off = read_u32_le(li, 16).unwrap_or(0) as usize;
            let common_suffix_off = read_u32_le(li, 24).unwrap_or(0) as usize;
            let unicode_base = if hdr_size >= 0x24 {
                let off = read_u32_le(li, 28).unwrap_or(0) as usize;
                if off > 0 && off < li.len() {
                    Some(read_c_utf16_le(&li[off..]))
                } else {
                    None
                }
            } else {
                None
            };
            let unicode_suffix = if hdr_size >= 0x24 {
                let off = read_u32_le(li, 32).unwrap_or(0) as usize;
                if off > 0 && off < li.len() {
                    Some(read_c_utf16_le(&li[off..]))
                } else {
                    None
                }
            } else {
                None
            };

            let uni_base_nonempty = unicode_base.filter(|s| !s.is_empty());
            let uni_suffix_nonempty = unicode_suffix.filter(|s| !s.is_empty());
            let has_unicode_li = uni_base_nonempty.is_some() || uni_suffix_nonempty.is_some();

            let base = uni_base_nonempty.unwrap_or_else(|| {
                if local_base_off > 0 && local_base_off < li.len() {
                    read_c_ansi_lossy(&li[local_base_off..])
                } else {
                    String::new()
                }
            });
            let suffix = uni_suffix_nonempty.unwrap_or_else(|| {
                if common_suffix_off > 0 && common_suffix_off < li.len() {
                    read_c_ansi_lossy(&li[common_suffix_off..])
                } else {
                    String::new()
                }
            });
            let joined = join_win_path(&base, &suffix);
            if !joined.is_empty() && (has_unicode_li || out.local_base_path.is_none()) {
                out.local_base_path = Some(joined);
            }
        }
        pos = pos.saturating_add(li_size);
    }

    let read_string_data = |cur: &mut usize| -> Option<String> {
        let count = read_u16_le(bytes, *cur)? as usize;
        *cur += 2;
        let byte_len = if is_unicode { count.checked_mul(2)? } else { count };
        let slice = bytes.get(*cur..(*cur).checked_add(byte_len)?)?;
        *cur += byte_len;
        let text = if is_unicode {
            read_c_utf16_le(slice)
        } else {
            read_c_ansi_lossy(slice)
        };
        if text.is_empty() { None } else { Some(text) }
    };

    if has_name
        && let Some(v) = read_string_data(&mut pos)
        && out.description.is_none()
    {
        out.description = Some(v);
    }
    if has_relative_path
        && let Some(v) = read_string_data(&mut pos)
        && out.relative_path.is_none()
    {
        out.relative_path = Some(v);
    }
    if has_working_dir
        && let Some(v) = read_string_data(&mut pos)
        && out.working_dir.is_none()
    {
        out.working_dir = Some(v);
    }
    if has_arguments
        && let Some(v) = read_string_data(&mut pos)
        && out.arguments.is_none()
    {
        out.arguments = Some(v);
    }
    if has_icon_location
        && let Some(v) = read_string_data(&mut pos)
        && out.icon_location.is_none()
    {
        out.icon_location = Some(v);
    }

    // ExtraData blocks
    while pos + 4 <= bytes.len() {
        let Some(block_size) = read_u32_le(bytes, pos) else {
            break;
        };
        if block_size < 4 {
            break;
        }
        let bsize = block_size as usize;
        if pos.saturating_add(bsize) > bytes.len() {
            break;
        }
        if bsize >= 8 {
            let sig = read_u32_le(bytes, pos + 4).unwrap_or(0);
            if sig == 0xA000_0001 && bsize >= 788 {
                let ansi = read_c_ansi_lossy(&bytes[pos + 8..pos + 268]);
                let uni = read_c_utf16_le(&bytes[pos + 268..pos + 788]);
                let val = if !uni.is_empty() { uni } else { ansi };
                if !val.is_empty() && out.env_target.is_none() {
                    out.env_target = Some(val);
                }
            } else if sig == 0xA000_0007 && bsize >= 788 {
                let ansi = read_c_ansi_lossy(&bytes[pos + 8..pos + 268]);
                let uni = read_c_utf16_le(&bytes[pos + 268..pos + 788]);
                let val = if !uni.is_empty() { uni } else { ansi };
                if !val.is_empty() && out.env_icon.is_none() {
                    out.env_icon = Some(val);
                }
            }
        }
        pos += bsize;
    }
}

/// Split a Windows shortcut argument string into literal argv tokens without shell evaluation.
pub fn split_windows_args(raw: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut token_started = false;
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\\' if chars.peek() == Some(&'"') => {
                chars.next();
                current.push('"');
                token_started = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                token_started = true;
            }
            c if c.is_control() => {
                if c.is_whitespace() && !in_quotes && token_started {
                    args.push(std::mem::take(&mut current));
                    token_started = false;
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                if token_started {
                    args.push(std::mem::take(&mut current));
                    token_started = false;
                }
            }
            c => {
                current.push(c);
                token_started = true;
            }
        }
    }
    if token_started {
        args.push(current);
    }
    args
}

fn strip_icon_index_suffix(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some((path_part, idx_part)) = trimmed.rsplit_once(',') {
        let idx = idx_part.trim();
        let digits = idx.strip_prefix('-').unwrap_or(idx);
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            return path_part.trim();
        }
    }
    trimmed
}

fn resolve_case_insensitive_on_disk(root_dir: &Path, rel: &Path, expect_file: bool) -> Option<PathBuf> {
    let mut cur_abs = root_dir.to_path_buf();
    let mut cur_rel = PathBuf::new();
    for comp in rel.components() {
        let comp_str = comp.as_os_str().to_str()?;
        let entries = std::fs::read_dir(&cur_abs).ok()?;
        let mut sorted: Vec<_> = entries.flatten().collect();
        sorted.sort_by_key(|e| e.file_name());
        let mut matched: Option<(PathBuf, std::ffi::OsString)> = None;
        for ent in sorted {
            if ent.file_type().is_ok_and(|ft| ft.is_symlink()) {
                continue;
            }
            let name = ent.file_name();
            if name.to_string_lossy().eq_ignore_ascii_case(comp_str) {
                matched = Some((ent.path(), name));
                break;
            }
        }
        let (next_abs, actual_name) = matched?;
        cur_abs = next_abs;
        cur_rel.push(actual_name);
    }

    let ok = std::fs::symlink_metadata(&cur_abs).is_ok_and(|m| {
        !m.file_type().is_symlink() && if expect_file { m.is_file() } else { m.is_dir() }
    });
    if ok { Some(cur_rel) } else { None }
}

fn normalize_shortcut_path_inner(
    raw: &str,
    lnk_rel_dir: Option<&Path>,
    root_dir: &Path,
    expect_file: bool,
) -> Option<String> {
    let cleaned = raw.trim().trim_matches('"');
    if cleaned.is_empty() || cleaned.contains('\0') || cleaned.contains('\r') || cleaned.contains('\n') {
        return None;
    }

    let fwd = cleaned.replace('\\', "/");
    if fwd.split('/').any(|s| s == "..") {
        return None;
    }

    // 1. Try direct relative path (exact or case-insensitive on disk)
    if let Some(rel) = sanitize_rel_path(&fwd) {
        if let Some(found) = resolve_case_insensitive_on_disk(root_dir, &rel, expect_file) {
            return Some(found.to_string_lossy().replace('\\', "/"));
        }
        if let Some(ldir) = lnk_rel_dir {
            let joined = ldir.join(&rel);
            if let Some(found) = resolve_case_insensitive_on_disk(root_dir, &joined, expect_file) {
                return Some(found.to_string_lossy().replace('\\', "/"));
            }
        }
    }

    // 2. Strip Windows drive/env roots like `C:\Program Files\App\bin\app.exe` -> match suffix on disk
    let parts: Vec<&str> = fwd
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    for start in 0..parts.len() {
        let candidate = parts[start..].join("/");
        if let Some(rel) = sanitize_rel_path(&candidate)
            && let Some(found) = resolve_case_insensitive_on_disk(root_dir, &rel, expect_file)
        {
            return Some(found.to_string_lossy().replace('\\', "/"));
        }
    }

    // 3. Fall back only to full sanitized relative path (never strip traversal/root to bare basename)
    sanitize_rel_path(&fwd).map(|p| p.to_string_lossy().replace('\\', "/"))
}

/// Normalize a Windows shortcut path reference into a relative path if possible.
pub fn normalize_shortcut_target(raw: &str, lnk_rel_dir: Option<&Path>, root_dir: &Path) -> Option<String> {
    normalize_shortcut_path_inner(raw, lnk_rel_dir, root_dir, true)
}

/// Walk `dir` for `.lnk` shortcut files and parse them into `UnpackedShortcut` records.
pub fn mine_lnk_directory(dir: &Path) -> Vec<UnpackedShortcut> {
    let mut shortcuts = Vec::new();
    for entry in WalkDir::new(dir).follow_links(false) {
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let is_lnk = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
        if !is_lnk {
            continue;
        }
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let Ok(parsed) = parse_lnk_bytes(&bytes) else {
            continue;
        };

        let lnk_rel_dir = path
            .strip_prefix(dir)
            .ok()
            .and_then(|r| r.parent())
            .filter(|p| !p.as_os_str().is_empty());

        let candidates = [
            parsed.relative_path.as_deref(),
            parsed.local_base_path.as_deref(),
            parsed.env_target.as_deref(),
        ];
        let mut resolved_existing: Option<String> = None;
        let mut fallback_target: Option<String> = None;
        for cand in candidates.into_iter().flatten() {
            if let Some(rel_str) = normalize_shortcut_target(cand, lnk_rel_dir, dir) {
                if dir.join(&rel_str).is_file() {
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

        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Shortcut")
            .to_string();
        let args = parsed
            .arguments
            .as_deref()
            .map(split_windows_args)
            .unwrap_or_default();
        let working_dir = parsed
            .working_dir
            .as_deref()
            .and_then(|wd| normalize_shortcut_path_inner(wd, lnk_rel_dir, dir, false));
        let icon_rel_path = parsed
            .icon_location
            .as_deref()
            .or(parsed.env_icon.as_deref())
            .map(strip_icon_index_suffix)
            .and_then(|ic| normalize_shortcut_target(ic, lnk_rel_dir, dir));

        shortcuts.push(UnpackedShortcut {
            name,
            target_rel_path,
            args,
            working_dir,
            icon_rel_path,
            description: parsed.description,
        });
    }
    shortcuts.sort_by(|a, b| a.name.cmp(&b.name));
    shortcuts
}

#[cfg(test)]
mod tests {
    use super::{parse_lnk_bytes, strip_icon_index_suffix};

    #[test]
    fn lnk_icon_suffix_strip_and_first_extradata_preserved() {
        assert_eq!(strip_icon_index_suffix(r"C:\App\app.exe,0"), r"C:\App\app.exe");
        assert_eq!(strip_icon_index_suffix(r"bin\app.exe,-101"), r"bin\app.exe");
        assert_eq!(strip_icon_index_suffix(r"my,app.exe"), r"my,app.exe");

        // Build LNK with two 0xA0000001 blocks; first must win
        let mut buf = vec![0u8; 76];
        buf[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        buf[20..24].copy_from_slice(&0u32.to_le_bytes());
        for target in ["%ProgramFiles%\\First\\app.exe", "%ProgramFiles%\\Second\\app.exe"] {
            let mut block = vec![0u8; 788];
            block[0..4].copy_from_slice(&788u32.to_le_bytes());
            block[4..8].copy_from_slice(&0xA000_0001u32.to_le_bytes());
            let mut off = 268;
            for u in target.encode_utf16() {
                block[off..off + 2].copy_from_slice(&u.to_le_bytes());
                off += 2;
            }
            buf.extend_from_slice(&block);
        }
        buf.extend_from_slice(&0u32.to_le_bytes());
        let parsed = parse_lnk_bytes(&buf).unwrap();
        assert_eq!(parsed.env_target.as_deref(), Some("%ProgramFiles%\\First\\app.exe"));
    }
}
