use std::borrow::Cow;
use std::io::{Cursor, Read};
use std::path::Path;

use flate2::read::ZlibDecoder;

use pelite::pe32::Pe as _;
use pelite::pe64::Pe as _;
use pelite::resources::Name;
use pelite::{PeFile, Wrap};
use serde_json::Value;

use crate::analyzer::pe::{PeAnalysis, ensure_aligned_4};
use crate::model::{
    ArchiveKind, BinaryFormat, BundledRuntime, InstallerKind, JavaWrapperKind, PackerFlags,
    PythonBundlerKind,
};

/// Standard .NET Single-File AppHost 32-byte bundle marker signature.
pub const DOTNET_BUNDLE_SIG: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];

const PYINSTALLER_COOKIE_MAGIC: &[u8; 8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
const INNO_OFFSET_TABLE_MAGIC_V5: &[u8; 12] = b"rDlPtS\xCD\xE6\xD7{\x0B*";
const INNO_OFFSET_TABLE_MAGIC_ALT: &[u8; 12] = b"nS5W7dT\x83\xAA\x1B\x0Fj";
const CFBF_MAGIC: &[u8; 8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";

#[derive(Debug, Clone)]
pub struct RuntimeDetection {
    pub installer: InstallerKind,
    pub runtime: BundledRuntime,
    pub packer: PackerFlags,
    pub notes: Vec<String>,
}

/// Detect packer flags, PE/container installer format, and bundled runtime in deterministic priority order.
pub fn detect_runtime_and_installer(
    path: Option<&Path>,
    bytes: &[u8],
    pe_info: Option<&PeAnalysis>,
) -> RuntimeDetection {
    let mut notes = Vec::new();
    let is_pe = pe_info
        .map(|p| matches!(p.format, BinaryFormat::Pe32 | BinaryFormat::Pe32Plus))
        .unwrap_or(false);

    // Step 1: Non-PE container check
    if !is_pe {
        if let Some(format) = pe_info.map(|p| p.format) {
            match format {
                BinaryFormat::MsiCfbf => {
                    let installer = classify_cfbf_msi(bytes, false, &mut notes);
                    return RuntimeDetection {
                        installer,
                        runtime: BundledRuntime::None,
                        packer: PackerFlags::default(),
                        notes,
                    };
                }
                BinaryFormat::SevenZip => {
                    return RuntimeDetection {
                        installer: InstallerKind::RawArchive {
                            format: ArchiveKind::SevenZip,
                        },
                        runtime: BundledRuntime::None,
                        packer: PackerFlags::default(),
                        notes,
                    };
                }
                BinaryFormat::Zip => {
                    match zip::ZipArchive::new(Cursor::new(bytes)) {
                        Ok(archive) => {
                            if archive.is_empty() {
                                notes.push("ZIP archive is empty (contains 0 entries)".to_string());
                            }
                        }
                        Err(e) => {
                            notes.push(format!("ZIP archive is corrupt or unreadable: {e}"));
                        }
                    }
                    if let Some((wrapper_kind, _)) = probe_zip_for_java(bytes, pe_info, None, false) {
                        return RuntimeDetection {
                            installer: InstallerKind::None,
                            runtime: BundledRuntime::JavaWrapper {
                                wrapper_kind,
                                jar_offset: Some(0),
                            },
                            packer: PackerFlags::default(),
                            notes,
                        };
                    }
                    return RuntimeDetection {
                        installer: InstallerKind::RawArchive {
                            format: ArchiveKind::Zip,
                        },
                        runtime: BundledRuntime::None,
                        packer: PackerFlags::default(),
                        notes,
                    };
                }
                BinaryFormat::Cab => {
                    return RuntimeDetection {
                        installer: InstallerKind::RawArchive {
                            format: ArchiveKind::Cab,
                        },
                        runtime: BundledRuntime::None,
                        packer: PackerFlags::default(),
                        notes,
                    };
                }
                BinaryFormat::Asar => {
                    return RuntimeDetection {
                        installer: InstallerKind::None,
                        runtime: BundledRuntime::Electron {
                            asar_path: path.map(Path::to_path_buf),
                            app_dir: None,
                            detected_by_strings_only: false,
                        },
                        packer: PackerFlags::default(),
                        notes,
                    };
                }
                _ => {}
            }
        }
        return RuntimeDetection {
            installer: InstallerKind::None,
            runtime: BundledRuntime::None,
            packer: PackerFlags::default(),
            notes,
        };
    }

    let pe = pe_info.expect("is_pe verified above");
    let meta = pe.metadata.as_ref();

    // Step 2: Independent Packer Check (UPX)
    let packer = detect_upx(bytes, meta);
    if packer.is_upx {
        notes.push("UPX packer detected; recommend `upx -d` before static extraction/repackaging".to_string());
    }

    let overlay_offset = meta
        .and_then(|m| m.overlay_offset)
        .map(|o| (o as usize).min(bytes.len()))
        .unwrap_or(bytes.len());
    let overlay = &bytes[overlay_offset..];

    // Step 3: PE-Hosted Installer Fingerprinting (Strict Priority)
    let mut detected_java_from_overlay: Option<BundledRuntime> = None;
    let installer = detect_pe_installer(
        path,
        bytes,
        overlay_offset,
        overlay,
        pe,
        &mut detected_java_from_overlay,
        &mut notes,
    );

    // Step 4: Bundled Runtime Fingerprinting
    let runtime = if let Some(java_rt) = detected_java_from_overlay {
        java_rt
    } else {
        detect_bundled_runtime(path, bytes, overlay_offset, overlay, pe, &mut notes)
    };

    RuntimeDetection {
        installer,
        runtime,
        packer,
        notes,
    }
}

fn detect_upx(bytes: &[u8], meta: Option<&crate::model::PeMetadata>) -> PackerFlags {
    let mut upx_sections = Vec::new();
    if let Some(m) = meta {
        for sec in &m.sections {
            let trimmed = sec.name.trim_matches('\0').to_ascii_uppercase();
            if trimmed == "UPX0" || trimmed == "UPX1" || trimmed == "UPX2" {
                upx_sections.push(sec.name.clone());
            }
        }
    }
    let has_upx_magic = find_bytes(bytes, b"UPX!").is_some();
    let is_upx = (!upx_sections.is_empty() && has_upx_magic) || upx_sections.len() >= 2;
    PackerFlags {
        is_upx,
        upx_sections,
        has_upx_magic,
    }
}

fn detect_pe_installer(
    path: Option<&Path>,
    bytes: &[u8],
    overlay_offset: usize,
    overlay: &[u8],
    pe: &PeAnalysis,
    java_out: &mut Option<BundledRuntime>,
    notes: &mut Vec<String>,
) -> InstallerKind {
    let meta = pe.metadata.as_ref();

    // 1. WiX Burn
    let has_wixburn_section = meta
        .map(|m| m.sections.iter().any(|s| s.name.eq_ignore_ascii_case(".wixburn")))
        .unwrap_or(false);
    let has_burn_manifest = find_bytes(bytes, b"<BurnManifest").is_some()
        || find_bytes(bytes, b"WixBundle").is_some();
    let has_mscf_in_overlay = find_bytes(overlay, b"MSCF").is_some();
    if has_wixburn_section || (has_burn_manifest && has_mscf_in_overlay) {
        return InstallerKind::WixBurn {
            has_wixburn_section,
            has_burn_manifest,
        };
    }

    // 2. NSIS
    if let Some(version_hint) = detect_nsis(bytes, overlay_offset, overlay) {
        return InstallerKind::Nsis {
            version_hint,
            silent_flags: vec!["/S".to_string()],
        };
    }

    // 3. Inno Setup
    if let Some((version_hint, is_unicode)) = detect_inno_setup(bytes, overlay) {
        return InstallerKind::InnoSetup {
            version_hint,
            is_unicode,
        };
    }

    // 4. InstallShield
    let has_iscab = find_bytes(overlay, b"ISc(").is_some();
    let has_is_strings = find_bytes_ci(bytes, b"InstallShield Setup Launcher").is_some()
        || find_bytes_ci(bytes, b"InstallShield (R)").is_some()
        || meta
            .and_then(|m| m.company_name.as_deref())
            .is_some_and(|c| c.to_ascii_lowercase().contains("installshield"))
        || meta
            .and_then(|m| m.product_name.as_deref())
            .is_some_and(|p| p.to_ascii_lowercase().contains("installshield"))
        || find_utf16le_ci(bytes, "InstallShield");
    let has_sibling_cab_or_hdr = path
        .and_then(|p| p.parent())
        .is_some_and(|dir| {
            std::fs::read_dir(dir).ok().into_iter().flatten().flatten().any(|e| {
                let name = e.file_name();
                let s = name.to_string_lossy();
                (s.eq_ignore_ascii_case("data1.cab") || s.eq_ignore_ascii_case("data1.hdr"))
                    && e.file_type().is_ok_and(|ft| ft.is_file())
            })
        });
    if has_iscab || (has_is_strings && (has_mscf_in_overlay || has_sibling_cab_or_hdr || !overlay.is_empty())) {
        return InstallerKind::InstallShield {
            has_iscab,
            has_mscf: has_mscf_in_overlay,
        };
    }

    // 4.5. Direct MSI CFBF at start of overlay (before 7z/ZIP scan so inner CAB payloads don't shadow MSI)
    if overlay.starts_with(CFBF_MAGIC) {
        let probe = probe_cfbf_msi(overlay);
        if probe != CfbfMsiProbe::NotMsi {
            return classify_cfbf_msi_with_probe(probe, true, notes);
        }
    }

    // 5. 7z SFX
    if find_bytes(overlay, b"7z\xBC\xAF\x27\x1C").is_some() {
        let has_config_block = find_bytes(overlay, b";!@Install@!UTF-8!").is_some()
            || find_bytes(overlay, b";!@Install@!").is_some();
        return InstallerKind::SevenZipSfx { has_config_block };
    }

    // 6. Java Wrapper vs ZIP SFX disambiguation
    if let Some(pk_rel) = find_bytes(overlay, b"PK\x03\x04") {
        let zip_slice = &overlay[pk_rel..];
        if let Some((wrapper_kind, _)) =
            probe_zip_for_java(zip_slice, Some(pe), Some(&bytes[..overlay_offset]), true)
        {
            *java_out = Some(BundledRuntime::JavaWrapper {
                wrapper_kind,
                jar_offset: Some(overlay_offset + pk_rel),
            });
            return InstallerKind::None;
        }
        return InstallerKind::ZipSfx;
    }
    // Check RT_RCDATA for embedded ZIP/JAR if not in overlay
    if let Some(pk_abs) = find_embedded_zip_in_rsrc(bytes) {
        let zip_slice = &bytes[pk_abs..];
        if let Some((wrapper_kind, _)) =
            probe_zip_for_java(zip_slice, Some(pe), Some(&bytes[..overlay_offset]), true)
        {
            *java_out = Some(BundledRuntime::JavaWrapper {
                wrapper_kind,
                jar_offset: Some(pk_abs),
            });
            return InstallerKind::None;
        }
    }

    // 7. MSI-in-EXE stub
    if let Some(cfbf_rel) = find_bytes(overlay, CFBF_MAGIC) {
        let msi_slice = &overlay[cfbf_rel..];
        return classify_cfbf_msi(msi_slice, true, notes);
    }

    InstallerKind::None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CfbfMsiProbe {
    FullMsi,
    StructuralMsiOnly,
    NotMsi,
}

// Big-endian RFC 4122 CLSID bytes for Windows Installer CFBF containers:
// - {000C1084-0000-0000-C000-000000000046} (Windows Installer Package .msi)
// - {000C1086-0000-0000-C000-000000000046} (Windows Installer Patch .msp)
// - {000C1082-0000-0000-C000-000000000046} (Windows Installer Transform .mst)
const MSI_CLSIDS_BE: [[u8; 16]; 3] = [
    [0x00, 0x0C, 0x10, 0x84, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    [0x00, 0x0C, 0x10, 0x86, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    [0x00, 0x0C, 0x10, 0x82, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
];

fn classify_cfbf_msi(bytes: &[u8], in_overlay: bool, notes: &mut Vec<String>) -> InstallerKind {
    classify_cfbf_msi_with_probe(probe_cfbf_msi(bytes), in_overlay, notes)
}

fn classify_cfbf_msi_with_probe(
    probe: CfbfMsiProbe,
    in_overlay: bool,
    notes: &mut Vec<String>,
) -> InstallerKind {
    match probe {
        CfbfMsiProbe::FullMsi => InstallerKind::Msi,
        CfbfMsiProbe::StructuralMsiOnly => {
            if in_overlay {
                notes.push(
                    "MSI CFBF in PE overlay identified via Installer CLSID/table streams (SummaryInformation stream absent or incomplete)"
                        .to_string(),
                );
            } else {
                notes.push(
                    "MSI CFBF identified via Installer CLSID/table streams (SummaryInformation stream absent or incomplete)"
                        .to_string(),
                );
            }
            InstallerKind::Msi
        }
        CfbfMsiProbe::NotMsi => {
            if in_overlay {
                notes.push("CFBF container in PE overlay is not a valid MSI package".to_string());
            } else {
                notes.push("CFBF container is not a valid MSI package".to_string());
            }
            InstallerKind::None
        }
    }
}

fn probe_cfbf_msi(bytes: &[u8]) -> CfbfMsiProbe {
    if msi::Package::open(Cursor::new(bytes)).is_ok() {
        return CfbfMsiProbe::FullMsi;
    }
    let Ok(comp) = cfb::CompoundFile::open(Cursor::new(bytes)) else {
        return CfbfMsiProbe::NotMsi;
    };
    if MSI_CLSIDS_BE.contains(comp.root_entry().clsid().as_bytes()) {
        return CfbfMsiProbe::StructuralMsiOnly;
    }

    let mut core_table_hits = 0usize;
    for entry in comp.read_root_storage() {
        if entry.is_stream()
            && let Some(decoded) = decode_msi_table_name(entry.name())
            && matches!(
                decoded.as_str(),
                "_Tables" | "_Columns" | "_StringPool" | "_StringData"
            )
        {
            core_table_hits += 1;
            if core_table_hits >= 2 {
                return CfbfMsiProbe::StructuralMsiOnly;
            }
        }
    }

    CfbfMsiProbe::NotMsi
}

fn decode_msi_table_name(name: &str) -> Option<String> {
    let rest = name.strip_prefix('\u{4840}')?;
    let mut output = String::new();
    for chr in rest.chars() {
        let value = chr as u32;
        if (0x3800..0x4800).contains(&value) {
            let packed = value - 0x3800;
            output.push(msi_b64_char(packed & 0x3F));
            output.push(msi_b64_char(packed >> 6));
        } else if (0x4800..0x4840).contains(&value) {
            output.push(msi_b64_char(value - 0x4800));
        } else {
            output.push(chr);
        }
    }
    Some(output)
}

fn msi_b64_char(value: u32) -> char {
    match value {
        0..=9 => char::from_u32('0' as u32 + value).unwrap(),
        10..=35 => char::from_u32('A' as u32 + (value - 10)).unwrap(),
        36..=61 => char::from_u32('a' as u32 + (value - 36)).unwrap(),
        62 => '.',
        _ => '_',
    }
}

fn detect_nsis(bytes: &[u8], overlay_offset: usize, overlay: &[u8]) -> Option<Option<String>> {
    // Check 512-byte aligned offsets relative to file start within overlay
    if overlay.len() >= 28 {
        let start = overlay_offset.next_multiple_of(512);
        let mut pos = start;
        while pos + 28 <= bytes.len() {
            if is_nsis_first_header(&bytes[pos..pos + 28]) {
                return Some(probe_nsis_version_hint(bytes));
            }
            pos += 512;
        }
    }

    // Unaligned fallback for NullsoftInst / nsisinstall\0
    for marker in [b"NullsoftInst".as_slice(), b"nsisinstall\0".as_slice()] {
        if let Some(idx) = find_bytes(overlay, marker)
            && idx >= 8
            && idx + 20 <= overlay.len()
            && is_nsis_first_header(&overlay[idx - 8..idx + 20])
        {
            return Some(probe_nsis_version_hint(bytes));
        }
    }

    None
}

fn is_nsis_first_header(hdr: &[u8]) -> bool {
    if hdr.len() < 28 {
        return false;
    }
    let flags = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let siginfo = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let nsinst = &hdr[8..20];
    (flags & !0x0F == 0)
        && (siginfo == 0xDEAD_BEEF || siginfo == 0xDEAD_BEED)
        && (nsinst == b"NullsoftInst" || nsinst == b"nsisinstall\0")
}

fn probe_nsis_version_hint(bytes: &[u8]) -> Option<String> {
    let aligned = ensure_aligned_4(bytes);
    if let Ok(installer) = nsis::NsisInstaller::from_bytes(&aligned) {
        return Some(format!("{:?}", installer.version()));
    }
    None
}

fn detect_inno_setup(bytes: &[u8], overlay: &[u8]) -> Option<(Option<String>, bool)> {
    // Check RT_RCDATA ID 11111 via pelite
    let mut found_offset_table = false;
    let aligned = ensure_aligned_4(bytes);
    if let Ok(pe) = PeFile::from_bytes(&aligned)
        && let Ok(resources) = pe.resources()
        && let Ok(rcdata) = resources.find_resource(&[Name::Id(10), Name::Id(11111)])
        && (rcdata.starts_with(INNO_OFFSET_TABLE_MAGIC_V5)
            || rcdata.starts_with(INNO_OFFSET_TABLE_MAGIC_ALT))
    {
        found_offset_table = true;
    }

    if !found_offset_table
        && (find_bytes(bytes, INNO_OFFSET_TABLE_MAGIC_V5).is_some()
            || find_bytes(bytes, INNO_OFFSET_TABLE_MAGIC_ALT).is_some())
    {
        found_offset_table = true;
    }

    // Check SetupID markers in overlay or whole binary
    for prefix in [
        b"Inno Setup Setup Data (".as_slice(),
        b"My Inno Setup Extensions Setup Data (".as_slice(),
    ] {
        if let Some(idx) = find_bytes(overlay, prefix).or_else(|| find_bytes(bytes, prefix)) {
            let search_buf = if find_bytes(overlay, prefix).is_some() {
                overlay
            } else {
                bytes
            };
            let after = &search_buf[idx + prefix.len()..];
            let end = after
                .iter()
                .position(|&b| b == b')' || b == 0)
                .unwrap_or_else(|| after.len().min(32));
            let ver = String::from_utf8_lossy(&after[..end]).trim().to_string();
            let tail = &after[end..after.len().min(end + 16)];
            let is_unicode = tail.windows(3).any(|w| w == b"(u)" || w == b"(U)");
            return Some(((!ver.is_empty()).then_some(ver), is_unicode));
        }
    }

    if find_utf16le_ci(bytes, "Inno Setup Setup Data") {
        return Some((None, true));
    }

    if find_bytes(bytes, b"i1.2.10--16\x1a").is_some()
        || find_bytes(bytes, b"i1.2.10--32\x1a").is_some()
    {
        return Some((Some("1.2.10".to_string()), false));
    }

    if bytes.len() >= 0x34 {
        let ptr = u32::from_le_bytes([bytes[0x30], bytes[0x31], bytes[0x32], bytes[0x33]]) as usize;
        if ptr >= 0x40
            && ptr + 12 <= bytes.len()
            && bytes[ptr..].starts_with(b"rDlPtS0")
            && bytes[ptr + 8..].starts_with(b"\x87eVx")
        {
            return Some((None, false));
        }
    }

    if found_offset_table {
        return Some((None, true));
    }

    None
}

fn find_embedded_zip_in_rsrc(bytes: &[u8]) -> Option<usize> {
    let aligned = ensure_aligned_4(bytes);
    let pe = PeFile::from_bytes(&aligned).ok()?;
    let resources = pe.resources().ok()?;
    let root = resources.root().ok()?;
    let rcdata = root.get_dir(Name::Id(10)).ok()?;
    for entry in rcdata.entries() {
        if let Ok(e) = entry.entry()
            && let Some(dir) = e.dir()
            && let Ok(data) = dir.first_data()
            && let Ok(raw) = data.bytes()
            && raw.starts_with(b"PK\x03\x04")
        {
            let rva = data.image().OffsetToData;
            let file_off = match pe {
                Wrap::T32(p32) => p32.rva_to_file_offset(rva).ok(),
                Wrap::T64(p64) => p64.rva_to_file_offset(rva).ok(),
            };
            if let Some(off) = file_off {
                return Some(off);
            }
        }
    }
    None
}

fn probe_zip_for_java(
    zip_slice: &[u8],
    pe: Option<&PeAnalysis>,
    pe_header_bytes: Option<&[u8]>,
    is_pe_embedded: bool,
) -> Option<(JavaWrapperKind, bool)> {
    let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(zip_slice)) else {
        return None;
    };

    let mut manifest_idx: Option<usize> = None;
    let mut has_valid_class = false;
    let mut has_windows_payload = false;
    let mut class_indices: Vec<usize> = Vec::new();

    for idx in 0..archive.len() {
        let Ok(entry) = archive.by_index_raw(idx) else {
            continue;
        };
        let Ok(name) = entry.name() else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower == "meta-inf/manifest.mf" {
            manifest_idx = Some(idx);
        } else if lower.ends_with(".class") {
            class_indices.push(idx);
        } else if lower.ends_with(".exe") || lower.ends_with(".msi") || lower.ends_with(".dll") {
            has_windows_payload = true;
        }
    }

    let has_manifest_mf = manifest_idx.is_some();
    let mut has_main_class = false;
    if let Some(idx) = manifest_idx
        && let Ok(entry) = archive.by_index(idx)
    {
        let mut buf = Vec::new();
        if entry.take(64 * 1024 + 1).read_to_end(&mut buf).is_ok() {
            let text = String::from_utf8_lossy(&buf);
            has_main_class = text.lines().any(|line| {
                let trimmed = line.trim();
                trimmed
                    .split_once(':')
                    .is_some_and(|(k, v)| k.trim().eq_ignore_ascii_case("main-class") && !v.trim().is_empty())
            });
        }
    }

    for idx in class_indices.into_iter().take(8) {
        if let Ok(entry) = archive.by_index(idx) {
            let mut magic = [0u8; 4];
            if entry.take(4).read_exact(&mut magic).is_ok() && magic == [0xCA, 0xFE, 0xBA, 0xBE] {
                has_valid_class = true;
                break;
            }
        }
    }

    let wrapper_hint = detect_java_wrapper_strings(zip_slice)
        .or_else(|| pe_header_bytes.and_then(detect_java_wrapper_strings))
        .or_else(|| {
            pe.and_then(|p| {
                p.metadata.as_ref().and_then(|m| {
                    let combined = format!(
                        "{} {} {}",
                        m.product_name.as_deref().unwrap_or(""),
                        m.file_description.as_deref().unwrap_or(""),
                        m.company_name.as_deref().unwrap_or("")
                    );
                    detect_java_wrapper_strings(combined.as_bytes())
                })
            })
        });

    let is_runnable_jar = if is_pe_embedded {
        (has_main_class && (!has_windows_payload || wrapper_hint.is_some()))
            || ((has_manifest_mf || wrapper_hint.is_some())
                && has_valid_class
                && !has_windows_payload)
    } else {
        has_main_class && !has_windows_payload
    };

    if is_runnable_jar {
        Some((wrapper_hint.unwrap_or(JavaWrapperKind::Launch4j), true))
    } else {
        None
    }
}

fn detect_java_wrapper_strings(bytes: &[u8]) -> Option<JavaWrapperKind> {
    if find_bytes_ci(bytes, b"Launch4j").is_some() {
        Some(JavaWrapperKind::Launch4j)
    } else if find_bytes_ci(bytes, b"JSmooth").is_some() {
        Some(JavaWrapperKind::JSmooth)
    } else if find_bytes_ci(bytes, b"exe4j").is_some()
        || find_bytes_ci(bytes, b"ej-technologies").is_some()
    {
        Some(JavaWrapperKind::Exe4j)
    } else {
        None
    }
}

fn detect_bundled_runtime(
    path: Option<&Path>,
    bytes: &[u8],
    overlay_offset: usize,
    overlay: &[u8],
    pe: &PeAnalysis,
    notes: &mut Vec<String>,
) -> BundledRuntime {
    // 1. .NET 6/8+ Single-File AppHost (must be checked BEFORE .NET Framework)
    if let Some(dotnet_sf) = detect_dotnet_single_file(path, bytes, notes) {
        return dotnet_sf;
    }

    // 2. .NET Framework (2.0-4.8)
    let imports_mscoree = pe
        .imports
        .iter()
        .any(|i| i.dll.eq_ignore_ascii_case("mscoree.dll"));
    let is_clr = pe.metadata.as_ref().is_some_and(|m| m.is_clr);
    if imports_mscoree || is_clr {
        let clr_version = probe_clr_version(bytes);
        let uses_winforms_or_wpf = find_bytes(bytes, b"System.Windows.Forms").is_some()
            || find_bytes(bytes, b"PresentationFramework").is_some()
            || find_bytes(bytes, b"PresentationCore").is_some();
        return BundledRuntime::DotnetFramework {
            clr_version,
            uses_winforms_or_wpf,
        };
    }

    // 3. Electron (disk companion authoritative, then PE metadata/strings)
    if let Some(electron) = detect_electron(path, bytes, pe, notes) {
        return electron;
    }

    // 4. Java Wrapper without embedded overlay JAR (e.g. sibling .jar or PE wrapper strings)
    if let Some(wrapper_kind) = detect_java_wrapper_strings(bytes) {
        return BundledRuntime::JavaWrapper {
            wrapper_kind,
            jar_offset: None,
        };
    }

    // 5. Python Bundlers (PyInstaller, cx_Freeze, Nuitka)
    if let Some(py) = detect_python_bundler(path, bytes, overlay_offset, overlay, pe) {
        return py;
    }

    BundledRuntime::None
}

const MAX_DOTNET_INSPECT_JSON_BYTES: usize = 16 * 1024 * 1024;
const MAX_DOTNET_INSPECT_ASM_BYTES: usize = 64 * 1024 * 1024;
const MAX_DOTNET_INSPECT_ASM_ENTRIES: usize = 4096;

fn read_dotnet_entry_bytes<'a>(
    bytes: &'a [u8],
    offset: usize,
    size: usize,
    compressed_size: usize,
    max_uncompressed: usize,
) -> Option<Cow<'a, [u8]>> {
    if compressed_size == 0 {
        if size == 0 || size > max_uncompressed {
            return None;
        }
        let end = offset.checked_add(size)?;
        if end > bytes.len() {
            return None;
        }
        return Some(Cow::Borrowed(&bytes[offset..end]));
    }

    if compressed_size > max_uncompressed || size > max_uncompressed {
        return None;
    }
    let end = offset.checked_add(compressed_size)?;
    if end > bytes.len() || offset >= end {
        return None;
    }
    let mut dec = ZlibDecoder::new(&bytes[offset..end]).take((max_uncompressed as u64) + 1);
    let mut out = Vec::with_capacity(size.min(1024 * 1024));
    dec.read_to_end(&mut out).ok()?;
    if out.len() > max_uncompressed || (size > 0 && out.len() != size) {
        return None;
    }
    Some(Cow::Owned(out))
}

fn detect_dotnet_single_file(
    path: Option<&Path>,
    bytes: &[u8],
    notes: &mut Vec<String>,
) -> Option<BundledRuntime> {
    let tail_start = bytes.len().saturating_sub(128 * 1024);
    let sig_pos = find_bytes(&bytes[tail_start..], &DOTNET_BUNDLE_SIG)
        .map(|rel| tail_start + rel)
        .or_else(|| find_bytes(bytes, &DOTNET_BUNDLE_SIG))?;

    if sig_pos < 8 {
        return None;
    }

    let header_offset = u64::from_le_bytes([
        bytes[sig_pos - 8],
        bytes[sig_pos - 7],
        bytes[sig_pos - 6],
        bytes[sig_pos - 5],
        bytes[sig_pos - 4],
        bytes[sig_pos - 3],
        bytes[sig_pos - 2],
        bytes[sig_pos - 1],
    ]);

    if header_offset == 0 {
        // Non-bundled .NET 6/8+ apphost stub: check sibling .runtimeconfig.json / .deps.json
        return Some(probe_sibling_dotnet_apphost(path, notes));
    }

    let hdr_off = usize::try_from(header_offset).ok()?;
    if hdr_off.checked_add(12).is_none_or(|e| e > bytes.len()) {
        notes.push("Found .NET bundle signature, but BundleHeader offset is out of bounds".to_string());
        return None;
    }

    let mut cur = hdr_off;
    let major = read_u32_le(bytes, &mut cur)?;
    let minor = read_u32_le(bytes, &mut cur)?;
    let file_count = read_u32_le(bytes, &mut cur)? as usize;
    if file_count > 100_000 {
        notes.push("Invalid .NET BundleHeader file_count > 100_000".to_string());
        return None;
    }
    let bundle_id = read_dotnet_len_prefixed_str(bytes, &mut cur)?;

    let mut deps_data: Option<Cow<'_, [u8]>> = None;
    let mut rc_data: Option<Cow<'_, [u8]>> = None;
    if major >= 2 {
        let deps_off_u64 = read_u64_le(bytes, &mut cur)?;
        let deps_sz_u64 = read_u64_le(bytes, &mut cur)?;
        let rc_off_u64 = read_u64_le(bytes, &mut cur)?;
        let rc_sz_u64 = read_u64_le(bytes, &mut cur)?;
        let _flags = read_u64_le(bytes, &mut cur)?;
        if let (Ok(deps_off), Ok(deps_sz)) = (usize::try_from(deps_off_u64), usize::try_from(deps_sz_u64))
            && let Some(candidate) = read_dotnet_entry_bytes(bytes, deps_off, deps_sz, 0, MAX_DOTNET_INSPECT_JSON_BYTES)
            && serde_json::from_slice::<Value>(&candidate).is_ok()
        {
            deps_data = Some(candidate);
        }
        if let (Ok(rc_off), Ok(rc_sz)) = (usize::try_from(rc_off_u64), usize::try_from(rc_sz_u64))
            && let Some(candidate) = read_dotnet_entry_bytes(bytes, rc_off, rc_sz, 0, MAX_DOTNET_INSPECT_JSON_BYTES)
            && serde_json::from_slice::<Value>(&candidate).is_ok()
        {
            rc_data = Some(candidate);
        }
    }

    let mut windows_native_deps = Vec::new();
    let mut is_pure_il = true;
    let mut asm_entries: Vec<(usize, usize, usize)> = Vec::new();

    for _ in 0..file_count {
        let offset_u64 = read_u64_le(bytes, &mut cur)?;
        let size_u64 = read_u64_le(bytes, &mut cur)?;
        let compressed_size_u64 = if major >= 6 {
            read_u64_le(bytes, &mut cur)?
        } else {
            0
        };
        let file_type = *bytes.get(cur)?;
        cur += 1;
        let rel_path = read_dotnet_len_prefixed_str(bytes, &mut cur)?;

        match file_type {
            // NativeBinary
            2 => {
                let lower = rel_path.to_ascii_lowercase();
                if lower.ends_with(".dll") || lower.starts_with("runtimes/win") {
                    windows_native_deps.push(rel_path);
                    is_pure_il = false;
                }
            }
            // DepsJson (also handles synthetic fixtures storing *.runtimeconfig.json as type 3)
            3 => {
                if rel_path.to_ascii_lowercase().ends_with(".runtimeconfig.json") {
                    if rc_data.is_none()
                        && let (Ok(off), Ok(sz), Ok(csz)) = (
                            usize::try_from(offset_u64),
                            usize::try_from(size_u64),
                            usize::try_from(compressed_size_u64),
                        )
                    {
                        rc_data = read_dotnet_entry_bytes(
                            bytes,
                            off,
                            sz,
                            csz,
                            MAX_DOTNET_INSPECT_JSON_BYTES,
                        );
                    }
                } else if deps_data.is_none()
                    && let (Ok(off), Ok(sz), Ok(csz)) = (
                        usize::try_from(offset_u64),
                        usize::try_from(size_u64),
                        usize::try_from(compressed_size_u64),
                    )
                {
                    deps_data = read_dotnet_entry_bytes(
                        bytes,
                        off,
                        sz,
                        csz,
                        MAX_DOTNET_INSPECT_JSON_BYTES,
                    );
                }
            }
            // RuntimeConfigJson
            4 => {
                if rc_data.is_none()
                    && let (Ok(off), Ok(sz), Ok(csz)) = (
                        usize::try_from(offset_u64),
                        usize::try_from(size_u64),
                        usize::try_from(compressed_size_u64),
                    )
                {
                    rc_data = read_dotnet_entry_bytes(
                        bytes,
                        off,
                        sz,
                        csz,
                        MAX_DOTNET_INSPECT_JSON_BYTES,
                    );
                }
            }
            // Assembly
            1 => {
                if asm_entries.len() < MAX_DOTNET_INSPECT_ASM_ENTRIES
                    && let (Ok(off), Ok(sz), Ok(csz)) = (
                        usize::try_from(offset_u64),
                        usize::try_from(size_u64),
                        usize::try_from(compressed_size_u64),
                    )
                {
                    asm_entries.push((off, sz, csz));
                }
            }
            _ => {}
        }
    }

    let mut target_framework = None;
    if let Some(ref rc_bytes) = rc_data
        && let Ok(val) = serde_json::from_slice::<Value>(rc_bytes)
    {
        analyze_runtimeconfig_json(&val, &mut target_framework, &mut is_pure_il, &mut windows_native_deps);
    }

    if let Some(ref deps_bytes) = deps_data
        && let Ok(val) = serde_json::from_slice::<Value>(deps_bytes)
    {
        analyze_deps_json(&val, &mut is_pure_il, &mut windows_native_deps);
    }

    for (off, sz, csz) in asm_entries {
        let Some(slice) = read_dotnet_entry_bytes(bytes, off, sz, csz, MAX_DOTNET_INSPECT_ASM_BYTES) else {
            continue;
        };
        for marker in [
            "user32.dll",
            "gdi32.dll",
            "advapi32.dll",
            "winmm.dll",
            "shell32.dll",
            "System.Windows.Forms",
            "PresentationFramework",
        ] {
            if find_bytes_ci(&slice, marker.as_bytes()).is_some() {
                push_unique(&mut windows_native_deps, marker.to_string());
                is_pure_il = false;
            }
        }
    }

    Some(BundledRuntime::DotnetSingleFile {
        bundle_major: major,
        bundle_minor: minor,
        bundle_id,
        target_framework,
        is_pure_il,
        windows_native_deps,
        embedded_files_count: file_count,
    })
}

fn probe_sibling_dotnet_apphost(path: Option<&Path>, notes: &mut Vec<String>) -> BundledRuntime {
    let mut target_framework = None;
    let mut is_pure_il = true;
    let mut windows_native_deps = Vec::new();

    if let Some(p) = path
        && let (Some(parent), Some(stem)) = (p.parent(), p.file_stem())
    {
        let stem_s = stem.to_string_lossy();
        let rc_path = parent.join(format!("{stem_s}.runtimeconfig.json"));
        if let Ok(raw) = std::fs::read(&rc_path)
            && let Ok(val) = serde_json::from_slice::<Value>(&raw)
        {
            analyze_runtimeconfig_json(&val, &mut target_framework, &mut is_pure_il, &mut windows_native_deps);
        }
        let deps_path = parent.join(format!("{stem_s}.deps.json"));
        if let Ok(raw) = std::fs::read(&deps_path)
            && let Ok(val) = serde_json::from_slice::<Value>(&raw)
        {
            analyze_deps_json(&val, &mut is_pure_il, &mut windows_native_deps);
        }
    } else {
        notes.push(".NET 6/8+ apphost stub detected without sibling .runtimeconfig.json".to_string());
    }

    BundledRuntime::DotnetSingleFile {
        bundle_major: 0,
        bundle_minor: 0,
        bundle_id: "apphost-stub".to_string(),
        target_framework,
        is_pure_il,
        windows_native_deps,
        embedded_files_count: 0,
    }
}

fn analyze_runtimeconfig_json(
    val: &Value,
    target_framework: &mut Option<String>,
    is_pure_il: &mut bool,
    windows_native_deps: &mut Vec<String>,
) {
    let Some(ro) = val.get("runtimeOptions") else {
        return;
    };
    if let Some(tfm) = ro.get("tfm").and_then(Value::as_str) {
        *target_framework = Some(tfm.to_string());
        if tfm.to_ascii_lowercase().contains("-windows") {
            *is_pure_il = false;
        }
    }
    if let Some(name) = ro
        .get("framework")
        .and_then(|f| f.get("name"))
        .and_then(Value::as_str)
        && name.eq_ignore_ascii_case("Microsoft.WindowsDesktop.App")
    {
        *is_pure_il = false;
        push_unique(windows_native_deps, name.to_string());
    }
    if let Some(frameworks) = ro.get("frameworks").and_then(Value::as_array) {
        for fw in frameworks {
            if let Some(name) = fw.get("name").and_then(Value::as_str)
                && name.eq_ignore_ascii_case("Microsoft.WindowsDesktop.App")
            {
                *is_pure_il = false;
                push_unique(windows_native_deps, name.to_string());
            }
        }
    }
}

fn analyze_deps_json(
    val: &Value,
    is_pure_il: &mut bool,
    windows_native_deps: &mut Vec<String>,
) {
    let serialized = val.to_string();
    for marker in [
        "Microsoft.Windows.SDK",
        "System.Windows.Forms",
        "PresentationFramework",
        "WebView2",
        "Microsoft.Web.WebView2",
    ] {
        if serialized.contains(marker) {
            *is_pure_il = false;
            push_unique(windows_native_deps, marker.to_string());
        }
    }

    if let Some(targets) = val.get("targets").and_then(Value::as_object) {
        for target_map in targets.values() {
            if let Some(pkgs) = target_map.as_object() {
                for pkg_val in pkgs.values() {
                    if let Some(rt) = pkg_val.get("runtimeTargets").and_then(Value::as_object) {
                        let mut has_win = false;
                        let mut has_linux = false;
                        let mut win_assets = Vec::new();
                        for (asset_path, asset_meta) in rt {
                            let rid = asset_meta.get("rid").and_then(Value::as_str).unwrap_or("");
                            if rid.starts_with("win") || asset_path.starts_with("runtimes/win") {
                                has_win = true;
                                win_assets.push(asset_path.clone());
                            } else if rid.starts_with("linux") || asset_path.starts_with("runtimes/linux") {
                                has_linux = true;
                            }
                        }
                        if has_win && !has_linux {
                            *is_pure_il = false;
                            for a in win_assets {
                                push_unique(windows_native_deps, a);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn probe_clr_version(bytes: &[u8]) -> Option<String> {
    if let Some(idx) = find_bytes(bytes, b"BSJB") {
        let end = (idx + 64).min(bytes.len());
        let slice = &bytes[idx..end];
        if let Some(vpos) = slice.windows(2).position(|w| w == b"v2" || w == b"v4") {
            let vslice = &slice[vpos..];
            let vlen = vslice.iter().position(|&b| b == 0).unwrap_or(vslice.len().min(16));
            let s = String::from_utf8_lossy(&vslice[..vlen]).to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    if find_bytes(bytes, b"v4.0.30319").is_some() {
        return Some("v4.0.30319".to_string());
    }
    if find_bytes(bytes, b"v2.0.50727").is_some() {
        return Some("v2.0.50727".to_string());
    }
    None
}

fn detect_electron(
    path: Option<&Path>,
    bytes: &[u8],
    pe: &PeAnalysis,
    notes: &mut Vec<String>,
) -> Option<BundledRuntime> {
    if let Some(p) = path
        && let Some(parent) = p.parent()
    {
        let asar_candidate = parent.join("resources").join("app.asar");
        if asar_candidate.is_file() {
            return Some(BundledRuntime::Electron {
                asar_path: Some(asar_candidate),
                app_dir: None,
                detected_by_strings_only: false,
            });
        }
        let app_dir = parent.join("resources").join("app");
        if app_dir.is_dir() && app_dir.join("package.json").is_file() {
            return Some(BundledRuntime::Electron {
                asar_path: None,
                app_dir: Some(app_dir),
                detected_by_strings_only: false,
            });
        }
    }

    let meta_match = pe.metadata.as_ref().is_some_and(|m| {
        m.original_filename
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("electron.exe"))
            || m.product_name
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("Electron"))
    });
    let imports_match = pe.imports.iter().any(|i| {
        i.dll.eq_ignore_ascii_case("chrome_elf.dll") || i.dll.eq_ignore_ascii_case("node.dll")
    });
    let strings_match = find_bytes(bytes, b"Electron Framework").is_some()
        || find_bytes_ci(bytes, b"electron.exe").is_some();

    if meta_match || imports_match || strings_match {
        notes.push(
            "Electron binary detected without sibling resources/app.asar; check if wrapped in an installer or missing sibling files"
                .to_string(),
        );
        return Some(BundledRuntime::Electron {
            asar_path: None,
            app_dir: None,
            detected_by_strings_only: true,
        });
    }
    None
}

fn detect_python_bundler(
    path: Option<&Path>,
    bytes: &[u8],
    overlay_offset: usize,
    overlay: &[u8],
    pe: &PeAnalysis,
) -> Option<BundledRuntime> {
    // 1. PyInstaller MEI cookie
    let tail_start = bytes.len().saturating_sub(4096);
    let cookie_pos = find_bytes(&bytes[tail_start..], PYINSTALLER_COOKIE_MAGIC)
        .map(|rel| tail_start + rel)
        .or_else(|| find_bytes(overlay, PYINSTALLER_COOKIE_MAGIC).map(|rel| overlay_offset + rel));

    if let Some(pos) = cookie_pos
        && pos + 24 <= bytes.len()
    {
        let pkg_length = i32::from_be_bytes([bytes[pos + 8], bytes[pos + 9], bytes[pos + 10], bytes[pos + 11]]);
        let toc_offset = i32::from_be_bytes([bytes[pos + 12], bytes[pos + 13], bytes[pos + 14], bytes[pos + 15]]);
        let toc_length = i32::from_be_bytes([bytes[pos + 16], bytes[pos + 17], bytes[pos + 18], bytes[pos + 19]]);
        let pyvers = i32::from_be_bytes([bytes[pos + 20], bytes[pos + 21], bytes[pos + 22], bytes[pos + 23]]);

        if pkg_length > 0
            && (pkg_length as usize) <= bytes.len()
            && toc_offset >= 0
            && toc_length >= 0
            && toc_offset.saturating_add(toc_length) <= pkg_length
        {
            let python_version = if pyvers >= 100 {
                Some(format!("{}.{}", pyvers / 100, pyvers % 100))
            } else if pyvers > 0 {
                Some(format!("{}.{}", pyvers / 10, pyvers % 10))
            } else {
                None
            };

            let cookie_len = if pos + 88 <= bytes.len() { 88 } else { 24 };
            let pkg_end = pos + cookie_len;
            let pkg_start = pkg_end.saturating_sub(pkg_length as usize);
            let toc_abs_start = pkg_start.saturating_add(toc_offset as usize);
            let toc_abs_end = toc_abs_start.saturating_add(toc_length as usize).min(bytes.len());
            let has_native_win_extensions =
                scan_pyinstaller_toc_for_native(&bytes[toc_abs_start..toc_abs_end]);

            return Some(BundledRuntime::PythonBundler {
                bundler: PythonBundlerKind::PyInstaller,
                python_version,
                has_native_win_extensions,
            });
        }
    }

    // 2. Nuitka
    if find_bytes(bytes, b"__nuitka_").is_some()
        || find_bytes(bytes, b"NUITKA_ONEFILE_PARENT").is_some()
    {
        return Some(BundledRuntime::PythonBundler {
            bundler: PythonBundlerKind::Nuitka,
            python_version: None,
            has_native_win_extensions: true,
        });
    }

    // 3. cx_Freeze
    let python_dll_import = pe
        .imports
        .iter()
        .find_map(|i| parse_python_dll_version(&i.dll));
    let has_cx_marker = find_bytes_ci(bytes, b"cx_Freeze").is_some()
        || path
            .and_then(|p| p.parent())
            .is_some_and(|dir| dir.join("lib").join("library.zip").is_file());
    if let Some(ver) = python_dll_import
        && has_cx_marker
    {
        let has_native_win_extensions = path
            .and_then(|p| p.parent())
            .is_some_and(dir_has_pyd_files);
        return Some(BundledRuntime::PythonBundler {
            bundler: PythonBundlerKind::CxFreeze,
            python_version: Some(ver),
            has_native_win_extensions,
        });
    }

    None
}

fn scan_pyinstaller_toc_for_native(toc: &[u8]) -> bool {
    let mut off = 0usize;
    while off + 18 <= toc.len() {
        let entry_size = i32::from_be_bytes([toc[off], toc[off + 1], toc[off + 2], toc[off + 3]]);
        if entry_size < 18 || off + (entry_size as usize) > toc.len() {
            break;
        }
        let name_bytes = &toc[off + 18..off + (entry_size as usize)];
        let name_end = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_bytes.len());
        let name = String::from_utf8_lossy(&name_bytes[..name_end]).to_ascii_lowercase();
        if name.ends_with(".pyd") || name.ends_with(".dll") {
            return true;
        }
        off += entry_size as usize;
    }
    false
}

fn parse_python_dll_version(dll: &str) -> Option<String> {
    let lower = dll.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("python").and_then(|s| s.strip_suffix(".dll"))
        && rest.len() >= 2
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        let (maj, min) = rest.split_at(1);
        return Some(format!("{maj}.{min}"));
    }
    None
}

fn dir_has_pyd_files(dir: &Path) -> bool {
    walkdir::WalkDir::new(dir)
        .max_depth(3)
        .into_iter()
        .filter_map(std::result::Result::ok)
        .any(|e| {
            e.path()
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("pyd"))
        })
}

fn read_u32_le(bytes: &[u8], cur: &mut usize) -> Option<u32> {
    let slice = bytes.get(*cur..*cur + 4)?;
    *cur += 4;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], cur: &mut usize) -> Option<u64> {
    let slice = bytes.get(*cur..*cur + 8)?;
    *cur += 8;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_dotnet_len_prefixed_str(bytes: &[u8], cur: &mut usize) -> Option<String> {
    let mut len: usize = 0;
    let mut shift = 0u32;
    for _ in 0..5 {
        let b = *bytes.get(*cur)?;
        *cur += 1;
        len |= ((b & 0x7F) as usize) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    let slice = bytes.get(*cur..*cur + len)?;
    *cur += len;
    Some(String::from_utf8_lossy(slice).to_string())
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.iter().any(|existing| existing == &item) {
        vec.push(item);
    }
}

pub(crate) fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub(crate) fn find_bytes_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

pub(crate) fn find_utf16le_ci(haystack: &[u8], ascii_needle: &str) -> bool {
    let pattern: Vec<u8> = ascii_needle
        .bytes()
        .flat_map(|b| [b.to_ascii_lowercase(), 0u8])
        .collect();
    if pattern.is_empty() || pattern.len() > haystack.len() {
        return false;
    }
    haystack.windows(pattern.len()).any(|w| {
        w.chunks_exact(2)
            .zip(pattern.chunks_exact(2))
            .all(|(wc, pc)| wc[1] == 0 && wc[0].to_ascii_lowercase() == pc[0])
    })
}
