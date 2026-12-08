use std::borrow::Cow;
use std::collections::HashMap;

use goblin::pe::options::{ParseMode, ParseOptions};
use pelite::pe32::Pe as _;
use pelite::pe32::imports::Import as PeImport;
use pelite::pe64::Pe as _;
use pelite::resources::{FindError, Name};
use pelite::{PeFile, Wrap};
use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};

use crate::error::{Exe2DebError, Result};
use crate::model::{
    BinaryArch, BinaryFormat, ImportEntry, PeMetadata, SectionSummary, UacLevel, UacPatchOutcome,
};

#[derive(Debug, Clone)]
pub struct PeAnalysis {
    pub format: BinaryFormat,
    pub arch: BinaryArch,
    pub imports: Vec<ImportEntry>,
    pub metadata: Option<PeMetadata>,
}

/// Classify raw executable/archive bytes without requiring 4-byte alignment.
pub fn classify_bytes(bytes: &[u8]) -> (BinaryFormat, BinaryArch) {
    if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return (BinaryFormat::MsiCfbf, BinaryArch::Unknown);
    }
    if bytes.starts_with(b"7z\xBC\xAF\x27\x1C") {
        return (BinaryFormat::SevenZip, BinaryArch::Unknown);
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return (BinaryFormat::Zip, BinaryArch::Unknown);
    }
    if bytes.starts_with(b"MSCF") {
        return (BinaryFormat::Cab, BinaryArch::Unknown);
    }
    if bytes.starts_with(b"\x7FELF") {
        let arch = if bytes.len() >= 20 {
            let machine = if bytes[5] == 2 {
                u16::from_be_bytes([bytes[18], bytes[19]])
            } else {
                u16::from_le_bytes([bytes[18], bytes[19]])
            };
            match machine {
                0x03 => BinaryArch::X86,
                0x3E => BinaryArch::X86_64,
                0xB7 => BinaryArch::Arm64,
                0x28 => BinaryArch::Arm32,
                _ => match bytes[4] {
                    1 => BinaryArch::X86,
                    2 => BinaryArch::X86_64,
                    _ => BinaryArch::Unknown,
                },
            }
        } else if bytes.len() >= 5 {
            match bytes[4] {
                1 => BinaryArch::X86,
                2 => BinaryArch::X86_64,
                _ => BinaryArch::Unknown,
            }
        } else {
            BinaryArch::Unknown
        };
        return (BinaryFormat::Elf, arch);
    }
    if bytes.len() >= 4 {
        let magic32 = &bytes[0..4];
        if magic32 == [0xFE, 0xED, 0xFA, 0xCE]
            || magic32 == [0xCE, 0xFA, 0xED, 0xFE]
            || magic32 == [0xFE, 0xED, 0xFA, 0xCF]
            || magic32 == [0xCF, 0xFA, 0xED, 0xFE]
        {
            return (BinaryFormat::MachO, BinaryArch::Unknown);
        }
    }
    if is_asar_bytes(bytes) {
        return (BinaryFormat::Asar, BinaryArch::AnyCpu);
    }

    if bytes.starts_with(b"MZ") || bytes.starts_with(b"ZM") {
        if bytes.len() < 0x40 {
            if let Some(pe_off) = bytes.windows(4).position(|w| w == b"PE\0\0") {
                let arch = if pe_off + 6 <= bytes.len() {
                    arch_from_machine(u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]))
                } else {
                    BinaryArch::Unknown
                };
                let format = if matches!(arch, BinaryArch::X86_64 | BinaryArch::Arm64) {
                    BinaryFormat::Pe32Plus
                } else {
                    BinaryFormat::Pe32
                };
                return (format, arch);
            }
            return (BinaryFormat::DosMz, BinaryArch::X86_16);
        }
        let e_lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
        if e_lfanew >= 0x40 && e_lfanew.saturating_add(4) <= bytes.len() {
            let sig = &bytes[e_lfanew..];
            if sig.starts_with(b"PE\0\0") {
                let arch = if e_lfanew.saturating_add(6) <= bytes.len() {
                    let machine = u16::from_le_bytes([bytes[e_lfanew + 4], bytes[e_lfanew + 5]]);
                    arch_from_machine(machine)
                } else {
                    BinaryArch::Unknown
                };
                if e_lfanew.saturating_add(26) <= bytes.len() {
                    let opt_magic = u16::from_le_bytes([bytes[e_lfanew + 24], bytes[e_lfanew + 25]]);
                    let format = match opt_magic {
                        0x010B => BinaryFormat::Pe32,
                        0x020B => BinaryFormat::Pe32Plus,
                        _ if matches!(arch, BinaryArch::X86_64 | BinaryArch::Arm64) => {
                            BinaryFormat::Pe32Plus
                        }
                        _ => BinaryFormat::Pe32,
                    };
                    return (format, arch);
                }
                let format = if matches!(arch, BinaryArch::X86_64 | BinaryArch::Arm64) {
                    BinaryFormat::Pe32Plus
                } else {
                    BinaryFormat::Pe32
                };
                return (format, arch);
            }
            if sig.starts_with(b"NE") {
                return (BinaryFormat::Ne16, BinaryArch::X86_16);
            }
            if sig.starts_with(b"LE") {
                return (BinaryFormat::Le, BinaryArch::X86);
            }
            if sig.starts_with(b"LX") {
                return (BinaryFormat::Lx, BinaryArch::X86);
            }
        } else if e_lfanew >= 0x40 {
            if e_lfanew < bytes.len() {
                let rem = &bytes[e_lfanew..];
                if !rem.is_empty() && b"PE\0\0".starts_with(rem) {
                    return (BinaryFormat::Pe32, BinaryArch::Unknown);
                }
            } else {
                let e_crlc = u16::from_le_bytes([bytes[0x06], bytes[0x07]]);
                let e_cparhdr = u16::from_le_bytes([bytes[0x08], bytes[0x09]]);
                let e_lfarlc = u16::from_le_bytes([bytes[0x18], bytes[0x19]]);
                let has_dos_reloc_overlap = e_crlc > 0 && e_lfarlc < 0x40;
                let has_dos_reloc_table = e_lfarlc > 0 && e_lfarlc < 0x40;
                let header_too_small = e_cparhdr > 0 && e_cparhdr < 4;
                if !has_dos_reloc_overlap
                    && !has_dos_reloc_table
                    && !header_too_small
                    && e_crlc == 0
                    && e_lfanew <= 0x10_0000
                {
                    return (BinaryFormat::Pe32, BinaryArch::Unknown);
                }
            }
        }
        return (BinaryFormat::DosMz, BinaryArch::X86_16);
    }

    (BinaryFormat::Unknown, BinaryArch::Unknown)
}

fn is_asar_bytes(bytes: &[u8]) -> bool {
    if bytes.len() < 24 {
        return false;
    }
    let header_size = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let json_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    if header_size != 4 || json_len < 10 || 16usize.saturating_add(json_len) > bytes.len() {
        return false;
    }
    let json_slice = &bytes[16..16 + json_len];
    std::str::from_utf8(json_slice)
        .map(|s| s.trim_start().starts_with('{') && s.contains("\"files\""))
        .unwrap_or(false)
}

fn arch_from_machine(machine: u16) -> BinaryArch {
    match machine {
        0x014C => BinaryArch::X86,
        0x8664 => BinaryArch::X86_64,
        0xAA64 => BinaryArch::Arm64,
        0x01C4 | 0x01C0 => BinaryArch::Arm32,
        _ => BinaryArch::Unknown,
    }
}

/// Ensure a byte slice is 4-byte aligned for `pelite` without mutating or reallocating when already aligned.
pub(crate) fn ensure_aligned_4(bytes: &[u8]) -> Cow<'_, [u8]> {
    if (bytes.as_ptr() as usize).is_multiple_of(4) {
        Cow::Borrowed(bytes)
    } else {
        Cow::Owned(bytes.to_vec())
    }
}

/// Analyze PE32/PE32+ or non-PE binary bytes.
pub fn analyze_pe_bytes(bytes: &[u8]) -> Result<PeAnalysis> {
    let (format, arch) = classify_bytes(bytes);
    if !matches!(format, BinaryFormat::Pe32 | BinaryFormat::Pe32Plus) {
        return Ok(PeAnalysis {
            format,
            arch,
            imports: Vec::new(),
            metadata: None,
        });
    }

    validate_pe_header_bounds(bytes).map_err(Exe2DebError::InvalidPe)?;

    let aligned = ensure_aligned_4(bytes);
    match PeFile::from_bytes(&aligned) {
        Ok(pe) => Ok(extract_with_pelite(format, arch, &aligned, pe)),
        Err(pelite_err) => {
            tracing::debug!("pelite failed ({pelite_err}), trying goblin permissive fallback");
            extract_with_goblin(format, arch, bytes).map_err(|gob_err| {
                Exe2DebError::InvalidPe(format!("pelite: {pelite_err}; goblin: {gob_err}"))
            })
        }
    }
}

fn extract_with_pelite(
    format: BinaryFormat,
    arch: BinaryArch,
    aligned: &[u8],
    pe: PeFile<'_>,
) -> PeAnalysis {
    let mut metadata = PeMetadata::default();
    let file_header = pe.file_header();
    metadata.machine = Some(file_header.Machine);
    metadata.is_dll = (file_header.Characteristics & pelite::image::IMAGE_FILE_DLL) != 0;

    let (hdr_end, subsystem) = match pe.optional_header() {
        Wrap::T32(o) => (o.SizeOfHeaders as usize, o.Subsystem),
        Wrap::T64(o) => (o.SizeOfHeaders as usize, o.Subsystem),
    };
    metadata.subsystem = Some(subsystem);

    let dd = pe.data_directory();
    metadata.is_clr = dd
        .get(pelite::image::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)
        .is_some_and(|d| d.VirtualAddress != 0 && d.Size != 0);
    metadata.is_signed = dd
        .get(pelite::image::IMAGE_DIRECTORY_ENTRY_SECURITY)
        .is_some_and(|d| d.VirtualAddress != 0 && d.Size != 0);

    let mut max_end = hdr_end.min(aligned.len());
    for sec in pe.section_headers() {
        let name = section_name(&sec.Name);
        metadata.sections.push(SectionSummary {
            name,
            virtual_address: sec.VirtualAddress,
            virtual_size: sec.VirtualSize,
            raw_offset: sec.PointerToRawData,
            raw_size: sec.SizeOfRawData,
            characteristics: sec.Characteristics,
        });
        if sec.SizeOfRawData > 0 && sec.PointerToRawData > 0 {
            let end = (sec.PointerToRawData as usize).saturating_add(sec.SizeOfRawData as usize);
            if end <= aligned.len() {
                max_end = max_end.max(end);
            }
        }
    }
    let max_end = max_end.min(aligned.len());
    metadata.overlay_offset = (max_end < aligned.len()).then_some(max_end as u64);
    metadata.overlay_size = aligned.len().saturating_sub(max_end) as u64;

    let mut imports = Vec::new();
    if let Ok(imp_dir) = pe.imports() {
        for desc in imp_dir.iter() {
            let dll = desc
                .dll_name()
                .ok()
                .and_then(|s| s.to_str().ok())
                .unwrap_or("")
                .to_string();
            if dll.is_empty() {
                continue;
            }
            let mut funcs = Vec::new();
            if let Ok(entries) = desc.int() {
                for imp in entries.flatten() {
                    match imp {
                        PeImport::ByName { name, .. } => {
                            if let Ok(fname) = name.to_str() {
                                funcs.push(fname.to_string());
                            }
                        }
                        PeImport::ByOrdinal { ord } => {
                            funcs.push(format!("#{ord}"));
                        }
                    }
                }
            }
            imports.push(ImportEntry {
                dll,
                functions: funcs,
            });
        }
    }

    if let Ok(exports) = pe.exports()
        && let Ok(by) = exports.by()
    {
        for (name_res, _) in by.iter_names() {
            if let Ok(name) = name_res
                && let Ok(s) = name.to_str()
            {
                metadata.exports.push(s.to_string());
            }
        }
    }

    if let Ok(resources) = pe.resources() {
        extract_version_info(&resources, &mut metadata);
        extract_manifest_info(&resources, &mut metadata);
        metadata.icon_count = icoextract_rs::IconExtractor::from_bytes(aligned)
            .ok()
            .and_then(|ext| ext.list_group_icons().ok())
            .map(|groups| groups.len())
            .unwrap_or_else(|| resources.icons().filter_map(std::result::Result::ok).count());
    }

    PeAnalysis {
        format,
        arch,
        imports,
        metadata: Some(metadata),
    }
}

fn extract_version_info(resources: &pelite::resources::Resources<'_>, metadata: &mut PeMetadata) {
    let version_bytes_aligned;
    let vi = match resources.version_info() {
        Ok(vi) => vi,
        Err(FindError::Pe(pelite::Error::Misaligned)) | Err(FindError::NotFound) => {
            let Ok(root) = resources.root() else {
                return;
            };
            let Ok(ver_dir) = root.get_dir(Name::VERSION) else {
                return;
            };
            let Ok(first_entry) = ver_dir.first_dir() else {
                return;
            };
            let Ok(data_entry) = first_entry.first_data() else {
                return;
            };
            let Ok(raw) = data_entry.bytes() else {
                return;
            };
            version_bytes_aligned = raw.to_vec();
            let Ok(vi) = pelite::resources::version_info::VersionInfo::try_from(&version_bytes_aligned)
            else {
                return;
            };
            populate_version_metadata(vi, metadata);
            return;
        }
        Err(_) => return,
    };
    populate_version_metadata(vi, metadata);
}

fn populate_version_metadata(
    vi: pelite::resources::version_info::VersionInfo<'_>,
    metadata: &mut PeMetadata,
) {
    let file_info = vi.file_info();
    let preferred_lang = file_info
        .strings
        .keys()
        .find(|l| l.lang_id == 0x0409 && l.charset_id == 0x04B0)
        .or_else(|| file_info.strings.keys().find(|l| l.lang_id == 0x0409))
        .or_else(|| file_info.langs.first())
        .or_else(|| file_info.strings.keys().next())
        .copied();

    if let Some(lang) = preferred_lang
        && let Some(map) = file_info.strings.get(&lang)
    {
        metadata.product_name = get_non_empty(map, "ProductName");
        metadata.file_version = get_non_empty(map, "FileVersion");
        metadata.product_version = get_non_empty(map, "ProductVersion");
        metadata.company_name = get_non_empty(map, "CompanyName");
        metadata.file_description = get_non_empty(map, "FileDescription");
        metadata.original_filename = get_non_empty(map, "OriginalFilename");
        metadata.legal_copyright = get_non_empty(map, "LegalCopyright");
    }

    if let Some(fixed) = file_info.fixed {
        if metadata.file_version.is_none() {
            metadata.file_version = Some(format!(
                "{}.{}.{}.{}",
                fixed.dwFileVersion.Major,
                fixed.dwFileVersion.Minor,
                fixed.dwFileVersion.Patch,
                fixed.dwFileVersion.Build
            ));
        }
        if metadata.product_version.is_none() {
            metadata.product_version = Some(format!(
                "{}.{}.{}.{}",
                fixed.dwProductVersion.Major,
                fixed.dwProductVersion.Minor,
                fixed.dwProductVersion.Patch,
                fixed.dwProductVersion.Build
            ));
        }
    }
}

fn get_non_empty(map: &HashMap<String, String>, key: &str) -> Option<String> {
    map.get(key)
        .map(|s| s.trim_matches('\0').trim().to_string())
        .filter(|s| !s.is_empty())
}

fn extract_manifest_info(resources: &pelite::resources::Resources<'_>, metadata: &mut PeMetadata) {
    let Ok(root) = resources.root() else {
        return;
    };
    let Ok(manifest_dir) = root.get_dir(Name::MANIFEST) else {
        return;
    };
    let Ok(first_entry_dir) = manifest_dir.first_dir() else {
        return;
    };
    let Ok(data_entry) = first_entry_dir.first_data() else {
        return;
    };
    let Ok(raw) = data_entry.bytes() else {
        return;
    };
    if let Some(xml) = decode_manifest_text(raw) {
        metadata.uac_level = parse_uac_level_from_xml(&xml);
        metadata.manifest_xml = Some(xml);
    }
}

fn decode_manifest_text(raw: &[u8]) -> Option<String> {
    if raw.starts_with(&[0xFF, 0xFE]) && raw.len() >= 2 {
        let u16s: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16(&u16s)
            .ok()
            .map(|s| s.trim_end_matches('\0').to_string());
    }
    if raw.starts_with(&[0xFE, 0xFF]) && raw.len() >= 2 {
        let u16s: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16(&u16s)
            .ok()
            .map(|s| s.trim_end_matches('\0').to_string());
    }
    let trimmed = trim_trailing_nuls(raw);
    if trimmed.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return std::str::from_utf8(&trimmed[3..]).ok().map(str::to_string);
    }
    if let Ok(s) = std::str::from_utf8(trimmed) {
        return Some(s.to_string());
    }
    if raw.len().is_multiple_of(2) && raw.len() >= 4 && raw[1] == 0 {
        let u16s: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16(&u16s)
            .ok()
            .map(|s| s.trim_end_matches('\0').to_string());
    }
    None
}

fn trim_trailing_nuls(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == 0 {
        end -= 1;
    }
    &bytes[..end]
}

fn parse_uac_level_from_xml(xml: &str) -> UacLevel {
    let mut reader = Reader::from_str(xml);
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                if e.local_name().as_ref() == "requestedExecutionLevel" {
                    let mut fallback_prefixed: Option<UacLevel> = None;
                    for attr in e.attributes().flatten() {
                        if attr.key.local_name().as_ref() == "level"
                            && let Ok(val) = attr.normalized_value(XmlVersion::Explicit1_0)
                        {
                            let parsed = match val.trim().to_ascii_lowercase().as_str() {
                                "asinvoker" => UacLevel::AsInvoker,
                                "highestavailable" => UacLevel::HighestAvailable,
                                "requireadministrator" => UacLevel::RequireAdministrator,
                                _ => UacLevel::Unspecified,
                            };
                            if attr.key.as_ref() == "level" {
                                return parsed;
                            }
                            if fallback_prefixed.is_none() {
                                fallback_prefixed = Some(parsed);
                            }
                        }
                    }
                    if let Some(level) = fallback_prefixed {
                        return level;
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
    }
    UacLevel::Unspecified
}

fn section_name(raw: &[u8; 8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).to_string()
}

fn validate_pe_header_bounds(bytes: &[u8]) -> std::result::Result<(), String> {
    if !bytes.starts_with(b"MZ") && !bytes.starts_with(b"ZM") {
        return Err("missing MZ header".to_string());
    }
    if bytes.len() < 0x40 {
        return Err("truncated MZ/PE header (< 0x40 bytes)".to_string());
    }
    let e_lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    let coff_end = e_lfanew
        .checked_add(24)
        .filter(|&end| e_lfanew >= 0x40 && end <= bytes.len())
        .ok_or_else(|| "PE COFF header truncated past end of file".to_string())?;
    if &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err("missing PE\\0\\0 signature".to_string());
    }
    let number_of_sections = u16::from_le_bytes([bytes[e_lfanew + 6], bytes[e_lfanew + 7]]) as usize;
    let size_of_opt_header =
        u16::from_le_bytes([bytes[e_lfanew + 20], bytes[e_lfanew + 21]]) as usize;
    let min_opt_header = if coff_end + 2 <= bytes.len() {
        match u16::from_le_bytes([bytes[coff_end], bytes[coff_end + 1]]) {
            0x010B => 96,  // IMAGE_OPTIONAL_HEADER32 without DataDirectory
            0x020B => 112, // IMAGE_OPTIONAL_HEADER64 without DataDirectory
            _ => 24,
        }
    } else {
        24
    };
    if size_of_opt_header < min_opt_header {
        return Err(format!(
            "PE OptionalHeader size ({size_of_opt_header}) is smaller than minimum valid header ({min_opt_header})"
        ));
    }
    let opt_end = coff_end
        .checked_add(size_of_opt_header)
        .filter(|&end| end <= bytes.len())
        .ok_or_else(|| "PE OptionalHeader truncated past end of file".to_string())?;
    let sec_bytes = number_of_sections
        .checked_mul(40)
        .ok_or_else(|| "PE section table size overflow".to_string())?;
    let _sec_end = opt_end
        .checked_add(sec_bytes)
        .filter(|&end| end <= bytes.len())
        .ok_or_else(|| "PE section table truncated past end of file".to_string())?;
    Ok(())
}

fn extract_with_goblin(
    format: BinaryFormat,
    arch: BinaryArch,
    bytes: &[u8],
) -> std::result::Result<PeAnalysis, String> {
    validate_pe_header_bounds(bytes)?;

    let opts = ParseOptions::default().with_parse_mode(ParseMode::Permissive);
    let pe = goblin::pe::PE::parse_with_opts(bytes, &opts).map_err(|e| e.to_string())?;
    let opt = pe
        .header
        .optional_header
        .ok_or_else(|| "missing or truncated PE OptionalHeader".to_string())?;

    let mut metadata = PeMetadata {
        machine: Some(pe.header.coff_header.machine),
        is_dll: pe.is_lib,
        ..Default::default()
    };

    metadata.subsystem = Some(opt.windows_fields.subsystem);
    let mut max_end = (opt.windows_fields.size_of_headers as usize).min(bytes.len());
    if let Some(clr) = opt.data_directories.get_clr_runtime_header() {
        metadata.is_clr = clr.virtual_address != 0 && clr.size != 0;
    }
    if let Some(cert) = opt.data_directories.get_certificate_table() {
        metadata.is_signed = cert.virtual_address != 0 && cert.size != 0;
    }

    for sec in &pe.sections {
        let name = sec.name().unwrap_or("<non-utf8>").to_string();
        metadata.sections.push(SectionSummary {
            name,
            virtual_address: sec.virtual_address,
            virtual_size: sec.virtual_size,
            raw_offset: sec.pointer_to_raw_data,
            raw_size: sec.size_of_raw_data,
            characteristics: sec.characteristics,
        });
        if sec.size_of_raw_data > 0 && sec.pointer_to_raw_data > 0 {
            let end = (sec.pointer_to_raw_data as usize).saturating_add(sec.size_of_raw_data as usize);
            if end <= bytes.len() {
                max_end = max_end.max(end);
            }
        }
    }
    let max_end = max_end.min(bytes.len());
    metadata.overlay_offset = (max_end < bytes.len()).then_some(max_end as u64);
    metadata.overlay_size = bytes.len().saturating_sub(max_end) as u64;

    let mut by_dll: HashMap<String, Vec<String>> = HashMap::new();
    for imp in &pe.imports {
        by_dll
            .entry(imp.dll.to_string())
            .or_default()
            .push(imp.name.to_string());
    }
    let mut imports: Vec<ImportEntry> = by_dll
        .into_iter()
        .map(|(dll, functions)| ImportEntry { dll, functions })
        .collect();
    imports.sort_by(|a, b| a.dll.cmp(&b.dll));

    for exp in &pe.exports {
        if let Some(name) = exp.name {
            metadata.exports.push(name.to_string());
        }
    }

    if let Some(rsrc_dd) = opt.data_directories.get_resource_table()
        && rsrc_dd.virtual_address != 0
        && rsrc_dd.size != 0
        && let Some(rsrc_off) = goblin_rva_to_offset(&pe.sections, rsrc_dd.virtual_address)
    {
        extract_goblin_resources(bytes, rsrc_off, &pe.sections, &mut metadata);
    }
    if metadata.icon_count == 0
        && let Ok(ext) = icoextract_rs::IconExtractor::from_bytes(bytes)
        && let Ok(groups) = ext.list_group_icons()
    {
        metadata.icon_count = groups.len();
    }

    Ok(PeAnalysis {
        format,
        arch,
        imports,
        metadata: Some(metadata),
    })
}

fn goblin_rva_to_offset(sections: &[goblin::pe::section_table::SectionTable], rva: u32) -> Option<usize> {
    for sec in sections {
        let span = sec.virtual_size.max(sec.size_of_raw_data);
        let end = sec.virtual_address.saturating_add(span);
        if rva >= sec.virtual_address && rva < end {
            let delta = rva - sec.virtual_address;
            let off = (sec.pointer_to_raw_data as usize).checked_add(delta as usize)?;
            return Some(off);
        }
    }
    None
}

fn read_u16_le_at(bytes: &[u8], off: usize) -> Option<u16> {
    let s = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le_at(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn goblin_rsrc_entries(bytes: &[u8], dir_off: usize) -> Vec<(u32, u32)> {
    let Some(num_named) = read_u16_le_at(bytes, dir_off + 12) else {
        return Vec::new();
    };
    let Some(num_ids) = read_u16_le_at(bytes, dir_off + 14) else {
        return Vec::new();
    };
    let total = (num_named as usize).saturating_add(num_ids as usize).min(512);
    let mut out = Vec::with_capacity(total);
    for i in 0..total {
        let ent_off = dir_off + 16 + i * 8;
        let (Some(name_or_id), Some(offset_to_data)) =
            (read_u32_le_at(bytes, ent_off), read_u32_le_at(bytes, ent_off + 4))
        else {
            break;
        };
        out.push((name_or_id, offset_to_data));
    }
    out
}

fn goblin_first_data_under_dir<'a>(
    bytes: &'a [u8],
    rsrc_base: usize,
    dir_rel: u32,
    sections: &[goblin::pe::section_table::SectionTable],
) -> Option<&'a [u8]> {
    let level2_off = rsrc_base.checked_add((dir_rel & 0x7FFF_FFFF) as usize)?;
    for (_id2, off2) in goblin_rsrc_entries(bytes, level2_off) {
        let data_rel = if (off2 & 0x8000_0000) != 0 {
            let level3_off = rsrc_base.checked_add((off2 & 0x7FFF_FFFF) as usize)?;
            let Some((_, off3)) = goblin_rsrc_entries(bytes, level3_off).into_iter().next() else {
                continue;
            };
            if (off3 & 0x8000_0000) != 0 {
                continue;
            }
            off3
        } else {
            off2
        };
        let data_entry_off = rsrc_base.checked_add(data_rel as usize)?;
        let data_rva = read_u32_le_at(bytes, data_entry_off)?;
        let data_sz = read_u32_le_at(bytes, data_entry_off + 4)? as usize;
        let file_off = goblin_rva_to_offset(sections, data_rva)?;
        let end = file_off.checked_add(data_sz)?;
        if end <= bytes.len() {
            return Some(&bytes[file_off..end]);
        }
    }
    None
}

fn extract_goblin_resources(
    bytes: &[u8],
    rsrc_base: usize,
    sections: &[goblin::pe::section_table::SectionTable],
    metadata: &mut PeMetadata,
) {
    for (type_id, type_off) in goblin_rsrc_entries(bytes, rsrc_base) {
        if (type_off & 0x8000_0000) == 0 {
            continue;
        }
        match type_id {
            14 => {
                // RT_GROUP_ICON
                if let Some(dir_off) = rsrc_base.checked_add((type_off & 0x7FFF_FFFF) as usize) {
                    metadata.icon_count = goblin_rsrc_entries(bytes, dir_off).len();
                }
            }
            16 => {
                // RT_VERSION
                if let Some(raw) = goblin_first_data_under_dir(bytes, rsrc_base, type_off, sections) {
                    let aligned = raw.to_vec();
                    if let Ok(vi) = pelite::resources::version_info::VersionInfo::try_from(&aligned) {
                        populate_version_metadata(vi, metadata);
                    }
                }
            }
            24 => {
                // RT_MANIFEST
                if let Some(raw) = goblin_first_data_under_dir(bytes, rsrc_base, type_off, sections)
                    && let Some(xml) = decode_manifest_text(raw)
                {
                    metadata.uac_level = parse_uac_level_from_xml(&xml);
                    metadata.manifest_xml = Some(xml);
                }
            }
            _ => {}
        }
    }
}

/// Patch `RT_MANIFEST` `requestedExecutionLevel` (`requireAdministrator` / `highestAvailable`)
/// to `asInvoker` in-place preserving exact `RT_MANIFEST` byte length and updating PE CheckSum.
pub fn patch_manifest_as_invoker(
    pe_bytes: &mut [u8],
    force_if_signed: bool,
) -> Result<UacPatchOutcome> {
    let aligned = ensure_aligned_4(pe_bytes);
    let pe = PeFile::from_bytes(&aligned)
        .map_err(|e| Exe2DebError::InvalidPe(format!("cannot parse PE for UAC patch: {e}")))?;

    let is_signed = pe
        .data_directory()
        .get(pelite::image::IMAGE_DIRECTORY_ENTRY_SECURITY)
        .is_some_and(|d| d.VirtualAddress != 0 && d.Size != 0);
    if is_signed && !force_if_signed {
        return Ok(UacPatchOutcome::FallbackAppCompat {
            reason: "PE has Authenticode signature; avoiding invalidation (using RUNASINVOKER)".to_string(),
        });
    }

    let resources = match pe.resources() {
        Ok(r) => r,
        Err(_) => return Ok(UacPatchOutcome::NotNeeded),
    };
    let Ok(root) = resources.root() else {
        return Ok(UacPatchOutcome::NotNeeded);
    };
    let Ok(manifest_dir) = root.get_dir(Name::MANIFEST) else {
        return Ok(UacPatchOutcome::NotNeeded);
    };
    let Ok(first_dir) = manifest_dir.first_dir() else {
        return Ok(UacPatchOutcome::NotNeeded);
    };
    let Ok(data_entry) = first_dir.first_data() else {
        return Ok(UacPatchOutcome::NotNeeded);
    };

    let rva = data_entry.image().OffsetToData;
    let size = data_entry.image().Size as usize;
    let file_offset = match pe {
        Wrap::T32(p32) => p32.rva_to_file_offset(rva),
        Wrap::T64(p64) => p64.rva_to_file_offset(rva),
    }
    .map_err(|e| Exe2DebError::Resource(format!("manifest RVA to file offset failed: {e}")))?;

    let end = file_offset
        .checked_add(size)
        .filter(|&e| e <= pe_bytes.len())
        .ok_or_else(|| Exe2DebError::Resource("manifest span exceeds PE file size".to_string()))?;

    let manifest_slice = &mut pe_bytes[file_offset..end];
    let trimmed = trim_trailing_nuls(manifest_slice);
    let bom_len = if trimmed.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    let xml_bytes = &trimmed[bom_len..];
    let Ok(xml_str) = std::str::from_utf8(xml_bytes) else {
        return Ok(UacPatchOutcome::FallbackAppCompat {
            reason: "Non-UTF-8 manifest; using RUNASINVOKER".to_string(),
        });
    };

    let mut reader = Reader::from_str(xml_str);
    let mut found_span: Option<(usize, usize, String)> = None;
    loop {
        match reader.read_event() {
            Ok(Event::Empty(e)) | Ok(Event::Start(e)) => {
                if e.local_name().as_ref() == "requestedExecutionLevel" {
                    let tag_end = reader.buffer_position() as usize;
                    let tag_start = xml_bytes[..tag_end]
                        .iter()
                        .rposition(|&b| b == b'<')
                        .ok_or_else(|| {
                            Exe2DebError::ManifestXml("malformed requestedExecutionLevel tag".into())
                        })?;

                    let mut level_val: Option<String> = None;
                    for attr in e.attributes().flatten() {
                        if attr.key.local_name().as_ref() == "level"
                            && let Ok(val) = attr.normalized_value(XmlVersion::Explicit1_0)
                        {
                            if attr.key.as_ref() == "level" {
                                level_val = Some(val.into_owned());
                                break;
                            }
                            if level_val.is_none() {
                                level_val = Some(val.into_owned());
                            }
                        }
                    }

                    if let Some(level) = level_val {
                        let lower = level.trim().to_ascii_lowercase();
                        if lower == "asinvoker" {
                            return Ok(UacPatchOutcome::NotNeeded);
                        }
                        if lower == "requireadministrator" || lower == "highestavailable" {
                            found_span = Some((tag_start, tag_end, level));
                            break;
                        }
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(Exe2DebError::ManifestXml(format!(
                    "invalid manifest XML: {e}"
                )));
            }
            _ => {}
        }
    }

    let Some((tag_start, tag_end, _)) = found_span else {
        return Ok(UacPatchOutcome::NotNeeded);
    };

    let old_tag = &xml_str[tag_start..tag_end];
    let new_tag = rewrite_execution_level_tag_same_len(old_tag)?;
    debug_assert_eq!(new_tag.len(), old_tag.len());

    // Validate patched tag parses cleanly as XML.
    validate_xml_fragment(&new_tag)?;

    let abs_start = file_offset + bom_len + tag_start;
    let abs_end = file_offset + bom_len + tag_end;
    pe_bytes[abs_start..abs_end].copy_from_slice(new_tag.as_bytes());

    // Recompute and update PE OptionalHeader CheckSum.
    if pe_bytes.len() >= 0x40 {
        let e_lfanew = u32::from_le_bytes([
            pe_bytes[0x3C],
            pe_bytes[0x3D],
            pe_bytes[0x3E],
            pe_bytes[0x3F],
        ]) as usize;
        let checksum_offset = e_lfanew + 88;
        if checksum_offset + 4 <= pe_bytes.len() {
            let new_sum = compute_pe_checksum(pe_bytes)?;
            pe_bytes[checksum_offset..checksum_offset + 4]
                .copy_from_slice(&new_sum.to_le_bytes());
        }
    }

    Ok(UacPatchOutcome::PatchedInPlace {
        patched_bytes: new_tag.len(),
    })
}

fn rewrite_execution_level_tag_same_len(old_tag: &str) -> Result<String> {
    let bytes = old_tag.as_bytes();
    let len = bytes.len();
    if !bytes.starts_with(b"<") {
        return Err(Exe2DebError::ManifestXml(
            "requestedExecutionLevel tag does not start with '<'".to_string(),
        ));
    }

    // Advance past '<' and tag name.
    let mut pos = 1usize;
    while pos < len && !bytes[pos].is_ascii_whitespace() && bytes[pos] != b'/' && bytes[pos] != b'>'
    {
        pos += 1;
    }

    let mut level_span: Option<(usize, usize)> = None;
    let mut found_exact_level = false;
    let mut close_idx: Option<usize> = None;

    while pos < len {
        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        if bytes[pos..].starts_with(b"/>") || bytes[pos] == b'>' {
            close_idx = Some(pos);
            break;
        }

        let name_start = pos;
        while pos < len
            && !bytes[pos].is_ascii_whitespace()
            && bytes[pos] != b'='
            && bytes[pos] != b'/'
            && bytes[pos] != b'>'
        {
            pos += 1;
        }
        if pos == name_start {
            return Err(Exe2DebError::ManifestXml(
                "unexpected character while parsing requestedExecutionLevel attributes".to_string(),
            ));
        }
        let attr_name = &old_tag[name_start..pos];

        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= len || bytes[pos] != b'=' {
            return Err(Exe2DebError::ManifestXml(format!(
                "malformed attribute '{attr_name}' in requestedExecutionLevel"
            )));
        }
        pos += 1;

        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let quote = match bytes.get(pos).copied() {
            Some(q @ (b'"' | b'\'')) => q,
            _ => {
                return Err(Exe2DebError::ManifestXml(format!(
                    "expected quoted value for attribute '{attr_name}'"
                )));
            }
        };
        pos += 1;
        let val_start = pos;
        while pos < len && bytes[pos] != quote {
            pos += 1;
        }
        if pos >= len {
            return Err(Exe2DebError::ManifestXml(format!(
                "unterminated attribute value for '{attr_name}'"
            )));
        }
        let val_end = pos;
        pos += 1;

        let local_attr = attr_name
            .rsplit_once(':')
            .map_or(attr_name, |(_, local)| local);
        if local_attr == "level" {
            let val_lower = old_tag[val_start..val_end].trim().to_ascii_lowercase();
            if val_lower == "requireadministrator" || val_lower == "highestavailable" {
                if attr_name == "level" {
                    level_span = Some((val_start, val_end));
                    found_exact_level = true;
                } else if !found_exact_level && level_span.is_none() {
                    level_span = Some((val_start, val_end));
                }
            }
        }
    }

    let (val_start, val_end) = level_span.ok_or_else(|| {
        Exe2DebError::ManifestXml(
            "could not locate quoted level attribute in requestedExecutionLevel".to_string(),
        )
    })?;
    let close_idx =
        close_idx.ok_or_else(|| Exe2DebError::ManifestXml("unterminated XML tag".to_string()))?;

    let old_val_len = val_end - val_start;
    let pad = old_val_len
        .checked_sub("asInvoker".len())
        .ok_or_else(|| Exe2DebError::ManifestXml("unexpected level length".to_string()))?;

    let mut out = String::with_capacity(old_tag.len());
    out.push_str(&old_tag[..val_start]);
    out.push_str("asInvoker");
    out.push_str(&old_tag[val_end..close_idx]);
    for _ in 0..pad {
        out.push(' ');
    }
    out.push_str(&old_tag[close_idx..]);

    if out.len() != old_tag.len() {
        return Err(Exe2DebError::ManifestXml(format!(
            "patched tag length mismatch: {} != {}",
            out.len(),
            old_tag.len()
        )));
    }
    Ok(out)
}

fn validate_xml_fragment(tag: &str) -> Result<()> {
    let wrapped = if tag.trim_end().ends_with("/>") {
        tag.to_string()
    } else {
        format!("{tag}</requestedExecutionLevel>")
    };
    let mut reader = Reader::from_str(&wrapped);
    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(Exe2DebError::ManifestXml(format!(
                    "patched XML failed re-parse: {e}"
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Compute the standard Windows PE `IMAGE_OPTIONAL_HEADER.CheckSum`.
pub fn compute_pe_checksum(pe_bytes: &[u8]) -> Result<u32> {
    if pe_bytes.len() < 0x40 || (!pe_bytes.starts_with(b"MZ") && !pe_bytes.starts_with(b"ZM")) {
        return Err(Exe2DebError::InvalidPe("missing MZ header".to_string()));
    }
    let e_lfanew = u32::from_le_bytes([
        pe_bytes[0x3C],
        pe_bytes[0x3D],
        pe_bytes[0x3E],
        pe_bytes[0x3F],
    ]) as usize;
    if e_lfanew < 0x40 || e_lfanew.saturating_add(92) > pe_bytes.len() {
        return Err(Exe2DebError::InvalidPe(
            "e_lfanew out of bounds for OptionalHeader.CheckSum".to_string(),
        ));
    }
    if &pe_bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err(Exe2DebError::InvalidPe("missing PE signature".to_string()));
    }

    let checksum_offset = e_lfanew + 88;
    let mut sum: u64 = 0;
    let mut i = 0usize;
    while i + 1 < pe_bytes.len() {
        if i == checksum_offset || i == checksum_offset + 2 {
            i += 2;
            continue;
        }
        let word = u16::from_le_bytes([pe_bytes[i], pe_bytes[i + 1]]) as u64;
        sum += word;
        sum = (sum & 0xFFFF) + (sum >> 16);
        i += 2;
    }
    if i < pe_bytes.len() {
        sum += pe_bytes[i] as u64;
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    Ok(((sum as u32) & 0xFFFF).wrapping_add(pe_bytes.len() as u32))
}

/// Utility used by runtime_detect and compat to locate raw PNG magic if needed.
#[allow(dead_code)]
pub(crate) fn is_png_bytes(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x89PNG\r\n\x1a\n")
}
