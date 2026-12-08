#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::Cursor;

use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};

#[derive(Debug, Clone)]
pub struct ResourceSpec {
    pub type_id: u32,
    pub name_id: u32,
    pub lang_id: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ExtraSectionSpec {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub data: Vec<u8>,
    pub characteristics: u32,
}

#[derive(Debug, Clone)]
pub struct VersionStringsSpec {
    pub product_name: String,
    pub company_name: String,
    pub file_version: String,
    pub product_version: String,
    pub file_description: String,
    pub original_filename: String,
    pub legal_copyright: String,
}

impl Default for VersionStringsSpec {
    fn default() -> Self {
        Self {
            product_name: "Demo App".to_string(),
            company_name: "Demo Corp".to_string(),
            file_version: "2.3.4.5".to_string(),
            product_version: "2.3.4.5".to_string(),
            file_description: "Synthetic Test App".to_string(),
            original_filename: "demo_app.exe".to_string(),
            legal_copyright: "Copyright (C) Demo Corp".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SyntheticPeBuilder {
    pub is_64bit: bool,
    pub machine: Option<u16>,
    pub subsystem: u16,
    pub is_dll: bool,
    pub is_signed: bool,
    pub set_clr_header_in_text: bool,
    pub clr_extra_strings: Vec<Vec<u8>>,
    pub text_extra_bytes: Vec<u8>,
    pub imports: Vec<(String, Vec<String>)>,
    pub resources: Vec<ResourceSpec>,
    pub extra_sections: Vec<ExtraSectionSpec>,
    pub use_only_custom_sections: bool,
    pub overlay: Vec<u8>,
    pub set_valid_checksum: bool,
    pub dos_header_offset_30: Option<u32>,
}

impl Default for SyntheticPeBuilder {
    fn default() -> Self {
        Self {
            is_64bit: false,
            machine: None,
            subsystem: 2, // IMAGE_SUBSYSTEM_WINDOWS_GUI
            is_dll: false,
            is_signed: false,
            set_clr_header_in_text: false,
            clr_extra_strings: Vec::new(),
            text_extra_bytes: Vec::new(),
            imports: Vec::new(),
            resources: Vec::new(),
            extra_sections: Vec::new(),
            use_only_custom_sections: false,
            overlay: Vec::new(),
            set_valid_checksum: false,
            dos_header_offset_30: None,
        }
    }
}

impl SyntheticPeBuilder {
    pub fn pe32() -> Self {
        Self::default()
    }

    pub fn pe32_plus() -> Self {
        Self {
            is_64bit: true,
            ..Self::default()
        }
    }

    pub fn with_text_bytes(mut self, bytes: &[u8]) -> Self {
        self.text_extra_bytes.extend_from_slice(bytes);
        self
    }

    pub fn with_import(mut self, dll: &str, funcs: &[&str]) -> Self {
        self.imports.push((
            dll.to_string(),
            funcs.iter().map(|s| (*s).to_string()).collect(),
        ));
        self
    }

    pub fn with_resource(mut self, type_id: u32, name_id: u32, data: Vec<u8>) -> Self {
        self.resources.push(ResourceSpec {
            type_id,
            name_id,
            lang_id: 0x0409,
            data,
        });
        self
    }

    pub fn with_version_info(self, spec: &VersionStringsSpec) -> Self {
        self.with_resource(16, 1, build_version_info(spec))
    }

    pub fn with_manifest_xml(self, xml: &str) -> Self {
        self.with_resource(24, 1, xml.as_bytes().to_vec())
    }

    pub fn with_default_icons(self) -> Self {
        let bmp_icon = build_dib_icon_16x16();
        let png_icon = build_png_icon(64, false);
        let group = build_group_icon(&[(16, 16, 32, bmp_icon.len() as u32, 1), (64, 64, 32, png_icon.len() as u32, 2)]);
        self.with_resource(3, 1, bmp_icon)
            .with_resource(3, 2, png_icon)
            .with_resource(14, 1, group)
    }

    pub fn with_overlay(mut self, data: &[u8]) -> Self {
        self.overlay.extend_from_slice(data);
        self
    }

    pub fn build(&self) -> Vec<u8> {
        const E_LFANEW: usize = 0x80;
        const SIZE_OF_HEADERS: usize = 0x400;
        const FILE_ALIGN: usize = 0x200;
        const SEC_ALIGN: usize = 0x1000;

        #[derive(Clone)]
        struct BuiltSection {
            name: [u8; 8],
            rva: u32,
            vsize: u32,
            raw_offset: u32,
            raw_bytes: Vec<u8>,
            characteristics: u32,
        }

        let mut sections: Vec<BuiltSection> = Vec::new();
        let mut next_rva: u32 = 0x1000;
        let mut next_raw: usize = SIZE_OF_HEADERS;

        let mut import_dir_rva = 0u32;
        let mut import_dir_size = 0u32;
        let mut rsrc_dir_rva = 0u32;
        let mut rsrc_dir_size = 0u32;
        let mut clr_dir_rva = 0u32;
        let mut clr_dir_size = 0u32;

        if !self.use_only_custom_sections {
            // .text section
            let mut text_data = vec![0xC3u8]; // ret
            if self.set_clr_header_in_text {
                text_data.resize(0x20, 0);
                clr_dir_rva = next_rva + 0x20;
                clr_dir_size = 72;
                // IMAGE_COR20_HEADER (72 bytes)
                text_data.extend_from_slice(&72u32.to_le_bytes()); // cb
                text_data.extend_from_slice(&2u16.to_le_bytes()); // MajorRuntimeVersion
                text_data.extend_from_slice(&5u16.to_le_bytes()); // MinorRuntimeVersion
                text_data.extend_from_slice(&0u64.to_le_bytes()); // MetaData RVA/Size
                text_data.extend_from_slice(&1u32.to_le_bytes()); // Flags (ILONLY)
                text_data.extend_from_slice(&0x0600_0001u32.to_le_bytes()); // EntryPointToken
                text_data.resize(0x20 + 72, 0);
                for extra in &self.clr_extra_strings {
                    text_data.extend_from_slice(extra);
                    text_data.push(0);
                }
            }
            if !self.text_extra_bytes.is_empty() {
                text_data.extend_from_slice(&self.text_extra_bytes);
            }
            let text_vsize = text_data.len().max(1) as u32;
            let text_raw = pad_to(&text_data, FILE_ALIGN);
            let text_raw_len = text_raw.len();
            sections.push(BuiltSection {
                name: *b".text\0\0\0",
                rva: next_rva,
                vsize: text_vsize,
                raw_offset: next_raw as u32,
                raw_bytes: text_raw,
                characteristics: 0x6000_0020,
            });
            next_rva += align_up(text_vsize as usize, SEC_ALIGN) as u32;
            next_raw += text_raw_len;

            // .idata section
            if !self.imports.is_empty() {
                let (idata_bytes, dir_sz) = build_import_section(next_rva, self.is_64bit, &self.imports);
                import_dir_rva = next_rva;
                import_dir_size = dir_sz;
                let vsize = idata_bytes.len() as u32;
                let raw = pad_to(&idata_bytes, FILE_ALIGN);
                let raw_len = raw.len();
                sections.push(BuiltSection {
                    name: *b".idata\0\0",
                    rva: next_rva,
                    vsize,
                    raw_offset: next_raw as u32,
                    raw_bytes: raw,
                    characteristics: 0x4000_0040,
                });
                next_rva += align_up(vsize as usize, SEC_ALIGN) as u32;
                next_raw += raw_len;
            }

            // .rsrc section
            if !self.resources.is_empty() {
                let rsrc_bytes = build_resource_section(next_rva, &self.resources);
                rsrc_dir_rva = next_rva;
                rsrc_dir_size = rsrc_bytes.len() as u32;
                let vsize = rsrc_bytes.len() as u32;
                let raw = pad_to(&rsrc_bytes, FILE_ALIGN);
                let raw_len = raw.len();
                sections.push(BuiltSection {
                    name: *b".rsrc\0\0\0",
                    rva: next_rva,
                    vsize,
                    raw_offset: next_raw as u32,
                    raw_bytes: raw,
                    characteristics: 0x4000_0040,
                });
                next_rva += align_up(vsize as usize, SEC_ALIGN) as u32;
                next_raw += raw_len;
            }
        }

        for extra in &self.extra_sections {
            if extra.data.is_empty() {
                let vsize = extra.virtual_size.max(0x1000);
                sections.push(BuiltSection {
                    name: extra.name,
                    rva: next_rva,
                    vsize,
                    raw_offset: 0,
                    raw_bytes: Vec::new(),
                    characteristics: extra.characteristics,
                });
                next_rva += align_up(vsize as usize, SEC_ALIGN) as u32;
            } else {
                let vsize = extra.virtual_size.max(extra.data.len() as u32);
                let raw = pad_to(&extra.data, FILE_ALIGN);
                let raw_len = raw.len();
                sections.push(BuiltSection {
                    name: extra.name,
                    rva: next_rva,
                    vsize,
                    raw_offset: next_raw as u32,
                    raw_bytes: raw,
                    characteristics: extra.characteristics,
                });
                next_rva += align_up(vsize as usize, SEC_ALIGN) as u32;
                next_raw += raw_len;
            }
        }

        let size_of_image = next_rva.max(0x2000);
        let total_sections_len = next_raw;

        let mut buf = vec![0u8; total_sections_len];
        // DOS Header
        buf[0] = b'M';
        buf[1] = b'Z';
        if let Some(p30) = self.dos_header_offset_30 {
            buf[0x30..0x34].copy_from_slice(&p30.to_le_bytes());
        }
        buf[0x3C..0x40].copy_from_slice(&(E_LFANEW as u32).to_le_bytes());

        // PE Signature
        buf[E_LFANEW..E_LFANEW + 4].copy_from_slice(b"PE\0\0");

        // COFF File Header
        let machine = self.machine.unwrap_or(if self.is_64bit { 0x8664 } else { 0x014C });
        let size_of_opt: u16 = if self.is_64bit { 0x00F0 } else { 0x00E0 };
        let mut characteristics: u16 = if self.is_64bit { 0x0022 } else { 0x0102 };
        if self.is_dll {
            characteristics |= 0x2000;
        }
        let fh_off = E_LFANEW + 4;
        buf[fh_off..fh_off + 2].copy_from_slice(&machine.to_le_bytes());
        buf[fh_off + 2..fh_off + 4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        buf[fh_off + 16..fh_off + 18].copy_from_slice(&size_of_opt.to_le_bytes());
        buf[fh_off + 18..fh_off + 20].copy_from_slice(&characteristics.to_le_bytes());

        // Optional Header
        let opt_off = fh_off + 20;
        let opt_magic: u16 = if self.is_64bit { 0x020B } else { 0x010B };
        buf[opt_off..opt_off + 2].copy_from_slice(&opt_magic.to_le_bytes());
        buf[opt_off + 16..opt_off + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
        if self.is_64bit {
            buf[opt_off + 24..opt_off + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes());
        } else {
            buf[opt_off + 28..opt_off + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes());
        }
        buf[opt_off + 32..opt_off + 36].copy_from_slice(&(SEC_ALIGN as u32).to_le_bytes());
        buf[opt_off + 36..opt_off + 40].copy_from_slice(&(FILE_ALIGN as u32).to_le_bytes());
        buf[opt_off + 40..opt_off + 42].copy_from_slice(&6u16.to_le_bytes()); // MajorOS
        buf[opt_off + 48..opt_off + 50].copy_from_slice(&6u16.to_le_bytes()); // MajorSubsystem
        buf[opt_off + 56..opt_off + 60].copy_from_slice(&size_of_image.to_le_bytes());
        buf[opt_off + 60..opt_off + 64].copy_from_slice(&(SIZE_OF_HEADERS as u32).to_le_bytes());
        buf[opt_off + 68..opt_off + 70].copy_from_slice(&self.subsystem.to_le_bytes());

        let dd_off = opt_off + if self.is_64bit { 112 } else { 96 };
        let num_rva_off = opt_off + if self.is_64bit { 108 } else { 92 };
        buf[num_rva_off..num_rva_off + 4].copy_from_slice(&16u32.to_le_bytes());

        // DataDirectory[1] Import
        buf[dd_off + 8..dd_off + 12].copy_from_slice(&import_dir_rva.to_le_bytes());
        buf[dd_off + 12..dd_off + 16].copy_from_slice(&import_dir_size.to_le_bytes());

        // DataDirectory[2] Resource
        buf[dd_off + 16..dd_off + 20].copy_from_slice(&rsrc_dir_rva.to_le_bytes());
        buf[dd_off + 20..dd_off + 24].copy_from_slice(&rsrc_dir_size.to_le_bytes());

        // DataDirectory[14] CLR
        buf[dd_off + 14 * 8..dd_off + 14 * 8 + 4].copy_from_slice(&clr_dir_rva.to_le_bytes());
        buf[dd_off + 14 * 8 + 4..dd_off + 14 * 8 + 8].copy_from_slice(&clr_dir_size.to_le_bytes());

        // Section Headers & Data
        let sh_off = opt_off + size_of_opt as usize;
        for (idx, sec) in sections.iter().enumerate() {
            let off = sh_off + idx * 40;
            buf[off..off + 8].copy_from_slice(&sec.name);
            buf[off + 8..off + 12].copy_from_slice(&sec.vsize.to_le_bytes());
            buf[off + 12..off + 16].copy_from_slice(&sec.rva.to_le_bytes());
            buf[off + 16..off + 20].copy_from_slice(&(sec.raw_bytes.len() as u32).to_le_bytes());
            buf[off + 20..off + 24].copy_from_slice(&sec.raw_offset.to_le_bytes());
            buf[off + 36..off + 40].copy_from_slice(&sec.characteristics.to_le_bytes());

            if !sec.raw_bytes.is_empty() {
                let start = sec.raw_offset as usize;
                buf[start..start + sec.raw_bytes.len()].copy_from_slice(&sec.raw_bytes);
            }
        }

        if !self.overlay.is_empty() {
            buf.extend_from_slice(&self.overlay);
        }

        if self.is_signed {
            let cert_offset = buf.len() as u32;
            let cert_size = 16u32;
            buf.extend_from_slice(&cert_size.to_le_bytes());
            buf.extend_from_slice(&0x0200u16.to_le_bytes()); // WIN_CERT_REVISION_2_0
            buf.extend_from_slice(&0x0002u16.to_le_bytes()); // WIN_CERT_TYPE_PKCS_SIGNED_DATA
            buf.extend_from_slice(&[0xAA; 8]);
            buf[dd_off + 4 * 8..dd_off + 4 * 8 + 4].copy_from_slice(&cert_offset.to_le_bytes());
            buf[dd_off + 4 * 8 + 4..dd_off + 4 * 8 + 8].copy_from_slice(&cert_size.to_le_bytes());
        }

        if self.set_valid_checksum
            && let Ok(sum) = exe2deb_core::analyzer::pe::compute_pe_checksum(&buf)
        {
            let checksum_off = E_LFANEW + 88;
            buf[checksum_off..checksum_off + 4].copy_from_slice(&sum.to_le_bytes());
        }

        buf
    }
}

fn align_up(val: usize, align: usize) -> usize {
    if align == 0 {
        val
    } else {
        (val + align - 1) & !(align - 1)
    }
}

fn pad_to(data: &[u8], align: usize) -> Vec<u8> {
    let target = align_up(data.len().max(1), align);
    let mut out = data.to_vec();
    out.resize(target, 0);
    out
}

fn build_import_section(base_rva: u32, is_64bit: bool, imports: &[(String, Vec<String>)]) -> (Vec<u8>, u32) {
    let desc_size = (imports.len() + 1) * 20;
    let mut buf = vec![0u8; desc_size];
    let thunk_size = if is_64bit { 8 } else { 4 };

    for (idx, (dll, funcs)) in imports.iter().enumerate() {
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
        let int_off = buf.len();
        buf.resize(int_off + (funcs.len() + 1) * thunk_size, 0);

        let iat_off = buf.len();
        buf.resize(iat_off + (funcs.len() + 1) * thunk_size, 0);

        let name_off = buf.len();
        buf.extend_from_slice(dll.as_bytes());
        buf.push(0);
        if !buf.len().is_multiple_of(2) {
            buf.push(0);
        }

        for (fidx, func) in funcs.iter().enumerate() {
            if !buf.len().is_multiple_of(2) {
                buf.push(0);
            }
            let hn_off = buf.len();
            buf.extend_from_slice(&0u16.to_le_bytes()); // Hint
            buf.extend_from_slice(func.as_bytes());
            buf.push(0);

            let rva = base_rva + hn_off as u32;
            let int_entry_off = int_off + fidx * thunk_size;
            let iat_entry_off = iat_off + fidx * thunk_size;
            if is_64bit {
                let bytes = (rva as u64).to_le_bytes();
                buf[int_entry_off..int_entry_off + 8].copy_from_slice(&bytes);
                buf[iat_entry_off..iat_entry_off + 8].copy_from_slice(&bytes);
            } else {
                let bytes = rva.to_le_bytes();
                buf[int_entry_off..int_entry_off + 4].copy_from_slice(&bytes);
                buf[iat_entry_off..iat_entry_off + 4].copy_from_slice(&bytes);
            }
        }

        let d_off = idx * 20;
        buf[d_off..d_off + 4].copy_from_slice(&(base_rva + int_off as u32).to_le_bytes()); // OriginalFirstThunk
        buf[d_off + 12..d_off + 16].copy_from_slice(&(base_rva + name_off as u32).to_le_bytes()); // Name
        buf[d_off + 16..d_off + 20].copy_from_slice(&(base_rva + iat_off as u32).to_le_bytes()); // FirstThunk
    }

    (buf, desc_size as u32)
}

fn build_resource_section(base_rva: u32, resources: &[ResourceSpec]) -> Vec<u8> {
    // Group: type_id -> name_id -> lang_id -> data
    let mut tree: BTreeMap<u32, BTreeMap<u32, BTreeMap<u32, &[u8]>>> = BTreeMap::new();
    for r in resources {
        tree.entry(r.type_id)
            .or_default()
            .entry(r.name_id)
            .or_default()
            .insert(r.lang_id, &r.data);
    }

    // Calculate sizes of directories to lay them out cleanly:
    // Root Dir + Type Entries
    // For each type: Name Dir + Name Entries
    // For each name: Lang Dir + Lang Entries
    // Then Data Entries (16B each)
    // Then 4-byte aligned raw payloads
    let root_size = 16 + tree.len() * 8;
    let mut name_dirs_size = 0usize;
    let mut lang_dirs_size = 0usize;
    let mut leaf_count = 0usize;
    for names in tree.values() {
        name_dirs_size += 16 + names.len() * 8;
        for langs in names.values() {
            lang_dirs_size += 16 + langs.len() * 8;
            leaf_count += langs.len();
        }
    }

    let data_entries_offset = align_up(root_size + name_dirs_size + lang_dirs_size, 4);
    let payloads_offset = align_up(data_entries_offset + leaf_count * 16, 4);
    let mut buf = vec![0u8; payloads_offset];

    // Write Root directory header
    write_res_dir_header(&mut buf[0..16], tree.len() as u16);

    let mut cur_name_dir = root_size;
    let mut cur_lang_dir = root_size + name_dirs_size;
    let mut cur_data_entry = data_entries_offset;

    for (t_idx, (&type_id, names)) in tree.iter().enumerate() {
        let t_entry_off = 16 + t_idx * 8;
        write_res_dir_entry(&mut buf[t_entry_off..t_entry_off + 8], type_id, 0x8000_0000 | cur_name_dir as u32);

        write_res_dir_header(&mut buf[cur_name_dir..cur_name_dir + 16], names.len() as u16);
        for (n_idx, (&name_id, langs)) in names.iter().enumerate() {
            let n_entry_off = cur_name_dir + 16 + n_idx * 8;
            write_res_dir_entry(&mut buf[n_entry_off..n_entry_off + 8], name_id, 0x8000_0000 | cur_lang_dir as u32);

            write_res_dir_header(&mut buf[cur_lang_dir..cur_lang_dir + 16], langs.len() as u16);
            for (l_idx, (&lang_id, &payload)) in langs.iter().enumerate() {
                let l_entry_off = cur_lang_dir + 16 + l_idx * 8;
                write_res_dir_entry(&mut buf[l_entry_off..l_entry_off + 8], lang_id, cur_data_entry as u32);

                while !buf.len().is_multiple_of(4) {
                    buf.push(0);
                }
                let data_off = buf.len();
                buf.extend_from_slice(payload);

                let data_rva = base_rva + data_off as u32;
                buf[cur_data_entry..cur_data_entry + 4].copy_from_slice(&data_rva.to_le_bytes());
                buf[cur_data_entry + 4..cur_data_entry + 8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
                cur_data_entry += 16;
            }
            cur_lang_dir += 16 + langs.len() * 8;
        }
        cur_name_dir += 16 + names.len() * 8;
    }

    buf
}

fn write_res_dir_header(dst: &mut [u8], id_count: u16) {
    dst[12..14].copy_from_slice(&0u16.to_le_bytes()); // NumberOfNamedEntries
    dst[14..16].copy_from_slice(&id_count.to_le_bytes()); // NumberOfIdEntries
}

fn write_res_dir_entry(dst: &mut [u8], id: u32, offset: u32) {
    dst[0..4].copy_from_slice(&id.to_le_bytes());
    dst[4..8].copy_from_slice(&offset.to_le_bytes());
}

pub fn build_dib_icon_16x16() -> Vec<u8> {
    let mut out = Vec::with_capacity(40 + 16 * 16 * 4 + 16 * 4);
    out.extend_from_slice(&40u32.to_le_bytes()); // biSize
    out.extend_from_slice(&16i32.to_le_bytes()); // biWidth
    out.extend_from_slice(&32i32.to_le_bytes()); // biHeight = 2 * 16
    out.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    out.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    out.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
    out.extend_from_slice(&0u32.to_le_bytes()); // biSizeImage
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for _ in 0..(16 * 16) {
        out.extend_from_slice(&[0xFF, 0x80, 0x20, 0xFF]);
    }
    out.resize(out.len() + 16 * 4, 0);
    out
}

pub fn build_png_icon(size: u32, rgb_non_rgba: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    if rgb_non_rgba {
        let img = image::RgbImage::from_fn(size, size, |x, y| {
            image::Rgb([(x & 0xFF) as u8, (y & 0xFF) as u8, 200])
        });
        DynamicImage::ImageRgb8(img)
            .write_to(&mut Cursor::new(&mut buf), ImageFormat::Png)
            .expect("encode RGB8 PNG");
    } else {
        let img = RgbaImage::from_fn(size, size, |x, y| {
            Rgba([(x & 0xFF) as u8, (y & 0xFF) as u8, 220, 255])
        });
        DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut buf), ImageFormat::Png)
            .expect("encode RGBA8 PNG");
    }
    buf
}

pub fn build_group_icon(entries: &[(u8, u8, u16, u32, u16)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + entries.len() * 14);
    out.extend_from_slice(&0u16.to_le_bytes()); // idReserved
    out.extend_from_slice(&1u16.to_le_bytes()); // idType = ICO
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for &(w, h, bpp, bytes_in_res, id) in entries {
        out.push(w);
        out.push(h);
        out.push(0); // bColorCount
        out.push(0); // bReserved
        out.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        out.extend_from_slice(&bpp.to_le_bytes());
        out.extend_from_slice(&bytes_in_res.to_le_bytes());
        out.extend_from_slice(&id.to_le_bytes());
    }
    out
}

pub fn build_version_info(spec: &VersionStringsSpec) -> Vec<u8> {
    let string_children = vec![
        build_ver_string("ProductName", &spec.product_name),
        build_ver_string("CompanyName", &spec.company_name),
        build_ver_string("FileVersion", &spec.file_version),
        build_ver_string("ProductVersion", &spec.product_version),
        build_ver_string("FileDescription", &spec.file_description),
        build_ver_string("OriginalFilename", &spec.original_filename),
        build_ver_string("LegalCopyright", &spec.legal_copyright),
    ];
    let lang_table = build_version_node("040904B0", 1, 0, &[], &string_children);
    let string_file_info = build_version_node("StringFileInfo", 1, 0, &[], &[lang_table]);
    let translation = build_version_node("Translation", 0, 4, &[0x09, 0x04, 0xB0, 0x04], &[]);
    let var_file_info = build_version_node("VarFileInfo", 1, 0, &[], &[translation]);

    let mut fixed = Vec::with_capacity(52);
    fixed.extend_from_slice(&0xFEEF_04BDu32.to_le_bytes()); // dwSignature
    fixed.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // dwStrucVersion
    fixed.extend_from_slice(&0x0002_0003u32.to_le_bytes()); // dwFileVersionMS (2.3)
    fixed.extend_from_slice(&0x0004_0005u32.to_le_bytes()); // dwFileVersionLS (4.5)
    fixed.extend_from_slice(&0x0002_0003u32.to_le_bytes()); // dwProductVersionMS
    fixed.extend_from_slice(&0x0004_0005u32.to_le_bytes()); // dwProductVersionLS
    fixed.extend_from_slice(&0x0000_003Fu32.to_le_bytes()); // dwFileFlagsMask
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileFlags
    fixed.extend_from_slice(&0x0004_0004u32.to_le_bytes()); // dwFileOS = VOS_NT_WINDOWS32
    fixed.extend_from_slice(&1u32.to_le_bytes()); // dwFileType = VFT_APP
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileSubtype
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateMS
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateLS

    build_version_node(
        "VS_VERSION_INFO",
        0,
        fixed.len() as u16,
        &fixed,
        &[string_file_info, var_file_info],
    )
}

fn build_ver_string(key: &str, val: &str) -> Vec<u8> {
    let mut val_utf16: Vec<u16> = val.encode_utf16().collect();
    val_utf16.push(0);
    let val_bytes: Vec<u8> = val_utf16.iter().flat_map(|u| u.to_le_bytes()).collect();
    build_version_node(key, 1, val_utf16.len() as u16, &val_bytes, &[])
}

fn build_version_node(
    key: &str,
    w_type: u16,
    w_value_length: u16,
    value_bytes: &[u8],
    children: &[Vec<u8>],
) -> Vec<u8> {
    let mut node = Vec::new();
    node.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    node.extend_from_slice(&w_value_length.to_le_bytes());
    node.extend_from_slice(&w_type.to_le_bytes());
    for u in key.encode_utf16() {
        node.extend_from_slice(&u.to_le_bytes());
    }
    node.extend_from_slice(&0u16.to_le_bytes()); // NUL
    while !node.len().is_multiple_of(4) {
        node.push(0);
    }
    node.extend_from_slice(value_bytes);
    for child in children {
        while !node.len().is_multiple_of(4) {
            node.push(0);
        }
        node.extend_from_slice(child);
    }
    let total_len = node.len() as u16;
    node[0..2].copy_from_slice(&total_len.to_le_bytes());
    node
}
