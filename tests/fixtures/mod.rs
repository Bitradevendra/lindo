#![allow(dead_code)]

pub mod pe_builder;

use std::io::{Cursor, Write};
use std::path::Path;

use exe2deb_core::analyzer::runtime_detect::DOTNET_BUNDLE_SIG;
use pe_builder::{
    ExtraSectionSpec, SyntheticPeBuilder, VersionStringsSpec, build_dib_icon_16x16,
    build_group_icon, build_png_icon,
};
use zip::write::SimpleFileOptions;

pub fn build_dos_mz() -> Vec<u8> {
    let mut buf = vec![0u8; 128];
    buf[0..2].copy_from_slice(b"MZ");
    buf[2..4].copy_from_slice(&0x0080u16.to_le_bytes());
    buf[4..6].copy_from_slice(&0x0001u16.to_le_bytes());
    buf
}

pub fn build_win16_ne() -> Vec<u8> {
    let mut buf = vec![0u8; 128];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&0x0040u32.to_le_bytes());
    buf[0x40..0x42].copy_from_slice(b"NE");
    buf[0x42] = 5;
    buf[0x4C] = 0x02;
    buf
}

pub fn build_le_or_lx(is_lx: bool) -> Vec<u8> {
    let mut buf = vec![0u8; 128];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&0x0040u32.to_le_bytes());
    buf[0x40..0x42].copy_from_slice(if is_lx { b"LX" } else { b"LE" });
    buf
}

pub fn build_pe32_with_metadata_uac_and_icons(uac_level: &str, signed: bool) -> Vec<u8> {
    let manifest = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security><requestedPrivileges>
      <requestedExecutionLevel level="{uac_level}" uiAccess="false"/>
    </requestedPrivileges></security>
  </trustInfo>
</assembly>"#
    );
    let mut builder = SyntheticPeBuilder::pe32()
        .with_import("kernel32.dll", &["GetModuleHandleW", "ExitProcess"])
        .with_import("vcruntime140.dll", &["memcpy"])
        .with_import("d3d11.dll", &["D3D11CreateDevice"])
        .with_version_info(&VersionStringsSpec::default())
        .with_manifest_xml(&manifest)
        .with_default_icons();
    builder.is_signed = signed;
    builder.set_valid_checksum = true;
    builder.build()
}

pub fn build_pe32_with_non_rgba_png_icon() -> Vec<u8> {
    let bmp_icon = build_dib_icon_16x16();
    let rgb_png_icon = build_png_icon(128, true); // RGB8 non-RGBA PNG!
    let group = build_group_icon(&[
        (16, 16, 32, bmp_icon.len() as u32, 1),
        (128, 128, 24, rgb_png_icon.len() as u32, 2),
    ]);
    SyntheticPeBuilder::pe32()
        .with_resource(3, 1, bmp_icon)
        .with_resource(3, 2, rgb_png_icon)
        .with_resource(14, 1, group)
        .build()
}

pub fn build_dotnet_framework() -> Vec<u8> {
    let mut b = SyntheticPeBuilder::pe32()
        .with_import("mscoree.dll", &["_CorExeMain"]);
    b.set_clr_header_in_text = true;
    b.clr_extra_strings = vec![
        b"BSJB\x01\0\x01\0\0\0\0\0\x0c\0\0\0v4.0.30319\0\0".to_vec(),
        b"System.Windows.Forms".to_vec(),
    ];
    b.build()
}

pub fn build_dotnet8_single_file(pure_il: bool) -> Vec<u8> {
    let mut buf = SyntheticPeBuilder::pe32_plus()
        .with_import("kernel32.dll", &["ExitProcess"])
        .build();

    let rc_json: &[u8] = if pure_il {
        br#"{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}"#
    } else {
        br#"{"runtimeOptions":{"tfm":"net8.0-windows","framework":{"name":"Microsoft.WindowsDesktop.App","version":"8.0.0"}}}"#
    };

    let deps_json: &[u8] = if pure_il {
        br#"{"runtimeTarget":{"name":".NETCoreApp,Version=v8.0"},"targets":{".NETCoreApp,Version=v8.0":{"App/1.0.0":{}}}}"#
    } else {
        br#"{"runtimeTarget":{"name":".NETCoreApp,Version=v8.0"},"targets":{".NETCoreApp,Version=v8.0":{"App/1.0.0":{"runtimeTargets":{"runtimes/win-x64/native/wpfgfx_cor3.dll":{"rid":"win-x64","assetType":"native"}}}}}}"#
    };

    let dll_bytes = b"MZ\x90\0DummyManagedAssembly";

    let dll_offset = buf.len() as u64;
    buf.extend_from_slice(dll_bytes);

    let deps_offset = buf.len() as u64;
    buf.extend_from_slice(deps_json);

    let rc_offset = buf.len() as u64;
    buf.extend_from_slice(rc_json);

    let bundle_header_offset = buf.len() as u64;
    buf.extend_from_slice(&6u32.to_le_bytes()); // major_version = 6
    buf.extend_from_slice(&0u32.to_le_bytes()); // minor_version = 0
    buf.extend_from_slice(&3u32.to_le_bytes()); // file_count = 3
    let bundle_id = b"exe2debtest1";
    buf.push(bundle_id.len() as u8);
    buf.extend_from_slice(bundle_id);
    buf.extend_from_slice(&deps_offset.to_le_bytes());
    buf.extend_from_slice(&(deps_json.len() as u64).to_le_bytes());
    buf.extend_from_slice(&rc_offset.to_le_bytes());
    buf.extend_from_slice(&(rc_json.len() as u64).to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes()); // flags

    write_dotnet_file_entry(&mut buf, dll_offset, dll_bytes.len() as u64, 0, 1, "App.dll");
    write_dotnet_file_entry(&mut buf, deps_offset, deps_json.len() as u64, 0, 3, "App.deps.json");
    write_dotnet_file_entry(&mut buf, rc_offset, rc_json.len() as u64, 0, 4, "App.runtimeconfig.json");

    buf.extend_from_slice(&bundle_header_offset.to_le_bytes());
    buf.extend_from_slice(&DOTNET_BUNDLE_SIG);
    buf
}

fn write_dotnet_file_entry(
    buf: &mut Vec<u8>,
    offset: u64,
    size: u64,
    compressed_size: u64,
    file_type: u8,
    path: &str,
) {
    buf.extend_from_slice(&offset.to_le_bytes());
    buf.extend_from_slice(&size.to_le_bytes());
    buf.extend_from_slice(&compressed_size.to_le_bytes());
    buf.push(file_type);
    buf.push(path.len() as u8);
    buf.extend_from_slice(path.as_bytes());
}

pub fn build_electron_bundle_in_dir(dir: &Path) -> std::path::PathBuf {
    let exe_bytes = SyntheticPeBuilder::pe32_plus()
        .with_version_info(&VersionStringsSpec {
            product_name: "DemoElectron".to_string(),
            original_filename: "electron.exe".to_string(),
            ..VersionStringsSpec::default()
        })
        .build();
    let exe_path = dir.join("app.exe");
    std::fs::write(&exe_path, exe_bytes).expect("write electron app.exe");

    let res_dir = dir.join("resources");
    std::fs::create_dir_all(&res_dir).expect("create resources dir");
    std::fs::write(res_dir.join("app.asar"), build_minimal_asar()).expect("write app.asar");
    exe_path
}

pub fn build_minimal_asar() -> Vec<u8> {
    let json = br#"{"files":{"package.json":{"size":24,"offset":"0"}}}"#;
    let payload = br#"{"name":"demo-electron"}"#;
    let mut padded_json = json.to_vec();
    while !padded_json.len().is_multiple_of(4) {
        padded_json.push(0);
    }
    let string_pickle_payload_size = 4 + padded_json.len() as u32;
    let json_pickle_size = 4 + string_pickle_payload_size;
    let mut out = Vec::new();
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&json_pickle_size.to_le_bytes());
    out.extend_from_slice(&string_pickle_payload_size.to_le_bytes());
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(&padded_json);
    out.extend_from_slice(payload);
    out
}

pub fn build_launch4j_jar_exe() -> Vec<u8> {
    let mut zip_buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_buf);
        let opts = SimpleFileOptions::default();
        zw.start_file("META-INF/MANIFEST.MF", opts).unwrap();
        zw.write_all(b"Manifest-Version: 1.0\nMain-Class: com.example.Main\n").unwrap();
        zw.start_file("com/example/Main.class", opts).unwrap();
        zw.write_all(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 65]).unwrap();
        zw.finish().unwrap();
    }
    SyntheticPeBuilder::pe32()
        .with_text_bytes(b"Launch4j wrapped Java app")
        .with_overlay(&zip_buf.into_inner())
        .build()
}

pub fn build_zip_sfx_exe() -> Vec<u8> {
    let mut zip_buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_buf);
        let opts = SimpleFileOptions::default();
        zw.start_file("readme.txt", opts).unwrap();
        zw.write_all(b"Plain self-extracting archive\n").unwrap();
        zw.finish().unwrap();
    }
    SyntheticPeBuilder::pe32()
        .with_overlay(&zip_buf.into_inner())
        .build()
}

pub fn build_pyinstaller_exe(native_pyd: bool) -> Vec<u8> {
    let mut toc = Vec::new();
    let entry_name: &[u8] = if native_pyd { b"win32api.pyd\0" } else { b"main.pyc\0" };
    let mut entry_size = 18 + entry_name.len();
    while !entry_size.is_multiple_of(4) {
        entry_size += 1;
    }
    toc.extend_from_slice(&(entry_size as i32).to_be_bytes());
    toc.extend_from_slice(&0i32.to_be_bytes());
    toc.extend_from_slice(&16i32.to_be_bytes());
    toc.extend_from_slice(&16i32.to_be_bytes());
    toc.push(0); // comp_flag
    toc.push(b'b'); // type_code
    toc.extend_from_slice(entry_name);
    toc.resize(entry_size, 0);

    let toc_offset = 0i32;
    let toc_length = toc.len() as i32;
    let pkg_length = toc_length + 88;

    let mut overlay = toc;
    overlay.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
    overlay.extend_from_slice(&pkg_length.to_be_bytes());
    overlay.extend_from_slice(&toc_offset.to_be_bytes());
    overlay.extend_from_slice(&toc_length.to_be_bytes());
    overlay.extend_from_slice(&311i32.to_be_bytes());
    let mut pylib = [0u8; 64];
    pylib[..13].copy_from_slice(b"python311.dll");
    overlay.extend_from_slice(&pylib);

    SyntheticPeBuilder::pe32_plus()
        .with_overlay(&overlay)
        .build()
}

pub fn build_upx_packed_exe() -> Vec<u8> {
    let mut b = SyntheticPeBuilder::pe32();
    b.use_only_custom_sections = true;
    b.extra_sections = vec![
        ExtraSectionSpec {
            name: *b"UPX0\0\0\0\0",
            virtual_size: 0x1000,
            data: Vec::new(),
            characteristics: 0xE000_0080,
        },
        ExtraSectionSpec {
            name: *b"UPX1\0\0\0\0",
            virtual_size: 0x200,
            data: b"UPX!synthetic-packed-stub".to_vec(),
            characteristics: 0xE000_0040,
        },
    ];
    b.build()
}

pub fn build_nsis_setup_exe() -> Vec<u8> {
    let mut overlay = Vec::with_capacity(512);
    overlay.extend_from_slice(&0u32.to_le_bytes()); // flags
    overlay.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // siginfo
    overlay.extend_from_slice(b"NullsoftInst"); // 12B
    overlay.extend_from_slice(&0x100u32.to_le_bytes()); // length_of_header
    overlay.extend_from_slice(&0x200u32.to_le_bytes()); // length_of_all_following_data
    overlay.resize(512, 0);

    SyntheticPeBuilder::pe32()
        .with_overlay(&overlay)
        .build()
}

pub fn build_inno_setup_exe() -> Vec<u8> {
    let mut rcdata_11111 = Vec::new();
    rcdata_11111.extend_from_slice(b"rDlPtS\xCD\xE6\xD7{\x0B*");
    rcdata_11111.extend_from_slice(&1u32.to_le_bytes());
    rcdata_11111.extend_from_slice(&0x600u32.to_le_bytes());

    let mut overlay = vec![0u8; 64];
    let marker = b"Inno Setup Setup Data (6.2.0) (u)";
    overlay[..marker.len()].copy_from_slice(marker);

    SyntheticPeBuilder::pe32()
        .with_resource(10, 11111, rcdata_11111)
        .with_overlay(&overlay)
        .build()
}

pub fn build_minimal_msi() -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut pkg = msi::Package::create(msi::PackageType::Installer, &mut cursor)
            .expect("create minimal MSI");
        pkg.flush().expect("flush MSI");
    }
    cursor.into_inner()
}

pub fn build_wix_burn_exe() -> Vec<u8> {
    let mut b = SyntheticPeBuilder::pe32();
    b.extra_sections.push(ExtraSectionSpec {
        name: *b".wixburn",
        virtual_size: 0x200,
        data: b"<BurnManifest><Bundle/></BurnManifest>".to_vec(),
        characteristics: 0x4000_0040,
    });
    b.overlay = b"MSCF\0\0\0\0".to_vec();
    b.build()
}

pub fn build_installshield_exe() -> Vec<u8> {
    SyntheticPeBuilder::pe32()
        .with_text_bytes(b"InstallShield Setup Launcher")
        .with_overlay(b"ISc(\x01\0\0\0")
        .build()
}

pub fn build_7z_sfx_exe() -> Vec<u8> {
    let mut overlay = Vec::new();
    overlay.extend_from_slice(b";!@Install@!UTF-8!\nTitle=\"Demo\"\n;!@InstallEnd@!\n");
    overlay.extend_from_slice(b"7z\xBC\xAF\x27\x1C\0\x04");
    SyntheticPeBuilder::pe32()
        .with_overlay(&overlay)
        .build()
}

pub fn build_anticheat_exe() -> Vec<u8> {
    SyntheticPeBuilder::pe32_plus()
        .with_import("setupapi.dll", &["SetupDiGetClassDevsW"])
        .with_import("advapi32.dll", &["CreateServiceW"])
        .with_text_bytes(b"vgk.sys EasyAntiCheat_EOS.sys")
        .build()
}

pub fn build_wireshark_npcap_exe() -> Vec<u8> {
    SyntheticPeBuilder::pe32_plus()
        .with_version_info(&VersionStringsSpec {
            product_name: "Wireshark".to_string(),
            original_filename: "Wireshark.exe".to_string(),
            ..VersionStringsSpec::default()
        })
        .with_text_bytes(b"npcap.sys wpcap.dll")
        .build()
}
