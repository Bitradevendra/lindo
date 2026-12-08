#[path = "../../../tests/fixtures/mod.rs"]
mod fixtures;

use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use asar::AsarWriter;
use cab::CabinetBuilder;
use exe2deb_core::analyzer::inspect_bytes_with_options;
use exe2deb_core::analyzer::pe::{analyze_pe_bytes, classify_bytes};
use exe2deb_core::analyzer::runtime_detect::detect_runtime_and_installer;
use exe2deb_core::deb::desktop::{CopyrightSpec, render_copyright};
use exe2deb_core::engines::cascade::convert_to_deb;
use exe2deb_core::engines::{ConvertOptions, EngineOverride};
use exe2deb_core::error::Exe2DebError;
use exe2deb_core::model::{
    AppManifest, ArchiveKind, BinaryArch, BinaryFormat, BundledRuntime, DxTier, EngineKind,
    InstallerKind, UacLevel,
};
use exe2deb_core::unpacker::archive::unpack_zip;
use exe2deb_core::unpacker::msi::unpack_msi;
use exe2deb_core::unpacker::{
    RegEntrySpec, RegValueKind, UnpackedShortcut, render_install_reg, select_primary_entrypoint,
};
use fixtures::pe_builder::SyntheticPeBuilder;
use msi::{Column, Package, PackageType};
use tempfile::TempDir;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn extract_deb_file_bytes(deb_path: &Path, target_rel: &str) -> Option<Vec<u8>> {
    let raw = std::fs::read(deb_path).ok()?;
    let mut ar_arch = ar::Archive::new(Cursor::new(raw));
    while let Some(Ok(mut entry)) = ar_arch.next_entry() {
        let ident = std::str::from_utf8(entry.header().identifier()).ok()?.to_string();
        if !ident.starts_with("data.tar.") {
            continue;
        }
        let mut compressed = Vec::new();
        entry.read_to_end(&mut compressed).ok()?;
        let tar_bytes: Vec<u8> = if ident.ends_with(".xz") {
            let mut dec = xz2::read::XzDecoder::new(Cursor::new(compressed));
            let mut out = Vec::new();
            dec.read_to_end(&mut out).ok()?;
            out
        } else if ident.ends_with(".zst") {
            zstd::stream::decode_all(Cursor::new(compressed)).ok()?
        } else {
            let mut dec = flate2::read::GzDecoder::new(Cursor::new(compressed));
            let mut out = Vec::new();
            dec.read_to_end(&mut out).ok()?;
            out
        };
        let mut tar_arch = tar::Archive::new(Cursor::new(tar_bytes));
        for ent in tar_arch.entries().ok()? {
            let mut ent = ent.ok()?;
            let p = ent.path().ok()?.to_string_lossy().to_string();
            let clean = p.trim_start_matches("./");
            if clean == target_rel {
                let mut buf = Vec::new();
                ent.read_to_end(&mut buf).ok()?;
                return Some(buf);
            }
        }
    }
    None
}

fn find_deb_file_suffix(deb_path: &Path, suffix: &str) -> Option<(String, Vec<u8>)> {
    let raw = std::fs::read(deb_path).ok()?;
    let mut ar_arch = ar::Archive::new(Cursor::new(raw));
    while let Some(Ok(mut entry)) = ar_arch.next_entry() {
        let ident = std::str::from_utf8(entry.header().identifier()).ok()?.to_string();
        if !ident.starts_with("data.tar.") {
            continue;
        }
        let mut compressed = Vec::new();
        entry.read_to_end(&mut compressed).ok()?;
        let mut dec = xz2::read::XzDecoder::new(Cursor::new(compressed));
        let mut tar_bytes = Vec::new();
        dec.read_to_end(&mut tar_bytes).ok()?;
        let mut tar_arch = tar::Archive::new(Cursor::new(tar_bytes));
        for ent in tar_arch.entries().ok()? {
            let mut ent = ent.ok()?;
            let p = ent.path().ok()?.to_string_lossy().trim_start_matches("./").to_string();
            if p.ends_with(suffix) {
                let mut buf = Vec::new();
                ent.read_to_end(&mut buf).ok()?;
                return Some((p, buf));
            }
        }
    }
    None
}

fn build_sys_driver_pe() -> Vec<u8> {
    let mut b = SyntheticPeBuilder::pe32_plus();
    b.subsystem = 1; // IMAGE_SUBSYSTEM_NATIVE
    b.with_import("ntoskrnl.exe", &["IoCreateDevice"]).build()
}

#[test]
fn gap01_unpacked_subdir_sys_driver_detected_and_enforced() {
    let tmp = TempDir::new().unwrap();
    let zip_path = tmp.path().join("probe1.zip");
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        let opt = SimpleFileOptions::default();
        zw.start_file("bin/NormalApp.exe", opt).unwrap();
        zw.write_all(&SyntheticPeBuilder::pe32_plus().build()).unwrap();
        zw.start_file("drivers/evil.sys", opt).unwrap();
        zw.write_all(&build_sys_driver_pe()).unwrap();
        zw.finish().unwrap();
    }
    std::fs::write(&zip_path, buf.into_inner()).unwrap();

    let out_blocked = tmp.path().join("out_blocked");
    std::fs::create_dir_all(&out_blocked).unwrap();
    let err = convert_to_deb(&zip_path, Some(&out_blocked), &ConvertOptions::default()).unwrap_err();
    assert!(
        matches!(err, Exe2DebError::Unsupported(_)),
        "expected Unsupported block for drivers/evil.sys, got: {err}"
    );
    assert_eq!(std::fs::read_dir(&out_blocked).unwrap().count(), 0);

    let out_vm = tmp.path().join("out_vm");
    std::fs::create_dir_all(&out_vm).unwrap();
    let vm_conv = convert_to_deb(
        &zip_path,
        Some(&out_vm),
        &ConvertOptions {
            vm_profile: true,
            ..ConvertOptions::default()
        },
    )
    .unwrap();
    assert_eq!(vm_conv.effective_engine, EngineKind::VmRemoteApp);
    let pkg = &vm_conv.deb_summary.package;
    let vm_toml = String::from_utf8(
        extract_deb_file_bytes(
            &vm_conv.deb_summary.output_path,
            &format!("opt/exe2deb/apps/{pkg}/vm-profile.toml"),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(
        vm_toml.contains("evil.sys"),
        "expected evil.sys in vm-profile.toml blockers: {vm_toml}"
    );
}

#[test]
fn gap02_dos_mz_with_e_lfarlc_ge_0x40_routes_to_dosbox_while_truncated_pe_fails() {
    // 1. DOS MZ with e_crlc=1, e_cparhdr=4, e_lfarlc=0x40, e_lfanew=0x1000
    let mut dos_reloc = vec![0u8; 256];
    dos_reloc[0..2].copy_from_slice(b"MZ");
    dos_reloc[0x06..0x08].copy_from_slice(&1u16.to_le_bytes()); // e_crlc = 1
    dos_reloc[0x08..0x0A].copy_from_slice(&4u16.to_le_bytes()); // e_cparhdr = 4
    dos_reloc[0x18..0x1A].copy_from_slice(&0x40u16.to_le_bytes()); // e_lfarlc = 0x40
    dos_reloc[0x3C..0x40].copy_from_slice(&0x1000u32.to_le_bytes());
    dos_reloc[0x40..0x44].copy_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    assert_eq!(
        classify_bytes(&dos_reloc),
        (BinaryFormat::DosMz, BinaryArch::X86_16)
    );
    let rep_reloc = inspect_bytes_with_options(None, &dos_reloc, false).unwrap();
    assert_eq!(rep_reloc.binary_format, BinaryFormat::DosMz);
    assert_eq!(rep_reloc.recommended_engine, EngineKind::DosBox);

    // 2. DOS MZ with e_lfarlc=0x42, e_crlc=0, e_lfanew=0x41424344 (bogus non-PE bytes)
    let mut dos_oem = vec![0u8; 256];
    dos_oem[0..2].copy_from_slice(b"MZ");
    dos_oem[0x06..0x08].copy_from_slice(&0u16.to_le_bytes());
    dos_oem[0x08..0x0A].copy_from_slice(&4u16.to_le_bytes());
    dos_oem[0x18..0x1A].copy_from_slice(&0x42u16.to_le_bytes());
    dos_oem[0x3C..0x40].copy_from_slice(&0x4142_4344u32.to_le_bytes());
    assert_eq!(
        classify_bytes(&dos_oem),
        (BinaryFormat::DosMz, BinaryArch::X86_16)
    );
    let rep_oem = inspect_bytes_with_options(None, &dos_oem, false).unwrap();
    assert_eq!(rep_oem.recommended_engine, EngineKind::DosBox);

    // 3. Genuine truncated PE (e_crlc=0, e_lfarlc=0x40, e_lfanew=0x80 <= 0x10_0000 past EOF)
    let mut trunc_pe = vec![0u8; 96];
    trunc_pe[0..2].copy_from_slice(b"MZ");
    trunc_pe[0x06..0x08].copy_from_slice(&0u16.to_le_bytes());
    trunc_pe[0x08..0x0A].copy_from_slice(&4u16.to_le_bytes());
    trunc_pe[0x18..0x1A].copy_from_slice(&0x40u16.to_le_bytes());
    trunc_pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    assert_eq!(classify_bytes(&trunc_pe).0, BinaryFormat::Pe32);
    assert!(matches!(
        analyze_pe_bytes(&trunc_pe),
        Err(Exe2DebError::InvalidPe(_))
    ));
}

#[test]
fn gap03_engine_auto_cascades_to_wine_when_native_engine_fails() {
    let tmp = TempDir::new().unwrap();

    // (a) .NET 8 apphost stub (header_offset=0) without sibling managed .dll
    let dotnet_stub = tmp.path().join("DotnetStub.exe");
    let mut stub_pe = SyntheticPeBuilder::pe32_plus().build();
    stub_pe.extend_from_slice(&0u64.to_le_bytes());
    stub_pe.extend_from_slice(&exe2deb_core::analyzer::runtime_detect::DOTNET_BUNDLE_SIG);
    std::fs::write(&dotnet_stub, stub_pe).unwrap();

    let out_dn_native = tmp.path().join("dn_native");
    std::fs::create_dir_all(&out_dn_native).unwrap();
    assert!(
        convert_to_deb(
            &dotnet_stub,
            Some(&out_dn_native),
            &ConvertOptions {
                engine_override: EngineOverride::Native,
                ..ConvertOptions::default()
            }
        )
        .is_err()
    );

    let out_dn_auto = tmp.path().join("dn_auto");
    std::fs::create_dir_all(&out_dn_auto).unwrap();
    let dn_auto = convert_to_deb(&dotnet_stub, Some(&out_dn_auto), &ConvertOptions::default()).unwrap();
    assert_eq!(dn_auto.effective_engine, EngineKind::WineOverlay);
    assert!(dn_auto.warnings.iter().any(|w| w.contains("WineOverlay")));

    // (b) Launch4j ASCII-marked PE without embedded or sibling JAR
    let l4j_stub = tmp.path().join("L4jMissingJar.exe");
    let l4j_pe = SyntheticPeBuilder::pe32()
        .with_text_bytes(b"Launch4j stub missing jar")
        .build();
    std::fs::write(&l4j_stub, l4j_pe).unwrap();

    let out_l4j_native = tmp.path().join("l4j_native");
    std::fs::create_dir_all(&out_l4j_native).unwrap();
    assert!(
        convert_to_deb(
            &l4j_stub,
            Some(&out_l4j_native),
            &ConvertOptions {
                engine_override: EngineOverride::Native,
                ..ConvertOptions::default()
            }
        )
        .is_err()
    );

    let out_l4j_auto = tmp.path().join("l4j_auto");
    std::fs::create_dir_all(&out_l4j_auto).unwrap();
    let l4j_auto = convert_to_deb(&l4j_stub, Some(&out_l4j_auto), &ConvertOptions::default()).unwrap();
    assert_eq!(l4j_auto.effective_engine, EngineKind::WineOverlay);
    assert!(l4j_auto.warnings.iter().any(|w| w.contains("WineOverlay")));

    // (c) Electron app with Windows PE native.node inside resources/app.asar
    let el_zip = tmp.path().join("ElectronPeNode.zip");
    let mut aw = AsarWriter::new();
    aw.write_file("package.json", br#"{"name":"el-node","main":"main.js"}"#, false)
        .unwrap();
    aw.write_file("main.js", b"require('./native.node');", false)
        .unwrap();
    aw.write_file("native.node", SyntheticPeBuilder::pe32_plus().build(), false)
        .unwrap();
    let mut asar_bytes = Vec::new();
    aw.finalize(&mut asar_bytes).unwrap();
    let mut el_buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut el_buf);
        let opt = SimpleFileOptions::default();
        zw.start_file("ElectronApp.exe", opt).unwrap();
        zw.write_all(&SyntheticPeBuilder::pe32_plus().build()).unwrap();
        zw.start_file("resources/app.asar", opt).unwrap();
        zw.write_all(&asar_bytes).unwrap();
        zw.finish().unwrap();
    }
    std::fs::write(&el_zip, el_buf.into_inner()).unwrap();

    let out_el_native = tmp.path().join("el_native");
    std::fs::create_dir_all(&out_el_native).unwrap();
    assert!(matches!(
        convert_to_deb(
            &el_zip,
            Some(&out_el_native),
            &ConvertOptions {
                engine_override: EngineOverride::Native,
                ..ConvertOptions::default()
            }
        ),
        Err(Exe2DebError::Unsupported(_))
    ));

    let out_el_auto = tmp.path().join("el_auto");
    std::fs::create_dir_all(&out_el_auto).unwrap();
    let el_auto = convert_to_deb(&el_zip, Some(&out_el_auto), &ConvertOptions::default()).unwrap();
    assert_eq!(el_auto.effective_engine, EngineKind::WineOverlay);
    assert!(el_auto.warnings.iter().any(|w| w.contains("WineOverlay")));
}

#[test]
fn gap04_electron_promotion_never_overwrites_vm_remote_app_sys_guard() {
    let tmp = TempDir::new().unwrap();
    let zip_path = tmp.path().join("ElectronWithDriver.zip");

    let mut aw = AsarWriter::new();
    aw.write_file("package.json", br#"{"name":"el-drv","main":"main.js"}"#, false)
        .unwrap();
    aw.write_file("main.js", b"console.log('hi');", false).unwrap();
    let mut asar_bytes = Vec::new();
    aw.finalize(&mut asar_bytes).unwrap();

    let mut zbuf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut zbuf);
        let opt = SimpleFileOptions::default();
        zw.start_file("ElectronApp.exe", opt).unwrap();
        zw.write_all(&SyntheticPeBuilder::pe32_plus().build()).unwrap();
        zw.start_file("resources/app.asar", opt).unwrap();
        zw.write_all(&asar_bytes).unwrap();
        zw.start_file("MyDriver.sys", opt).unwrap();
        zw.write_all(&build_sys_driver_pe()).unwrap();
        zw.finish().unwrap();
    }
    std::fs::write(&zip_path, zbuf.into_inner()).unwrap();

    let out_blocked = tmp.path().join("blocked");
    std::fs::create_dir_all(&out_blocked).unwrap();
    let err = convert_to_deb(&zip_path, Some(&out_blocked), &ConvertOptions::default()).unwrap_err();
    assert!(
        matches!(err, Exe2DebError::Unsupported(_)),
        "expected Ring-0 .sys block instead of NativeElectron promotion, got: {err}"
    );
}

#[test]
fn gap05_wine_overlay_does_not_pin_native_dx_overrides() {
    let tmp = TempDir::new().unwrap();
    let dx11_exe = tmp.path().join("Dx11Game.exe");
    let pe = SyntheticPeBuilder::pe32_plus()
        .with_import("d3d11.dll", &["D3D11CreateDevice"])
        .with_import("dxgi.dll", &["CreateDXGIFactory1"])
        .build();
    std::fs::write(&dx11_exe, pe).unwrap();

    let out_shared = tmp.path().join("shared");
    std::fs::create_dir_all(&out_shared).unwrap();
    let conv = convert_to_deb(&dx11_exe, Some(&out_shared), &ConvertOptions::default()).unwrap();
    let (_, toml_bytes) = find_deb_file_suffix(&conv.deb_summary.output_path, "app.toml").unwrap();
    let manifest: AppManifest = toml::from_str(&String::from_utf8(toml_bytes).unwrap()).unwrap();
    assert_eq!(manifest.compatibility.dx_tier, DxTier::Dxvk);
    assert!(
        !manifest.compatibility.dll_overrides.contains_key("d3d11"),
        "d3d11 must not be pinned in dll_overrides: {:?}",
        manifest.compatibility.dll_overrides
    );
    assert!(
        !manifest.compatibility.dll_overrides.contains_key("dxgi"),
        "dxgi must not be pinned in dll_overrides: {:?}",
        manifest.compatibility.dll_overrides
    );

    // Also verify standalone wrapper emits native,builtin (not native-only) for Dxvk
    let out_standalone = tmp.path().join("standalone");
    std::fs::create_dir_all(&out_standalone).unwrap();
    let conv_st = convert_to_deb(
        &dx11_exe,
        Some(&out_standalone),
        &ConvertOptions {
            standalone: true,
            ..ConvertOptions::default()
        },
    )
    .unwrap();
    let pkg = &conv_st.deb_summary.package;
    let wrapper = String::from_utf8(
        extract_deb_file_bytes(&conv_st.deb_summary.output_path, &format!("usr/bin/{pkg}")).unwrap(),
    )
    .unwrap();
    assert!(wrapper.contains("d3d11=native,builtin"), "wrapper={wrapper}");
    assert!(wrapper.contains("dxgi=native,builtin"), "wrapper={wrapper}");
}

#[test]
fn gap06_zip_and_zipsfx_with_non_runnable_class_or_corrupt_overlay_not_java() {
    let tmp = TempDir::new().unwrap();

    // (a) ZIP with App.exe + docs/sample.class -> RawArchive(Zip), converts via WineOverlay
    let z1 = tmp.path().join("probe3a.zip");
    let mut b1 = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut b1);
        let opt = SimpleFileOptions::default();
        zw.start_file("App.exe", opt).unwrap();
        zw.write_all(&SyntheticPeBuilder::pe32_plus().build()).unwrap();
        zw.start_file("docs/sample.class", opt).unwrap();
        zw.write_all(b"not-a-jar-class-doc").unwrap();
        zw.finish().unwrap();
    }
    std::fs::write(&z1, b1.into_inner()).unwrap();
    let rep1 = inspect_bytes_with_options(Some(&z1), &std::fs::read(&z1).unwrap(), false).unwrap();
    assert_eq!(
        rep1.installer_kind,
        InstallerKind::RawArchive {
            format: ArchiveKind::Zip
        }
    );
    assert_eq!(rep1.bundled_runtime, BundledRuntime::None);
    assert_eq!(rep1.recommended_engine, EngineKind::WineOverlay);

    let out1 = tmp.path().join("out1");
    std::fs::create_dir_all(&out1).unwrap();
    let conv1 = convert_to_deb(&z1, Some(&out1), &ConvertOptions::default()).unwrap();
    assert_eq!(conv1.effective_engine, EngineKind::WineOverlay);
    assert!(
        conv1
            .verify_report
            .data_files
            .iter()
            .any(|f| f.ends_with("files/App.exe"))
    );

    // (b) ZIP with App.exe + META-INF/MANIFEST.MF lacking Main-Class -> RawArchive(Zip)
    let z2 = tmp.path().join("probe3a_manifest.zip");
    let mut b2 = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut b2);
        let opt = SimpleFileOptions::default();
        zw.start_file("App.exe", opt).unwrap();
        zw.write_all(&SyntheticPeBuilder::pe32_plus().build()).unwrap();
        zw.start_file("META-INF/MANIFEST.MF", opt).unwrap();
        zw.write_all(b"Manifest-Version: 1.0\r\nCreated-By: Test\r\n").unwrap();
        zw.finish().unwrap();
    }
    std::fs::write(&z2, b2.into_inner()).unwrap();
    let rep2 = inspect_bytes_with_options(Some(&z2), &std::fs::read(&z2).unwrap(), false).unwrap();
    assert_eq!(
        rep2.installer_kind,
        InstallerKind::RawArchive {
            format: ArchiveKind::Zip
        }
    );
    assert_eq!(rep2.bundled_runtime, BundledRuntime::None);

    // (c) PE with non-JAR PK\x03\x04...my.classic... corrupt overlay -> ZipSfx, not JavaWrapper
    let sfx_pe = SyntheticPeBuilder::pe32()
        .with_overlay(b"PK\x03\x04corrupt_header_with_my.classic.theme_inside")
        .build();
    let rep3 = inspect_bytes_with_options(None, &sfx_pe, false).unwrap();
    assert_eq!(rep3.installer_kind, InstallerKind::ZipSfx);
    assert_eq!(rep3.bundled_runtime, BundledRuntime::None);
}

#[test]
fn gap07_zip_and_cab_bombs_rejected_with_bounded_decompression() {
    let tmp = TempDir::new().unwrap();

    // 1. Deflate ZIP bomb (>512 MiB decompressed stream in a single entry)
    let zip_bomb = tmp.path().join("bomb.zip");
    {
        let f = std::fs::File::create(&zip_bomb).unwrap();
        let mut zw = ZipWriter::new(f);
        let opt = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(1))
            .large_file(true);
        zw.start_file("bomb.bin", opt).unwrap();
        let chunk = vec![0u8; 1024 * 1024];
        for _ in 0..514 {
            zw.write_all(&chunk).unwrap();
        }
        zw.finish().unwrap();
    }
    let dest_zip = tmp.path().join("dest_zip");
    std::fs::create_dir_all(&dest_zip).unwrap();
    let err_zip = unpack_zip(&zip_bomb, &dest_zip).unwrap_err();
    assert!(
        matches!(err_zip, Exe2DebError::Unpack { .. }),
        "expected Unpack error on zip bomb, got: {err_zip}"
    );

    // 2. CAB exceeding MAX_ARCHIVE_ENTRIES (> 50,000 entries)
    let cab_bomb = tmp.path().join("many.cab");
    let mut cb = CabinetBuilder::new();
    let folder = cb.add_folder(cab::CompressionType::None);
    for i in 0..50_005 {
        folder.add_file(format!("f{i}.txt"));
    }
    let mut raw_cab = Cursor::new(Vec::new());
    let mut cw = cb.build(&mut raw_cab).unwrap();
    while let Some(mut w) = cw.next_file().unwrap() {
        w.write_all(b"x").unwrap();
    }
    cw.finish().unwrap();
    std::fs::write(&cab_bomb, raw_cab.into_inner()).unwrap();

    let dest_cab = tmp.path().join("dest_cab");
    std::fs::create_dir_all(&dest_cab).unwrap();
    let err_cab = exe2deb_core::unpacker::archive::unpack_cab(&cab_bomb, &dest_cab).unwrap_err();
    assert!(
        matches!(err_cab, Exe2DebError::Unpack { .. }),
        "expected Unpack error on >50k entry CAB, got: {err_cab}"
    );
}

#[test]
fn gap07_msi_embedded_and_raw_cab_bombs_fail_closed_and_clean_partials() {
    let tmp = TempDir::new().unwrap();

    // Build a small valid CAB ("good.txt") and a >50,000-entry CAB bomb
    let good_cab_bytes = {
        let mut cb = CabinetBuilder::new();
        cb.add_folder(cab::CompressionType::None).add_file("good_key");
        let mut cur = Cursor::new(Vec::new());
        let mut cw = cb.build(&mut cur).unwrap();
        while let Some(mut w) = cw.next_file().unwrap() {
            w.write_all(b"good-data").unwrap();
        }
        cw.finish().unwrap();
        cur.into_inner()
    };

    let bomb_cab_bytes = {
        let mut cb = CabinetBuilder::new();
        let folder = cb.add_folder(cab::CompressionType::None);
        for i in 0..50_005 {
            folder.add_file(format!("f{i}.txt"));
        }
        let mut cur = Cursor::new(Vec::new());
        let mut cw = cb.build(&mut cur).unwrap();
        while let Some(mut w) = cw.next_file().unwrap() {
            w.write_all(b"x").unwrap();
        }
        cw.finish().unwrap();
        cur.into_inner()
    };

    // 1. MSI with Media table referencing #good.cab followed by #bomb.cab
    let msi_media_bomb = tmp.path().join("media_bomb.msi");
    {
        let mut pkg = Package::create(PackageType::Installer, Cursor::new(Vec::new())).unwrap();
        pkg.create_table(
            "Directory",
            vec![
                Column::build("Directory").primary_key().string(72),
                Column::build("Directory_Parent").nullable().string(72),
                Column::build("DefaultDir").string(255),
            ],
        )
        .unwrap();
        pkg.insert_rows(
            msi::Insert::into("Directory").row(vec![
                msi::Value::from("TARGETDIR"),
                msi::Value::Null,
                msi::Value::from("SourceDir"),
            ]),
        )
        .unwrap();
        pkg.create_table(
            "Component",
            vec![
                Column::build("Component").primary_key().string(72),
                Column::build("Directory_").string(72),
            ],
        )
        .unwrap();
        pkg.insert_rows(
            msi::Insert::into("Component")
                .row(vec![msi::Value::from("C1"), msi::Value::from("TARGETDIR")]),
        )
        .unwrap();
        pkg.create_table(
            "File",
            vec![
                Column::build("File").primary_key().string(72),
                Column::build("Component_").string(72),
                Column::build("FileName").string(255),
            ],
        )
        .unwrap();
        pkg.insert_rows(
            msi::Insert::into("File").row(vec![
                msi::Value::from("good_key"),
                msi::Value::from("C1"),
                msi::Value::from("good.txt"),
            ]),
        )
        .unwrap();
        pkg.create_table(
            "Media",
            vec![
                Column::build("DiskId").primary_key().int16(),
                Column::build("LastSequence").int32(),
                Column::build("Cabinet").nullable().string(255),
            ],
        )
        .unwrap();
        pkg.insert_rows(
            msi::Insert::into("Media")
                .row(vec![
                    msi::Value::Int(1),
                    msi::Value::Int(1),
                    msi::Value::from("#good.cab"),
                ])
                .row(vec![
                    msi::Value::Int(2),
                    msi::Value::Int(50_006),
                    msi::Value::from("#bomb.cab"),
                ]),
        )
        .unwrap();

        pkg.write_stream("good.cab").unwrap().write_all(&good_cab_bytes).unwrap();
        pkg.write_stream("bomb.cab").unwrap().write_all(&bomb_cab_bytes).unwrap();
        let raw_msi = pkg.into_inner().unwrap().into_inner();
        std::fs::write(&msi_media_bomb, raw_msi).unwrap();
    }

    let dest_media = tmp.path().join("dest_media_bomb");
    std::fs::create_dir_all(&dest_media).unwrap();
    let err_media = unpack_msi(&msi_media_bomb, &dest_media).unwrap_err();
    match &err_media {
        Exe2DebError::Unpack { backend, detail } => {
            assert_eq!(backend, "msi+cab-pure-rust");
            assert!(
                detail.contains("exceeds max entry limit"),
                "unexpected detail: {detail}"
            );
        }
        other => panic!("expected Exe2DebError::Unpack from pure-Rust guard, got: {other}"),
    }
    assert!(
        !dest_media.join("good.txt").exists(),
        "partial good.txt must be cleaned up when subsequent CAB triggers bomb limit"
    );

    // 2. MSI without Media entries (raw .cab stream fallback path)
    let msi_raw_bomb = tmp.path().join("raw_bomb.msi");
    {
        let mut pkg = Package::create(PackageType::Installer, Cursor::new(Vec::new())).unwrap();
        pkg.write_stream("payload.cab").unwrap().write_all(&bomb_cab_bytes).unwrap();
        let raw_msi = pkg.into_inner().unwrap().into_inner();
        std::fs::write(&msi_raw_bomb, raw_msi).unwrap();
    }

    let dest_raw = tmp.path().join("dest_raw_bomb");
    std::fs::create_dir_all(&dest_raw).unwrap();
    let err_raw = unpack_msi(&msi_raw_bomb, &dest_raw).unwrap_err();
    match &err_raw {
        Exe2DebError::Unpack { backend, detail } => {
            assert_eq!(backend, "msi+cab-pure-rust");
            assert!(
                detail.contains("exceeds max entry limit"),
                "unexpected detail: {detail}"
            );
        }
        other => panic!("expected Exe2DebError::Unpack from raw stream bomb guard, got: {other}"),
    }
}

#[test]
fn gap10_msi_defaultdir_target_source_and_case_insensitive_external_cab() {
    let tmp = TempDir::new().unwrap();
    let msi_path = tmp.path().join("Test.msi");
    let cab_path = tmp.path().join("DATA1.CAB"); // uppercase on disk vs lowercase Media.Cabinet

    // Build external CAB with file key "app_exe"
    let mut cb = CabinetBuilder::new();
    cb.add_folder(cab::CompressionType::None).add_file("app_exe");
    let mut cab_cur = Cursor::new(Vec::new());
    let mut cw = cb.build(&mut cab_cur).unwrap();
    while let Some(mut w) = cw.next_file().unwrap() {
        w.write_all(&SyntheticPeBuilder::pe32().build()).unwrap();
    }
    cw.finish().unwrap();
    std::fs::write(&cab_path, cab_cur.into_inner()).unwrap();

    // Build MSI referencing "data1.cab" and Directory.DefaultDir = "bin:SourceBin"
    let mut pkg = Package::create(PackageType::Installer, Cursor::new(Vec::new())).unwrap();
    pkg.create_table(
        "Property",
        vec![
            Column::build("Property").primary_key().string(72),
            Column::build("Value").string(255),
        ],
    )
    .unwrap();
    pkg.insert_rows(
        msi::Insert::into("Property")
            .row(vec![msi::Value::from("ProductName"), msi::Value::from("MsiDirApp")])
            .row(vec![msi::Value::from("ProductVersion"), msi::Value::from("1.0.0")]),
    )
    .unwrap();

    pkg.create_table(
        "Directory",
        vec![
            Column::build("Directory").primary_key().string(72),
            Column::build("Directory_Parent").nullable().string(72),
            Column::build("DefaultDir").string(255),
        ],
    )
    .unwrap();
    pkg.insert_rows(
        msi::Insert::into("Directory")
            .row(vec![msi::Value::from("TARGETDIR"), msi::Value::Null, msi::Value::from("SourceDir")])
            .row(vec![
                msi::Value::from("BIN_DIR"),
                msi::Value::from("TARGETDIR"),
                msi::Value::from("bin:SourceBin"),
            ]),
    )
    .unwrap();

    pkg.create_table(
        "Component",
        vec![
            Column::build("Component").primary_key().string(72),
            Column::build("Directory_").string(72),
        ],
    )
    .unwrap();
    pkg.insert_rows(
        msi::Insert::into("Component")
            .row(vec![msi::Value::from("MainComp"), msi::Value::from("BIN_DIR")]),
    )
    .unwrap();

    pkg.create_table(
        "File",
        vec![
            Column::build("File").primary_key().string(72),
            Column::build("Component_").string(72),
            Column::build("FileName").string(255),
        ],
    )
    .unwrap();
    pkg.insert_rows(
        msi::Insert::into("File").row(vec![
            msi::Value::from("app_exe"),
            msi::Value::from("MainComp"),
            msi::Value::from("APP~1.EXE|App.exe"),
        ]),
    )
    .unwrap();

    pkg.create_table(
        "Media",
        vec![
            Column::build("DiskId").primary_key().int16(),
            Column::build("LastSequence").int32(),
            Column::build("Cabinet").nullable().string(255),
        ],
    )
    .unwrap();
    pkg.insert_rows(
        msi::Insert::into("Media").row(vec![
            msi::Value::Int(1),
            msi::Value::Int(1),
            msi::Value::from("data1.cab"),
        ]),
    )
    .unwrap();

    let raw_msi = pkg.into_inner().unwrap().into_inner();
    std::fs::write(&msi_path, raw_msi).unwrap();

    let dest = tmp.path().join("msi_out");
    std::fs::create_dir_all(&dest).unwrap();
    let res = unpack_msi(&msi_path, &dest).unwrap();
    assert!(
        res.extracted_files.contains(&PathBuf::from("bin/App.exe")),
        "expected bin/App.exe from target:source DefaultDir + DATA1.CAB, got: {:?}",
        res.extracted_files
    );

    // InstallShield case-insensitive DATA1.CAB probe
    let is_dir = tmp.path().join("installshield_case");
    std::fs::create_dir_all(&is_dir).unwrap();
    std::fs::write(is_dir.join("DATA1.CAB"), b"ISc(").unwrap();
    let setup_bytes = SyntheticPeBuilder::pe32()
        .with_text_bytes(b"InstallShield Setup Launcher")
        .build();
    let setup_path = is_dir.join("setup.exe");
    std::fs::write(&setup_path, &setup_bytes).unwrap();
    let pe_info = analyze_pe_bytes(&setup_bytes).unwrap();
    let det = detect_runtime_and_installer(Some(&setup_path), &setup_bytes, Some(&pe_info));
    assert!(matches!(det.installer, InstallerKind::InstallShield { .. }));
}

#[test]
fn gap11_render_install_reg_inno_dollar_dword_and_delimited_binary_hex() {
    let entries = vec![
        RegEntrySpec {
            hive: "HKCU".to_string(),
            subkey: "Software\\TestApp".to_string(),
            value_name: Some("HexFlag".to_string()),
            value_type: RegValueKind::Dword,
            data: "$10".to_string(),
        },
        RegEntrySpec {
            hive: "HKCU".to_string(),
            subkey: "Software\\TestApp".to_string(),
            value_name: Some("BinSpaces".to_string()),
            value_type: RegValueKind::Binary,
            data: "01 02 ff".to_string(),
        },
        RegEntrySpec {
            hive: "HKCU".to_string(),
            subkey: "Software\\TestApp".to_string(),
            value_name: Some("BinCommas".to_string()),
            value_type: RegValueKind::Binary,
            data: "01,02,ff".to_string(),
        },
        RegEntrySpec {
            hive: "HKCU".to_string(),
            subkey: "Software\\TestApp".to_string(),
            value_name: Some("BinBraces".to_string()),
            value_type: RegValueKind::Binary,
            data: "{0a 0b FF}".to_string(),
        },
    ];
    let reg = render_install_reg(&entries, None, false, Some("TestApp"));
    assert!(reg.contains("\"HexFlag\"=dword:00000010\n"), "reg={reg}");
    assert!(reg.contains("\"BinSpaces\"=hex:01,02,ff\n"), "reg={reg}");
    assert!(reg.contains("\"BinCommas\"=hex:01,02,ff\n"), "reg={reg}");
    assert!(reg.contains("\"BinBraces\"=hex:0a,0b,ff\n"), "reg={reg}");
}

#[test]
fn gap12_select_primary_entrypoint_deprioritizes_updaters_and_zip_cleans_partials() {
    let tmp = TempDir::new().unwrap();
    let app_tree = tmp.path().join("squirrel");
    std::fs::create_dir_all(app_tree.join("app-1.0.0")).unwrap();
    std::fs::write(app_tree.join("Update.exe"), vec![0u8; 4096]).unwrap();
    std::fs::write(app_tree.join("Squirrel.exe"), vec![0u8; 4096]).unwrap();
    std::fs::write(app_tree.join("app-1.0.0/MyApp.exe"), vec![0u8; 1024]).unwrap();

    let files = vec![
        PathBuf::from("Squirrel.exe"),
        PathBuf::from("Update.exe"),
        PathBuf::from("app-1.0.0/MyApp.exe"),
    ];
    let shortcuts = vec![
        UnpackedShortcut {
            name: "Check for Updates".to_string(),
            target_rel_path: "Update.exe".to_string(),
            args: vec![],
            working_dir: None,
            icon_rel_path: None,
            description: None,
        },
        UnpackedShortcut {
            name: "MyApp".to_string(),
            target_rel_path: "app-1.0.0/MyApp.exe".to_string(),
            args: vec![],
            working_dir: None,
            icon_rel_path: None,
            description: None,
        },
    ];
    let picked = select_primary_entrypoint(&app_tree, &files, &shortcuts, Some("MyApp"));
    assert_eq!(picked.as_deref(), Some(Path::new("app-1.0.0/MyApp.exe")));

    // Partial extraction cleanup on corrupt second entry in unpack_zip
    let bad_zip = tmp.path().join("partial.zip");
    let mut zbytes = {
        let mut c = Cursor::new(Vec::new());
        let mut zw = ZipWriter::new(&mut c);
        let opt = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zw.start_file("good.txt", opt).unwrap();
        zw.write_all(b"good-content").unwrap();
        zw.start_file("corrupt.bin", opt).unwrap();
        zw.write_all(b"12345678").unwrap();
        zw.finish().unwrap();
        c.into_inner()
    };
    // Corrupt compression method of entry #2 in both LFH (name - 22) and CDFH (name - 36)
    let positions: Vec<usize> = zbytes
        .windows(11)
        .enumerate()
        .filter_map(|(i, w)| (w == b"corrupt.bin").then_some(i))
        .collect();
    if let Some(&lfh_name_pos) = positions.first() {
        zbytes[lfh_name_pos - 22] = 99;
        zbytes[lfh_name_pos - 21] = 0;
    }
    if let Some(&cdfh_name_pos) = positions.get(1) {
        zbytes[cdfh_name_pos - 36] = 99;
        zbytes[cdfh_name_pos - 35] = 0;
    }
    std::fs::write(&bad_zip, zbytes).unwrap();
    let dest = tmp.path().join("partial_dest");
    std::fs::create_dir_all(&dest).unwrap();
    assert!(unpack_zip(&bad_zip, &dest).is_err());
    assert!(
        !dest.join("good.txt").exists(),
        "partial good.txt must be cleaned up when subsequent entry fails"
    );
}

#[test]
fn gap13_render_copyright_rejects_nul_and_strips_control_bytes() {
    let mut nul_spec = CopyrightSpec::new("badcpapp");
    nul_spec.license_text = Some("Evil\0Red".to_string());
    assert!(render_copyright(&nul_spec).is_err());

    let mut ansi_spec = CopyrightSpec::new("badcpapp");
    ansi_spec.license_text = Some("Evil\x01\x1b[31mRed".to_string());
    let rendered = render_copyright(&ansi_spec).unwrap();
    assert!(!rendered.contains('\x01'));
    assert!(!rendered.contains('\x1b'));
    assert!(!rendered.contains('\0'));
    assert!(rendered.contains(" Evil[31mRed\n"), "rendered={rendered}");
}

#[test]
fn gap14_native_swap_icon_fallback_and_pe_utf16be_and_misaligned_version_and_goblin() {
    let tmp = TempDir::new().unwrap();

    // (a) NativeElectron icon extraction falls back from non-PE app.asar to PE input_path
    let el_dir = tmp.path().join("el_icon");
    std::fs::create_dir_all(el_dir.join("resources")).unwrap();
    let exe_path = el_dir.join("IconApp.exe");
    let pe_with_icon = fixtures::build_pe32_with_metadata_uac_and_icons("asInvoker", false);
    std::fs::write(&exe_path, &pe_with_icon).unwrap();
    let mut aw = AsarWriter::new();
    aw.write_file("package.json", br#"{"name":"iconapp","main":"main.js"}"#, false)
        .unwrap();
    aw.write_file("main.js", b"console.log(1);", false).unwrap();
    let mut asar_bytes = Vec::new();
    aw.finalize(&mut asar_bytes).unwrap();
    std::fs::write(el_dir.join("resources/app.asar"), asar_bytes).unwrap();

    let out_el = tmp.path().join("out_el");
    std::fs::create_dir_all(&out_el).unwrap();
    let conv_el = convert_to_deb(&exe_path, Some(&out_el), &ConvertOptions::default()).unwrap();
    let exe_icon = extract_deb_file_bytes(
        &conv_el.deb_summary.output_path,
        &format!("usr/share/icons/hicolor/32x32/apps/{}.png", conv_el.deb_summary.package),
    )
    .unwrap();

    // Compare against pure fallback icon (an all-fallback conversion without PE icons)
    let fallback_icons = exe2deb_core::analyzer::icons::extract_icons_png(&[]).unwrap();
    let fallback_32 = &fallback_icons
        .pngs
        .iter()
        .find(|(sz, _)| *sz == 32)
        .unwrap()
        .1;
    assert_ne!(
        &exe_icon, fallback_32,
        "NativeElectron should extract real PE icon from input_path instead of fallback"
    );

    // (b) UTF-16BE BOM manifest decoding
    let xml = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><trustInfo><security><requestedPrivileges><requestedExecutionLevel level=\"requireAdministrator\" uiAccess=\"false\"/></requestedPrivileges></security></trustInfo></assembly>";
    let mut be_bytes = vec![0xFE, 0xFF];
    for u in xml.encode_utf16() {
        be_bytes.extend_from_slice(&u.to_be_bytes());
    }
    let pe_be = SyntheticPeBuilder::pe32().with_resource(24, 1, be_bytes).build();
    let analyzed_be = analyze_pe_bytes(&pe_be).unwrap();
    assert_eq!(
        analyzed_be.metadata.as_ref().unwrap().uac_level,
        UacLevel::RequireAdministrator
    );

    // (c) Misaligned RT_VERSION with non-ID-1 (ID 2) + (d) goblin fallback resource parity
    let mut pe_ver_id2 = fixtures::build_pe32_with_metadata_uac_and_icons("requireAdministrator", false);
    // Change RT_VERSION level-2 entry ID from 1 to 2 in .rsrc
    let rsrc_sec = analyze_pe_bytes(&pe_ver_id2)
        .unwrap()
        .metadata
        .unwrap()
        .sections
        .into_iter()
        .find(|s| s.name == ".rsrc")
        .unwrap();
    let rsrc_off = rsrc_sec.raw_offset as usize;
    let num_types = u16::from_le_bytes([pe_ver_id2[rsrc_off + 14], pe_ver_id2[rsrc_off + 15]]) as usize;
    for i in 0..num_types {
        let ent = rsrc_off + 16 + i * 8;
        let tid = u32::from_le_bytes([
            pe_ver_id2[ent],
            pe_ver_id2[ent + 1],
            pe_ver_id2[ent + 2],
            pe_ver_id2[ent + 3],
        ]);
        if tid == 16 {
            let sub_rel = u32::from_le_bytes([
                pe_ver_id2[ent + 4],
                pe_ver_id2[ent + 5],
                pe_ver_id2[ent + 6],
                pe_ver_id2[ent + 7],
            ]) & 0x7FFF_FFFF;
            let l2_ent = rsrc_off + sub_rel as usize + 16;
            pe_ver_id2[l2_ent..l2_ent + 4].copy_from_slice(&2u32.to_le_bytes());
        }
    }
    let analyzed_id2 = analyze_pe_bytes(&pe_ver_id2).unwrap();
    assert_eq!(
        analyzed_id2.metadata.as_ref().unwrap().product_name.as_deref(),
        Some("Demo App")
    );

    // Force goblin permissive fallback by setting an odd/unaligned SizeOfHeaders=0x401? Or invalid SectionAlignment < FileAlignment
    // Wait: in PE, if SectionAlignment (offset e_lfanew+56) < FileAlignment (e_lfanew+60), pelite rejects while goblin Permissive parses!
    let mut pe_goblin = pe_ver_id2.clone();
    let e_lfanew = u32::from_le_bytes([
        pe_goblin[0x3C],
        pe_goblin[0x3D],
        pe_goblin[0x3E],
        pe_goblin[0x3F],
    ]) as usize;
    // Set SectionAlignment = 0x200 (< default 0x1000? wait: set SectionAlignment = 0x100 and FileAlignment = 0x200)
    // Wait: pelite checks alignment! Let's check: if SectionAlignment = 0x100 < FileAlignment = 0x200, pelite rejects `Invalid`!
    pe_goblin[e_lfanew + 56..e_lfanew + 60].copy_from_slice(&0x100u32.to_le_bytes());
    pe_goblin[e_lfanew + 60..e_lfanew + 64].copy_from_slice(&0x200u32.to_le_bytes());
    let analyzed_gob = analyze_pe_bytes(&pe_goblin).unwrap();
    let gob_meta = analyzed_gob.metadata.unwrap();
    assert_eq!(gob_meta.product_name.as_deref(), Some("Demo App"));
    assert_eq!(gob_meta.uac_level, UacLevel::RequireAdministrator);
    assert!(gob_meta.icon_count >= 1);
}
