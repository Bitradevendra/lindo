#[path = "../../../tests/fixtures/mod.rs"]
mod fixtures;

use std::io::Cursor;

use exe2deb_core::analyzer::compat::{
    ImportCategory, NativeAppIndex, categorize_imports, detect_kernel_drivers_and_anticheat,
    derive_debian_package_name, derive_debian_version,
};
use exe2deb_core::analyzer::icons::{HICOLOR_SIZES, extract_icons_png, generate_fallback_icon};
use exe2deb_core::analyzer::pe::{
    analyze_pe_bytes, classify_bytes, compute_pe_checksum, patch_manifest_as_invoker,
};
use exe2deb_core::analyzer::runtime_detect::detect_runtime_and_installer;
use exe2deb_core::analyzer::{inspect_bytes_with_options, inspect_path};
use exe2deb_core::model::{
    BinaryArch, BinaryFormat, BundledRuntime, CompatTier, DxTier, EngineKind, InstallerKind,
    KernelDriverKind, PythonBundlerKind, UacLevel, UacPatchOutcome,
};
use image::ImageFormat;
use tempfile::TempDir;

#[test]
fn test_classify_formats_and_unaligned_slices() {
    let pe32 = fixtures::build_pe32_with_metadata_uac_and_icons("asInvoker", false);
    assert_eq!(classify_bytes(&pe32), (BinaryFormat::Pe32, BinaryArch::X86));

    let pe64 = fixtures::pe_builder::SyntheticPeBuilder::pe32_plus().build();
    assert_eq!(classify_bytes(&pe64), (BinaryFormat::Pe32Plus, BinaryArch::X86_64));

    let ne16 = fixtures::build_win16_ne();
    assert_eq!(classify_bytes(&ne16), (BinaryFormat::Ne16, BinaryArch::X86_16));

    let le = fixtures::build_le_or_lx(false);
    assert_eq!(classify_bytes(&le), (BinaryFormat::Le, BinaryArch::X86));

    let lx = fixtures::build_le_or_lx(true);
    assert_eq!(classify_bytes(&lx), (BinaryFormat::Lx, BinaryArch::X86));

    let mz = fixtures::build_dos_mz();
    assert_eq!(classify_bytes(&mz), (BinaryFormat::DosMz, BinaryArch::X86_16));

    let msi = fixtures::build_minimal_msi();
    assert_eq!(classify_bytes(&msi), (BinaryFormat::MsiCfbf, BinaryArch::Unknown));

    let asar = fixtures::build_minimal_asar();
    assert_eq!(classify_bytes(&asar), (BinaryFormat::Asar, BinaryArch::AnyCpu));

    assert_eq!(classify_bytes(b"7z\xBC\xAF\x27\x1C\0\0"), (BinaryFormat::SevenZip, BinaryArch::Unknown));
    assert_eq!(classify_bytes(b"PK\x03\x04\0\0"), (BinaryFormat::Zip, BinaryArch::Unknown));
    assert_eq!(classify_bytes(b"MSCF\0\0\0\0"), (BinaryFormat::Cab, BinaryArch::Unknown));
    assert_eq!(classify_bytes(b"\x7FELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0\x3E\0"), (BinaryFormat::Elf, BinaryArch::X86_64));

    // Unaligned &bytes[1..] slice test for pelite alignment safety
    let mut unaligned = Vec::with_capacity(pe32.len() + 1);
    unaligned.push(0xAA);
    unaligned.extend_from_slice(&pe32);
    let analysis = analyze_pe_bytes(&unaligned[1..]).expect("unaligned PE32 analysis");
    assert_eq!(analysis.format, BinaryFormat::Pe32);
    let meta = analysis.metadata.expect("PE metadata");
    assert_eq!(meta.product_name.as_deref(), Some("Demo App"));
    assert_eq!(meta.company_name.as_deref(), Some("Demo Corp"));
    assert_eq!(meta.file_version.as_deref(), Some("2.3.4.5"));
    assert_eq!(meta.uac_level, UacLevel::AsInvoker);
    assert_eq!(meta.icon_count, 1);
}

#[test]
fn test_uac_manifest_patch_preserves_length_and_checksum() {
    let mut pe = fixtures::build_pe32_with_metadata_uac_and_icons("requireAdministrator", false);
    let orig_len = pe.len();

    let before = analyze_pe_bytes(&pe).unwrap();
    assert_eq!(before.metadata.as_ref().unwrap().uac_level, UacLevel::RequireAdministrator);

    // Also test unaligned mutable slice patching!
    let mut unaligned = Vec::with_capacity(pe.len() + 1);
    unaligned.push(0x55);
    unaligned.extend_from_slice(&pe);

    let outcome = patch_manifest_as_invoker(&mut unaligned[1..], false).unwrap();
    assert!(matches!(outcome, UacPatchOutcome::PatchedInPlace { .. }));
    assert_eq!(unaligned[1..].len(), orig_len);

    pe.copy_from_slice(&unaligned[1..]);
    let after = analyze_pe_bytes(&pe).unwrap();
    assert_eq!(after.metadata.as_ref().unwrap().uac_level, UacLevel::AsInvoker);

    let e_lfanew = u32::from_le_bytes([pe[0x3C], pe[0x3D], pe[0x3E], pe[0x3F]]) as usize;
    let stored_sum = u32::from_le_bytes([
        pe[e_lfanew + 88],
        pe[e_lfanew + 89],
        pe[e_lfanew + 90],
        pe[e_lfanew + 91],
    ]);
    assert_eq!(stored_sum, compute_pe_checksum(&pe).unwrap());

    // Signed PE respects force_if_signed=false
    let mut signed_pe = fixtures::build_pe32_with_metadata_uac_and_icons("requireAdministrator", true);
    let signed_outcome = patch_manifest_as_invoker(&mut signed_pe, false).unwrap();
    assert!(matches!(signed_outcome, UacPatchOutcome::FallbackAppCompat { .. }));
}

#[test]
fn test_icon_extraction_bmp_png_non_rgba_and_fallback() {
    let pe_icons = fixtures::build_pe32_with_metadata_uac_and_icons("asInvoker", false);
    let icon_set = extract_icons_png(&pe_icons).unwrap();
    assert!(!icon_set.used_fallback);
    assert_eq!(icon_set.source_frame_count, 2);
    assert_eq!(icon_set.pngs.len(), HICOLOR_SIZES.len());
    for (sz, png_bytes) in &icon_set.pngs {
        let img = image::load_from_memory_with_format(png_bytes, ImageFormat::Png).unwrap();
        assert_eq!((img.width(), img.height()), (*sz, *sz));
    }

    // Non-RGBA8 (RGB8) PNG icon inside RT_ICON (tests IcoDecoder::PngNotRgba bypass)
    let pe_rgb_png = fixtures::build_pe32_with_non_rgba_png_icon();
    let rgb_set = extract_icons_png(&pe_rgb_png).unwrap();
    assert!(!rgb_set.used_fallback);
    assert_eq!(rgb_set.pngs.len(), HICOLOR_SIZES.len());

    // Iconless PE and NE16 fallback
    let iconless = fixtures::pe_builder::SyntheticPeBuilder::pe32().build();
    let fb_set = extract_icons_png(&iconless).unwrap();
    assert!(fb_set.used_fallback);
    assert_eq!(fb_set.pngs.len(), HICOLOR_SIZES.len());

    let ne16 = fixtures::build_win16_ne();
    let ne_set = extract_icons_png(&ne16).unwrap();
    assert!(ne_set.used_fallback);

    let single_fb = generate_fallback_icon(48).unwrap();
    let img = image::load_from_memory_with_format(&single_fb, ImageFormat::Png).unwrap();
    assert_eq!((img.width(), img.height()), (48, 48));
}

#[test]
fn test_runtime_detection_dotnet_electron_java_python_upx() {
    // .NET Framework
    let dn_fx = fixtures::build_dotnet_framework();
    let r_fx = inspect_bytes_with_options(None, &dn_fx, false).unwrap();
    assert!(matches!(
        r_fx.bundled_runtime,
        BundledRuntime::DotnetFramework {
            uses_winforms_or_wpf: true,
            ..
        }
    ));
    assert_eq!(r_fx.recommended_engine, EngineKind::WineOverlay);
    assert_eq!(r_fx.score.tier, CompatTier::Medium);

    // .NET 8 pure-IL single-file
    let dn8_pure = fixtures::build_dotnet8_single_file(true);
    let r_pure = inspect_bytes_with_options(None, &dn8_pure, false).unwrap();
    assert!(matches!(
        r_pure.bundled_runtime,
        BundledRuntime::DotnetSingleFile {
            is_pure_il: true,
            embedded_files_count: 3,
            ..
        }
    ));
    assert_eq!(r_pure.recommended_engine, EngineKind::NativeDotnet);
    assert_eq!(r_pure.score.tier, CompatTier::NativeSwap);

    // .NET 8 WPF/WindowsDesktop single-file
    let dn8_wpf = fixtures::build_dotnet8_single_file(false);
    let r_wpf = inspect_bytes_with_options(None, &dn8_wpf, false).unwrap();
    assert!(matches!(
        r_wpf.bundled_runtime,
        BundledRuntime::DotnetSingleFile {
            is_pure_il: false,
            ..
        }
    ));
    assert_eq!(r_wpf.recommended_engine, EngineKind::WineOverlay);

    // Electron with sibling resources/app.asar
    let tmp = TempDir::new().unwrap();
    let electron_exe = fixtures::build_electron_bundle_in_dir(tmp.path());
    let r_elec = inspect_path(&electron_exe).unwrap();
    assert!(matches!(
        r_elec.bundled_runtime,
        BundledRuntime::Electron {
            detected_by_strings_only: false,
            ..
        }
    ));
    assert_eq!(r_elec.recommended_engine, EngineKind::NativeElectron);
    assert_eq!(r_elec.score.tier, CompatTier::NativeSwap);

    // Launch4j JAR vs ZIP SFX disambiguation
    let l4j = fixtures::build_launch4j_jar_exe();
    let r_l4j = inspect_bytes_with_options(None, &l4j, false).unwrap();
    assert_eq!(r_l4j.installer_kind, InstallerKind::None);
    assert!(matches!(r_l4j.bundled_runtime, BundledRuntime::JavaWrapper { .. }));
    assert_eq!(r_l4j.recommended_engine, EngineKind::NativeJava);

    let zip_sfx = fixtures::build_zip_sfx_exe();
    let r_zip_sfx = inspect_bytes_with_options(None, &zip_sfx, false).unwrap();
    assert_eq!(r_zip_sfx.installer_kind, InstallerKind::ZipSfx);
    assert_eq!(r_zip_sfx.bundled_runtime, BundledRuntime::None);

    // PyInstaller pure vs native .pyd
    let py_pure = fixtures::build_pyinstaller_exe(false);
    let r_py_pure = inspect_bytes_with_options(None, &py_pure, false).unwrap();
    assert!(matches!(
        r_py_pure.bundled_runtime,
        BundledRuntime::PythonBundler {
            bundler: PythonBundlerKind::PyInstaller,
            has_native_win_extensions: false,
            ..
        }
    ));
    assert_eq!(r_py_pure.recommended_engine, EngineKind::NativePython);

    let py_native = fixtures::build_pyinstaller_exe(true);
    let r_py_native = inspect_bytes_with_options(None, &py_native, false).unwrap();
    assert!(matches!(
        r_py_native.bundled_runtime,
        BundledRuntime::PythonBundler {
            has_native_win_extensions: true,
            ..
        }
    ));
    assert_eq!(r_py_native.recommended_engine, EngineKind::WineOverlay);

    // UPX packed
    let upx = fixtures::build_upx_packed_exe();
    let r_upx = inspect_bytes_with_options(None, &upx, false).unwrap();
    assert!(r_upx.is_upx_packed);
    assert!(r_upx.conversion_plan.needs_upx_decompress);
}

#[test]
fn test_installer_fingerprinting_and_compat_scoring() {
    let nsis = fixtures::build_nsis_setup_exe();
    let r_nsis = inspect_bytes_with_options(None, &nsis, false).unwrap();
    assert!(matches!(r_nsis.installer_kind, InstallerKind::Nsis { .. }));
    assert_eq!(r_nsis.score.tier, CompatTier::High);

    let inno = fixtures::build_inno_setup_exe();
    let r_inno = inspect_bytes_with_options(None, &inno, false).unwrap();
    assert!(matches!(
        r_inno.installer_kind,
        InstallerKind::InnoSetup {
            is_unicode: true,
            ..
        }
    ));

    let msi = fixtures::build_minimal_msi();
    let r_msi = inspect_bytes_with_options(None, &msi, false).unwrap();
    assert_eq!(r_msi.binary_format, BinaryFormat::MsiCfbf);
    assert_eq!(r_msi.installer_kind, InstallerKind::Msi);

    let burn = fixtures::build_wix_burn_exe();
    let r_burn = inspect_bytes_with_options(None, &burn, false).unwrap();
    assert!(matches!(
        r_burn.installer_kind,
        InstallerKind::WixBurn {
            has_wixburn_section: true,
            has_burn_manifest: true,
        }
    ));
    assert_eq!(r_burn.score.tier, CompatTier::Medium);

    let is = fixtures::build_installshield_exe();
    let r_is = inspect_bytes_with_options(None, &is, false).unwrap();
    assert!(matches!(
        r_is.installer_kind,
        InstallerKind::InstallShield { has_iscab: true, .. }
    ));

    let sfx7z = fixtures::build_7z_sfx_exe();
    let r_7z = inspect_bytes_with_options(None, &sfx7z, false).unwrap();
    assert_eq!(
        r_7z.installer_kind,
        InstallerKind::SevenZipSfx {
            has_config_block: true
        }
    );

    // Legacy NE16 & DOS MZ
    let ne = fixtures::build_win16_ne();
    let r_ne = inspect_bytes_with_options(None, &ne, false).unwrap();
    assert_eq!(r_ne.recommended_engine, EngineKind::Otvdm);

    let mz = fixtures::build_dos_mz();
    let r_mz = inspect_bytes_with_options(None, &mz, false).unwrap();
    assert_eq!(r_mz.recommended_engine, EngineKind::DosBox);

    // Anti-cheat hard block
    let ac = fixtures::build_anticheat_exe();
    let r_ac = inspect_bytes_with_options(None, &ac, false).unwrap();
    assert_eq!(r_ac.score.tier, CompatTier::Unsupported);
    assert_eq!(r_ac.recommended_engine, EngineKind::VmRemoteApp);
    assert!(r_ac
        .kernel_drivers
        .iter()
        .any(|k| k.kind == KernelDriverKind::HardBlockAntiCheat));

    // Wireshark + npcap.sys -> VmRequired + NativeLinuxMatch
    let ws = fixtures::build_wireshark_npcap_exe();
    let r_ws = inspect_bytes_with_options(None, &ws, false).unwrap();
    assert_eq!(r_ws.score.tier, CompatTier::VmRequired);
    assert_eq!(
        r_ws.native_linux_alternative.as_ref().map(|m| m.app_id.as_str()),
        Some("wireshark")
    );
}

#[test]
fn test_import_categorizer_native_index_and_normalizers() {
    let pe = fixtures::build_pe32_with_metadata_uac_and_icons("requireAdministrator", false);
    let analysis = analyze_pe_bytes(&pe).unwrap();
    let cats = categorize_imports(&analysis.imports);
    assert!(cats.contains(&ImportCategory::VcRuntime));
    assert!(cats.contains(&ImportCategory::DirectX10_11));

    let r = inspect_bytes_with_options(None, &pe, false).unwrap();
    assert_eq!(r.conversion_plan.dx_tier, DxTier::Dxvk);
    assert!(r.conversion_plan.needs_uac_patch);

    let index = NativeAppIndex::builtin();
    assert!(index.entries().len() >= 25);
    assert_eq!(index.lookup(&["VLC Media Player 3.0"]).unwrap().app_id, "vlc");
    assert_eq!(index.lookup(&["npcap.sys"]).unwrap().app_id, "wireshark");

    // Graceful fallback when refresh URL fails
    let tmp = TempDir::new().unwrap();
    let cache = tmp.path().join("native-index.json");
    let refreshed = NativeAppIndex::load_with_refresh(
        Some(&cache),
        Some("http://127.0.0.1:9/nonexistent.json"),
        true,
    );
    assert!(refreshed.entries().len() >= 25);

    assert_eq!(
        derive_debian_package_name(Some("My Demo App_2025!"), std::path::Path::new("x.exe")),
        "my-demo-app-2025"
    );
    assert_eq!(derive_debian_version(Some("2, 3, 4, 5")), "2.3.4.5");
    assert_eq!(derive_debian_version(Some("beta1")), "0~beta1");

    // Verify garbage input fails cleanly with UnsupportedFormat
    let err = inspect_bytes_with_options(None, b"not-an-executable-at-all", false).unwrap_err();
    assert!(err.to_string().contains("unsupported"));

    // Verify detect_kernel_drivers_and_anticheat directly on raw bytes
    let hits = detect_kernel_drivers_and_anticheat(b"WinRing0x64.sys", None, None);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].kind, KernelDriverKind::HardwareSysDriver);
    let _ = (Cursor::new(Vec::<u8>::new()), detect_runtime_and_installer);
}

#[test]
fn test_uac_highest_available_bom_and_all_import_categories() {
    let manifest_bom = "\u{FEFF}<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">
  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">
    <security><requestedPrivileges>
      <requestedExecutionLevel level='highestAvailable' uiAccess='false'/>
    </requestedPrivileges></security>
  </trustInfo>
</assembly>";
    let mut pe = fixtures::pe_builder::SyntheticPeBuilder::pe32()
        .with_import("d3d9.dll", &["Direct3DCreate9"])
        .with_import("d3d12.dll", &["D3D12CreateDevice"])
        .with_import("webview2loader.dll", &["CreateCoreWebView2Environment"])
        .with_import("mfplat.dll", &["MFStartup"])
        .with_import("crypt32.dll", &["CryptProtectData"])
        .with_import("advapi32.dll", &["CreateServiceW"])
        .with_import("kernel32.dll", &["SetupComm"])
        .with_import("setupapi.dll", &["SetupDiGetClassDevsW"])
        .with_manifest_xml(manifest_bom)
        .build();

    let analysis = analyze_pe_bytes(&pe).unwrap();
    assert_eq!(
        analysis.metadata.as_ref().unwrap().uac_level,
        UacLevel::HighestAvailable
    );
    let cats = categorize_imports(&analysis.imports);
    for expected in [
        ImportCategory::DirectX9,
        ImportCategory::DirectX12,
        ImportCategory::EdgeWebView2,
        ImportCategory::MediaFoundation,
        ImportCategory::CryptoDpapi,
        ImportCategory::ServiceControl,
        ImportCategory::SerialCom,
        ImportCategory::SetupApiDrivers,
    ] {
        assert!(cats.contains(&expected), "missing {expected:?}");
    }

    let report = inspect_bytes_with_options(None, &pe, false).unwrap();
    assert_eq!(report.conversion_plan.dx_tier, DxTier::Vkd3dProton);
    assert!(report.conversion_plan.suggested_manifest.compatibility.needs_webview2);
    assert!(report.conversion_plan.suggested_manifest.compatibility.needs_mfplat);
    assert!(!report.conversion_plan.suggested_manifest.execution.com_ports.is_empty());

    let outcome = patch_manifest_as_invoker(&mut pe, false).unwrap();
    assert!(matches!(outcome, UacPatchOutcome::PatchedInPlace { .. }));
    let after = analyze_pe_bytes(&pe).unwrap();
    assert_eq!(after.metadata.as_ref().unwrap().uac_level, UacLevel::AsInvoker);
}

#[test]
fn test_native_index_cached_load_and_goblin_fallback() {
    use exe2deb_core::analyzer::compat::{IndexSource, NativeAppEntry};

    let tmp = TempDir::new().unwrap();
    let cache = tmp.path().join("native-index.json");
    let custom = vec![NativeAppEntry {
        id: "custom-app".to_string(),
        match_names: vec!["customapp".to_string()],
        display_name: "Custom App Linux".to_string(),
        debian_packages: vec!["custom-app".to_string()],
        flatpak_id: None,
        install_hint: "sudo apt install custom-app".to_string(),
        url: None,
        note: None,
    }];
    std::fs::write(&cache, serde_json::to_string(&custom).unwrap()).unwrap();

    let index = NativeAppIndex::load_with_refresh(Some(&cache), None, false);
    assert_eq!(index.source(), IndexSource::Cached);
    assert_eq!(index.lookup(&["CustomApp"]).unwrap().app_id, "custom-app");

    // Exercise goblin permissive fallback: shift PE header by +2 bytes (e_lfanew = 0x82, misaligned for pelite)
    let valid = fixtures::pe_builder::SyntheticPeBuilder::pe32()
        .with_import("user32.dll", &["MessageBoxW"])
        .build();
    let mut eccentric = Vec::with_capacity(valid.len() + 2);
    eccentric.extend_from_slice(&valid[..0x80]);
    eccentric.extend_from_slice(&[0, 0]);
    eccentric.extend_from_slice(&valid[0x80..]);
    eccentric[0x3C..0x40].copy_from_slice(&0x82u32.to_le_bytes());

    let parsed = analyze_pe_bytes(&eccentric).expect("goblin permissive fallback succeeds");
    assert_eq!(parsed.format, BinaryFormat::Pe32);
    assert!(!parsed.metadata.unwrap().sections.is_empty());
}

fn build_non_msi_word_cfbf() -> Vec<u8> {
    let mut buf = vec![0u8; 1024];
    // CFBF v3 Header (sector -1)
    buf[0..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    buf[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
    buf[26..28].copy_from_slice(&0x0003u16.to_le_bytes());
    buf[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
    buf[30..32].copy_from_slice(&0x0009u16.to_le_bytes());
    buf[32..34].copy_from_slice(&0x0006u16.to_le_bytes());
    buf[44..48].copy_from_slice(&1u32.to_le_bytes()); // 1 FAT sector
    buf[48..52].copy_from_slice(&1u32.to_le_bytes()); // First directory sector = 1
    buf[56..60].copy_from_slice(&4096u32.to_le_bytes());
    buf[60..64].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // MiniFAT = ENDOFCHAIN
    buf[68..72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // DIFAT = ENDOFCHAIN
    buf[76..80].copy_from_slice(&0u32.to_le_bytes()); // DIFAT[0] = sector 0
    for i in 1..109 {
        let off = 76 + i * 4;
        buf[off..off + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }

    // Sector 0: FAT
    let fat_off = 512;
    buf[fat_off..fat_off + 4].copy_from_slice(&0xFFFF_FFFDu32.to_le_bytes()); // FATSECT
    buf[fat_off + 4..fat_off + 8].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // Directory ENDOFCHAIN
    for i in 2..128 {
        let off = fat_off + i * 4;
        buf[off..off + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }

    // Sector 1: Directory (4 x 128B entries)
    buf.resize(1536, 0);
    let dir_off = 1024;
    let write_entry = |b: &mut [u8], idx: usize, name: &str, obj_type: u8, child: u32| {
        let e = &mut b[dir_off + idx * 128..dir_off + (idx + 1) * 128];
        if !name.is_empty() {
            let mut u16_bytes = Vec::new();
            for ch in name.encode_utf16() {
                u16_bytes.extend_from_slice(&ch.to_le_bytes());
            }
            u16_bytes.extend_from_slice(&0u16.to_le_bytes());
            e[0..u16_bytes.len()].copy_from_slice(&u16_bytes);
            e[64..66].copy_from_slice(&(u16_bytes.len() as u16).to_le_bytes());
        }
        e[66] = obj_type;
        e[67] = 1; // Black
        e[68..72].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        e[72..76].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        e[76..80].copy_from_slice(&child.to_le_bytes());
        e[116..120].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    };
    write_entry(&mut buf, 0, "Root Entry", 5, 1);
    write_entry(&mut buf, 1, "WordDocument", 2, 0xFFFF_FFFF);
    write_entry(&mut buf, 2, "", 0, 0xFFFF_FFFF);
    write_entry(&mut buf, 3, "", 0, 0xFFFF_FFFF);
    buf
}

#[test]
fn test_regression_truncated_pe_rejected_as_invalid_pe() {
    let valid_pe64 = fixtures::pe_builder::SyntheticPeBuilder::pe32_plus().build();
    let e_lfanew = u32::from_le_bytes([
        valid_pe64[0x3C],
        valid_pe64[0x3D],
        valid_pe64[0x3E],
        valid_pe64[0x3F],
    ]) as usize;

    // 1. Truncated right before OptionalHeader magic (e_lfanew + 24 < e_lfanew + 26)
    let trunc_before_opt = &valid_pe64[..e_lfanew + 24];
    let (fmt, _) = classify_bytes(trunc_before_opt);
    assert_ne!(fmt, BinaryFormat::DosMz);
    assert!(matches!(fmt, BinaryFormat::Pe32 | BinaryFormat::Pe32Plus));
    assert!(matches!(
        analyze_pe_bytes(trunc_before_opt),
        Err(exe2deb_core::Exe2DebError::InvalidPe(_))
    ));
    assert!(matches!(
        inspect_bytes_with_options(None, trunc_before_opt, false),
        Err(exe2deb_core::Exe2DebError::InvalidPe(_))
    ));

    // 2. Truncated inside OptionalHeader (e_lfanew + 40 < e_lfanew + 24 + SizeOfOptionalHeader)
    let trunc_opt = &valid_pe64[..e_lfanew + 40];
    assert!(matches!(
        analyze_pe_bytes(trunc_opt),
        Err(exe2deb_core::Exe2DebError::InvalidPe(_))
    ));
    assert!(matches!(
        inspect_bytes_with_options(None, trunc_opt, false),
        Err(exe2deb_core::Exe2DebError::InvalidPe(_))
    ));

    // 3. Truncated inside section table
    let size_of_opt = u16::from_le_bytes([
        valid_pe64[e_lfanew + 20],
        valid_pe64[e_lfanew + 21],
    ]) as usize;
    let trunc_sec = &valid_pe64[..e_lfanew + 24 + size_of_opt + 8];
    assert!(matches!(
        analyze_pe_bytes(trunc_sec),
        Err(exe2deb_core::Exe2DebError::InvalidPe(_))
    ));
}

#[test]
fn test_regression_non_msi_cfbf_rejected_with_unsupported_format() {
    // 1. Truncated CFBF header + zeros
    let mut trunc_cfbf = vec![0u8; 1024];
    trunc_cfbf[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    assert!(matches!(
        inspect_bytes_with_options(None, &trunc_cfbf, false),
        Err(exe2deb_core::Exe2DebError::UnsupportedFormat { .. })
    ));

    // 2. Valid OLE2 CFBF container with /WordDocument stream (no MSI tables)
    let word_cfbf = build_non_msi_word_cfbf();
    assert!(matches!(
        inspect_bytes_with_options(None, &word_cfbf, false),
        Err(exe2deb_core::Exe2DebError::UnsupportedFormat { .. })
    ));

    // 3. PE overlay containing non-MSI CFBF should NOT be classified as InstallerKind::Msi
    let pe_with_word_overlay = fixtures::pe_builder::SyntheticPeBuilder::pe32()
        .with_overlay(&word_cfbf)
        .build();
    let report = inspect_bytes_with_options(None, &pe_with_word_overlay, false).unwrap();
    assert_eq!(report.installer_kind, InstallerKind::None);
    assert!(report.warnings.iter().any(|w| w.contains("not a valid MSI")));
}

#[test]
fn test_regression_uac_patcher_quote_and_attribute_aware() {
    // Case A: preceding attribute contains "requireAdministrator"
    let manifest_preceding = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security><requestedPrivileges>
      <requestedExecutionLevel note="requireAdministrator" level="requireAdministrator" uiAccess="false"/>
    </requestedPrivileges></security>
  </trustInfo>
</assembly>"#;
    let mut pe_a = fixtures::pe_builder::SyntheticPeBuilder::pe32()
        .with_manifest_xml(manifest_preceding)
        .build();
    let orig_len_a = pe_a.len();
    let out_a = patch_manifest_as_invoker(&mut pe_a, false).unwrap();
    assert!(matches!(out_a, UacPatchOutcome::PatchedInPlace { .. }));
    assert_eq!(pe_a.len(), orig_len_a);
    let parsed_a = analyze_pe_bytes(&pe_a).unwrap();
    let meta_a = parsed_a.metadata.unwrap();
    assert_eq!(meta_a.uac_level, UacLevel::AsInvoker);
    assert!(
        meta_a
            .manifest_xml
            .as_deref()
            .unwrap()
            .contains("note=\"requireAdministrator\"")
    );

    // Case B: non-self-closing tag with "/>" inside attribute value
    let manifest_non_self_close = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security><requestedPrivileges>
      <requestedExecutionLevel level="requireAdministrator" note="a/>b"></requestedExecutionLevel>
    </requestedPrivileges></security>
  </trustInfo>
</assembly>"#;
    let mut pe_b = fixtures::pe_builder::SyntheticPeBuilder::pe32()
        .with_manifest_xml(manifest_non_self_close)
        .build();
    let orig_len_b = pe_b.len();
    let out_b = patch_manifest_as_invoker(&mut pe_b, false).unwrap();
    assert!(matches!(out_b, UacPatchOutcome::PatchedInPlace { .. }));
    assert_eq!(pe_b.len(), orig_len_b);
    let parsed_b = analyze_pe_bytes(&pe_b).unwrap();
    let meta_b = parsed_b.metadata.unwrap();
    assert_eq!(meta_b.uac_level, UacLevel::AsInvoker);
    assert!(meta_b.manifest_xml.as_deref().unwrap().contains("note=\"a/>b\""));

    // Case C: self-closing tag with "/>" inside attribute value before level
    let manifest_self_close_slash = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security><requestedPrivileges>
      <requestedExecutionLevel note="a/>b" level="highestAvailable"/>
    </requestedPrivileges></security>
  </trustInfo>
</assembly>"#;
    let mut pe_c = fixtures::pe_builder::SyntheticPeBuilder::pe32()
        .with_manifest_xml(manifest_self_close_slash)
        .build();
    let out_c = patch_manifest_as_invoker(&mut pe_c, false).unwrap();
    assert!(matches!(out_c, UacPatchOutcome::PatchedInPlace { .. }));
    let parsed_c = analyze_pe_bytes(&pe_c).unwrap();
    let meta_c = parsed_c.metadata.unwrap();
    assert_eq!(meta_c.uac_level, UacLevel::AsInvoker);
    assert!(meta_c.manifest_xml.as_deref().unwrap().contains("note=\"a/>b\""));
}

#[test]
fn test_regression_vcredist_mitigations_and_overlay_report_fields() {
    let pe_with_overlay = fixtures::build_nsis_setup_exe();
    let r_ov = inspect_bytes_with_options(None, &pe_with_overlay, false).unwrap();
    let meta_ov_size = r_ov.pe_metadata.as_ref().unwrap().overlay_size;
    assert!(meta_ov_size > 0);
    assert!(r_ov.has_overlay);
    assert_eq!(r_ov.overlay_size, meta_ov_size);

    let pe_no_overlay = fixtures::build_pe32_with_metadata_uac_and_icons("asInvoker", false);
    let r_no_ov = inspect_bytes_with_options(None, &pe_no_overlay, false).unwrap();
    assert!(!r_no_ov.has_overlay);
    assert_eq!(r_no_ov.overlay_size, 0);
    assert!(
        r_no_ov
            .score
            .mitigations
            .iter()
            .any(|m| {
                let l = m.to_ascii_lowercase();
                l.contains("vcruntime") && l.contains("vcredist") && l.contains("vcrun2022")
            }),
        "expected vcruntime/vcredist mitigation in {:?}",
        r_no_ov.score.mitigations
    );
}

#[test]
fn test_regression_empty_and_corrupt_zip_warnings() {
    // 0-entry empty ZIP (22-byte EOCD)
    let mut empty_zip_buf = Cursor::new(Vec::new());
    {
        let zw = zip::ZipWriter::new(&mut empty_zip_buf);
        zw.finish().unwrap();
    }
    let empty_report = inspect_bytes_with_options(None, &empty_zip_buf.into_inner(), false).unwrap();
    assert!(
        empty_report
            .warnings
            .iter()
            .any(|w| w.to_ascii_lowercase().contains("empty")),
        "expected empty ZIP warning, got {:?}",
        empty_report.warnings
    );

    // Corrupt ZIP
    let corrupt_zip = b"PK\x03\x04corrupt_zip_payload_without_central_directory";
    let corrupt_report = inspect_bytes_with_options(None, corrupt_zip, false).unwrap();
    assert!(
        corrupt_report
            .warnings
            .iter()
            .any(|w| w.to_ascii_lowercase().contains("corrupt")),
        "expected corrupt ZIP warning, got {:?}",
        corrupt_report.warnings
    );
}

#[test]
fn test_regression_installer_blocks_direct_native_swap() {
    let tmp = TempDir::new().unwrap();
    let res_dir = tmp.path().join("resources");
    std::fs::create_dir_all(&res_dir).unwrap();
    std::fs::write(res_dir.join("app.asar"), fixtures::build_minimal_asar()).unwrap();

    let nsis_path = tmp.path().join("MyElectronSetup.exe");
    std::fs::write(&nsis_path, fixtures::build_nsis_setup_exe()).unwrap();

    let report = inspect_path(&nsis_path).unwrap();
    assert!(matches!(report.installer_kind, InstallerKind::Nsis { .. }));
    assert_ne!(report.score.tier, CompatTier::NativeSwap);
    assert_eq!(report.recommended_engine, EngineKind::WineOverlay);
}

#[test]
fn test_regression_anticheat_boundary_system32_and_native_index_tightening() {
    // 1. Substrings like "Unprotect", "WinProtect", "SurfaceItem" must NOT trigger HardBlockAntiCheat
    let benign_pe = fixtures::pe_builder::SyntheticPeBuilder::pe32_plus()
        .with_text_bytes(b"CryptUnprotectData WinProtect SurfaceItem InterfaceItem")
        .build();
    let benign_report = inspect_bytes_with_options(None, &benign_pe, false).unwrap();
    assert!(
        benign_report.kernel_drivers.is_empty(),
        "unexpected driver hits: {:?}",
        benign_report.kernel_drivers
    );
    assert_eq!(benign_report.score.tier, CompatTier::High);

    // Real nProtect GameGuard / FACEIT indicators still trigger HardBlockAntiCheat
    let gg_pe = fixtures::pe_builder::SyntheticPeBuilder::pe32()
        .with_text_bytes(b"nProtect GameGuard npggNT.des")
        .build();
    let gg_report = inspect_bytes_with_options(None, &gg_pe, false).unwrap();
    assert_eq!(gg_report.score.tier, CompatTier::Unsupported);
    assert!(gg_report
        .kernel_drivers
        .iter()
        .any(|h| h.kind == KernelDriverKind::HardBlockAntiCheat));

    // 2. Sibling .sys check does not recurse into drivers/ subdir, and skips System32
    let tmp = TempDir::new().unwrap();
    let drivers_sub = tmp.path().join("drivers");
    std::fs::create_dir_all(&drivers_sub).unwrap();
    std::fs::write(drivers_sub.join("unrelated.sys"), b"MZ").unwrap();
    let app_exe = tmp.path().join("clean_app.exe");
    std::fs::write(&app_exe, fixtures::pe_builder::SyntheticPeBuilder::pe32().build()).unwrap();
    let clean_report = inspect_path(&app_exe).unwrap();
    assert!(
        clean_report.kernel_drivers.is_empty(),
        "subdir drivers/*.sys should not be flagged: {:?}",
        clean_report.kernel_drivers
    );

    // Immediate sibling .sys in app dir IS detected
    std::fs::write(tmp.path().join("app_local.sys"), b"MZ").unwrap();
    let sibling_report = inspect_path(&app_exe).unwrap();
    assert_eq!(sibling_report.score.tier, CompatTier::VmRequired);
    assert!(sibling_report
        .kernel_drivers
        .iter()
        .any(|h| h.indicator == "app_local.sys"));

    // Real Windows System32\notepad.exe check when running on Windows
    let notepad = std::path::Path::new(r"C:\Windows\System32\notepad.exe");
    if notepad.is_file() {
        let np_report = inspect_path(notepad).unwrap();
        assert_ne!(
            np_report.score.tier,
            CompatTier::VmRequired,
            "System32 notepad.exe falsely flagged as VmRequired: {:?}",
            np_report.kernel_drivers
        );
        assert!(
            !np_report
                .kernel_drivers
                .iter()
                .any(|h| h.indicator.eq_ignore_ascii_case("1394ohci.sys"))
        );
    }

    // 3. NativeAppIndex single-token tightening
    let index = NativeAppIndex::builtin();
    assert!(index.lookup(&["my_python_tool"]).is_none());
    assert!(index.lookup(&["Photo Zoom Pro"]).is_none());
    assert!(index.lookup(&["PhotoZoomPro"]).is_none());
    assert!(index.lookup(&["git_credential_helper"]).is_none());
    assert_eq!(index.lookup(&["python.exe"]).unwrap().app_id, "python");
    assert_eq!(index.lookup(&["python-3.12.0-amd64"]).unwrap().app_id, "python");
}

fn encode_msi_table_stream_name(name: &str) -> String {
    let to_b64 = |ch: char| -> Option<u32> {
        if ch.is_ascii_digit() {
            Some(ch as u32 - '0' as u32)
        } else if ch.is_ascii_uppercase() {
            Some(10 + ch as u32 - 'A' as u32)
        } else if ch.is_ascii_lowercase() {
            Some(36 + ch as u32 - 'a' as u32)
        } else if ch == '.' {
            Some(62)
        } else if ch == '_' {
            Some(63)
        } else {
            None
        }
    };
    let mut out = String::from("\u{4840}");
    let mut chars = name.chars().peekable();
    while let Some(c1) = chars.next() {
        if let Some(v1) = to_b64(c1) {
            if let Some(&c2) = chars.peek()
                && let Some(v2) = to_b64(c2)
            {
                let packed = 0x3800 + (v2 << 6) + v1;
                out.push(char::from_u32(packed).unwrap());
                chars.next();
                continue;
            }
            out.push(char::from_u32(0x4800 + v1).unwrap());
        } else {
            out.push(c1);
        }
    }
    out
}

fn build_cfbf_with_optional_clsid_and_streams(
    with_msi_clsid: bool,
    streams: &[(&str, &[u8])],
) -> Vec<u8> {
    use std::io::Write as _;
    let mut cur = Cursor::new(Vec::new());
    {
        let mut comp =
            cfb::CompoundFile::create_with_version(cfb::Version::V3, &mut cur).unwrap();
        for &(name, data) in streams {
            let mut s = comp.create_stream(name).unwrap();
            s.write_all(data).unwrap();
        }
        comp.flush().unwrap();
    }
    let mut bytes = cur.into_inner();
    if with_msi_clsid {
        // Root Entry CLSID for {000C1084-0000-0000-C000-000000000046} in MS-CFB mixed-endian layout.
        // Sector 1 is the first directory sector in cfb::CompoundFile::create_with_version(V3).
        let root_clsid_off = 1024 + 80;
        let guid_le: [u8; 16] = [
            0x84, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ];
        bytes[root_clsid_off..root_clsid_off + 16].copy_from_slice(&guid_le);
    }
    bytes
}

#[test]
fn test_regression_msi_cfbf_without_summary_information_and_empty_cfbf() {
    let tables_stream = encode_msi_table_stream_name("_Tables");
    let pool_stream = encode_msi_table_stream_name("_StringPool");
    let data_stream = encode_msi_table_stream_name("_StringData");

    // 1. Standalone CFBF with Windows Installer CLSID 000C1084-... and MSI table streams, omitting \x05SummaryInformation
    let msi_no_summary = build_cfbf_with_optional_clsid_and_streams(
        true,
        &[
            (&tables_stream, b"\x00\x00"),
            (&pool_stream, b"\x00\x00\x00\x00"),
            (&data_stream, b""),
            ("Data1.cab", b"PK\x03\x04inner_zip_payload_inside_cab"),
        ],
    );
    assert!(msi::Package::open(Cursor::new(&msi_no_summary)).is_err());

    let r1 = inspect_bytes_with_options(None, &msi_no_summary, false).unwrap();
    assert_eq!(r1.binary_format, BinaryFormat::MsiCfbf);
    assert_eq!(r1.installer_kind, InstallerKind::Msi);
    assert!(!r1.warnings.iter().any(|w| w.contains("not a valid MSI")));

    // 2. Standalone CFBF with zero CLSID and encoded _Tables + _StringPool/_StringData
    let zero_clsid_msi = build_cfbf_with_optional_clsid_and_streams(
        false,
        &[
            (&tables_stream, b"\x00\x00"),
            (&pool_stream, b"\x00\x00\x00\x00"),
            (&data_stream, b""),
        ],
    );
    let r2 = inspect_bytes_with_options(None, &zero_clsid_msi, false).unwrap();
    assert_eq!(r2.binary_format, BinaryFormat::MsiCfbf);
    assert_eq!(r2.installer_kind, InstallerKind::Msi);

    // 3. Empty 0-stream CFBF with zero CLSID -> UnsupportedFormat standalone & InstallerKind::None in PE overlay
    let empty_cfbf = build_cfbf_with_optional_clsid_and_streams(false, &[]);
    assert!(matches!(
        inspect_bytes_with_options(None, &empty_cfbf, false),
        Err(exe2deb_core::Exe2DebError::UnsupportedFormat { .. })
    ));
    let pe_with_empty_cfbf = fixtures::pe_builder::SyntheticPeBuilder::pe32()
        .with_overlay(&empty_cfbf)
        .build();
    let r3_ov = inspect_bytes_with_options(None, &pe_with_empty_cfbf, false).unwrap();
    assert_eq!(r3_ov.installer_kind, InstallerKind::None);
    assert!(r3_ov.warnings.iter().any(|w| w.contains("not a valid MSI")));

    // 4. PE32 overlay starting with no-SummaryInformation MSI CFBF containing inner PK\x03\x04 payload
    let pe_with_msi_overlay = fixtures::pe_builder::SyntheticPeBuilder::pe32()
        .with_overlay(&msi_no_summary)
        .build();
    let r4 = inspect_bytes_with_options(None, &pe_with_msi_overlay, false).unwrap();
    assert_eq!(r4.binary_format, BinaryFormat::Pe32);
    assert_eq!(r4.installer_kind, InstallerKind::Msi);
    assert!(!r4.warnings.iter().any(|w| w.contains("not a valid MSI")));
}

#[test]
fn test_regression_pe_optional_header_min_bounds_and_uac_prefixed_level() {
    // 1. Synthetic PE32 & PE32+ with SizeOfOptionalHeader = 24 -> InvalidPe enforcing 96 / 112
    let mut pe32_small_opt = fixtures::pe_builder::SyntheticPeBuilder::pe32().build();
    let lfanew32 = u32::from_le_bytes([
        pe32_small_opt[0x3C],
        pe32_small_opt[0x3D],
        pe32_small_opt[0x3E],
        pe32_small_opt[0x3F],
    ]) as usize;
    pe32_small_opt[lfanew32 + 20..lfanew32 + 22].copy_from_slice(&24u16.to_le_bytes());
    let err32 = analyze_pe_bytes(&pe32_small_opt).unwrap_err();
    assert!(
        matches!(err32, exe2deb_core::Exe2DebError::InvalidPe(ref msg) if msg.contains("smaller than minimum valid header (96)")),
        "unexpected PE32 error: {err32:?}"
    );

    let mut pe64_small_opt = fixtures::pe_builder::SyntheticPeBuilder::pe32_plus().build();
    let lfanew64 = u32::from_le_bytes([
        pe64_small_opt[0x3C],
        pe64_small_opt[0x3D],
        pe64_small_opt[0x3E],
        pe64_small_opt[0x3F],
    ]) as usize;
    pe64_small_opt[lfanew64 + 20..lfanew64 + 22].copy_from_slice(&24u16.to_le_bytes());
    let err64 = analyze_pe_bytes(&pe64_small_opt).unwrap_err();
    assert!(
        matches!(err64, exe2deb_core::Exe2DebError::InvalidPe(ref msg) if msg.contains("smaller than minimum valid header (112)")),
        "unexpected PE32+ error: {err64:?}"
    );

    // 2. <requestedExecutionLevel uac:level="foo" level="requireAdministrator"/> prefers unprefixed `level`
    let manifest_prefixed = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" xmlns:uac="urn:example:uac" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security><requestedPrivileges>
      <requestedExecutionLevel uac:level="foo" level="requireAdministrator" uiAccess="false"/>
    </requestedPrivileges></security>
  </trustInfo>
</assembly>"#;
    let mut pe = fixtures::pe_builder::SyntheticPeBuilder::pe32()
        .with_manifest_xml(manifest_prefixed)
        .build();
    let before = analyze_pe_bytes(&pe).unwrap();
    assert_eq!(
        before.metadata.as_ref().unwrap().uac_level,
        UacLevel::RequireAdministrator
    );

    let orig_len = pe.len();
    let outcome = patch_manifest_as_invoker(&mut pe, false).unwrap();
    assert!(matches!(outcome, UacPatchOutcome::PatchedInPlace { .. }));
    assert_eq!(pe.len(), orig_len);

    let after = analyze_pe_bytes(&pe).unwrap();
    let meta = after.metadata.unwrap();
    assert_eq!(meta.uac_level, UacLevel::AsInvoker);
    assert!(meta.manifest_xml.as_deref().unwrap().contains("uac:level=\"foo\""));
}
