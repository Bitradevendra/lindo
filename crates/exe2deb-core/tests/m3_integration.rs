#[path = "../../../tests/fixtures/mod.rs"]
mod fixtures;

use std::io::{Cursor, Read, Write};
use std::path::Path;

use asar::AsarWriter;
use cab::CabinetBuilder;
use exe2deb_core::analyzer::inspect_path;
use exe2deb_core::deb::verify_deb;
use exe2deb_core::engines::cascade::convert_to_deb;
use exe2deb_core::engines::{
    ConvertOptions, EngineOverride, validate_com_port_spec, validate_convert_options,
    validate_virtual_desktop,
};
use exe2deb_core::model::{AppManifest, CompressionKind, DxTier, EngineKind};
use exe2deb_core::unpacker::archive::{unpack_sevenz, unpack_wix_burn};
use exe2deb_core::unpacker::lnk::{
    mine_lnk_directory, normalize_shortcut_target, parse_lnk_bytes, split_windows_args,
};
use exe2deb_core::unpacker::msi::unpack_msi;
use exe2deb_core::unpacker::{
    RegEntrySpec, RegValueKind, is_unsafe_symlink_target, render_install_reg, sanitize_rel_path,
    unpack_installer,
};
use fixtures::pe_builder::SyntheticPeBuilder;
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

fn build_synthetic_lnk(
    target_path: &str,
    relative_path: &str,
    working_dir: &str,
    arguments: &str,
    env_target: Option<&str>,
) -> Vec<u8> {
    let link_flags: u32 = 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x80;
    let mut buf = vec![0u8; 76];
    buf[0..4].copy_from_slice(&76u32.to_le_bytes());
    // ShellLink CLSID
    buf[4..20].copy_from_slice(&[
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x46,
    ]);
    buf[20..24].copy_from_slice(&link_flags.to_le_bytes());
    buf[60..64].copy_from_slice(&1u32.to_le_bytes());

    // LinkInfo
    let local_base = [target_path.as_bytes(), &[0]].concat();
    let vol_id_size = 17u32;
    let mut vol_id = Vec::new();
    vol_id.extend_from_slice(&vol_id_size.to_le_bytes());
    vol_id.extend_from_slice(&3u32.to_le_bytes());
    vol_id.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    vol_id.extend_from_slice(&16u32.to_le_bytes());
    vol_id.push(0);

    let hdr_size = 28u32;
    let vol_off = hdr_size;
    let base_off = vol_off + vol_id.len() as u32;
    let suffix_off = base_off + local_base.len() as u32;
    let li_size = suffix_off + 1;
    buf.extend_from_slice(&li_size.to_le_bytes());
    buf.extend_from_slice(&hdr_size.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&vol_off.to_le_bytes());
    buf.extend_from_slice(&base_off.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&suffix_off.to_le_bytes());
    buf.extend_from_slice(&vol_id);
    buf.extend_from_slice(&local_base);
    buf.push(0);

    let push_u16_str = |out: &mut Vec<u8>, s: &str| {
        let units: Vec<u16> = s.encode_utf16().collect();
        out.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for u in units {
            out.extend_from_slice(&u.to_le_bytes());
        }
    };
    push_u16_str(&mut buf, "Launch App");
    push_u16_str(&mut buf, relative_path);
    push_u16_str(&mut buf, working_dir);
    push_u16_str(&mut buf, arguments);

    if let Some(env_p) = env_target {
        let mut block = vec![0u8; 788];
        block[0..4].copy_from_slice(&788u32.to_le_bytes());
        block[4..8].copy_from_slice(&0xA000_0001u32.to_le_bytes());
        let ansi = env_p.as_bytes();
        let copy_len = ansi.len().min(259);
        block[8..8 + copy_len].copy_from_slice(&ansi[..copy_len]);
        let mut off = 268;
        for u in env_p.encode_utf16().take(259) {
            block[off..off + 2].copy_from_slice(&u.to_le_bytes());
            off += 2;
        }
        buf.extend_from_slice(&block);
    }
    // Terminal block
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf
}

#[test]
fn f8_path_and_symlink_sanitization_blocks_escapes() {
    assert!(sanitize_rel_path("../../etc/passwd").is_none());
    assert!(sanitize_rel_path("sub/../../../tmp/evil.txt").is_none());
    assert!(sanitize_rel_path("/etc/shadow").is_none());
    assert!(sanitize_rel_path(r"C:\Windows\System32\cmd.exe").is_none());
    assert!(sanitize_rel_path("bad\0file.exe").is_none());
    assert_eq!(
        sanitize_rel_path(r".\bin\GameMain.exe").unwrap(),
        Path::new("bin/GameMain.exe")
    );

    assert!(is_unsafe_symlink_target("../../etc/shadow"));
    assert!(is_unsafe_symlink_target("/etc/passwd"));
    assert!(is_unsafe_symlink_target(r"C:\evil"));
    assert!(!is_unsafe_symlink_target("bin/app.exe"));
}

#[test]
fn f8_zip_traversal_symlink_and_multi_exe_deprioritization() {
    let tmp = TempDir::new().unwrap();
    let zip_path = tmp.path().join("bundle.zip");

    let mut raw_zip = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut raw_zip);
        let opt = SimpleFileOptions::default();

        zw.start_file("../../etc/passwd", opt).unwrap();
        zw.write_all(b"evil").unwrap();

        zw.add_symlink("escape_link", "../../etc/shadow", opt).unwrap();

        zw.start_file("unins000.exe", opt).unwrap();
        zw.write_all(&SyntheticPeBuilder::pe32().build()).unwrap();

        zw.start_file("bin/RealMainApp.exe", opt).unwrap();
        zw.write_all(&fixtures::build_pe32_with_metadata_uac_and_icons("asInvoker", false))
            .unwrap();

        let lnk = build_synthetic_lnk(
            r"C:\Program Files\Real\bin\RealMainApp.exe",
            r"bin\RealMainApp.exe",
            "bin",
            "-windowed -dx11",
            None,
        );
        zw.start_file("Play.lnk", opt).unwrap();
        zw.write_all(&lnk).unwrap();
        zw.finish().unwrap();
    }
    std::fs::write(&zip_path, raw_zip.into_inner()).unwrap();

    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let conv = convert_to_deb(&zip_path, Some(&out_dir), &ConvertOptions::default()).unwrap();

    assert!(conv.verify_report.data_files.iter().all(|f| !f.contains("etc/passwd") && !f.contains("escape_link")));
    assert!(conv.verify_report.data_files.iter().any(|f| f.ends_with("bin/RealMainApp.exe")));

    let (_, app_toml_bytes) = find_deb_file_suffix(&conv.deb_summary.output_path, "app.toml").unwrap();
    let manifest: AppManifest = toml::from_str(&String::from_utf8(app_toml_bytes).unwrap()).unwrap();
    assert_eq!(manifest.execution.entrypoint, "files/bin/RealMainApp.exe");
    assert_eq!(manifest.execution.args, vec!["-windowed", "-dx11"]);
    assert_eq!(manifest.execution.working_dir.as_deref(), Some("files/bin"));
}

#[test]
fn f8_lnk_env_block_and_cab_and_asar_unpack() {
    let tmp = TempDir::new().unwrap();

    // LNK with EnvironmentVariableDataBlock
    let lnk = build_synthetic_lnk(
        r"C:\Ignored\foo.exe",
        "",
        "bin",
        "--flag \"hello world\"",
        Some(r"%ProgramFiles%\Demo\bin\EnvTarget.exe"),
    );
    let parsed = parse_lnk_bytes(&lnk).unwrap();
    assert_eq!(
        parsed.env_target.as_deref(),
        Some(r"%ProgramFiles%\Demo\bin\EnvTarget.exe")
    );

    let lnk_dir = tmp.path().join("lnk_test");
    std::fs::create_dir_all(lnk_dir.join("bin")).unwrap();
    std::fs::write(lnk_dir.join("bin/EnvTarget.exe"), b"MZ").unwrap();
    std::fs::write(lnk_dir.join("Demo.lnk"), &lnk).unwrap();
    let mined = mine_lnk_directory(&lnk_dir);
    assert_eq!(mined.len(), 1);
    assert_eq!(mined[0].target_rel_path, "bin/EnvTarget.exe");
    assert_eq!(mined[0].args, vec!["--flag", "hello world"]);

    // CAB unpack + convert
    let cab_path = tmp.path().join("CabApp.cab");
    let mut cb = CabinetBuilder::new();
    let folder = cb.add_folder(cab::CompressionType::MsZip);
    folder.add_file("CabTool.exe");
    let mut cab_out = Cursor::new(Vec::new());
    let mut cw = cb.build(&mut cab_out).unwrap();
    while let Some(mut w) = cw.next_file().unwrap() {
        w.write_all(&fixtures::build_pe32_with_metadata_uac_and_icons("asInvoker", false))
            .unwrap();
    }
    cw.finish().unwrap();
    std::fs::write(&cab_path, cab_out.into_inner()).unwrap();

    let out_cab = tmp.path().join("out_cab");
    std::fs::create_dir_all(&out_cab).unwrap();
    let cab_conv = convert_to_deb(&cab_path, Some(&out_cab), &ConvertOptions::default()).unwrap();
    assert!(cab_conv.verify_report.data_files.iter().any(|f| f.ends_with("CabTool.exe")));

    // ASAR unpack directly via unpack_installer
    let asar_path = tmp.path().join("app.asar");
    let mut aw = AsarWriter::new();
    aw.write_file("package.json", br#"{"name":"demo","main":"index.js"}"#, false).unwrap();
    aw.write_file("index.js", b"console.log('ok');", false).unwrap();
    let mut asar_buf = Vec::new();
    aw.finalize(&mut asar_buf).unwrap();
    std::fs::write(&asar_path, &asar_buf).unwrap();

    let asar_rep = inspect_path(&asar_path).unwrap();
    let unpack_dest = tmp.path().join("asar_out");
    let unpacked = unpack_installer(&asar_path, &asar_rep, &unpack_dest).unwrap();
    assert!(unpacked.extracted_files.iter().any(|p| p == Path::new("index.js")));
}

#[test]
fn f8_render_install_reg_formats_dpi_and_entries() {
    let reg = render_install_reg(
        &[RegEntrySpec {
            hive: "HKLM".to_string(),
            subkey: r"Software\Acme".to_string(),
            value_name: Some("InstallPath".to_string()),
            value_type: RegValueKind::Sz,
            data: "$INSTDIR".to_string(),
        }],
        Some(144),
        true,
        Some("Acme"),
    );
    assert!(reg.starts_with("Windows Registry Editor Version 5.00"));
    assert!(reg.contains("\"LogPixels\"=dword:00000090"));
    assert!(reg.contains("\"SuppressAutoUpdate\"=dword:00000001"));
    assert!(reg.contains("FontSubstitutes"));
    assert!(reg.contains("C:\\\\Program Files\\\\Acme"));
}

#[test]
fn f9_native_swap_electron_java_dotnet_python() {
    let tmp = TempDir::new().unwrap();

    // 1. Electron
    let el_dir = tmp.path().join("electron_app");
    std::fs::create_dir_all(el_dir.join("resources")).unwrap();
    let el_exe = el_dir.join("NoteElectron.exe");
    std::fs::write(&el_exe, SyntheticPeBuilder::pe32_plus().build()).unwrap();
    let mut aw = AsarWriter::new();
    aw.write_file("package.json", br#"{"name":"note","main":"Resources/App.js"}"#, false).unwrap();
    aw.write_file("Resources/App.js", b"console.log('hi');", false).unwrap();
    let mut asar_bytes = Vec::new();
    aw.finalize(&mut asar_bytes).unwrap();
    std::fs::write(el_dir.join("resources/app.asar"), asar_bytes).unwrap();

    let el_out = tmp.path().join("out_el");
    std::fs::create_dir_all(&el_out).unwrap();
    let el_conv = convert_to_deb(&el_exe, Some(&el_out), &ConvertOptions::default()).unwrap();
    assert_eq!(el_conv.effective_engine, EngineKind::NativeElectron);
    assert!(el_conv.verify_report.control_fields["Depends"].contains("electron"));
    let (_, toml_b) = find_deb_file_suffix(&el_conv.deb_summary.output_path, "app.toml").unwrap();
    let el_manifest: AppManifest = toml::from_str(&String::from_utf8(toml_b).unwrap()).unwrap();
    assert_eq!(el_manifest.engine, EngineKind::NativeElectron);

    // 2. Java Launch4j
    let java_exe = tmp.path().join("JavaPad.exe");
    let mut pe_java = SyntheticPeBuilder::pe32().build();
    let mut jar_buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut jar_buf);
        let opt = SimpleFileOptions::default();
        zw.start_file("META-INF/MANIFEST.MF", opt).unwrap();
        zw.write_all(b"Manifest-Version: 1.0\r\nMain-Class: Main\r\n").unwrap();
        zw.start_file("Main.class", opt).unwrap();
        zw.write_all(b"\xCA\xFE\xBA\xBE\x00\x00\x00\x3D").unwrap();
        zw.finish().unwrap();
    }
    pe_java.extend_from_slice(&jar_buf.into_inner());
    std::fs::write(&java_exe, pe_java).unwrap();
    let java_out = tmp.path().join("out_java");
    std::fs::create_dir_all(&java_out).unwrap();
    let java_conv = convert_to_deb(&java_exe, Some(&java_out), &ConvertOptions::default()).unwrap();
    assert_eq!(java_conv.effective_engine, EngineKind::NativeJava);
    assert!(java_conv.verify_report.control_fields["Depends"].contains("default-jre"));

    // 3. .NET 8 Single-File pure IL
    let dn_exe = tmp.path().join("DotNetTool.exe");
    std::fs::write(&dn_exe, fixtures::build_dotnet8_single_file(true)).unwrap();
    let dn_out = tmp.path().join("out_dn");
    std::fs::create_dir_all(&dn_out).unwrap();
    let dn_conv = convert_to_deb(&dn_exe, Some(&dn_out), &ConvertOptions::default()).unwrap();
    assert_eq!(dn_conv.effective_engine, EngineKind::NativeDotnet);
    assert!(dn_conv.verify_report.control_fields["Depends"].contains("dotnet-runtime-8.0"));

    // 4. Python bundle
    let py_dir = tmp.path().join("py_app");
    std::fs::create_dir_all(&py_dir).unwrap();
    std::fs::write(py_dir.join("main.py"), b"print('hello')\n").unwrap();
    let py_exe = py_dir.join("PyTool.exe");
    std::fs::write(&py_exe, fixtures::build_pyinstaller_exe(false)).unwrap();
    let py_out = tmp.path().join("out_py");
    std::fs::create_dir_all(&py_out).unwrap();
    let py_conv = convert_to_deb(&py_exe, Some(&py_out), &ConvertOptions::default()).unwrap();
    assert_eq!(py_conv.effective_engine, EngineKind::NativePython);
    assert!(py_conv.verify_report.control_fields["Depends"].contains("python3"));

    // 5. Corrupt JAR with --engine native fails without leaving .deb
    let bad_jar_exe = tmp.path().join("CorruptJar.exe");
    let mut bad_pe = SyntheticPeBuilder::pe32().build();
    bad_pe.extend_from_slice(b"PK\x03\x04CORRUPT_META-INF/MANIFEST.MF");
    std::fs::write(&bad_jar_exe, bad_pe).unwrap();
    let bad_out = tmp.path().join("out_bad_jar");
    std::fs::create_dir_all(&bad_out).unwrap();
    let err = convert_to_deb(
        &bad_jar_exe,
        Some(&bad_out),
        &ConvertOptions {
            engine_override: EngineOverride::Native,
            ..ConvertOptions::default()
        },
    );
    assert!(err.is_err());
    assert_eq!(std::fs::read_dir(&bad_out).unwrap().count(), 0);
}

#[test]
fn f10_wine_overlay_shared_standalone_compat_and_uac_fallback() {
    let tmp = TempDir::new().unwrap();

    // PE with malformed requireAdministrator manifest (T2-UF12-05 equivalent)
    let pe_path = tmp.path().join("AdminTool.exe");
    let pe_bytes = SyntheticPeBuilder::pe32_plus()
        .with_manifest_xml("<assembly><requestedExecutionLevel level='requireAdministrator'")
        .build();
    std::fs::write(&pe_path, pe_bytes).unwrap();

    let shared_dir = tmp.path().join("shared");
    std::fs::create_dir_all(&shared_dir).unwrap();
    let opts_shared = ConvertOptions {
        virtual_desktop: Some("1280x720".to_string()),
        uri_schemes: vec!["acmeauth".to_string()],
        dx_tier: Some(DxTier::Dxvk),
        runtime_slot: Some("wine-9".to_string()),
        com_ports: vec!["COM1=/dev/ttyUSB0".to_string()],
        dpi: Some(144),
        no_auto_update: true,
        compression: CompressionKind::Zstd,
        ..ConvertOptions::default()
    };
    let shared_rep = convert_to_deb(&pe_path, Some(&shared_dir), &opts_shared).unwrap();
    assert!(shared_rep.verify_report.control_fields["Depends"].contains("exe2deb-core"));
    assert_eq!(shared_rep.verify_report.architecture, "amd64");

    let (_, toml_bytes) = find_deb_file_suffix(&shared_rep.deb_summary.output_path, "app.toml")
        .or_else(|| {
            // zstd archive helper
            let b = extract_deb_file_bytes(
                &shared_rep.deb_summary.output_path,
                &format!("opt/exe2deb/apps/{}/app.toml", shared_rep.deb_summary.package),
            )?;
            Some(("app.toml".to_string(), b))
        })
        .unwrap();
    let manifest: AppManifest = toml::from_str(&String::from_utf8(toml_bytes).unwrap()).unwrap();
    assert_eq!(manifest.execution.virtual_desktop.as_deref(), Some("1280x720"));
    assert_eq!(manifest.execution.uri_schemes, vec!["acmeauth"]);
    assert_eq!(manifest.compatibility.dx_tier, DxTier::Dxvk);
    assert_eq!(manifest.execution.runtime_slot, "wine-9");
    assert_eq!(manifest.execution.com_ports, vec!["COM1=/dev/ttyUSB0"]);
    assert!(manifest.compatibility.dpi_aware);
    assert!(manifest.compatibility.auto_update_suppress);
    assert!(manifest.compatibility.run_as_invoker);

    let reg_bytes = extract_deb_file_bytes(
        &shared_rep.deb_summary.output_path,
        &format!("opt/exe2deb/apps/{}/install.reg", shared_rep.deb_summary.package),
    )
    .unwrap();
    let reg_str = String::from_utf8(reg_bytes).unwrap();
    assert!(reg_str.contains("LogPixels\"=dword:00000090"));

    let staged_pe = extract_deb_file_bytes(
        &shared_rep.deb_summary.output_path,
        &format!("opt/exe2deb/apps/{}/files/AdminTool.exe", shared_rep.deb_summary.package),
    )
    .unwrap();
    assert!(!staged_pe.windows(20).any(|w| w == b"requireAdministrator"));
    assert!(staged_pe.windows(9).any(|w| w == b"asInvoker"));

    // Standalone mode
    let solo_dir = tmp.path().join("solo");
    std::fs::create_dir_all(&solo_dir).unwrap();
    let mut opts_solo = opts_shared;
    opts_solo.standalone = true;
    opts_solo.compression = CompressionKind::Xz;
    let solo_rep = convert_to_deb(&pe_path, Some(&solo_dir), &opts_solo).unwrap();
    assert!(!solo_rep.verify_report.control_fields["Depends"].contains("exe2deb-core"));
    assert!(solo_rep.verify_report.control_fields["Depends"].contains("wine"));
    verify_deb(&solo_rep.deb_summary.output_path).unwrap();
}

#[test]
fn f8_sevenz_sfx_and_traversal_sanitization_retains_benign_files() {
    let tmp = TempDir::new().unwrap();
    let sz_path = tmp.path().join("BundleSfx.exe");

    let mut sz_buf = Cursor::new(Vec::new());
    {
        let mut szw = sevenz_rust2::ArchiveWriter::new(&mut sz_buf).unwrap();
        let evil_entry = sevenz_rust2::ArchiveEntry::new_file("../../etc/passwd");
        szw.push_archive_entry(evil_entry, Some(Cursor::new(b"evil".to_vec())))
            .unwrap();
        let app_entry = sevenz_rust2::ArchiveEntry::new_file("SevenApp.exe");
        szw.push_archive_entry(
            app_entry,
            Some(Cursor::new(
                fixtures::build_pe32_with_metadata_uac_and_icons("asInvoker", false),
            )),
        )
        .unwrap();
        let cfg_entry = sevenz_rust2::ArchiveEntry::new_file("config.ini");
        szw.push_archive_entry(cfg_entry, Some(Cursor::new(b"[app]\nok=1\n".to_vec())))
            .unwrap();
        szw.finish().unwrap();
    }

    // Prepend a PE stub containing a decoy 7z magic in .text/.rdata to test multi-offset SFX scan
    let mut sfx_bytes = SyntheticPeBuilder::pe32().build();
    sfx_bytes.extend_from_slice(b"7z\xBC\xAF\x27\x1C_DECOY_IN_STUB");
    sfx_bytes.extend_from_slice(&sz_buf.into_inner());
    std::fs::write(&sz_path, sfx_bytes).unwrap();

    let out_dir = tmp.path().join("out_7z");
    std::fs::create_dir_all(&out_dir).unwrap();
    let conv = convert_to_deb(&sz_path, Some(&out_dir), &ConvertOptions::default()).unwrap();

    assert!(
        conv.verify_report
            .data_files
            .iter()
            .all(|f| !f.contains("etc/passwd") && !f.contains(".."))
    );
    assert!(
        conv.verify_report
            .data_files
            .iter()
            .any(|f| f.ends_with("files/SevenApp.exe"))
    );
    assert!(
        conv.verify_report
            .data_files
            .iter()
            .any(|f| f.ends_with("files/config.ini"))
    );
}

#[test]
fn f8_msi_with_embedded_cab_shortcut_and_registry_unpacks_and_converts() {
    let tmp = TempDir::new().unwrap();
    let msi_path = tmp.path().join("AcmeInstaller.msi");

    // Build embedded CAB containing File key `MainExeFile`
    let mut cb = CabinetBuilder::new();
    let folder = cb.add_folder(cab::CompressionType::MsZip);
    folder.add_file("MainExeFile");
    let mut cab_cur = Cursor::new(Vec::new());
    let mut cw = cb.build(&mut cab_cur).unwrap();
    while let Some(mut w) = cw.next_file().unwrap() {
        w.write_all(&fixtures::build_pe32_with_metadata_uac_and_icons(
            "asInvoker",
            false,
        ))
        .unwrap();
    }
    cw.finish().unwrap();
    let cab_bytes = cab_cur.into_inner();

    // Build synthetic MSI CFBF database
    {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&msi_path)
            .unwrap();
        let mut pkg = msi::Package::create(msi::PackageType::Installer, file).unwrap();

        let make_col = |name: &str, ty: msi::ColumnType, pk: bool, nullable: bool| {
            let mut b = msi::Column::build(name);
            if pk {
                b = b.primary_key();
            }
            if nullable {
                b = b.nullable();
            }
            match ty {
                msi::ColumnType::Str(n) => b.string(n),
                msi::ColumnType::Int16 => b.int16(),
                msi::ColumnType::Int32 => b.int32(),
                _ => b.string(255),
            }
        };

        pkg.create_table(
            "Property",
            vec![
                make_col("Property", msi::ColumnType::Str(72), true, false),
                make_col("Value", msi::ColumnType::Str(255), false, false),
            ],
        )
        .unwrap();
        pkg.insert_rows(
            msi::Insert::into("Property").row(vec![
                msi::Value::Str("ProductName".into()),
                msi::Value::Str("Acme Msi Suite".into()),
            ]),
        )
        .unwrap();
        pkg.insert_rows(
            msi::Insert::into("Property").row(vec![
                msi::Value::Str("ProductVersion".into()),
                msi::Value::Str("2.5.0".into()),
            ]),
        )
        .unwrap();

        pkg.create_table(
            "Directory",
            vec![
                make_col("Directory", msi::ColumnType::Str(72), true, false),
                make_col("Directory_Parent", msi::ColumnType::Str(72), false, true),
                make_col("DefaultDir", msi::ColumnType::Str(255), false, false),
            ],
        )
        .unwrap();
        pkg.insert_rows(
            msi::Insert::into("Directory").row(vec![
                msi::Value::Str("TARGETDIR".into()),
                msi::Value::Null,
                msi::Value::Str("SourceDir".into()),
            ]),
        )
        .unwrap();
        pkg.insert_rows(
            msi::Insert::into("Directory").row(vec![
                msi::Value::Str("BinDir".into()),
                msi::Value::Str("TARGETDIR".into()),
                msi::Value::Str("bin".into()),
            ]),
        )
        .unwrap();

        pkg.create_table(
            "Component",
            vec![
                make_col("Component", msi::ColumnType::Str(72), true, false),
                make_col("Directory_", msi::ColumnType::Str(72), false, false),
            ],
        )
        .unwrap();
        pkg.insert_rows(
            msi::Insert::into("Component").row(vec![
                msi::Value::Str("MainComp".into()),
                msi::Value::Str("BinDir".into()),
            ]),
        )
        .unwrap();

        pkg.create_table(
            "File",
            vec![
                make_col("File", msi::ColumnType::Str(72), true, false),
                make_col("Component_", msi::ColumnType::Str(72), false, false),
                make_col("FileName", msi::ColumnType::Str(255), false, false),
                make_col("Sequence", msi::ColumnType::Int32, false, false),
            ],
        )
        .unwrap();
        pkg.insert_rows(
            msi::Insert::into("File").row(vec![
                msi::Value::Str("MainExeFile".into()),
                msi::Value::Str("MainComp".into()),
                msi::Value::Str("ACME~1.EXE|AcmeMsi.exe".into()),
                msi::Value::Int(1),
            ]),
        )
        .unwrap();

        pkg.create_table(
            "Media",
            vec![
                make_col("DiskId", msi::ColumnType::Int16, true, false),
                make_col("LastSequence", msi::ColumnType::Int32, false, false),
                make_col("Cabinet", msi::ColumnType::Str(255), false, true),
            ],
        )
        .unwrap();
        pkg.insert_rows(
            msi::Insert::into("Media").row(vec![
                msi::Value::Int(1),
                msi::Value::Int(1),
                msi::Value::Str("#data.cab".into()),
            ]),
        )
        .unwrap();

        pkg.create_table(
            "Shortcut",
            vec![
                make_col("Shortcut", msi::ColumnType::Str(72), true, false),
                make_col("Directory_", msi::ColumnType::Str(72), false, false),
                make_col("Name", msi::ColumnType::Str(128), false, false),
                make_col("Component_", msi::ColumnType::Str(72), false, false),
                make_col("Target", msi::ColumnType::Str(72), false, false),
                make_col("Arguments", msi::ColumnType::Str(255), false, true),
                make_col("Description", msi::ColumnType::Str(255), false, true),
                make_col("WkDir", msi::ColumnType::Str(72), false, true),
            ],
        )
        .unwrap();
        pkg.insert_rows(
            msi::Insert::into("Shortcut").row(vec![
                msi::Value::Str("MainSc".into()),
                msi::Value::Str("TARGETDIR".into()),
                msi::Value::Str("ACME|Acme Msi".into()),
                msi::Value::Str("MainComp".into()),
                msi::Value::Str("[#MainExeFile]".into()),
                msi::Value::Str("--portable".into()),
                msi::Value::Str("Launch Acme".into()),
                msi::Value::Str("BinDir".into()),
            ]),
        )
        .unwrap();

        pkg.create_table(
            "Registry",
            vec![
                make_col("Registry", msi::ColumnType::Str(72), true, false),
                make_col("Root", msi::ColumnType::Int16, false, false),
                make_col("Key", msi::ColumnType::Str(255), false, false),
                make_col("Name", msi::ColumnType::Str(255), false, true),
                make_col("Value", msi::ColumnType::Str(255), false, true),
                make_col("Component_", msi::ColumnType::Str(72), false, false),
            ],
        )
        .unwrap();
        pkg.insert_rows(
            msi::Insert::into("Registry").row(vec![
                msi::Value::Str("Reg1".into()),
                msi::Value::Int(2),
                msi::Value::Str(r"Software\AcmeMsi".into()),
                msi::Value::Str("Installed".into()),
                msi::Value::Str("#1".into()),
                msi::Value::Str("MainComp".into()),
            ]),
        )
        .unwrap();

        let mut st = pkg.write_stream("data.cab").unwrap();
        st.write_all(&cab_bytes).unwrap();
        pkg.flush().unwrap();
    }

    let out_dir = tmp.path().join("out_msi");
    std::fs::create_dir_all(&out_dir).unwrap();
    let conv = convert_to_deb(&msi_path, Some(&out_dir), &ConvertOptions::default()).unwrap();
    assert!(
        conv.verify_report
            .data_files
            .iter()
            .any(|f| f.ends_with("files/bin/AcmeMsi.exe"))
    );

    let (_, toml_b) = find_deb_file_suffix(&conv.deb_summary.output_path, "app.toml").unwrap();
    let manifest: AppManifest = toml::from_str(&String::from_utf8(toml_b).unwrap()).unwrap();
    assert_eq!(manifest.package.name, "acme-msi-suite");
    assert_eq!(manifest.execution.entrypoint, "files/bin/AcmeMsi.exe");
    assert_eq!(manifest.execution.args, vec!["--portable"]);
    assert_eq!(manifest.execution.working_dir.as_deref(), Some("files/bin"));

    let (_, reg_b) = find_deb_file_suffix(&conv.deb_summary.output_path, "install.reg").unwrap();
    let reg_txt = String::from_utf8(reg_b).unwrap();
    assert!(reg_txt.contains("[HKEY_LOCAL_MACHINE\\Software\\AcmeMsi]"));
    assert!(reg_txt.contains("\"Installed\"=dword:00000001"));
}

#[test]
fn f10_installer_promotes_to_native_and_handles_engine_overrides_and_sys_guard() {
    let tmp = TempDir::new().unwrap();

    // 1. ZIP wrapping an Electron app promotes automatically to NativeElectron
    let el_zip = tmp.path().join("ElectronBundle.zip");
    let mut aw = AsarWriter::new();
    aw.write_file("package.json", br#"{"name":"zip-el","main":"main.js"}"#, false)
        .unwrap();
    aw.write_file("main.js", b"console.log('promoted');", false)
        .unwrap();
    let mut asar_bytes = Vec::new();
    aw.finalize(&mut asar_bytes).unwrap();

    let mut raw_zip = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut raw_zip);
        let opt = SimpleFileOptions::default();
        zw.start_file("MyElectronApp.exe", opt).unwrap();
        zw.write_all(&SyntheticPeBuilder::pe32_plus().build())
            .unwrap();
        zw.start_file("resources/app.asar", opt).unwrap();
        zw.write_all(&asar_bytes).unwrap();
        zw.finish().unwrap();
    }
    std::fs::write(&el_zip, raw_zip.into_inner()).unwrap();

    let out_el = tmp.path().join("out_el_promo");
    std::fs::create_dir_all(&out_el).unwrap();
    let promo_conv = convert_to_deb(&el_zip, Some(&out_el), &ConvertOptions::default()).unwrap();
    assert_eq!(promo_conv.effective_engine, EngineKind::NativeElectron);
    assert!(promo_conv.verify_report.control_fields["Depends"].contains("electron"));

    // 2. --engine wine forces Launch4j JAR onto WineOverlay
    let java_exe = tmp.path().join("ForceWineJava.exe");
    let mut pe_java = SyntheticPeBuilder::pe32().build();
    let mut jar_buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut jar_buf);
        let opt = SimpleFileOptions::default();
        zw.start_file("META-INF/MANIFEST.MF", opt).unwrap();
        zw.write_all(b"Manifest-Version: 1.0\r\n").unwrap();
        zw.start_file("App.class", opt).unwrap();
        zw.write_all(b"\xCA\xFE\xBA\xBE\x00\x00\x00\x3D").unwrap();
        zw.finish().unwrap();
    }
    pe_java.extend_from_slice(&jar_buf.into_inner());
    std::fs::write(&java_exe, pe_java).unwrap();
    let out_fw = tmp.path().join("out_fw");
    std::fs::create_dir_all(&out_fw).unwrap();
    let fw_conv = convert_to_deb(
        &java_exe,
        Some(&out_fw),
        &ConvertOptions {
            engine_override: EngineOverride::Wine,
            ..ConvertOptions::default()
        },
    )
    .unwrap();
    assert_eq!(fw_conv.effective_engine, EngineKind::WineOverlay);
    assert!(fw_conv.verify_report.control_fields["Depends"].contains("exe2deb-core"));

    // 3. .sys kernel driver rejected without --vm-profile, succeeds with --vm-profile
    let sys_path = tmp.path().join("hw_driver.sys");
    let mut sys_builder = SyntheticPeBuilder::pe32_plus();
    sys_builder.subsystem = 1; // NATIVE subsystem
    let mut sys_pe = sys_builder.with_import("ntoskrnl.exe", &["IoCreateDevice"]).build();
    sys_pe.extend_from_slice(b"ntoskrnl.exe");
    std::fs::write(&sys_path, sys_pe).unwrap();

    let out_sys_fail = tmp.path().join("out_sys_fail");
    std::fs::create_dir_all(&out_sys_fail).unwrap();
    assert!(convert_to_deb(&sys_path, Some(&out_sys_fail), &ConvertOptions::default()).is_err());
    assert_eq!(std::fs::read_dir(&out_sys_fail).unwrap().count(), 0);

    let out_sys_vm = tmp.path().join("out_sys_vm");
    std::fs::create_dir_all(&out_sys_vm).unwrap();
    let vm_conv = convert_to_deb(
        &sys_path,
        Some(&out_sys_vm),
        &ConvertOptions {
            vm_profile: true,
            ..ConvertOptions::default()
        },
    )
    .unwrap();
    assert_eq!(vm_conv.effective_engine, EngineKind::VmRemoteApp);
    assert!(vm_conv.verify_report.control_fields["Depends"].contains("qemu"));
    assert!(vm_conv.verify_report.control_fields["Depends"].contains("freerdp"));
}

#[test]
fn m3_validator_parity_with_exe2deb_run() {
    // virtual_desktop: ASCII digits only + 320..=7680 x 240..=4320
    for bad in [
        "+1280x+720",
        "-1280x720",
        "100x100",
        "319x240",
        "7681x4320",
        "7680x4321",
        "10000x10000",
        "1280x",
        "x720",
    ] {
        assert!(
            validate_virtual_desktop(bad).is_err(),
            "expected invalid virtual desktop: {bad}"
        );
    }
    for good in ["320x240", "1280x720", "1920X1080", "7680x4320"] {
        assert!(
            validate_virtual_desktop(good).is_ok(),
            "expected valid virtual desktop: {good}"
        );
    }

    // com_ports: COM1..=COM32, optional /dev/ or /run/ without traversal/backslash/trailing slash
    for bad in [
        "COM0",
        "COM33",
        "COM99",
        "COM+1",
        "COM1=",
        "COM1=/etc/passwd",
        "COM1=/dev/",
        "COM1=/run/",
        "COM1=/dev/../etc/shadow",
        "COM1=/dev/./ttyS0",
        "COM1=/dev//ttyS0",
        "COM1=/dev/ttyS0/",
        r"COM1=/dev/tty\S0",
    ] {
        assert!(
            validate_com_port_spec(bad).is_err(),
            "expected invalid COM spec: {bad}"
        );
    }
    for good in ["COM1", "com32", "COM1=/dev/ttyUSB0", "COM2=/run/tty0"] {
        assert!(
            validate_com_port_spec(good).is_ok(),
            "expected valid COM spec: {good}"
        );
    }

    // runtime_slot: reject ".", "..", "..." or ".."-containing or slashes
    for bad in [".", "..", "...", "bad..slot", "a/b", r"a\b", ""] {
        let opts = ConvertOptions {
            runtime_slot: Some(bad.to_string()),
            ..ConvertOptions::default()
        };
        assert!(
            validate_convert_options(&opts).is_err(),
            "expected invalid runtime_slot: {bad}"
        );
    }
}

#[test]
fn m3_standalone_wrapper_com_ports_dx_tier_cwd_and_multiline_safe() {
    let tmp = TempDir::new().unwrap();
    let pe_path = tmp.path().join("SoloTool.exe");
    std::fs::write(
        &pe_path,
        fixtures::build_pe32_with_metadata_uac_and_icons("asInvoker", false),
    )
    .unwrap();

    let out_dir = tmp.path().join("out_solo");
    std::fs::create_dir_all(&out_dir).unwrap();
    let opts = ConvertOptions {
        standalone: true,
        com_ports: vec!["COM1=/dev/ttyUSB0".to_string(), "COM2".to_string()],
        dx_tier: Some(DxTier::SoftwareLlvmpipe),
        no_auto_update: true,
        ..ConvertOptions::default()
    };
    let conv = convert_to_deb(&pe_path, Some(&out_dir), &opts).unwrap();
    let wrapper_bytes = extract_deb_file_bytes(
        &conv.deb_summary.output_path,
        &format!("usr/bin/{}", conv.deb_summary.package),
    )
    .unwrap();
    let script = String::from_utf8(wrapper_bytes).unwrap();

    assert!(
        script.contains(r#"ln -sf '/dev/ttyUSB0' "$WINEPREFIX/dosdevices/com1""#),
        "missing COM1 symlink in:\n{script}"
    );
    assert!(
        !script.contains("dosdevices/'com1'"),
        "nested quote bug present in:\n{script}"
    );
    assert!(
        script.contains(r#"ln -sf '/dev/ttyS1' "$WINEPREFIX/dosdevices/com2""#),
        "missing bare COM2 default symlink in:\n{script}"
    );
    assert!(script.contains("LIBGL_ALWAYS_SOFTWARE"));
    assert!(script.contains("GALLIUM_DRIVER"));
    assert!(script.contains("d3d9=builtin"));
    assert!(script.contains("DISABLE_AUTO_UPDATE"));
    assert!(!script.contains("eval "));
    assert!(!script.contains("| sed"));

    let loop_pos = script.find(r#"set -- "$@" "$_a""#).unwrap();
    let cd_pos = script
        .find(&format!("cd '/opt/exe2deb/apps/{}/files'", conv.deb_summary.package))
        .unwrap();
    assert!(
        loop_pos < cd_pos,
        "winepath rotation loop must run before cd into files/"
    );
}

#[test]
fn m3_reg_injection_sanitized_and_msi_binary_hex_decoded() {
    let reg = render_install_reg(
        &[
            RegEntrySpec {
                hive: "HKLM".to_string(),
                subkey: "Software\\Acme]\n[HKEY_LOCAL_MACHINE\\Software\\Injected".to_string(),
                value_name: Some("Skipped".to_string()),
                value_type: RegValueKind::Sz,
                data: "nope".to_string(),
            },
            RegEntrySpec {
                hive: "HKCU".to_string(),
                subkey: r"Software\AcmeSafe".to_string(),
                value_name: Some("Bad\"\nKey".to_string()),
                value_type: RegValueKind::Sz,
                data: "val1\"\n\"Injected\"=\"1".to_string(),
            },
            RegEntrySpec {
                hive: "HKCU".to_string(),
                subkey: r"Software\AcmeSafe".to_string(),
                value_name: Some("Exp".to_string()),
                value_type: RegValueKind::ExpandSz,
                data: "C:\\App\r\nInjected".to_string(),
            },
            RegEntrySpec {
                hive: "HKCU".to_string(),
                subkey: r"Software\AcmeSafe".to_string(),
                value_name: Some("BinEven".to_string()),
                value_type: RegValueKind::Binary,
                data: "DEADBEEF".to_string(),
            },
            RegEntrySpec {
                hive: "HKCU".to_string(),
                subkey: r"Software\AcmeSafe".to_string(),
                value_name: Some("BinOdd".to_string()),
                value_type: RegValueKind::Binary,
                data: "abc".to_string(),
            },
            RegEntrySpec {
                hive: "HKCU".to_string(),
                subkey: r"Software\AcmeSafe".to_string(),
                value_name: Some("BinRaw".to_string()),
                value_type: RegValueKind::Binary,
                data: "raw!".to_string(),
            },
            RegEntrySpec {
                hive: "HKCU".to_string(),
                subkey: r"Software\AcmeSafe".to_string(),
                value_name: Some("Multi".to_string()),
                value_type: RegValueKind::MultiSz,
                data: "a{break}b".to_string(),
            },
            RegEntrySpec {
                hive: "HKCU".to_string(),
                subkey: r"Software\AcmeSafe".to_string(),
                value_name: Some("DwUpper".to_string()),
                value_type: RegValueKind::Dword,
                data: "0X1A".to_string(),
            },
        ],
        None,
        false,
        Some("Acme"),
    );

    assert!(!reg.contains("[HKEY_LOCAL_MACHINE\\Software\\Injected]"));
    assert!(!reg.contains("\"Injected\"=\"1\""));
    assert!(reg.contains("\"Bad\\\"Key\"=\"val1\\\"\\\"Injected\\\"=\\\"1\""));
    assert!(reg.contains("\"Exp\"=hex(2):43,00,3a,00,5c,00,41,00,70,00,70,00,49,00,6e,00,6a,00,65,00,63,00,74,00,65,00,64,00,00,00"));
    assert!(reg.contains("\"BinEven\"=hex:de,ad,be,ef"));
    assert!(reg.contains("\"BinOdd\"=hex:0a,bc"));
    assert!(reg.contains("\"BinRaw\"=hex:72,61,77,21"));
    assert!(reg.contains("\"Multi\"=hex(7):61,00,00,00,62,00,00,00,00,00"));
    assert!(reg.contains("\"DwUpper\"=dword:0000001a"));

    // Synthetic MSI with #xDEADBEEF Registry.Value
    let tmp = TempDir::new().unwrap();
    let msi_path = tmp.path().join("BinReg.msi");

    let mut cb = CabinetBuilder::new();
    let folder = cb.add_folder(cab::CompressionType::MsZip);
    folder.add_file("MainExe");
    let mut cab_cur = Cursor::new(Vec::new());
    let mut cw = cb.build(&mut cab_cur).unwrap();
    while let Some(mut w) = cw.next_file().unwrap() {
        w.write_all(&fixtures::build_pe32_with_metadata_uac_and_icons("asInvoker", false))
            .unwrap();
    }
    cw.finish().unwrap();
    let cab_bytes = cab_cur.into_inner();

    {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&msi_path)
            .unwrap();
        let mut pkg = msi::Package::create(msi::PackageType::Installer, file).unwrap();
        let col = |name: &str, ty: msi::ColumnType, pk: bool, nullable: bool| {
            let mut b = msi::Column::build(name);
            if pk {
                b = b.primary_key();
            }
            if nullable {
                b = b.nullable();
            }
            match ty {
                msi::ColumnType::Str(n) => b.string(n),
                msi::ColumnType::Int16 => b.int16(),
                msi::ColumnType::Int32 => b.int32(),
                _ => b.string(255),
            }
        };
        pkg.create_table(
            "Directory",
            vec![
                col("Directory", msi::ColumnType::Str(72), true, false),
                col("Directory_Parent", msi::ColumnType::Str(72), false, true),
                col("DefaultDir", msi::ColumnType::Str(255), false, false),
            ],
        )
        .unwrap();
        pkg.insert_rows(msi::Insert::into("Directory").row(vec![
            msi::Value::Str("TARGETDIR".into()),
            msi::Value::Null,
            msi::Value::Str("SourceDir".into()),
        ]))
        .unwrap();
        pkg.create_table(
            "Component",
            vec![
                col("Component", msi::ColumnType::Str(72), true, false),
                col("Directory_", msi::ColumnType::Str(72), false, false),
            ],
        )
        .unwrap();
        pkg.insert_rows(msi::Insert::into("Component").row(vec![
            msi::Value::Str("C1".into()),
            msi::Value::Str("TARGETDIR".into()),
        ]))
        .unwrap();
        pkg.create_table(
            "File",
            vec![
                col("File", msi::ColumnType::Str(72), true, false),
                col("Component_", msi::ColumnType::Str(72), false, false),
                col("FileName", msi::ColumnType::Str(255), false, false),
                col("Sequence", msi::ColumnType::Int32, false, false),
            ],
        )
        .unwrap();
        pkg.insert_rows(msi::Insert::into("File").row(vec![
            msi::Value::Str("MainExe".into()),
            msi::Value::Str("C1".into()),
            msi::Value::Str("BinApp.exe".into()),
            msi::Value::Int(1),
        ]))
        .unwrap();
        pkg.create_table(
            "Media",
            vec![
                col("DiskId", msi::ColumnType::Int16, true, false),
                col("LastSequence", msi::ColumnType::Int32, false, false),
                col("Cabinet", msi::ColumnType::Str(255), false, true),
            ],
        )
        .unwrap();
        pkg.insert_rows(msi::Insert::into("Media").row(vec![
            msi::Value::Int(1),
            msi::Value::Int(1),
            msi::Value::Str("#data.cab".into()),
        ]))
        .unwrap();
        pkg.create_table(
            "Registry",
            vec![
                col("Registry", msi::ColumnType::Str(72), true, false),
                col("Root", msi::ColumnType::Int16, false, false),
                col("Key", msi::ColumnType::Str(255), false, false),
                col("Name", msi::ColumnType::Str(255), false, true),
                col("Value", msi::ColumnType::Str(255), false, true),
                col("Component_", msi::ColumnType::Str(72), false, false),
            ],
        )
        .unwrap();
        pkg.insert_rows(msi::Insert::into("Registry").row(vec![
            msi::Value::Str("R1".into()),
            msi::Value::Int(2),
            msi::Value::Str(r"Software\BinMsi".into()),
            msi::Value::Str("KeyBytes".into()),
            msi::Value::Str("#xDEADBEEF".into()),
            msi::Value::Str("C1".into()),
        ]))
        .unwrap();
        let mut st = pkg.write_stream("data.cab").unwrap();
        st.write_all(&cab_bytes).unwrap();
        pkg.flush().unwrap();
    }

    let out_dir = tmp.path().join("out_msi");
    std::fs::create_dir_all(&out_dir).unwrap();
    let conv = convert_to_deb(&msi_path, Some(&out_dir), &ConvertOptions::default()).unwrap();
    let reg_b = extract_deb_file_bytes(
        &conv.deb_summary.output_path,
        &format!("opt/exe2deb/apps/{}/install.reg", conv.deb_summary.package),
    )
    .unwrap();
    let reg_s = String::from_utf8(reg_b).unwrap();
    assert!(reg_s.contains("\"KeyBytes\"=hex:de,ad,be,ef"));
}

#[test]
fn m3_msi_external_cab_traversal_blocked_and_cab_fallback_invoked() {
    let tmp = TempDir::new().unwrap();
    let sub = tmp.path().join("sub");
    std::fs::create_dir_all(&sub).unwrap();

    // Parent secret.cab that traversal ../secret.cab would try to read
    let mut cb = CabinetBuilder::new();
    let folder = cb.add_folder(cab::CompressionType::None);
    folder.add_file("Secret.exe");
    let mut cab_cur = Cursor::new(Vec::new());
    let mut cw = cb.build(&mut cab_cur).unwrap();
    while let Some(mut w) = cw.next_file().unwrap() {
        w.write_all(b"SECRET").unwrap();
    }
    cw.finish().unwrap();
    std::fs::write(tmp.path().join("secret.cab"), cab_cur.into_inner()).unwrap();

    let col = |name: &str, ty: msi::ColumnType, pk: bool, nullable: bool| {
        let mut b = msi::Column::build(name);
        if pk {
            b = b.primary_key();
        }
        if nullable {
            b = b.nullable();
        }
        match ty {
            msi::ColumnType::Str(n) => b.string(n),
            msi::ColumnType::Int16 => b.int16(),
            msi::ColumnType::Int32 => b.int32(),
            _ => b.string(255),
        }
    };

    // 1. Traversal MSI referencing ../secret.cab
    let trav_msi = sub.join("trav.msi");
    {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&trav_msi)
            .unwrap();
        let mut pkg = msi::Package::create(msi::PackageType::Installer, file).unwrap();
        pkg.create_table(
            "Media",
            vec![
                col("DiskId", msi::ColumnType::Int16, true, false),
                col("LastSequence", msi::ColumnType::Int32, false, false),
                col("Cabinet", msi::ColumnType::Str(255), false, true),
            ],
        )
        .unwrap();
        pkg.insert_rows(msi::Insert::into("Media").row(vec![
            msi::Value::Int(1),
            msi::Value::Int(1),
            msi::Value::Str("../secret.cab".into()),
        ]))
        .unwrap();
        pkg.flush().unwrap();
    }
    let dest_trav = tmp.path().join("dest_trav");
    let err_trav = unpack_msi(&trav_msi, &dest_trav).unwrap_err().to_string();
    assert!(err_trav.contains("rejected unsafe external CAB reference"));
    assert!(!dest_trav.join("Secret.exe").exists());

    // 2. MSI with valid MSCF header + corrupt MSZIP data in #data.cab -> falls through to unpack_cab_bytes
    let mut bad_cab = {
        let mut cb2 = CabinetBuilder::new();
        let f2 = cb2.add_folder(cab::CompressionType::MsZip);
        f2.add_file("Broken.exe");
        let mut cur2 = Cursor::new(Vec::new());
        let mut cw2 = cb2.build(&mut cur2).unwrap();
        while let Some(mut w) = cw2.next_file().unwrap() {
            w.write_all(b"payload-data-to-corrupt").unwrap();
        }
        cw2.finish().unwrap();
        cur2.into_inner()
    };
    let tail_start = bad_cab.len().saturating_sub(12);
    for b in &mut bad_cab[tail_start..] {
        *b ^= 0xFF;
    }

    let badcab_msi = tmp.path().join("badcab.msi");
    {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&badcab_msi)
            .unwrap();
        let mut pkg = msi::Package::create(msi::PackageType::Installer, file).unwrap();
        pkg.create_table(
            "Media",
            vec![
                col("DiskId", msi::ColumnType::Int16, true, false),
                col("LastSequence", msi::ColumnType::Int32, false, false),
                col("Cabinet", msi::ColumnType::Str(255), false, true),
            ],
        )
        .unwrap();
        pkg.insert_rows(msi::Insert::into("Media").row(vec![
            msi::Value::Int(1),
            msi::Value::Int(1),
            msi::Value::Str("#data.cab".into()),
        ]))
        .unwrap();
        let mut st = pkg.write_stream("data.cab").unwrap();
        st.write_all(&bad_cab).unwrap();
        pkg.flush().unwrap();
    }
    let dest_bad = tmp.path().join("dest_bad");
    let err_bad = unpack_msi(&badcab_msi, &dest_bad).unwrap_err().to_string();
    assert!(
        err_bad.contains("Pure-Rust MSI CAB failed"),
        "expected fallthrough warning in error: {err_bad}"
    );
}

#[test]
fn m3_sevenz_pure_traversal_fails_closed_and_unpacked_electron_promotes() {
    let tmp = TempDir::new().unwrap();

    // 1. 7z archive containing only ../../etc/passwd must fail closed under sevenz-rust2
    let trav_7z = tmp.path().join("trav.7z");
    let mut sz_buf = Cursor::new(Vec::new());
    {
        let mut szw = sevenz_rust2::ArchiveWriter::new(&mut sz_buf).unwrap();
        let evil = sevenz_rust2::ArchiveEntry::new_file("../../etc/passwd");
        szw.push_archive_entry(evil, Some(Cursor::new(b"evil".to_vec())))
            .unwrap();
        szw.finish().unwrap();
    }
    std::fs::write(&trav_7z, sz_buf.into_inner()).unwrap();

    let dest_7z = tmp.path().join("dest_7z");
    std::fs::create_dir_all(&dest_7z).unwrap();
    let err = unpack_sevenz(&trav_7z, &dest_7z).unwrap_err();
    match err {
        exe2deb_core::Exe2DebError::Unpack { backend, .. } => {
            assert_eq!(backend, "sevenz-rust2");
        }
        other => panic!("unexpected error variant: {other:?}"),
    }
    assert_eq!(std::fs::read_dir(&dest_7z).unwrap().count(), 0);

    // 2. Unpacked Electron directory nested under resources/app/package.json promotes to NativeElectron
    let el_zip = tmp.path().join("UnpackedElectron.zip");
    let mut raw_zip = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut raw_zip);
        let opt = SimpleFileOptions::default();
        zw.start_file("bin/GenericHost.exe", opt).unwrap();
        zw.write_all(&SyntheticPeBuilder::pe32_plus().build())
            .unwrap();
        zw.start_file("nested/resources/app/package.json", opt)
            .unwrap();
        zw.write_all(br#"{"name":"unpacked-el","main":"main.js"}"#)
            .unwrap();
        zw.start_file("nested/resources/app/main.js", opt).unwrap();
        zw.write_all(b"console.log('unpacked');").unwrap();
        zw.finish().unwrap();
    }
    std::fs::write(&el_zip, raw_zip.into_inner()).unwrap();

    let out_el = tmp.path().join("out_el_unpacked");
    std::fs::create_dir_all(&out_el).unwrap();
    let conv = convert_to_deb(&el_zip, Some(&out_el), &ConvertOptions::default()).unwrap();
    assert_eq!(conv.effective_engine, EngineKind::NativeElectron);
    assert!(
        conv.verify_report
            .data_files
            .iter()
            .any(|f| f.ends_with("app/package.json")),
        "missing app/package.json in {:?}",
        conv.verify_report.data_files
    );
}

fn build_synthetic_nsis_pe32_plus(
    app_exe_bytes: &[u8],
    plugin_7z_bytes: &[u8],
    reg_bin_bytes: &[u8],
) -> Vec<u8> {
    // Build UTF-16LE NSIS 3 Unicode string table:
    // offset 0: "" (empty string)
    let mut strings: Vec<u8> = vec![0, 0];
    let push_utf16_str = |buf: &mut Vec<u8>, s: &str| -> i32 {
        let tchar_off = (buf.len() / 2) as i32;
        for u in s.encode_utf16() {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());
        tchar_off
    };

    let s_install_dir = push_utf16_str(&mut strings, "C:\\NsisBinDemo");
    let s_app_name = push_utf16_str(&mut strings, "NsisApp.exe");
    let s_plugin_name = push_utf16_str(&mut strings, "app-64.7z");
    let s_subkey = push_utf16_str(&mut strings, "Software\\NsisBin");
    let s_valname = push_utf16_str(&mut strings, "RawBin");

    // Encode `$PLUGINSDIR\app-64.7z` using NSIS 3 Unicode VAR code 0x0003 + VAR_PLUGINSDIR (26)
    let mut plugin_path_units: Vec<u16> = Vec::new();
    plugin_path_units.push(0x0003); // NS_VAR_CODE_W
    // encode_short(26): b0 = (26 & 0x7F)|0x80 = 0x9A, b1 = 0x80 -> LE u16 = 0x809A
    plugin_path_units.push(0x809A);
    plugin_path_units.extend("\\app-64.7z".encode_utf16());
    plugin_path_units.push(0);
    let s_plugin_full = (strings.len() / 2) as i32;
    for u in plugin_path_units {
        strings.extend_from_slice(&u.to_le_bytes());
    }

    // Build Data block (uncompressed length-prefixed entries)
    let mut data_block = Vec::new();
    let push_data_item = |db: &mut Vec<u8>, payload: &[u8]| -> i32 {
        let off = db.len() as i32;
        db.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        db.extend_from_slice(payload);
        off
    };
    let d_app = push_data_item(&mut data_block, app_exe_bytes);
    let d_7z = push_data_item(&mut data_block, plugin_7z_bytes);
    let d_regbin = push_data_item(&mut data_block, reg_bin_bytes);

    // Build Entries (28 bytes each: opcode + 6 i32 offsets)
    let mut entries_buf = Vec::new();
    let push_entry = |buf: &mut Vec<u8>, opcode: i32, args: [i32; 6]| {
        buf.extend_from_slice(&opcode.to_le_bytes());
        for a in args {
            buf.extend_from_slice(&a.to_le_bytes());
        }
    };
    // EW_EXTRACTFILE = 20: [overwrite_flags, name_str, data_offset, lo, hi, 0]
    push_entry(&mut entries_buf, 20, [0, s_app_name, d_app, 0, 0, 0]);
    push_entry(&mut entries_buf, 20, [0, s_plugin_full, d_7z, 0, 0, 0]);
    let _ = s_plugin_name;
    // EW_WRITEREG = 51: [root (HKLM=0x80000002), subkey, valname, data_block_offset, type=3 (Bin), flags=0]
    push_entry(
        &mut entries_buf,
        51,
        [0x8000_0002u32 as i32, s_subkey, s_valname, d_regbin, 3, 0],
    );
    // EW_RET = 1
    push_entry(&mut entries_buf, 1, [0; 6]);
    let entry_count = 4i32;

    // CommonHeader (320 bytes fixed prefix)
    let common_hdr_size = 320usize;
    let entries_off = common_hdr_size;
    let strings_off = entries_off + entries_buf.len();
    let mut header_bytes = vec![0u8; common_hdr_size];
    // BlockHeader[2] (Entries) at offset 4 + 2*8 = 20
    header_bytes[20..24].copy_from_slice(&(entries_off as u32).to_le_bytes());
    header_bytes[24..28].copy_from_slice(&entry_count.to_le_bytes());
    // BlockHeader[3] (Strings) at offset 4 + 3*8 = 28
    header_bytes[28..32].copy_from_slice(&(strings_off as u32).to_le_bytes());
    header_bytes[32..36].copy_from_slice(&1i32.to_le_bytes());
    // install_dir_ptr at offset 280
    header_bytes[280..284].copy_from_slice(&s_install_dir.to_le_bytes());
    // unused ptrs = -1
    for off in [72usize, 76, 284, 288, 292, 296] {
        header_bytes[off..off + 4].copy_from_slice(&(-1i32).to_le_bytes());
    }
    header_bytes.extend_from_slice(&entries_buf);
    header_bytes.extend_from_slice(&strings);

    // FirstHeader (28 bytes) + uncompressed header length prefix (4 bytes) + header_bytes + data_block
    let total_following = (28 + 4 + header_bytes.len() + data_block.len()) as i32;
    let mut overlay = Vec::new();
    overlay.extend_from_slice(&0u32.to_le_bytes()); // flags
    overlay.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    overlay.extend_from_slice(b"NullsoftInst");
    overlay.extend_from_slice(&(header_bytes.len() as i32).to_le_bytes());
    overlay.extend_from_slice(&total_following.to_le_bytes());
    overlay.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes()); // uncompressed bit31=0
    overlay.extend_from_slice(&header_bytes);
    overlay.extend_from_slice(&data_block);

    SyntheticPeBuilder::pe32_plus()
        .with_overlay(&overlay)
        .build()
}

#[test]
fn m3_nsis_pe32_plus_binary_reg_and_plugins_7z_cleanup() {
    let tmp = TempDir::new().unwrap();

    // Inner 7z archive for _plugins/app-64.7z
    let mut inner_7z_cur = Cursor::new(Vec::new());
    {
        let mut szw = sevenz_rust2::ArchiveWriter::new(&mut inner_7z_cur).unwrap();
        let entry = sevenz_rust2::ArchiveEntry::new_file("inner_plugin_payload.txt");
        szw.push_archive_entry(entry, Some(Cursor::new(b"from_7z_plugin".to_vec())))
            .unwrap();
        szw.finish().unwrap();
    }
    let app_exe = fixtures::build_pe32_with_metadata_uac_and_icons("asInvoker", false);
    let nsis_bytes = build_synthetic_nsis_pe32_plus(
        &app_exe,
        &inner_7z_cur.into_inner(),
        &[0xDE, 0xAD, 0xBE, 0xEF],
    );

    let nsis_path = tmp.path().join("Setup64.exe");
    std::fs::write(&nsis_path, nsis_bytes).unwrap();

    let out_dir = tmp.path().join("out_nsis");
    std::fs::create_dir_all(&out_dir).unwrap();
    let conv = convert_to_deb(&nsis_path, Some(&out_dir), &ConvertOptions::default()).unwrap();

    let unpack = conv.unpack_result.as_ref().unwrap();
    assert_eq!(unpack.backend_used, "nsis-pure-rust");
    assert!(
        conv.verify_report
            .data_files
            .iter()
            .any(|f| f.ends_with("files/inner_plugin_payload.txt")),
        "inner 7z file missing from {:?}",
        conv.verify_report.data_files
    );
    assert!(
        conv.verify_report
            .data_files
            .iter()
            .all(|f| !f.ends_with(".7z")),
        "raw _plugins/*.7z archive should be removed after unpacking: {:?}",
        conv.verify_report.data_files
    );

    let reg_b = extract_deb_file_bytes(
        &conv.deb_summary.output_path,
        &format!("opt/exe2deb/apps/{}/install.reg", conv.deb_summary.package),
    )
    .unwrap();
    let reg_s = String::from_utf8(reg_b).unwrap();
    assert!(
        reg_s.contains("\"RawBin\"=hex:de,ad,be,ef"),
        "expected NSIS RegBin hex:de,ad,be,ef in:\n{reg_s}"
    );
}

#[test]
fn m3_burn_decoy_mscf_and_nested_msi_cleanup() {
    let tmp = TempDir::new().unwrap();

    // Build an inner .msi containing BurnApp.exe
    let inner_msi_bytes = {
        let mut cb = CabinetBuilder::new();
        let f = cb.add_folder(cab::CompressionType::MsZip);
        f.add_file("BurnAppFile");
        let mut cab_cur = Cursor::new(Vec::new());
        let mut cw = cb.build(&mut cab_cur).unwrap();
        while let Some(mut w) = cw.next_file().unwrap() {
            w.write_all(&fixtures::build_pe32_with_metadata_uac_and_icons("asInvoker", false))
                .unwrap();
        }
        cw.finish().unwrap();

        let mut msi_cur = Cursor::new(Vec::new());
        {
            let mut pkg = msi::Package::create(msi::PackageType::Installer, &mut msi_cur).unwrap();
            let col = |name: &str, ty: msi::ColumnType, pk: bool, nullable: bool| {
                let mut b = msi::Column::build(name);
                if pk {
                    b = b.primary_key();
                }
                if nullable {
                    b = b.nullable();
                }
                match ty {
                    msi::ColumnType::Str(n) => b.string(n),
                    msi::ColumnType::Int16 => b.int16(),
                    msi::ColumnType::Int32 => b.int32(),
                    _ => b.string(255),
                }
            };
            pkg.create_table(
                "Directory",
                vec![
                    col("Directory", msi::ColumnType::Str(72), true, false),
                    col("Directory_Parent", msi::ColumnType::Str(72), false, true),
                    col("DefaultDir", msi::ColumnType::Str(255), false, false),
                ],
            )
            .unwrap();
            pkg.insert_rows(msi::Insert::into("Directory").row(vec![
                msi::Value::Str("TARGETDIR".into()),
                msi::Value::Null,
                msi::Value::Str("SourceDir".into()),
            ]))
            .unwrap();
            pkg.create_table(
                "Component",
                vec![
                    col("Component", msi::ColumnType::Str(72), true, false),
                    col("Directory_", msi::ColumnType::Str(72), false, false),
                ],
            )
            .unwrap();
            pkg.insert_rows(msi::Insert::into("Component").row(vec![
                msi::Value::Str("C1".into()),
                msi::Value::Str("TARGETDIR".into()),
            ]))
            .unwrap();
            pkg.create_table(
                "File",
                vec![
                    col("File", msi::ColumnType::Str(72), true, false),
                    col("Component_", msi::ColumnType::Str(72), false, false),
                    col("FileName", msi::ColumnType::Str(255), false, false),
                    col("Sequence", msi::ColumnType::Int32, false, false),
                ],
            )
            .unwrap();
            pkg.insert_rows(msi::Insert::into("File").row(vec![
                msi::Value::Str("BurnAppFile".into()),
                msi::Value::Str("C1".into()),
                msi::Value::Str("BurnApp.exe".into()),
                msi::Value::Int(1),
            ]))
            .unwrap();
            pkg.create_table(
                "Media",
                vec![
                    col("DiskId", msi::ColumnType::Int16, true, false),
                    col("LastSequence", msi::ColumnType::Int32, false, false),
                    col("Cabinet", msi::ColumnType::Str(255), false, true),
                ],
            )
            .unwrap();
            pkg.insert_rows(msi::Insert::into("Media").row(vec![
                msi::Value::Int(1),
                msi::Value::Int(1),
                msi::Value::Str("#data.cab".into()),
            ]))
            .unwrap();
            let mut st = pkg.write_stream("data.cab").unwrap();
            st.write_all(&cab_cur.into_inner()).unwrap();
            pkg.flush().unwrap();
        }
        msi_cur.into_inner()
    };

    // Outer Burn CAB containing payload.msi, preceded by a decoy MSCF\0\0\0\0 in overlay
    let mut burn_cab_cur = Cursor::new(Vec::new());
    {
        let mut cb = CabinetBuilder::new();
        let f = cb.add_folder(cab::CompressionType::MsZip);
        f.add_file("payload.msi");
        let mut cw = cb.build(&mut burn_cab_cur).unwrap();
        while let Some(mut w) = cw.next_file().unwrap() {
            w.write_all(&inner_msi_bytes).unwrap();
        }
        cw.finish().unwrap();
    }

    let mut overlay = b"MSCF\x00\x00\x00\x00DECOY".to_vec();
    overlay.extend_from_slice(&burn_cab_cur.into_inner());
    let mut b = fixtures::pe_builder::SyntheticPeBuilder::pe32();
    b.extra_sections.push(fixtures::pe_builder::ExtraSectionSpec {
        name: *b".wixburn",
        virtual_size: 0x200,
        data: b"<BurnManifest><Bundle/></BurnManifest>".to_vec(),
        characteristics: 0x4000_0040,
    });
    b.overlay = overlay;
    let burn_exe = tmp.path().join("BurnDecoy.exe");
    std::fs::write(&burn_exe, b.build()).unwrap();

    let dest = tmp.path().join("burn_out");
    let res = unpack_wix_burn(&burn_exe, &dest).unwrap();
    assert!(
        res.extracted_files.iter().any(|p| p == Path::new("BurnApp.exe")),
        "expected BurnApp.exe in {:?}",
        res.extracted_files
    );
    assert!(
        res.extracted_files.iter().all(|p| p != Path::new("payload.msi")),
        "raw payload.msi should be cleaned after unpacking: {:?}",
        res.extracted_files
    );
}

#[test]
fn m3_lnk_edge_cases_bounds_unicode_args_traversal_and_case_lookup() {
    let tmp = TempDir::new().unwrap();

    // 1. li_size = 0 does not panic or misalign
    let mut bad_lnk = vec![0u8; 96];
    bad_lnk[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
    bad_lnk[20..24].copy_from_slice(&0x02u32.to_le_bytes()); // HasLinkInfo
    bad_lnk[76..80].copy_from_slice(&0u32.to_le_bytes()); // li_size = 0
    assert!(parse_lnk_bytes(&bad_lnk).is_ok());

    // 2. split_windows_args handles \" and strips control characters
    assert_eq!(
        split_windows_args(r#"--msg "hello \"world\"" --line "a\nb""#),
        vec!["--msg", "hello \"world\"", "--line", r"a\nb"]
    );
    assert_eq!(
        split_windows_args("--arg \"foo\nbar\r\0baz\""),
        vec!["--arg", "foobarbaz"]
    );

    // 3. Traversal basename leak blocked & case-insensitive disk lookup + WorkingDir + icon ,0
    let root = tmp.path().join("lnk_root");
    std::fs::create_dir_all(root.join("Bin")).unwrap();
    std::fs::write(root.join("Bin/App.exe"), b"MZ").unwrap();

    assert!(normalize_shortcut_target("../../etc/passwd", None, &root).is_none());
    assert!(normalize_shortcut_target(r"..\..\secret.txt", None, &root).is_none());
    assert_eq!(
        normalize_shortcut_target(r"C:\Program Files\Acme\bin\app.exe", None, &root).as_deref(),
        Some("Bin/App.exe")
    );

    let lnk = build_synthetic_lnk(
        r"C:\Program Files\Acme\bin\app.exe",
        r"bin\app.exe",
        r"C:\Program Files\Acme\bin",
        r#"--title "hi \"there\"""#,
        None,
    );
    // Add IconLocation string flag? Actually build_synthetic_lnk uses WorkingDir; test mine_lnk_directory
    std::fs::write(root.join("App.lnk"), &lnk).unwrap();
    let mined = mine_lnk_directory(&root);
    assert_eq!(mined.len(), 1);
    assert_eq!(mined[0].target_rel_path, "Bin/App.exe");
    assert_eq!(mined[0].working_dir.as_deref(), Some("Bin"));
    assert_eq!(mined[0].args, vec!["--title", "hi \"there\""]);
}

#[test]
fn m3_native_electron_pe_node_rejected() {
    let tmp = TempDir::new().unwrap();
    let el_dir = tmp.path().join("el_pe_node");
    std::fs::create_dir_all(el_dir.join("resources")).unwrap();
    let el_exe = el_dir.join("BadAddon.exe");
    std::fs::write(&el_exe, SyntheticPeBuilder::pe32_plus().build()).unwrap();

    let mut aw = AsarWriter::new();
    aw.write_file("package.json", br#"{"name":"bad-el","main":"main.js"}"#, false)
        .unwrap();
    aw.write_file("main.js", b"require('./native.node');", false)
        .unwrap();
    let mut asar_bytes = Vec::new();
    aw.finalize(&mut asar_bytes).unwrap();
    std::fs::write(el_dir.join("resources/app.asar"), asar_bytes).unwrap();

    let unpacked_dir = el_dir.join("resources/app.asar.unpacked");
    std::fs::create_dir_all(&unpacked_dir).unwrap();
    std::fs::write(
        unpacked_dir.join("native.node"),
        SyntheticPeBuilder::pe32_plus().build(),
    )
    .unwrap();

    let out_dir = tmp.path().join("out_bad_el");
    std::fs::create_dir_all(&out_dir).unwrap();
    let err = convert_to_deb(
        &el_exe,
        Some(&out_dir),
        &ConvertOptions {
            engine_override: EngineOverride::Native,
            ..ConvertOptions::default()
        },
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("Windows PE native addon"),
        "expected PE .node rejection under --engine native, got: {err}"
    );

    // Under EngineOverride::Auto, Engine 1 failure cleanly cascades to WineOverlay
    let out_auto = tmp.path().join("out_bad_el_auto");
    std::fs::create_dir_all(&out_auto).unwrap();
    let auto_conv = convert_to_deb(&el_exe, Some(&out_auto), &ConvertOptions::default()).unwrap();
    assert_eq!(auto_conv.effective_engine, EngineKind::WineOverlay);
    assert!(
        auto_conv
            .warnings
            .iter()
            .any(|w| w.contains("cascading") || w.contains("falling back to Engine 2")),
        "expected fallback diagnostic warning, got: {:?}",
        auto_conv.warnings
    );
}
