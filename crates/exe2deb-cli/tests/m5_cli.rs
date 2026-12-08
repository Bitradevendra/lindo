#[path = "../../../tests/fixtures/mod.rs"]
mod fixtures;

use std::io::{Cursor, Read};
use std::path::Path;
use std::process::Command;

use exe2deb_core::deb::verify_deb;
use exe2deb_core::model::{AppManifest, EngineKind};
use fixtures::pe_builder::SyntheticPeBuilder;
use tempfile::TempDir;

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

fn build_synthetic_lnk(
    target_path: &str,
    relative_path: &str,
    working_dir: &str,
    arguments: &str,
) -> Vec<u8> {
    let link_flags: u32 = 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x80;
    let mut buf = vec![0u8; 76];
    buf[0..4].copy_from_slice(&76u32.to_le_bytes());
    buf[4..20].copy_from_slice(&[
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x46,
    ]);
    buf[20..24].copy_from_slice(&link_flags.to_le_bytes());
    buf[60..64].copy_from_slice(&1u32.to_le_bytes());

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
    push_u16_str(&mut buf, "Launch Shim");
    push_u16_str(&mut buf, relative_path);
    push_u16_str(&mut buf, working_dir);
    push_u16_str(&mut buf, arguments);
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf
}

#[test]
fn cli_doctor_json_and_human_output_succeeds() {
    let bin = env!("CARGO_BIN_EXE_exe2deb");

    let json_out = Command::new(bin)
        .args(["doctor", "--json"])
        .env("EXE2DEB_DOCTOR_SKIP_WSL", "1")
        .output()
        .unwrap();
    assert!(
        json_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let val: serde_json::Value =
        serde_json::from_slice(&json_out.stdout).expect("valid doctor JSON");
    assert!(val.get("os").is_some());
    assert!(val.get("arch").is_some());
    assert!(val.get("builtin_capabilities").is_some());
    assert!(val.get("host_readiness").is_some());
    assert!(val.get("engines").is_some());

    let tools = val["tools"].as_array().expect("tools array");
    let tool_names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(|v| v.as_str()))
        .collect();
    for expected in [
        "7z",
        "innoextract",
        "msiextract",
        "cabextract",
        "unshield",
        "upx",
        "wine",
        "wine64",
        "wineserver",
        "winepath",
        "dosbox",
        "Xvfb",
        "qemu-system-x86_64",
        "xfreerdp",
        "dpkg-deb",
        "lintian",
        "desktop-file-validate",
        "fuse-overlayfs",
        "chattr",
        "ciopfs",
    ] {
        assert!(
            tool_names.contains(&expected),
            "missing tool probe '{expected}' in {tool_names:?}"
        );
    }

    let human_out = Command::new(bin)
        .args(["doctor"])
        .env("EXE2DEB_DOCTOR_SKIP_WSL", "1")
        .output()
        .unwrap();
    assert!(human_out.status.success());
    let text = String::from_utf8_lossy(&human_out.stdout);
    assert!(text.contains("exe2deb Doctor Diagnostics"));
    assert!(text.contains("Engine Readiness:"));
    assert!(text.contains("External CLI Tools"));
}

#[test]
fn cli_convert_vm_profile_and_trimmed_runtime_slot() {
    let bin = env!("CARGO_BIN_EXE_exe2deb");
    let tmp = TempDir::new().unwrap();
    let pe_path = tmp.path().join("VmCli.exe");
    std::fs::write(&pe_path, SyntheticPeBuilder::pe32_plus().build()).unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let out = Command::new(bin)
        .args([
            "convert",
            pe_path.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--vm-profile",
            "--runtime-slot",
            " vm-custom ",
            "--virtual-desktop",
            "1280x720",
            "--uri-scheme",
            "acmevm",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let debs: Vec<_> = std::fs::read_dir(&out_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "deb"))
        .collect();
    assert_eq!(debs.len(), 1);
    let ver = verify_deb(&debs[0].path()).unwrap();
    let pkg = &ver.package;

    let app_toml = String::from_utf8(
        extract_deb_file_bytes(&debs[0].path(), &format!("opt/exe2deb/apps/{pkg}/app.toml"))
            .unwrap(),
    )
    .unwrap();
    let manifest: AppManifest = toml::from_str(&app_toml).unwrap();
    assert_eq!(manifest.engine, EngineKind::VmRemoteApp);
    assert_eq!(manifest.execution.runtime_slot, "vm-custom");
}

#[test]
fn cli_sandbox_missing_tools_fails_cleanly_with_actionable_diagnostic() {
    let bin = env!("CARGO_BIN_EXE_exe2deb");
    let tmp = TempDir::new().unwrap();
    let pe_path = tmp.path().join("Setup.exe");
    std::fs::write(&pe_path, fixtures::build_nsis_setup_exe()).unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let out = Command::new(bin)
        .args([
            "convert",
            pe_path.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--sandbox",
        ])
        .env("PATH", "")
        .env_remove("EXE2DEB_SANDBOX_ALLOW_SHIM")
        .output()
        .unwrap();

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success());
    assert!(!combined.contains("panicked at") && !combined.contains("rust_begin_unwind"));
    let lower = combined.to_ascii_lowercase();
    assert!(
        lower.contains("wine") && lower.contains("xvfb") && lower.contains("linux"),
        "unexpected diagnostic: {combined}"
    );
    assert_eq!(std::fs::read_dir(&out_dir).unwrap().count(), 0);
}

#[test]
fn cli_sandbox_conflicting_flags_rejected() {
    let bin = env!("CARGO_BIN_EXE_exe2deb");
    let tmp = TempDir::new().unwrap();
    let pe_path = tmp.path().join("Setup.exe");
    std::fs::write(&pe_path, fixtures::build_nsis_setup_exe()).unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    for extra in [["--sandbox", "--vm-profile"], ["--sandbox", "--engine=vm"]] {
        let out = Command::new(bin)
            .args([
                "convert",
                pe_path.to_str().unwrap(),
                "-o",
                out_dir.to_str().unwrap(),
            ])
            .args(extra)
            .output()
            .unwrap();
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!out.status.success());
        assert!(!combined.contains("panicked at") && !combined.contains("rust_begin_unwind"));
        assert!(combined.to_ascii_lowercase().contains("conflict"), "{combined}");
    }
    assert_eq!(std::fs::read_dir(&out_dir).unwrap().count(), 0);
}

#[test]
fn cli_sandbox_path_shim_end_to_end_builds_verified_deb() {
    let bin = env!("CARGO_BIN_EXE_exe2deb");
    let tmp = TempDir::new().unwrap();
    let shim_dir = tmp.path().join("shims");
    std::fs::create_dir_all(&shim_dir).unwrap();

    // Prepare payload PE and .lnk for the shimmed wine installer to emit
    let inner_pe = fixtures::build_pe32_with_metadata_uac_and_icons("asInvoker", false);
    let inner_pe_src = tmp.path().join("shim_payload.exe");
    std::fs::write(&inner_pe_src, &inner_pe).unwrap();

    let inner_lnk = build_synthetic_lnk(
        r"C:\Program Files\ShimApp\ShimApp.exe",
        "ShimApp.exe",
        r"C:\Program Files\ShimApp",
        "--shim-flag",
    );
    let inner_lnk_src = tmp.path().join("shim_shortcut.lnk");
    std::fs::write(&inner_lnk_src, &inner_lnk).unwrap();

    // Compile a tiny pure-stdlib Rust shim binary that acts as Xvfb / wine / wineserver
    let shim_rs = tmp.path().join("sandbox_shim.rs");
    let shim_src = r#"
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let exe_name = std::path::Path::new(args.first().map(String::as_str).unwrap_or(""))
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if exe_name == "xvfb" || args.iter().any(|a| a == "-screen") {
        std::thread::sleep(std::time::Duration::from_secs(30));
        return;
    }
    if exe_name == "wineserver" {
        return;
    }

    let prefix = PathBuf::from(std::env::var("WINEPREFIX").expect("WINEPREFIX"));
    if args.iter().any(|a| a == "wineboot") {
        let _ = std::fs::create_dir_all(prefix.join("drive_c/Program Files"));
        let _ = std::fs::create_dir_all(prefix.join("drive_c/ProgramData/Microsoft/Windows/Start Menu/Programs"));
        let _ = std::fs::create_dir_all(prefix.join("drive_c/users/Public"));
        let _ = std::fs::write(prefix.join("system.reg"), "WINE REGISTRY Version 2\n");
        let _ = std::fs::write(prefix.join("user.reg"), "WINE REGISTRY Version 2\n");
        return;
    }

    // Fail /S so cascade exercises attempt isolation and moves to /VERYSILENT
    if args.iter().any(|a| a == "/S") {
        std::process::exit(1);
    }

    let app_dir = prefix.join("drive_c/Program Files/ShimApp");
    let _ = std::fs::create_dir_all(&app_dir);
    let pe_src = std::env::var("SHIM_EXE_SRC").expect("SHIM_EXE_SRC");
    let lnk_src = std::env::var("SHIM_LNK_SRC").expect("SHIM_LNK_SRC");
    std::fs::copy(pe_src, app_dir.join("ShimApp.exe")).unwrap();
    let lnk_dir = prefix.join("drive_c/ProgramData/Microsoft/Windows/Start Menu/Programs");
    let _ = std::fs::create_dir_all(&lnk_dir);
    std::fs::copy(lnk_src, lnk_dir.join("ShimApp.lnk")).unwrap();
    std::fs::write(
        prefix.join("system.reg"),
        "WINE REGISTRY Version 2\n[Software\\\\ShimCorp\\\\ShimApp]\n\"Mode\"=\"captured\"\n",
    )
    .unwrap();
}
"#;
    std::fs::write(&shim_rs, shim_src).unwrap();

    let exe_suffix = std::env::consts::EXE_SUFFIX;
    let built_shim = shim_dir.join(format!("Xvfb{exe_suffix}"));
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let rc_out = Command::new(&rustc)
        .args([
            shim_rs.to_str().unwrap(),
            "-O",
            "-o",
            built_shim.to_str().unwrap(),
        ])
        .output()
        .expect("compile sandbox shim with rustc");
    assert!(
        rc_out.status.success(),
        "rustc shim failed: {}",
        String::from_utf8_lossy(&rc_out.stderr)
    );

    std::fs::copy(&built_shim, shim_dir.join(format!("wine{exe_suffix}"))).unwrap();
    std::fs::copy(&built_shim, shim_dir.join(format!("wineserver{exe_suffix}"))).unwrap();

    let nsis_path = tmp.path().join("ShimSetup.exe");
    std::fs::write(&nsis_path, fixtures::build_nsis_setup_exe()).unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let sep = if cfg!(windows) { ";" } else { ":" };
    let old_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}{}{}", shim_dir.display(), sep, old_path);

    let conv_out = Command::new(bin)
        .args([
            "convert",
            nsis_path.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--sandbox",
        ])
        .env("PATH", new_path)
        .env("EXE2DEB_SANDBOX_ALLOW_SHIM", "1")
        .env("EXE2DEB_SANDBOX_TIMEOUT_SECS", "10")
        .env("SHIM_EXE_SRC", &inner_pe_src)
        .env("SHIM_LNK_SRC", &inner_lnk_src)
        .output()
        .unwrap();

    assert!(
        conv_out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&conv_out.stdout),
        String::from_utf8_lossy(&conv_out.stderr)
    );

    let debs: Vec<_> = std::fs::read_dir(&out_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "deb"))
        .collect();
    assert_eq!(debs.len(), 1);
    let ver = verify_deb(&debs[0].path()).unwrap();
    let pkg = &ver.package;

    let app_toml = String::from_utf8(
        extract_deb_file_bytes(&debs[0].path(), &format!("opt/exe2deb/apps/{pkg}/app.toml"))
            .unwrap(),
    )
    .unwrap();
    let manifest: AppManifest = toml::from_str(&app_toml).unwrap();
    assert_eq!(manifest.execution.entrypoint, "files/ShimApp.exe");
    assert_eq!(manifest.execution.args, vec!["--shim-flag"]);

    let install_reg = String::from_utf8(
        extract_deb_file_bytes(
            &debs[0].path(),
            &format!("opt/exe2deb/apps/{pkg}/install.reg"),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(install_reg.contains("[HKEY_LOCAL_MACHINE\\Software\\ShimCorp\\ShimApp]"));
    assert!(install_reg.contains("\"Mode\"=\"captured\""));

    // Interactive fallback when static unpack returns Ok with primary_entrypoint == None (ZipSfx with only readme.txt)
    let zip_sfx_path = tmp.path().join("NoExeZipSfx.exe");
    std::fs::write(&zip_sfx_path, fixtures::build_zip_sfx_exe()).unwrap();
    let inter_out = tmp.path().join("inter_out");
    std::fs::create_dir_all(&inter_out).unwrap();
    let sep = if cfg!(windows) { ";" } else { ":" };
    let old_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}{}{}", shim_dir.display(), sep, old_path);
    let inter_conv = Command::new(bin)
        .args([
            "convert",
            zip_sfx_path.to_str().unwrap(),
            "-o",
            inter_out.to_str().unwrap(),
            "--interactive",
        ])
        .env("PATH", new_path)
        .env("EXE2DEB_SANDBOX_ALLOW_SHIM", "1")
        .env("EXE2DEB_SANDBOX_TIMEOUT_SECS", "10")
        .env("SHIM_EXE_SRC", &inner_pe_src)
        .env("SHIM_LNK_SRC", &inner_lnk_src)
        .output()
        .unwrap();
    assert!(
        inter_conv.status.success(),
        "interactive fallback on Ok(primary_entrypoint=None) failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&inter_conv.stdout),
        String::from_utf8_lossy(&inter_conv.stderr)
    );
}

#[test]
fn cli_p3_truncated_pe_and_f15_vm_args_and_serial_guard() {
    use std::io::Write;
    let bin = env!("CARGO_BIN_EXE_exe2deb");
    let tmp = TempDir::new().unwrap();

    // 1. P3: >= 0x40 truncated PE files rejected cleanly by inspect
    let mut trunc_eof = vec![0u8; 72];
    trunc_eof[0..2].copy_from_slice(b"MZ");
    trunc_eof[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let trunc_eof_path = tmp.path().join("trunc_eof.exe");
    std::fs::write(&trunc_eof_path, trunc_eof).unwrap();
    let r1 = Command::new(bin)
        .args(["inspect", trunc_eof_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(!r1.status.success());

    let mut trunc_sig = vec![0u8; 66];
    trunc_sig[0..2].copy_from_slice(b"MZ");
    trunc_sig[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    trunc_sig[0x40..0x42].copy_from_slice(b"PE");
    let trunc_sig_path = tmp.path().join("trunc_sig.exe");
    std::fs::write(&trunc_sig_path, trunc_sig).unwrap();
    let r2 = Command::new(bin)
        .args(["inspect", trunc_sig_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(!r2.status.success());

    // 2. F15: --engine vm forwards .lnk args and guards auto-suggested SetupComm serial port
    let zip_path = tmp.path().join("VmArgs.zip");
    let mut raw_zip = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut raw_zip);
        let opt = zip::write::SimpleFileOptions::default();
        zw.start_file("bin/VmApp.exe", opt).unwrap();
        zw.write_all(
            &SyntheticPeBuilder::pe32_plus()
                .with_import("KERNEL32.dll", &["SetupComm"])
                .build(),
        )
        .unwrap();
        let lnk = build_synthetic_lnk(
            r"C:\Program Files\VmArgs\bin\VmApp.exe",
            r"bin\VmApp.exe",
            "bin",
            "--fullscreen --token=abc",
        );
        zw.start_file("Play.lnk", opt).unwrap();
        zw.write_all(&lnk).unwrap();
        zw.finish().unwrap();
    }
    std::fs::write(&zip_path, raw_zip.into_inner()).unwrap();

    let out_dir = tmp.path().join("vm_out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let conv = Command::new(bin)
        .args([
            "convert",
            zip_path.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--engine",
            "vm",
        ])
        .output()
        .unwrap();
    assert!(
        conv.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&conv.stderr)
    );
    let deb_path = std::fs::read_dir(&out_dir)
        .unwrap()
        .flatten()
        .find(|e| e.path().extension().is_some_and(|x| x == "deb"))
        .unwrap()
        .path();
    let ver = verify_deb(&deb_path).unwrap();
    let script = String::from_utf8(
        extract_deb_file_bytes(&deb_path, &format!("usr/bin/{}", ver.package)).unwrap(),
    )
    .unwrap();
    assert!(script.contains("GUEST_ARGS='--fullscreen --token=abc'"));
    assert!(script.contains("\"/app:cmd:$GUEST_ARGS\""));

    // 3. F15: PE importing SetupComm without --com-ports guards /dev/ttyS0 in shell
    let com_pe_path = tmp.path().join("SerialCliApp.exe");
    std::fs::write(
        &com_pe_path,
        SyntheticPeBuilder::pe32_plus()
            .with_import("KERNEL32.dll", &["SetupComm"])
            .build(),
    )
    .unwrap();
    let com_out = tmp.path().join("com_out");
    std::fs::create_dir_all(&com_out).unwrap();
    let com_conv = Command::new(bin)
        .args([
            "convert",
            com_pe_path.to_str().unwrap(),
            "-o",
            com_out.to_str().unwrap(),
            "--vm-profile",
        ])
        .output()
        .unwrap();
    assert!(
        com_conv.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&com_conv.stderr)
    );
    let com_deb = std::fs::read_dir(&com_out)
        .unwrap()
        .flatten()
        .find(|e| e.path().extension().is_some_and(|x| x == "deb"))
        .unwrap()
        .path();
    let com_ver = verify_deb(&com_deb).unwrap();
    let com_script = String::from_utf8(
        extract_deb_file_bytes(&com_deb, &format!("usr/bin/{}", com_ver.package)).unwrap(),
    )
    .unwrap();
    assert!(com_script.contains("[ -c '/dev/ttyS0' ] && [ -r '/dev/ttyS0' ] && [ -w '/dev/ttyS0' ]"));
}
