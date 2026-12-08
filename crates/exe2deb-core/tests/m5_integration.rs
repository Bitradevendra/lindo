#[path = "../../../tests/fixtures/mod.rs"]
mod fixtures;

use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use exe2deb_core::Exe2DebError;
use exe2deb_core::analyzer::pe::{analyze_pe_bytes, classify_bytes};
use exe2deb_core::analyzer::runtime_detect::DOTNET_BUNDLE_SIG;
use exe2deb_core::analyzer::{inspect_bytes_with_options, inspect_path};
use exe2deb_core::engines::cascade::convert_to_deb;
use exe2deb_core::engines::{ConvertOptions, EngineOverride, validate_convert_options};
use exe2deb_core::model::{AppManifest, BinaryArch, BinaryFormat, BundledRuntime, EngineKind};
use exe2deb_core::unpacker::render_install_reg;
use exe2deb_core::unpacker::sandbox::{
    SandboxConfig, SandboxExecOutcome, SandboxRunner, SandboxToolPaths, XvfbSession,
    capture_in_sandbox_with_runner, diff_and_collect_drive_c, diff_wine_registry,
    parse_wine_reg_hive, snapshot_drive_c, snapshot_wine_registry,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use fixtures::pe_builder::{SyntheticPeBuilder, VersionStringsSpec};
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
    push_u16_str(&mut buf, "Launch App");
    push_u16_str(&mut buf, relative_path);
    push_u16_str(&mut buf, working_dir);
    push_u16_str(&mut buf, arguments);
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf
}

#[test]
fn f14_wine_reg_hive_parser_diff_and_install_reg_parity() {
    let tmp = TempDir::new().unwrap();
    let base_dir = tmp.path().join("base");
    let post_dir = tmp.path().join("post");
    std::fs::create_dir_all(&base_dir).unwrap();
    std::fs::create_dir_all(&post_dir).unwrap();

    let base_sys = "\
WINE REGISTRY Version 2\n\
;; All keys relative to \\\\Machine\n\
\n\
[Software\\\\Microsoft\\\\Cryptography] 1700000000\n\
#time=1d9000000000000\n\
\"MachineGuid\"=\"00000000-0000-0000-0000-000000000001\"\n\
\n\
[Software\\\\ExistingApp] 1700000000\n\
\"KeepSame\"=\"v1\"\n";

    let post_sys = "\
WINE REGISTRY Version 2\n\
;; All keys relative to \\\\Machine\n\
\n\
[Software\\\\Microsoft\\\\Cryptography] 1700000001\n\
\"MachineGuid\"=\"99999999-9999-9999-9999-999999999999\"\n\
\n\
[Software\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\FontSubstitutes] 1700000001\n\
\"Tahoma\"=\"Liberation Sans\"\n\
\n\
[Software\\\\ExistingApp] 1700000000\n\
\"KeepSame\"=\"v1\"\n\
\n\
[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\AcmeApp] 1700000002\n\
\"DisplayName\"=\"Acme Studio\"\n\
\"DisplayVersion\"=\"3.4.5\"\n\
\n\
[Software\\\\Acme\\\\Config] 1700000002\n\
@=\"DefaultVal\"\n\
\"a=b\"=\"c\\\"d\"\n\
\"Flags\"=dword:0000002a\n\
\"BigNum\"=hex(b):01,00,00,00,00,00,00,00\n\
\"Blob\"=hex:de,ad,\\\n  be,ef\n\
\"ExpandPath\"=str(2):\"C:\\\\Program Files\\\\Acme\"\n\
\"MultiStr7\"=str(7):\"Alpha\\0Beta\\0\"\n\
\"Paths\"=hex(7):61,00,00,00,62,00,00,00,00,00\n\
\n\
[Software\\\\Evil]\\n[Injected] 1700000002\n\
\"Bad\"=\"1\"\n";

    let post_user = "\
WINE REGISTRY Version 2\n\
[Software\\\\Wine\\\\Temporary] 1700000001\n\
\"Tmp\"=\"noise\"\n\
[Control Panel\\\\Desktop] 1700000001\n\
\"LogPixels\"=dword:00000090\n\
[Software\\\\AcmeUser] 1700000002\n\
\"Theme\"=\"dark\"\n";

    let post_userdef = "\
WINE REGISTRY Version 2\n\
[Software\\\\AcmeDefault] 1700000002\n\
\"FirstRun\"=dword:00000001\n";

    std::fs::write(base_dir.join("system.reg"), base_sys).unwrap();
    std::fs::write(base_dir.join("user.reg"), "WINE REGISTRY Version 2\n").unwrap();
    std::fs::write(post_dir.join("system.reg"), post_sys).unwrap();
    std::fs::write(post_dir.join("user.reg"), post_user).unwrap();
    std::fs::write(post_dir.join("userdef.reg"), post_userdef).unwrap();

    let parsed_userdef = parse_wine_reg_hive("HKU", post_userdef);
    assert_eq!(parsed_userdef.len(), 1);
    assert_eq!(parsed_userdef[0].subkey, r".DEFAULT\Software\AcmeDefault");

    let snap_base = snapshot_wine_registry(&base_dir).unwrap();
    let snap_post = snapshot_wine_registry(&post_dir).unwrap();
    let (delta, u_name, u_ver) = diff_wine_registry(&snap_base, &snap_post);

    assert_eq!(u_name.as_deref(), Some("Acme Studio"));
    assert_eq!(u_ver.as_deref(), Some("3.4.5"));

    // Baseline unchanged & Wine noise keys excluded
    assert!(!delta.iter().any(|e| e.subkey.contains("Cryptography")));
    assert!(!delta.iter().any(|e| e.subkey.contains("FontSubstitutes")));
    assert!(!delta.iter().any(|e| e.subkey.contains("Temporary")));
    assert!(!delta.iter().any(|e| e.value_name.as_deref() == Some("KeepSame")));
    assert!(!delta.iter().any(|e| e.subkey.contains("Injected")));

    let rendered = render_install_reg(&delta, Some(120), true, u_name.as_deref());
    assert!(rendered.starts_with("Windows Registry Editor Version 5.00"));
    assert!(rendered.contains("[HKEY_LOCAL_MACHINE\\Software\\Acme\\Config]"));
    assert!(rendered.contains("@=\"DefaultVal\""));
    assert!(rendered.contains("\"a=b\"=\"c\\\"d\""));
    assert!(rendered.contains("\"Flags\"=dword:0000002a"));
    assert!(rendered.contains("\"BigNum\"=hex(b):01,00,00,00,00,00,00,00"));
    assert!(rendered.contains("\"Blob\"=hex:de,ad,be,ef"));
    assert!(rendered.contains("\"ExpandPath\"=hex(2):43,00,3a,00,5c,00,50,00,72,00,6f,00,67,00,72,00,61,00,6d,00,20,00,46,00,69,00,6c,00,65,00,73,00,5c,00,41,00,63,00,6d,00,65,00,00,00"));
    assert!(rendered.contains("\"MultiStr7\"=hex(7):41,00,6c,00,70,00,68,00,61,00,00,00,42,00,65,00,74,00,61,00,00,00,00,00"));
    assert!(rendered.contains("\"Paths\"=hex(7):61,00,00,00,62,00,00,00,00,00"));
    assert!(rendered.contains("[HKEY_CURRENT_USER\\Software\\AcmeUser]"));
    assert!(rendered.contains("[HKEY_USERS\\.DEFAULT\\Software\\AcmeDefault]"));
    assert!(!rendered.contains("[Injected]"));
}

#[test]
fn f14_drive_c_fs_diff_normalization_symlink_rejection_and_lnk_mining() {
    let tmp = TempDir::new().unwrap();
    let base_c = tmp.path().join("base_drive_c");
    let post_c = tmp.path().join("post_drive_c");
    let dest_dir = tmp.path().join("collected");

    for root in [&base_c, &post_c] {
        std::fs::create_dir_all(root.join("Program Files/AcmeApp")).unwrap();
        std::fs::create_dir_all(root.join("users/alice/AppData/Local/Temp")).unwrap();
        std::fs::create_dir_all(root.join("ProgramData/Microsoft/Windows/Start Menu/Programs"))
            .unwrap();
        std::fs::write(root.join("Program Files/common.dll"), b"baseline").unwrap();
    }

    let base_snap = snapshot_drive_c(&base_c).unwrap();

    // Post install files + noise + uninstaller + .lnk
    let acme_exe = SyntheticPeBuilder::pe32_plus().build();
    std::fs::write(post_c.join("Program Files/AcmeApp/Acme.exe"), &acme_exe).unwrap();
    std::fs::write(post_c.join("Program Files/AcmeApp/unins000.exe"), &acme_exe).unwrap();
    std::fs::write(
        post_c.join("users/alice/AppData/Local/Temp/noise.tmp"),
        b"temp-junk",
    )
    .unwrap();
    std::fs::create_dir_all(post_c.join("ProgramData/Microsoft/Windows/WER")).unwrap();
    std::fs::write(
        post_c.join("ProgramData/Microsoft/Windows/WER/report.wer"),
        b"Version=1\nEventType=APPCRASH\n",
    )
    .unwrap();
    let lnk_bytes = build_synthetic_lnk(
        r"C:\Program Files\AcmeApp\Acme.exe",
        r"Acme.exe",
        r"C:\Program Files\AcmeApp",
        "--profile \"demo\" --silent",
    );
    std::fs::write(
        post_c.join("ProgramData/Microsoft/Windows/Start Menu/Programs/Acme.lnk"),
        lnk_bytes,
    )
    .unwrap();

    #[cfg(unix)]
    {
        let secret = tmp.path().join("secret.txt");
        std::fs::write(&secret, b"do-not-leak").unwrap();
        std::os::unix::fs::symlink(
            &secret,
            post_c.join("Program Files/AcmeApp/escape_symlink.txt"),
        )
        .unwrap();
    }

    let collected = diff_and_collect_drive_c(&post_c, &base_snap, &dest_dir, None).unwrap();
    assert_eq!(collected.folder_name_hint.as_deref(), Some("AcmeApp"));
    assert!(collected.extracted_files.contains(&PathBuf::from("Acme.exe")));
    assert!(!collected.extracted_files.iter().any(|p| p.to_string_lossy().contains("common.dll")));
    assert!(!collected.extracted_files.iter().any(|p| p.to_string_lossy().contains("noise.tmp")));
    assert!(!collected.extracted_files.iter().any(|p| p.to_string_lossy().to_ascii_lowercase().contains("report.wer")));
    assert!(!dest_dir.join("escape_symlink.txt").exists());
    assert_eq!(collected.primary_entrypoint.as_deref(), Some(Path::new("Acme.exe")));
    assert_eq!(collected.shortcuts.len(), 1);
    assert_eq!(collected.shortcuts[0].args, vec!["--profile", "demo", "--silent"]);
}

struct MockXvfbSession(u32);
impl XvfbSession for MockXvfbSession {
    fn display(&self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy)]
enum MockScenario {
    CascadeSecondAttempt,
    SignalKilledFirstAttempt,
    StubDelayedPayload,
    InteractiveFallback { electron: bool },
}

struct MockSandboxRunner {
    scenario: MockScenario,
    pe_bytes: Vec<u8>,
    asar_bytes: Vec<u8>,
    calls: Mutex<Vec<Vec<String>>>,
}

impl SandboxRunner for MockSandboxRunner {
    fn start_xvfb(&self, _xvfb_bin: &Path, display: u32) -> exe2deb_core::Result<Box<dyn XvfbSession>> {
        Ok(Box::new(MockXvfbSession(display)))
    }

    fn run_wine_command(
        &self,
        _wine_bin: &Path,
        _wineserver_bin: Option<&Path>,
        prefix_dir: &Path,
        _display: Option<u32>,
        _winearch: &str,
        args: &[String],
        _timeout: Duration,
    ) -> exe2deb_core::Result<SandboxExecOutcome> {
        self.calls.lock().unwrap().push(args.to_vec());

        if args.first().map(String::as_str) == Some("wineboot") {
            std::fs::create_dir_all(prefix_dir.join("drive_c/Program Files")).unwrap();
            std::fs::create_dir_all(prefix_dir.join("drive_c/ProgramData/Microsoft/Windows/Start Menu/Programs")).unwrap();
            std::fs::write(prefix_dir.join("system.reg"), "WINE REGISTRY Version 2\n").unwrap();
            std::fs::write(prefix_dir.join("user.reg"), "WINE REGISTRY Version 2\n").unwrap();
            return Ok(SandboxExecOutcome {
                exit_code: Some(0),
                timed_out: false,
                stdout: String::new(),
                stderr: String::new(),
            });
        }

        let flags = &args[1..];
        match self.scenario {
            MockScenario::CascadeSecondAttempt => {
                if flags.iter().any(|f| f == "/S") {
                    // Failed first attempt writes stray residue that must NOT leak into attempt 2!
                    std::fs::create_dir_all(prefix_dir.join("drive_c/Program Files/StrayFail"))
                        .unwrap();
                    std::fs::write(
                        prefix_dir.join("drive_c/Program Files/StrayFail/residue.txt"),
                        b"bad",
                    )
                    .unwrap();
                    return Ok(SandboxExecOutcome {
                        exit_code: Some(1),
                        timed_out: false,
                        stdout: String::new(),
                        stderr: "unsupported flag /S".to_string(),
                    });
                }
                if flags.iter().any(|f| f == "/VERYSILENT") {
                    let app_dir = prefix_dir.join("drive_c/Program Files/MockApp");
                    std::fs::create_dir_all(&app_dir).unwrap();
                    std::fs::write(app_dir.join("MockApp.exe"), &self.pe_bytes).unwrap();
                    let lnk = build_synthetic_lnk(
                        r"C:\Program Files\MockApp\MockApp.exe",
                        "MockApp.exe",
                        r"C:\Program Files\MockApp",
                        "--mock-arg",
                    );
                    std::fs::write(
                        prefix_dir.join("drive_c/ProgramData/Microsoft/Windows/Start Menu/Programs/MockApp.lnk"),
                        lnk,
                    )
                    .unwrap();
                    std::fs::write(
                        prefix_dir.join("system.reg"),
                        "WINE REGISTRY Version 2\n[Software\\\\MockCorp\\\\MockApp]\n\"Installed\"=\"yes\"\n",
                    )
                    .unwrap();
                    return Ok(SandboxExecOutcome {
                        exit_code: Some(0),
                        timed_out: false,
                        stdout: String::new(),
                        stderr: String::new(),
                    });
                }
                Ok(SandboxExecOutcome {
                    exit_code: Some(1),
                    timed_out: false,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            MockScenario::SignalKilledFirstAttempt => {
                if flags.iter().any(|f| f == "/S") {
                    // Signal-killed (exit_code: None, timed_out: false) must NOT count as success
                    std::fs::create_dir_all(prefix_dir.join("drive_c/Program Files/StraySig"))
                        .unwrap();
                    std::fs::write(
                        prefix_dir.join("drive_c/Program Files/StraySig/crashed.exe"),
                        &self.pe_bytes,
                    )
                    .unwrap();
                    return Ok(SandboxExecOutcome {
                        exit_code: None,
                        timed_out: false,
                        stdout: String::new(),
                        stderr: "SIGSEGV".to_string(),
                    });
                }
                let app_dir = prefix_dir.join("drive_c/Program Files/GoodAfterSig");
                std::fs::create_dir_all(&app_dir).unwrap();
                std::fs::write(app_dir.join("GoodAfterSig.exe"), &self.pe_bytes).unwrap();
                Ok(SandboxExecOutcome {
                    exit_code: Some(0),
                    timed_out: false,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            MockScenario::StubDelayedPayload => {
                // Simulates stub/web installer where wineserver -w settles background worker files
                let app_dir = prefix_dir.join("drive_c/Program Files/WebStubApp");
                std::fs::create_dir_all(&app_dir).unwrap();
                std::fs::write(app_dir.join("WebStubApp.exe"), &self.pe_bytes).unwrap();
                Ok(SandboxExecOutcome {
                    exit_code: Some(0),
                    timed_out: false,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            MockScenario::InteractiveFallback { electron } => {
                if !flags.is_empty() {
                    return Ok(SandboxExecOutcome {
                        exit_code: None,
                        timed_out: true,
                        stdout: String::new(),
                        stderr: String::new(),
                    });
                }
                let app_dir = prefix_dir.join("drive_c/Program Files/InterApp");
                std::fs::create_dir_all(app_dir.join("resources")).unwrap();
                std::fs::write(app_dir.join("InterApp.exe"), &self.pe_bytes).unwrap();
                if electron {
                    std::fs::write(app_dir.join("resources/app.asar"), &self.asar_bytes).unwrap();
                }
                Ok(SandboxExecOutcome {
                    exit_code: Some(0),
                    timed_out: false,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }
    }
}

#[test]
fn f14_silent_flag_cascade_and_mock_runner_capture_to_deb() {
    let tmp = TempDir::new().unwrap();
    let setup_exe = tmp.path().join("Setup.exe");
    std::fs::write(&setup_exe, fixtures::build_inno_setup_exe()).unwrap();
    // Note: Inno tries /VERYSILENT first; use generic/NSIS installer so /S is tried first and fails!
    let nsis_exe = tmp.path().join("NsisSetup.exe");
    std::fs::write(&nsis_exe, fixtures::build_nsis_setup_exe()).unwrap();
    let report = inspect_path(&nsis_exe).unwrap();

    let tools = SandboxToolPaths {
        xvfb: Some(PathBuf::from("Xvfb")),
        wine: PathBuf::from("wine"),
        wineserver: Some(PathBuf::from("wineserver")),
    };
    let pe_bytes = fixtures::build_pe32_with_metadata_uac_and_icons("asInvoker", false);
    let asar_bytes = fixtures::build_minimal_asar();

    // 1. Failed /S -> succeeds on /VERYSILENT with zero StrayFail residue
    let dest1 = tmp.path().join("dest1");
    let runner1 = MockSandboxRunner {
        scenario: MockScenario::CascadeSecondAttempt,
        pe_bytes: pe_bytes.clone(),
        asar_bytes: asar_bytes.clone(),
        calls: Mutex::new(Vec::new()),
    };
    let res1 = capture_in_sandbox_with_runner(
        &nsis_exe,
        &report,
        &dest1,
        &SandboxConfig::default(),
        &tools,
        &runner1,
    )
    .unwrap();
    assert_eq!(res1.primary_entrypoint.as_deref(), Some(Path::new("MockApp.exe")));
    assert!(!dest1.join("Program Files/StrayFail/residue.txt").exists());
    assert!(res1.registry_entries.iter().any(|r| r.subkey.contains("MockApp")));
    assert_eq!(res1.shortcuts[0].args, vec!["--mock-arg"]);

    // 2. Stub/web-installer delayed payload capture
    let dest2 = tmp.path().join("dest2");
    let runner2 = MockSandboxRunner {
        scenario: MockScenario::StubDelayedPayload,
        pe_bytes: pe_bytes.clone(),
        asar_bytes: asar_bytes.clone(),
        calls: Mutex::new(Vec::new()),
    };
    let res2 = capture_in_sandbox_with_runner(
        &nsis_exe,
        &report,
        &dest2,
        &SandboxConfig::default(),
        &tools,
        &runner2,
    )
    .unwrap();
    assert_eq!(res2.primary_entrypoint.as_deref(), Some(Path::new("WebStubApp.exe")));

    // 3. All silent attempts time out -> error mentions --interactive; with allow_interactive=true -> succeeds
    let dest3 = tmp.path().join("dest3");
    let runner3 = MockSandboxRunner {
        scenario: MockScenario::InteractiveFallback { electron: true },
        pe_bytes: pe_bytes.clone(),
        asar_bytes: asar_bytes.clone(),
        calls: Mutex::new(Vec::new()),
    };
    let err = capture_in_sandbox_with_runner(
        &nsis_exe,
        &report,
        &dest3,
        &SandboxConfig::default(),
        &tools,
        &runner3,
    )
    .unwrap_err();
    assert!(err.to_string().contains("--interactive"), "{err}");

    let dest4 = tmp.path().join("dest4");
    let cfg_inter = SandboxConfig {
        allow_interactive: true,
        ..SandboxConfig::default()
    };
    let res4 = capture_in_sandbox_with_runner(
        &nsis_exe,
        &report,
        &dest4,
        &cfg_inter,
        &tools,
        &runner3,
    )
    .unwrap();
    assert!(dest4.join("resources/app.asar").is_file());
    assert_eq!(res4.backend_used, "sandbox(interactive)");

    // 4. Signal-killed first attempt (exit_code: None) is rejected as failure and does not leak
    let dest5 = tmp.path().join("dest5");
    let runner5 = MockSandboxRunner {
        scenario: MockScenario::SignalKilledFirstAttempt,
        pe_bytes,
        asar_bytes,
        calls: Mutex::new(Vec::new()),
    };
    let res5 = capture_in_sandbox_with_runner(
        &nsis_exe,
        &report,
        &dest5,
        &SandboxConfig::default(),
        &tools,
        &runner5,
    )
    .unwrap();
    assert_eq!(res5.primary_entrypoint.as_deref(), Some(Path::new("GoodAfterSig.exe")));
    assert!(!dest5.join("crashed.exe").exists());
    assert!(!dest5.join("Program Files/StraySig/crashed.exe").exists());
}

#[test]
fn f15_vm_profile_emits_qemu_rdp_guide_and_passes_deb_verify() {
    let tmp = TempDir::new().unwrap();

    // 1. Ring-0 .sys driver blocked without --vm-profile
    let sys_path = tmp.path().join("ring0_hw.sys");
    let mut sys_b = SyntheticPeBuilder::pe32_plus();
    sys_b.subsystem = 1;
    let mut sys_pe = sys_b.with_import("ntoskrnl.exe", &["IoCreateDevice"]).build();
    sys_pe.extend_from_slice(b"ntoskrnl.exe");
    std::fs::write(&sys_path, &sys_pe).unwrap();

    let blocked_dir = tmp.path().join("blocked");
    std::fs::create_dir_all(&blocked_dir).unwrap();
    assert!(convert_to_deb(&sys_path, Some(&blocked_dir), &ConvertOptions::default()).is_err());
    assert_eq!(std::fs::read_dir(&blocked_dir).unwrap().count(), 0);

    // 2. Anti-cheat PE with special ProductName characters + flags -> VmRemoteApp .deb
    let ac_path = tmp.path().join("AntiCheatClient.exe");
    let ac_pe = SyntheticPeBuilder::pe32_plus()
        .with_import("setupapi.dll", &["SetupDiGetClassDevsW"])
        .with_import("advapi32.dll", &["CreateServiceW"])
        .with_version_info(&VersionStringsSpec {
            product_name: "Acme's $VM;Tool".to_string(),
            ..VersionStringsSpec::default()
        })
        .with_text_bytes(b"vgk.sys EasyAntiCheat_EOS.sys")
        .build();
    std::fs::write(&ac_path, ac_pe).unwrap();

    let out_dir = tmp.path().join("vm_out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let opts = ConvertOptions {
        vm_profile: true,
        standalone: true,
        virtual_desktop: Some("1280x720".to_string()),
        uri_schemes: vec!["myvmapp".to_string()],
        com_ports: vec!["COM1=/dev/ttyUSB0".to_string()],
        runtime_slot: Some(" vm-kvm ".to_string()),
        ..ConvertOptions::default()
    };
    let conv = convert_to_deb(&ac_path, Some(&out_dir), &opts).unwrap();
    assert_eq!(conv.effective_engine, EngineKind::VmRemoteApp);
    assert!(conv.verify_report.control_fields["Depends"].contains("qemu-system-x86"));
    assert!(conv.verify_report.control_fields["Depends"].contains("freerdp"));
    assert!(!conv.verify_report.control_fields["Depends"].contains("exe2deb-core"));

    let pkg = &conv.deb_summary.package;
    let deb = &conv.deb_summary.output_path;

    let app_toml = String::from_utf8(
        extract_deb_file_bytes(deb, &format!("opt/exe2deb/apps/{pkg}/app.toml")).unwrap(),
    )
    .unwrap();
    let parsed_manifest: AppManifest = toml::from_str(&app_toml).unwrap();
    assert_eq!(parsed_manifest.engine, EngineKind::VmRemoteApp);
    assert_eq!(parsed_manifest.execution.runtime_slot, "vm-kvm");
    assert_eq!(
        parsed_manifest.execution.virtual_desktop.as_deref(),
        Some("1280x720")
    );

    let rdp = String::from_utf8(
        extract_deb_file_bytes(deb, &format!("opt/exe2deb/apps/{pkg}/remoteapp.rdp")).unwrap(),
    )
    .unwrap();
    assert!(rdp.contains("remoteapplicationmode:i:1"));
    assert!(rdp.contains("desktopwidth:i:1280"));
    assert!(rdp.contains("desktopheight:i:720"));

    let vm_toml = String::from_utf8(
        extract_deb_file_bytes(deb, &format!("opt/exe2deb/apps/{pkg}/vm-profile.toml")).unwrap(),
    )
    .unwrap();
    assert!(vm_toml.contains("win10-remoteapp.qcow2"));
    assert!(vm_toml.contains("detected_blockers"));

    let guide = String::from_utf8(
        extract_deb_file_bytes(deb, &format!("opt/exe2deb/apps/{pkg}/vm-guest-setup.md")).unwrap(),
    )
    .unwrap();
    assert!(guide.contains("TSAppAllowList"));
    let readme = String::from_utf8(
        extract_deb_file_bytes(deb, &format!("usr/share/doc/{pkg}/README.Debian")).unwrap(),
    )
    .unwrap();
    assert_eq!(guide, readme);

    let script = String::from_utf8(
        extract_deb_file_bytes(deb, &format!("usr/bin/{pkg}")).unwrap(),
    )
    .unwrap();
    assert!(script.starts_with("#!/bin/sh\nset -eu\n"));
    assert!(!script.contains("[["));
    assert!(!script.contains("function "));
    assert!(script.contains("/dev/kvm"));
    assert!(script.contains("-accel tcg"));
    assert!(script.contains("qemu-system-x86_64"));
    assert!(script.contains("xfreerdp"));
    assert!(script.contains("'Acme'\\''s $VM;Tool'"));
    assert!(script.contains("-serial '/dev/ttyUSB0'"));
}

#[test]
fn p1_runtime_slot_trimmed_across_all_engines() {
    let tmp = TempDir::new().unwrap();

    // Empty whitespace slot rejected
    assert!(
        validate_convert_options(&ConvertOptions {
            runtime_slot: Some("   ".to_string()),
            ..ConvertOptions::default()
        })
        .is_err()
    );

    // WineOverlay
    let pe_path = tmp.path().join("WineApp.exe");
    std::fs::write(
        &pe_path,
        fixtures::build_pe32_with_metadata_uac_and_icons("asInvoker", false),
    )
    .unwrap();
    let wine_conv = convert_to_deb(
        &pe_path,
        Some(&tmp.path().join("out_wine")),
        &ConvertOptions {
            runtime_slot: Some("  wine-9  ".to_string()),
            ..ConvertOptions::default()
        },
    )
    .unwrap();
    let wine_toml = String::from_utf8(
        extract_deb_file_bytes(
            &wine_conv.deb_summary.output_path,
            &format!("opt/exe2deb/apps/{}/app.toml", wine_conv.deb_summary.package),
        )
        .unwrap(),
    )
    .unwrap();
    let wine_manifest: AppManifest = toml::from_str(&wine_toml).unwrap();
    assert_eq!(wine_manifest.execution.runtime_slot, "wine-9");

    // Standalone legacy-i386 with surrounding spaces triggers WINEARCH=win32
    let legacy_conv = convert_to_deb(
        &pe_path,
        Some(&tmp.path().join("out_legacy")),
        &ConvertOptions {
            standalone: true,
            runtime_slot: Some("  legacy-i386  ".to_string()),
            ..ConvertOptions::default()
        },
    )
    .unwrap();
    let legacy_script = String::from_utf8(
        extract_deb_file_bytes(
            &legacy_conv.deb_summary.output_path,
            &format!("usr/bin/{}", legacy_conv.deb_summary.package),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(legacy_script.contains("WINEARCH=\"${WINEARCH:-win32}\""));

    // NativeJava
    let java_path = tmp.path().join("JavaApp.exe");
    std::fs::write(&java_path, fixtures::build_launch4j_jar_exe()).unwrap();
    let java_conv = convert_to_deb(
        &java_path,
        Some(&tmp.path().join("out_java")),
        &ConvertOptions {
            runtime_slot: Some("  java-custom  ".to_string()),
            ..ConvertOptions::default()
        },
    )
    .unwrap();
    let java_toml = String::from_utf8(
        extract_deb_file_bytes(
            &java_conv.deb_summary.output_path,
            &format!("opt/exe2deb/apps/{}/app.toml", java_conv.deb_summary.package),
        )
        .unwrap(),
    )
    .unwrap();
    let java_manifest: AppManifest = toml::from_str(&java_toml).unwrap();
    assert_eq!(java_manifest.execution.runtime_slot, "java-custom");

    // VmRemoteApp
    let vm_conv = convert_to_deb(
        &pe_path,
        Some(&tmp.path().join("out_vm")),
        &ConvertOptions {
            engine_override: EngineOverride::Vm,
            runtime_slot: Some("  vm-win11  ".to_string()),
            ..ConvertOptions::default()
        },
    )
    .unwrap();
    let vm_toml = String::from_utf8(
        extract_deb_file_bytes(
            &vm_conv.deb_summary.output_path,
            &format!("opt/exe2deb/apps/{}/app.toml", vm_conv.deb_summary.package),
        )
        .unwrap(),
    )
    .unwrap();
    let vm_manifest: AppManifest = toml::from_str(&vm_toml).unwrap();
    assert_eq!(vm_manifest.execution.runtime_slot, "vm-win11");
}

fn zlib_compress(raw: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

fn build_compressed_dotnet8_bundle(
    pure_il: bool,
    corrupt_deps_zlib: bool,
    populate_v2_header_offsets: bool,
) -> Vec<u8> {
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
        br#"{"runtimeTarget":{"name":".NETCoreApp,Version=v8.0"},"targets":{".NETCoreApp,Version=v8.0":{"App/1.0.0":{"dependencies":{"System.Windows.Forms":"8.0.0"},"runtimeTargets":{"runtimes/win-x64/native/wpfgfx_cor3.dll":{"rid":"win-x64","assetType":"native"}}}}}}"#
    };

    let dll_raw = b"MZ\x90\0DummyManagedAssembly";
    let dll_comp = zlib_compress(dll_raw);
    let deps_comp = if corrupt_deps_zlib {
        vec![0x78, 0x9C, 0xFF, 0x00, 0xDE, 0xAD]
    } else {
        zlib_compress(deps_json)
    };
    let rc_comp = zlib_compress(rc_json);

    let dll_off = buf.len() as u64;
    buf.extend_from_slice(&dll_comp);
    let deps_off = buf.len() as u64;
    buf.extend_from_slice(&deps_comp);
    let rc_off = buf.len() as u64;
    buf.extend_from_slice(&rc_comp);

    let hdr_off = buf.len() as u64;
    buf.extend_from_slice(&6u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&3u32.to_le_bytes());
    let bundle_id = b"compressed01";
    buf.push(bundle_id.len() as u8);
    buf.extend_from_slice(bundle_id);
    if populate_v2_header_offsets {
        // Poison v2+ header offsets with compressed blob offsets/sizes
        buf.extend_from_slice(&deps_off.to_le_bytes());
        buf.extend_from_slice(&(deps_comp.len() as u64).to_le_bytes());
        buf.extend_from_slice(&rc_off.to_le_bytes());
        buf.extend_from_slice(&(rc_comp.len() as u64).to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
    } else {
        for _ in 0..5 {
            buf.extend_from_slice(&0u64.to_le_bytes());
        }
    }

    let push_entry = |b: &mut Vec<u8>, off: u64, sz: u64, csz: u64, ftype: u8, path: &str| {
        b.extend_from_slice(&off.to_le_bytes());
        b.extend_from_slice(&sz.to_le_bytes());
        b.extend_from_slice(&csz.to_le_bytes());
        b.push(ftype);
        b.push(path.len() as u8);
        b.extend_from_slice(path.as_bytes());
    };
    push_entry(&mut buf, dll_off, dll_raw.len() as u64, dll_comp.len() as u64, 1, "App.dll");
    push_entry(&mut buf, deps_off, deps_json.len() as u64, deps_comp.len() as u64, 3, "App.deps.json");
    push_entry(&mut buf, rc_off, rc_json.len() as u64, rc_comp.len() as u64, 4, "App.runtimeconfig.json");

    buf.extend_from_slice(&hdr_off.to_le_bytes());
    buf.extend_from_slice(&DOTNET_BUNDLE_SIG);
    buf
}

#[test]
fn p2_dotnet_compressed_single_file_detects_winforms_wpf_and_pure_il() {
    let winforms_bytes = build_compressed_dotnet8_bundle(false, false, false);
    let rep_win = inspect_bytes_with_options(None, &winforms_bytes, false).unwrap();
    assert_eq!(rep_win.recommended_engine, EngineKind::WineOverlay);
    match rep_win.bundled_runtime {
        BundledRuntime::DotnetSingleFile {
            is_pure_il,
            windows_native_deps,
            ..
        } => {
            assert!(!is_pure_il);
            assert!(!windows_native_deps.is_empty());
        }
        other => panic!("unexpected runtime: {other:?}"),
    }

    // Non-zero v2+ header offsets pointing to compressed zlib blobs must NOT poison file-table decompression
    let poisoned_hdr_winforms = build_compressed_dotnet8_bundle(false, false, true);
    let rep_poisoned = inspect_bytes_with_options(None, &poisoned_hdr_winforms, false).unwrap();
    assert_eq!(rep_poisoned.recommended_engine, EngineKind::WineOverlay);
    match rep_poisoned.bundled_runtime {
        BundledRuntime::DotnetSingleFile {
            is_pure_il,
            target_framework,
            windows_native_deps,
            ..
        } => {
            assert!(!is_pure_il);
            assert_eq!(target_framework.as_deref(), Some("net8.0-windows"));
            assert!(!windows_native_deps.is_empty());
        }
        other => panic!("unexpected runtime: {other:?}"),
    }

    let pure_bytes = build_compressed_dotnet8_bundle(true, false, false);
    let rep_pure = inspect_bytes_with_options(None, &pure_bytes, false).unwrap();
    assert_eq!(rep_pure.recommended_engine, EngineKind::NativeDotnet);
    match rep_pure.bundled_runtime {
        BundledRuntime::DotnetSingleFile {
            is_pure_il,
            target_framework,
            ..
        } => {
            assert!(is_pure_il);
            assert_eq!(target_framework.as_deref(), Some("net8.0"));
        }
        other => panic!("unexpected runtime: {other:?}"),
    }

    // Corrupt zlib stream must not panic
    let corrupt_bytes = build_compressed_dotnet8_bundle(true, true, false);
    let rep_corrupt = inspect_bytes_with_options(None, &corrupt_bytes, false).unwrap();
    assert!(matches!(
        rep_corrupt.bundled_runtime,
        BundledRuntime::DotnetSingleFile { .. }
    ));
}

#[test]
fn p3_truncated_lt_64_byte_mz_pe_rejected_as_invalid_pe() {
    let trunc_pe = b"MZ\x90\x00PE\x00\x00\x64\x86padding_bytes_for_length";
    assert!(trunc_pe.len() < 0x40);
    let (fmt, arch) = classify_bytes(trunc_pe);
    assert_ne!(fmt, BinaryFormat::DosMz);
    assert_eq!(fmt, BinaryFormat::Pe32Plus);
    assert_eq!(arch, BinaryArch::X86_64);
    assert!(matches!(
        analyze_pe_bytes(trunc_pe),
        Err(Exe2DebError::InvalidPe(_))
    ));
    assert!(matches!(
        inspect_bytes_with_options(None, trunc_pe, false),
        Err(Exe2DebError::InvalidPe(_))
    ));

    // >= 64-byte MZ with e_lfanew pointing past EOF
    let mut trunc_eof = vec![0u8; 72];
    trunc_eof[0..2].copy_from_slice(b"MZ");
    trunc_eof[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let (fmt_eof, _) = classify_bytes(&trunc_eof);
    assert_eq!(fmt_eof, BinaryFormat::Pe32);
    assert!(matches!(
        analyze_pe_bytes(&trunc_eof),
        Err(Exe2DebError::InvalidPe(_))
    ));
    assert!(matches!(
        inspect_bytes_with_options(None, &trunc_eof, false),
        Err(Exe2DebError::InvalidPe(_))
    ));

    // >= 64-byte MZ with e_lfanew=0x40 and truncated 2-byte "PE" prefix
    let mut trunc_sig = vec![0u8; 66];
    trunc_sig[0..2].copy_from_slice(b"MZ");
    trunc_sig[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    trunc_sig[0x40..0x42].copy_from_slice(b"PE");
    let (fmt_sig, _) = classify_bytes(&trunc_sig);
    assert_eq!(fmt_sig, BinaryFormat::Pe32);
    assert!(matches!(
        analyze_pe_bytes(&trunc_sig),
        Err(Exe2DebError::InvalidPe(_))
    ));

    // Genuine < 64-byte DOS MZ stub, 128-byte DOS MZ fixture, and DOS MZ with e_cparhdr=2 still classify as DosMz
    let genuine_tiny_dos = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xFF\xFFtiny_dos_stub";
    assert!(genuine_tiny_dos.len() < 0x40);
    let (dos_fmt, _) = classify_bytes(genuine_tiny_dos);
    assert_eq!(dos_fmt, BinaryFormat::DosMz);
    let dos_rep = inspect_bytes_with_options(None, &fixtures::build_dos_mz(), false).unwrap();
    assert_eq!(dos_rep.binary_format, BinaryFormat::DosMz);
    assert_eq!(dos_rep.recommended_engine, EngineKind::DosBox);

    let mut small_hdr_dos = vec![0u8; 80];
    small_hdr_dos[0..2].copy_from_slice(b"MZ");
    small_hdr_dos[0x08..0x0A].copy_from_slice(&2u16.to_le_bytes()); // e_cparhdr = 2 (< 0x40 header)
    small_hdr_dos[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    assert_eq!(classify_bytes(&small_hdr_dos).0, BinaryFormat::DosMz);

    // Genuine DOS MZ with 0 < e_lfarlc < 0x40 and e_crlc == 0 classifies as DosMz (X86_16) -> DosBox
    let mut reloc_table_dos = vec![0u8; 80];
    reloc_table_dos[0..2].copy_from_slice(b"MZ");
    reloc_table_dos[0x06..0x08].copy_from_slice(&0u16.to_le_bytes()); // e_crlc = 0
    reloc_table_dos[0x08..0x0A].copy_from_slice(&4u16.to_le_bytes()); // e_cparhdr = 4
    reloc_table_dos[0x18..0x1A].copy_from_slice(&0x1Eu16.to_le_bytes()); // e_lfarlc = 0x1E
    reloc_table_dos[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    assert_eq!(
        classify_bytes(&reloc_table_dos),
        (BinaryFormat::DosMz, BinaryArch::X86_16)
    );
    let reloc_dos_rep = inspect_bytes_with_options(None, &reloc_table_dos, false).unwrap();
    assert_eq!(reloc_dos_rep.binary_format, BinaryFormat::DosMz);
    assert_eq!(reloc_dos_rep.arch, BinaryArch::X86_16);
    assert_eq!(reloc_dos_rep.recommended_engine, EngineKind::DosBox);
}

#[test]
fn f15_vm_launcher_forwards_lnk_args_and_guards_autosuggested_serial() {
    let tmp = TempDir::new().unwrap();

    // 1. ZIP with .lnk shortcut args converted via --engine vm forwards /app:cmd: safely
    let zip_path = tmp.path().join("VmBundle.zip");
    let mut raw_zip = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut raw_zip);
        let opt = zip::write::SimpleFileOptions::default();
        zw.start_file("bin/VmApp.exe", opt).unwrap();
        zw.write_all(&SyntheticPeBuilder::pe32_plus().build()).unwrap();
        let lnk = build_synthetic_lnk(
            r"C:\Program Files\VmBundle\bin\VmApp.exe",
            r"bin\VmApp.exe",
            "bin",
            "--fullscreen --token=abc",
        );
        zw.start_file("Play.lnk", opt).unwrap();
        zw.write_all(&lnk).unwrap();
        zw.finish().unwrap();
    }
    std::fs::write(&zip_path, raw_zip.into_inner()).unwrap();

    let out_lnk = tmp.path().join("out_lnk");
    std::fs::create_dir_all(&out_lnk).unwrap();
    let conv_lnk = convert_to_deb(
        &zip_path,
        Some(&out_lnk),
        &ConvertOptions {
            engine_override: EngineOverride::Vm,
            ..ConvertOptions::default()
        },
    )
    .unwrap();
    let script_lnk = String::from_utf8(
        extract_deb_file_bytes(
            &conv_lnk.deb_summary.output_path,
            &format!("usr/bin/{}", conv_lnk.deb_summary.package),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(script_lnk.contains("GUEST_ARGS='--fullscreen --token=abc'"));
    assert!(script_lnk.contains("\"/app:cmd:$GUEST_ARGS\""));

    // 2. PE importing SetupComm without explicit --com-ports guards /dev/ttyS0 in shell
    let com_pe_path = tmp.path().join("SerialApp.exe");
    let com_pe = SyntheticPeBuilder::pe32_plus()
        .with_import("KERNEL32.dll", &["SetupComm"])
        .build();
    std::fs::write(&com_pe_path, com_pe).unwrap();

    let out_com = tmp.path().join("out_com");
    std::fs::create_dir_all(&out_com).unwrap();
    let conv_com = convert_to_deb(
        &com_pe_path,
        Some(&out_com),
        &ConvertOptions {
            vm_profile: true,
            ..ConvertOptions::default()
        },
    )
    .unwrap();
    let script_com = String::from_utf8(
        extract_deb_file_bytes(
            &conv_com.deb_summary.output_path,
            &format!("usr/bin/{}", conv_com.deb_summary.package),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(script_com.contains("[ -c '/dev/ttyS0' ] && [ -r '/dev/ttyS0' ] && [ -w '/dev/ttyS0' ]"));
    assert!(!script_com.contains("-device e1000,netdev=net0 -serial '/dev/ttyS0'"));
}

#[test]
fn f15_vm_profile_unpacked_zip_preserves_inner_arch_com_drivers_and_version() {
    let tmp = TempDir::new().unwrap();
    let zip_path = tmp.path().join("OuterBundle.zip");

    let ver_spec = VersionStringsSpec {
        product_name: "Inner Serial Telemetry".to_string(),
        company_name: "Telemetry Corp".to_string(),
        file_version: "4.5.6.7".to_string(),
        product_version: "4.5.6.7".to_string(),
        file_description: "Inner 64-bit Serial App with Kernel Driver".to_string(),
        original_filename: "TelemetryApp.exe".to_string(),
        legal_copyright: "Copyright (C) Telemetry Corp".to_string(),
    };
    let inner_pe = SyntheticPeBuilder::pe32_plus()
        .with_import("KERNEL32.dll", &["ExitProcess", "SetupComm"])
        .with_import("ntoskrnl.exe", &["IoCreateDevice"])
        .with_version_info(&ver_spec)
        .build();

    let mut raw_zip = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut raw_zip);
        let opt = zip::write::SimpleFileOptions::default();
        zw.start_file("bin/TelemetryApp.exe", opt).unwrap();
        zw.write_all(&inner_pe).unwrap();
        zw.start_file("bin/vgk.sys", opt).unwrap();
        zw.write_all(b"MZ\x90\0vgk_dummy_driver").unwrap();
        zw.finish().unwrap();
    }
    std::fs::write(&zip_path, raw_zip.into_inner()).unwrap();

    let out_dir = tmp.path().join("out_vm");
    std::fs::create_dir_all(&out_dir).unwrap();
    let conv = convert_to_deb(
        &zip_path,
        Some(&out_dir),
        &ConvertOptions {
            vm_profile: true,
            ..ConvertOptions::default()
        },
    )
    .unwrap();

    assert_eq!(conv.effective_engine, EngineKind::VmRemoteApp);

    let app_toml_str = String::from_utf8(
        extract_deb_file_bytes(
            &conv.deb_summary.output_path,
            &format!("opt/exe2deb/apps/{}/app.toml", conv.deb_summary.package),
        )
        .unwrap(),
    )
    .unwrap();
    let manifest: AppManifest = toml::from_str(&app_toml_str).unwrap();
    assert_eq!(manifest.execution.arch, BinaryArch::X86_64);
    assert_eq!(manifest.execution.com_ports, vec!["com1".to_string()]);
    assert_eq!(manifest.package.display_name, "Inner Serial Telemetry");
    assert_eq!(manifest.package.version, "4.5.6.7");

    let vm_toml_str = String::from_utf8(
        extract_deb_file_bytes(
            &conv.deb_summary.output_path,
            &format!(
                "opt/exe2deb/apps/{}/vm-profile.toml",
                conv.deb_summary.package
            ),
        )
        .unwrap(),
    )
    .unwrap();
    let vm_val: toml::Value = toml::from_str(&vm_toml_str).unwrap();
    let blockers = vm_val
        .get("detected_blockers")
        .and_then(toml::Value::as_array)
        .expect("detected_blockers array in vm-profile.toml");
    assert!(!blockers.is_empty(), "detected_blockers should be populated: {vm_toml_str}");
    let blockers_joined = blockers
        .iter()
        .filter_map(toml::Value::as_str)
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(
        blockers_joined.contains("IMAGE_SUBSYSTEM_NATIVE/.sys")
            && blockers_joined.contains("vgk.sys"),
        "expected both Ring0SysBinary (ntoskrnl.exe) and vgk.sys in detected_blockers, got: {blockers_joined}"
    );
}
