use std::process::Command;

use exe2deb_core::deb::verify_deb;
use exe2deb_core::model::CompressionKind;
use tempfile::TempDir;

fn synthetic_elf64(e_type: u16, e_machine: u16, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    if len >= 20 {
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&e_type.to_le_bytes());
        buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    }
    buf
}

fn synthetic_elf32(e_type: u16, e_machine: u16, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    if len >= 20 {
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 1; // ELFCLASS32
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&e_type.to_le_bytes());
        buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    }
    buf
}

fn synthetic_elf64_amd64() -> Vec<u8> {
    synthetic_elf64(3, 62, 128)
}

#[test]
fn test_build_core_emits_verified_deb_across_compressions_and_flags() {
    let bin = env!("CARGO_BIN_EXE_exe2deb");
    let dir = TempDir::new().unwrap();
    let elf_path = dir.path().join("exe2deb-run");
    std::fs::write(&elf_path, synthetic_elf64_amd64()).unwrap();

    for (comp_str, comp_kind) in [
        ("xz", CompressionKind::Xz),
        ("zstd", CompressionKind::Zstd),
        ("gzip", CompressionKind::Gzip),
    ] {
        let out_dir = dir.path().join(format!("out_{comp_str}"));
        std::fs::create_dir_all(&out_dir).unwrap();

        let res = Command::new(bin)
            .args([
                "build-core",
                "-o",
                out_dir.to_str().unwrap(),
                "--run-bin",
                elf_path.to_str().unwrap(),
                "--compression",
                comp_str,
                "--wine-slot",
                "wine-9",
                "--version",
                "1.2.0",
                "--json",
            ])
            .output()
            .unwrap();

        assert!(
            res.status.success(),
            "build-core ({comp_str}) failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        let summary_json: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
        assert_eq!(summary_json["package"], "exe2deb-core");
        assert_eq!(summary_json["architecture"], "amd64");
        assert_eq!(summary_json["version"], "1.2.0");
        assert_eq!(summary_json["md5sums_verified"], true);

        let deb_path = out_dir.join("exe2deb-core.deb");
        assert!(deb_path.is_file());

        let report = verify_deb(&deb_path).unwrap();
        assert_eq!(report.package, "exe2deb-core");
        assert_eq!(report.architecture, "amd64");
        assert_eq!(report.version, "1.2.0");
        assert_eq!(report.data_compression, comp_kind);
        assert!(report.md5sums_verified);
        assert!(report.data_files.contains(&"usr/bin/exe2deb-run".to_string()));
        assert!(
            report
                .data_files
                .contains(&"opt/exe2deb-core/core.toml".to_string())
        );
        assert!(
            report
                .data_files
                .contains(&"opt/exe2deb-core/share/init-base.sh".to_string())
        );
        assert!(
            report
                .data_files
                .contains(&"usr/share/doc/exe2deb-core/copyright".to_string())
        );
        assert!(
            report
                .data_files
                .contains(&"usr/share/lintian/overrides/exe2deb-core".to_string())
        );
        assert!(report.control_files.contains(&"postinst".to_string()));
        assert!(report.control_files.contains(&"prerm".to_string()));
        assert!(report.control_files.contains(&"postrm".to_string()));
    }
}

#[test]
fn test_build_core_rejects_invalid_run_bin_and_blocker_paths_without_panic() {
    let bin = env!("CARGO_BIN_EXE_exe2deb");
    let dir = TempDir::new().unwrap();

    // Missing --run-bin
    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let missing = Command::new(bin)
        .args([
            "build-core",
            "-o",
            out_dir.to_str().unwrap(),
            "--run-bin",
            dir.path().join("missing_elf").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(!String::from_utf8_lossy(&missing.stderr).contains("panicked at"));

    // Windows PE binary passed to --run-bin
    let fake_pe = dir.path().join("fake.exe");
    std::fs::write(&fake_pe, b"MZ\x90\x00PE\x00\x000123456789abcdef").unwrap();
    let pe_res = Command::new(bin)
        .args([
            "build-core",
            "-o",
            out_dir.to_str().unwrap(),
            "--run-bin",
            fake_pe.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!pe_res.status.success());
    let pe_err = String::from_utf8_lossy(&pe_res.stderr);
    assert!(!pe_err.contains("panicked at"));
    assert!(pe_err.contains("Windows PE"));

    // Blocker regular file ancestor (T2-UF13-01)
    let blocker = dir.path().join("blocker_file");
    std::fs::write(&blocker, b"x").unwrap();
    let elf_path = dir.path().join("exe2deb-run");
    std::fs::write(&elf_path, synthetic_elf64_amd64()).unwrap();
    let blocked = Command::new(bin)
        .args([
            "build-core",
            "-o",
            blocker.join("core.deb").to_str().unwrap(),
            "--run-bin",
            elf_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!blocked.status.success());
    assert!(!String::from_utf8_lossy(&blocked.stderr).contains("panicked at"));
}

#[test]
fn test_build_core_autodiscovers_musl_run_bin_from_cargo_target_dir_and_output_alias() {
    let bin = env!("CARGO_BIN_EXE_exe2deb");
    let dir = TempDir::new().unwrap();
    let fake_target = dir.path().join("target_root");
    let musl_release = fake_target.join("x86_64-unknown-linux-musl/release");
    std::fs::create_dir_all(&musl_release).unwrap();
    std::fs::write(musl_release.join("exe2deb-run"), synthetic_elf64_amd64()).unwrap();

    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let res = Command::new(bin)
        .args(["build-core", "--output", out_dir.to_str().unwrap()])
        .env("CARGO_TARGET_DIR", &fake_target)
        .env_remove("EXE2DEB_RUN_BIN")
        .output()
        .unwrap();
    assert!(
        res.status.success(),
        "build-core auto-discovery via CARGO_TARGET_DIR failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let deb_path = out_dir.join("exe2deb-core.deb");
    assert!(deb_path.is_file());
    let report = verify_deb(&deb_path).unwrap();
    assert_eq!(report.package, "exe2deb-core");
    assert!(report.data_files.contains(&"usr/bin/exe2deb-run".to_string()));
}

#[test]
fn test_build_core_accepts_arm64_i386_and_trims_wine_slot_and_rejects_bad_elfs() {
    let bin = env!("CARGO_BIN_EXE_exe2deb");
    let dir = TempDir::new().unwrap();

    // Valid 64-byte arm64 ELF64 + untrimmed --wine-slot " default "
    let arm64_elf = dir.path().join("exe2deb-run-arm64");
    std::fs::write(&arm64_elf, synthetic_elf64(3, 183, 64)).unwrap();
    let arm64_out = dir.path().join("out_arm64");
    std::fs::create_dir_all(&arm64_out).unwrap();
    let arm64_res = Command::new(bin)
        .args([
            "build-core",
            "-o",
            arm64_out.to_str().unwrap(),
            "--arch",
            "arm64",
            "--wine-slot",
            " default ",
            "--run-bin",
            arm64_elf.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        arm64_res.status.success(),
        "arm64 build-core failed: {}",
        String::from_utf8_lossy(&arm64_res.stderr)
    );
    let arm64_report = verify_deb(&arm64_out.join("exe2deb-core.deb")).unwrap();
    assert_eq!(arm64_report.architecture, "arm64");
    assert!(arm64_report.md5sums_verified);

    // Valid 52-byte i386 ELF32
    let i386_elf = dir.path().join("exe2deb-run-i386");
    std::fs::write(&i386_elf, synthetic_elf32(2, 3, 52)).unwrap();
    let i386_out = dir.path().join("out_i386");
    std::fs::create_dir_all(&i386_out).unwrap();
    let i386_res = Command::new(bin)
        .args([
            "build-core",
            "-o",
            i386_out.to_str().unwrap(),
            "--arch",
            "i386",
            "--run-bin",
            i386_elf.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        i386_res.status.success(),
        "i386 build-core failed: {}",
        String::from_utf8_lossy(&i386_res.stderr)
    );
    let i386_report = verify_deb(&i386_out.join("exe2deb-core.deb")).unwrap();
    assert_eq!(i386_report.architecture, "i386");
    assert!(i386_report.md5sums_verified);

    // Arch mismatches must fail cleanly without panic
    for (elf_path, arch) in [(&arm64_elf, "i386"), (&i386_elf, "amd64")] {
        let mismatch_out = dir.path().join(format!("mismatch_{arch}"));
        std::fs::create_dir_all(&mismatch_out).unwrap();
        let res = Command::new(bin)
            .args([
                "build-core",
                "-o",
                mismatch_out.to_str().unwrap(),
                "--arch",
                arch,
                "--run-bin",
                elf_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!res.status.success(), "mismatch {arch} should fail");
        assert!(!String::from_utf8_lossy(&res.stderr).contains("panicked at"));
    }

    // Truncated ELFs, non-executable e_type, 18B #! script, and "--wine-slot ."
    let neg_out = dir.path().join("neg_out");
    std::fs::create_dir_all(&neg_out).unwrap();
    for (name, bytes, arch) in [
        ("trunc20.elf", synthetic_elf64(3, 62, 20), "amd64"),
        ("trunc32.elf", synthetic_elf32(3, 3, 32), "i386"),
        ("trunc51.elf", synthetic_elf32(3, 3, 51), "i386"),
        ("trunc63.elf", synthetic_elf64(3, 62, 63), "amd64"),
        ("et_none64.elf", synthetic_elf64(0, 62, 64), "amd64"),
        ("et_rel64.elf", synthetic_elf64(1, 62, 64), "amd64"),
        ("et_core64.elf", synthetic_elf64(4, 62, 64), "amd64"),
        ("script18.sh", b"#!/bin/sh\necho hi\n".to_vec(), "amd64"),
    ] {
        let p = dir.path().join(name);
        std::fs::write(&p, bytes).unwrap();
        let res = Command::new(bin)
            .args([
                "build-core",
                "-o",
                neg_out.to_str().unwrap(),
                "--arch",
                arch,
                "--run-bin",
                p.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!res.status.success(), "{name} should be rejected");
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(!stderr.contains("panicked at"), "{name} panicked: {stderr}");
        if name == "script18.sh" {
            assert!(stderr.contains("script (#!)"), "{stderr}");
        }
    }

    // Crafted 64-byte ELF64 with e_phoff=0, e_phnum=1 overlapping ELF header must be rejected
    let mut overlap_ph = synthetic_elf64(3, 62, 64);
    overlap_ph[32..40].copy_from_slice(&0u64.to_le_bytes());
    overlap_ph[52..54].copy_from_slice(&64u16.to_le_bytes());
    overlap_ph[54..56].copy_from_slice(&56u16.to_le_bytes());
    overlap_ph[56..58].copy_from_slice(&1u16.to_le_bytes());
    let overlap_path = dir.path().join("overlap_ph.elf");
    std::fs::write(&overlap_path, overlap_ph).unwrap();
    let overlap_res = Command::new(bin)
        .args([
            "build-core",
            "-o",
            neg_out.to_str().unwrap(),
            "--arch",
            "amd64",
            "--run-bin",
            overlap_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!overlap_res.status.success());
    let overlap_err = String::from_utf8_lossy(&overlap_res.stderr);
    assert!(!overlap_err.contains("panicked at"));
    assert!(overlap_err.contains("e_phoff"), "{overlap_err}");

    let dot_slot = Command::new(bin)
        .args([
            "build-core",
            "-o",
            neg_out.to_str().unwrap(),
            "--wine-slot",
            ".",
            "--run-bin",
            arm64_elf.to_str().unwrap(),
            "--arch",
            "arm64",
        ])
        .output()
        .unwrap();
    assert!(!dot_slot.status.success());
    assert!(!String::from_utf8_lossy(&dot_slot.stderr).contains("panicked at"));
}
