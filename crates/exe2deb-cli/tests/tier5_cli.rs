use std::process::Command;

use exe2deb_core::deb::verify_deb;
use tempfile::TempDir;

fn synthetic_elf32_armhf() -> Vec<u8> {
    let mut buf = vec![0u8; 128];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 1; // ELFCLASS32
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&40u16.to_le_bytes()); // EM_ARM
    buf[40..42].copy_from_slice(&52u16.to_le_bytes()); // e_ehsize
    buf
}

#[test]
fn gap14_build_core_accepts_armhf_elf() {
    let bin = env!("CARGO_BIN_EXE_exe2deb");
    let dir = TempDir::new().unwrap();
    let armhf_bin = dir.path().join("exe2deb-run-armhf");
    std::fs::write(&armhf_bin, synthetic_elf32_armhf()).unwrap();

    let out_dir = dir.path().join("out_armhf");
    std::fs::create_dir_all(&out_dir).unwrap();
    let res = Command::new(bin)
        .args([
            "build-core",
            "--arch",
            "armhf",
            "--run-bin",
            armhf_bin.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        res.status.success(),
        "build-core --arch armhf failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let report = verify_deb(&out_dir.join("exe2deb-core.deb")).unwrap();
    assert_eq!(report.architecture, "armhf");
}
