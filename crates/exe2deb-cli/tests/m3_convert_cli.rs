use std::io::{Cursor, Write};
use std::process::Command;

use tempfile::TempDir;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn minimal_pe64() -> Vec<u8> {
    let mut buf = vec![0u8; 0x400];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = 0x80usize;
    buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
    buf[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes());
    buf[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    buf[pe + 20..pe + 22].copy_from_slice(&0x00F0u16.to_le_bytes());
    buf[pe + 22..pe + 24].copy_from_slice(&0x0022u16.to_le_bytes());
    buf[pe + 24..pe + 26].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
    buf[pe + 24 + 56..pe + 24 + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
    buf[pe + 24 + 60..pe + 24 + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
    buf[pe + 24 + 68..pe + 24 + 70].copy_from_slice(&2u16.to_le_bytes()); // GUI
    buf[pe + 24 + 108..pe + 24 + 112].copy_from_slice(&16u32.to_le_bytes());
    let sec = pe + 24 + 0xF0;
    buf[sec..sec + 8].copy_from_slice(b".text\0\0\0");
    buf[sec + 8..sec + 12].copy_from_slice(&4u32.to_le_bytes());
    buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
    buf[sec + 20..sec + 24].copy_from_slice(&0x400u32.to_le_bytes());
    buf[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    buf.resize(0x600, 0);
    buf
}

#[test]
fn cli_convert_valid_zip_and_flags() {
    let exe2deb = env!("CARGO_BIN_EXE_exe2deb");
    let tmp = TempDir::new().unwrap();

    let zip_path = tmp.path().join("MyApp.zip");
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        zw.start_file("MyApp.exe", SimpleFileOptions::default()).unwrap();
        zw.write_all(&minimal_pe64()).unwrap();
        zw.finish().unwrap();
    }
    std::fs::write(&zip_path, cur.into_inner()).unwrap();

    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let output = Command::new(exe2deb)
        .args([
            "convert",
            zip_path.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--name",
            "___MyApp!!2026",
            "--version",
            "v1.2.3_rc1",
            "--virtual-desktop",
            "1280x720",
            "--uri-scheme",
            "myapp",
            "--dx-tier",
            "wined3d",
            "--runtime-slot",
            "wine-9",
            "--com-ports",
            "COM1=/dev/ttyUSB0",
            "--dpi",
            "144",
            "--no-auto-update",
            "--compression",
            "zstd",
        ])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );

    let debs: Vec<_> = std::fs::read_dir(&out_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "deb"))
        .collect();
    assert_eq!(debs.len(), 1);
    exe2deb_core::deb::verify_deb(&debs[0].path()).unwrap();
}

#[test]
fn cli_convert_rejects_invalid_flags_and_conflicts_cleanly() {
    let exe2deb = env!("CARGO_BIN_EXE_exe2deb");
    let tmp = TempDir::new().unwrap();
    let pe_path = tmp.path().join("Test.exe");
    std::fs::write(&pe_path, minimal_pe64()).unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let bad_cases: Vec<Vec<&str>> = vec![
        vec!["--arch", "mips64el"],
        vec!["--virtual-desktop", "invalid_res"],
        vec!["--virtual-desktop", "+1280x+720"],
        vec!["--virtual-desktop", "100x100"],
        vec!["--virtual-desktop", "10000x10000"],
        vec!["--com-ports", "COM0=/dev/ttyS0"],
        vec!["--com-ports", "COM99=/dev/ttyUSB0"],
        vec!["--com-ports", "COM1=/etc/passwd"],
        vec!["--com-ports", "COM1=/dev/../../etc/shadow"],
        vec!["--com-ports", "COM1=/dev/ttyS0/"],
        vec!["--runtime-slot", ".."],
        vec!["--runtime-slot", "."],
        vec!["--runtime-slot", "foo..bar"],
        vec!["--uri-scheme", "bad scheme!"],
        vec!["--dx-tier", "vulkan99"],
        vec!["--dpi", "0"],
        vec!["--dpi", "99999"],
        vec!["--vm-profile", "--engine", "native"],
        vec!["--engine", "native"],
        vec!["--sandbox"],
    ];

    for extra in bad_cases {
        let mut args = vec![
            "convert",
            pe_path.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
        ];
        args.extend(extra.iter().copied());
        let out = Command::new(exe2deb).args(&args).output().unwrap();
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.status.success(),
            "expected failure for args {extra:?}, got success: {combined}"
        );
        assert!(
            !combined.contains("panicked at") && !combined.contains("rust_begin_unwind"),
            "panic detected for args {extra:?}: {combined}"
        );
    }

    // Confirm zero leftover .deb files on failed runs
    assert_eq!(std::fs::read_dir(&out_dir).unwrap().count(), 0);
}

#[test]
fn cli_convert_supports_vm_profile_engine_vm_and_standalone_gzip() {
    let exe2deb = env!("CARGO_BIN_EXE_exe2deb");
    let tmp = TempDir::new().unwrap();
    let pe_path = tmp.path().join("VmApp.exe");
    std::fs::write(&pe_path, minimal_pe64()).unwrap();

    let vm_dir = tmp.path().join("vm_out");
    std::fs::create_dir_all(&vm_dir).unwrap();
    let vm_out = Command::new(exe2deb)
        .args([
            "convert",
            pe_path.to_str().unwrap(),
            "-o",
            vm_dir.to_str().unwrap(),
            "--engine",
            "vm",
            "--compression",
            "gzip",
        ])
        .output()
        .unwrap();
    assert!(
        vm_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&vm_out.stderr)
    );
    let vm_debs: Vec<_> = std::fs::read_dir(&vm_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "deb"))
        .collect();
    assert_eq!(vm_debs.len(), 1);
    let ver = exe2deb_core::deb::verify_deb(&vm_debs[0].path()).unwrap();
    assert_eq!(ver.data_compression, exe2deb_core::model::CompressionKind::Gzip);
    assert!(ver.control_fields["Depends"].contains("qemu"));

    let solo_dir = tmp.path().join("solo_out");
    std::fs::create_dir_all(&solo_dir).unwrap();
    let solo_out = Command::new(exe2deb)
        .args([
            "convert",
            pe_path.to_str().unwrap(),
            "-o",
            solo_dir.to_str().unwrap(),
            "--standalone",
        ])
        .output()
        .unwrap();
    assert!(
        solo_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&solo_out.stderr)
    );
    let solo_debs: Vec<_> = std::fs::read_dir(&solo_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "deb"))
        .collect();
    assert_eq!(solo_debs.len(), 1);
    let solo_ver = exe2deb_core::deb::verify_deb(&solo_debs[0].path()).unwrap();
    assert!(!solo_ver.control_fields["Depends"].contains("exe2deb-core"));
}
