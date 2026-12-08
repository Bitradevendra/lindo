use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::path::Path;

use exe2deb_core::analyzer::icons::{HICOLOR_SIZES, generate_fallback_icon};
use exe2deb_core::deb::{
    CompressionKind, CopyrightSpec, DebArtifact, DebBuilder, DebControl, DebFileEntry,
    DebFileSource, DesktopEntrySpec, MaintainerScripts, ScriptHookOptions,
    build_maintainer_scripts, copyright_deb_entry, debian_arch_from_binary,
    default_lintian_overrides, desktop_deb_entry, hicolor_icon_entries_from_pngs,
    normalize_architecture, normalize_package_name, normalize_version, parse_control,
    render_desktop_entry, serialize_control, verify_deb,
};
use exe2deb_core::model::BinaryArch;
use tempfile::TempDir;

fn base_control(pkg: &str, version: &str, arch: &str) -> DebControl {
    DebControl {
        package: pkg.to_string(),
        version: version.to_string(),
        architecture: arch.to_string(),
        maintainer: "Exe2Deb Maintainer <pkg@exe2deb.example>".to_string(),
        section: "utils".to_string(),
        priority: "optional".to_string(),
        depends: vec!["exe2deb-core".to_string()],
        recommends: Vec::new(),
        suggests: Vec::new(),
        conflicts: Vec::new(),
        homepage: Some("https://exe2deb.example".to_string()),
        description: "Test Windows app\nConverted via exe2deb.\n\nSupports Wine overlay."
            .to_string(),
    }
}

fn full_desktop_artifact(compression: CompressionKind) -> DebArtifact {
    let pkg = "acme-studio";
    let mut spec = DesktopEntrySpec::new(
        pkg,
        "Acme %U; $HOME \"Quote\"",
        "/opt/Acme %U/acme.exe",
    );
    spec.exec_args = vec!["--flag".to_string(), "arg with space".to_string()];
    spec.comment = Some("Acme %U; $HOME \"Quote\"".to_string()); // identical to Name -> omitted for 0 lint warnings
    spec.startup_wm_class = Some("AcmeLine1\nAcmeLine2".to_string());
    spec.categories = vec!["Utility".to_string(), "Graphics".to_string()];
    spec.uri_schemes = vec!["acmeauth".to_string(), "ACMEAUTH://".to_string()];

    let mut files = vec![
        DebFileEntry {
            package_path: "usr/bin/acme-studio".to_string(),
            mode: 0o755,
            contents: DebFileSource::Bytes(b"#!/bin/sh\nexec exe2deb-run launch /opt/acme-studio/app.toml \"$@\"\n".to_vec()),
        },
        DebFileEntry {
            package_path: "opt/acme-studio/app.toml".to_string(),
            mode: 0o644,
            contents: DebFileSource::Bytes(b"schema_version = 1\n".to_vec()),
        },
        desktop_deb_entry(&spec).unwrap(),
        copyright_deb_entry(&CopyrightSpec {
            package_name: pkg.to_string(),
            upstream_name: Some("Acme Studio".to_string()),
            copyright_holder: Some("Acme Inc.".to_string()),
            year: Some("2026".to_string()),
            license_name: Some("MIT".to_string()),
            license_text: Some("Permission is hereby granted, free of charge.".to_string()),
        })
        .unwrap(),
    ];

    let pngs: Vec<(u32, Vec<u8>)> = HICOLOR_SIZES
        .iter()
        .map(|&s| (s, generate_fallback_icon(s).unwrap()))
        .collect();
    files.extend(hicolor_icon_entries_from_pngs(pkg, &pngs).unwrap());

    let mut hook_opts = ScriptHookOptions::for_desktop_app(pkg);
    hook_opts.app_state_dir = Some(format!("/var/lib/exe2deb/apps/{pkg}"));
    let scripts = build_maintainer_scripts(&hook_opts).unwrap();
    let overrides = default_lintian_overrides(pkg, true, &[]).unwrap();

    DebArtifact {
        control: base_control(pkg, "1.2.3", "amd64"),
        files,
        scripts,
        compression,
        lintian_overrides: overrides,
        conffiles: vec!["/opt/acme-studio/app.toml".to_string()],
    }
}

#[test]
fn builds_full_compliant_debs_across_all_three_codecs_deterministically() {
    let tmp = TempDir::new().unwrap();
    for compression in [
        CompressionKind::Xz,
        CompressionKind::Zstd,
        CompressionKind::Gzip,
    ] {
        let out_a = tmp.path().join(format!("acme_a_{compression:?}.deb"));
        let out_b = tmp.path().join(format!("acme_b_{compression:?}.deb"));
        let artifact = full_desktop_artifact(compression);

        let sum_a = DebBuilder::build(&artifact, &out_a).unwrap();
        let sum_b = DebBuilder::build(&artifact, &out_b).unwrap();
        assert_eq!(sum_a.sha256, sum_b.sha256);
        assert_eq!(sum_a.deb_size_bytes, sum_b.deb_size_bytes);
        assert_eq!(
            std::fs::read(&out_a).unwrap(),
            std::fs::read(&out_b).unwrap(),
            "deb output must be deterministic for {compression:?}"
        );

        let report = verify_deb(&out_a).unwrap();
        assert_eq!(report.package, "acme-studio");
        assert_eq!(report.version, "1.2.3");
        assert_eq!(report.architecture, "amd64");
        assert_eq!(report.debian_binary, "2.0\n");
        assert_eq!(report.control_compression, compression);
        assert_eq!(report.data_compression, compression);
        assert!(report.md5sums_verified);
        assert!(report.warnings.is_empty(), "warnings: {:?}", report.warnings);
        assert!(
            report
                .data_files
                .contains(&"usr/share/applications/acme-studio.desktop".to_string())
        );
        assert!(
            report
                .data_files
                .contains(&"usr/share/doc/acme-studio/copyright".to_string())
        );
        assert!(
            report
                .data_files
                .contains(&"usr/share/lintian/overrides/acme-studio".to_string())
        );
        for size in HICOLOR_SIZES {
            assert!(report.data_files.contains(&format!(
                "usr/share/icons/hicolor/{size}x{size}/apps/acme-studio.png"
            )));
        }
        assert!(report.control_files.contains(&"control".to_string()));
        assert!(report.control_files.contains(&"md5sums".to_string()));
        assert!(report.control_files.contains(&"conffiles".to_string()));
        assert!(report.control_files.contains(&"postinst".to_string()));
        assert!(report.control_files.contains(&"prerm".to_string()));
        assert!(report.control_files.contains(&"postrm".to_string()));
    }
}

#[test]
fn does_not_force_desktop_file_when_caller_omits_it() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("exe2deb-core.deb");

    let artifact = DebArtifact {
        control: base_control("exe2deb-core", "0.1.0", "amd64"),
        files: vec![DebFileEntry {
            package_path: "usr/bin/exe2deb-run".to_string(),
            mode: 0o755,
            contents: DebFileSource::Bytes(b"\x7fELFdummy".to_vec()),
        }],
        scripts: MaintainerScripts::default(),
        compression: CompressionKind::Xz,
        lintian_overrides: Vec::new(),
        conffiles: Vec::new(),
    };

    DebBuilder::build(&artifact, &out).unwrap();
    let report = verify_deb(&out).unwrap();
    assert!(!report.data_files.iter().any(|p| p.ends_with(".desktop")));
    assert_eq!(report.data_files, vec!["usr/bin/exe2deb-run"]);
}

#[test]
fn supports_odd_ar_padding_zero_byte_long_paths_spaces_symlinks_and_filepath() {
    let tmp = TempDir::new().unwrap();
    let src_file = tmp.path().join("payload_from_disk.bin");
    std::fs::write(&src_file, vec![0xABu8; 65_536]).unwrap();

    let long_rel_path = format!("opt/acme/{}payload.txt", "deep_segment_".repeat(7));
    assert!(long_rel_path.len() > 100);

    let long_symlink_target = format!("{}target.txt", "nested_dir/".repeat(10));
    assert!(long_symlink_target.len() > 100);

    for compression in [
        CompressionKind::Gzip,
        CompressionKind::Xz,
        CompressionKind::Zstd,
    ] {
        for odd_len in [1usize, 3, 7] {
            let out = tmp.path().join(format!("edge_{compression:?}_{odd_len}.deb"));
            let artifact = DebArtifact {
                control: base_control("edge-pkg", "1.0.0", "x86_64"),
                files: vec![
                    DebFileEntry {
                        package_path: "opt/edge/empty.bin".to_string(),
                        mode: 0o644,
                        contents: DebFileSource::Bytes(Vec::new()),
                    },
                    DebFileEntry {
                        package_path: "opt/edge/odd.bin".to_string(),
                        mode: 0o644,
                        contents: DebFileSource::Bytes(vec![b'X'; odd_len]),
                    },
                    DebFileEntry {
                        package_path: "opt/edge/assets/my data file.txt".to_string(),
                        mode: 0o644,
                        contents: DebFileSource::Bytes(b"spaces ok\n".to_vec()),
                    },
                    DebFileEntry {
                        package_path: long_rel_path.clone(),
                        mode: 0o644,
                        contents: DebFileSource::Bytes(b"long path ok\n".to_vec()),
                    },
                    DebFileEntry {
                        package_path: "opt/edge/from_disk.bin".to_string(),
                        mode: 0o644,
                        contents: DebFileSource::FilePath(src_file.clone()),
                    },
                    DebFileEntry {
                        package_path: "opt/edge/alias".to_string(),
                        mode: 0o777,
                        contents: DebFileSource::Symlink("odd.bin".to_string()),
                    },
                    DebFileEntry {
                        package_path: "opt/edge/long_alias".to_string(),
                        mode: 0o777,
                        contents: DebFileSource::Symlink(long_symlink_target.clone()),
                    },
                ],
                scripts: MaintainerScripts::default(),
                compression,
                lintian_overrides: Vec::new(),
                conffiles: Vec::new(),
            };

            let summary = DebBuilder::build(&artifact, &out).unwrap();
            assert_eq!(summary.architecture, "amd64");
            assert!(summary.installed_size_kib >= 64);

            let report = verify_deb(&out).unwrap();
            assert!(report.md5sums_verified);
            // 5 regular files (2 symlinks excluded from md5sums)
            assert_eq!(report.md5sums_count, 5);
            assert!(report.data_files.contains(&long_rel_path));
            assert!(
                report
                    .data_files
                    .contains(&"opt/edge/assets/my data file.txt".to_string())
            );
            assert!(report.data_files.contains(&"opt/edge/empty.bin".to_string()));
            assert!(report.data_files.contains(&"opt/edge/long_alias".to_string()));
        }
    }
}

#[test]
fn handles_empty_data_metapackage_with_zero_installed_size() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("meta.deb");

    let artifact = DebArtifact {
        control: base_control("meta-pkg", "1.0.0", "all"),
        files: Vec::new(),
        scripts: MaintainerScripts::default(),
        compression: CompressionKind::Xz,
        lintian_overrides: Vec::new(),
        conffiles: Vec::new(),
    };

    let summary = DebBuilder::build(&artifact, &out).unwrap();
    assert_eq!(summary.installed_size_kib, 0);
    let report = verify_deb(&out).unwrap();
    assert_eq!(report.installed_size_kib, 0);
    assert_eq!(report.md5sums_count, 0);
    assert!(report.md5sums_verified);
}

#[test]
fn normalizers_and_control_security_work_as_specified() {
    assert_eq!(normalize_package_name("___App!!@@2026").unwrap(), "app-2026");
    assert!(normalize_package_name("x").is_err());

    assert_eq!(normalize_version("v2.5.1").unwrap(), "2.5.1");
    assert_eq!(
        normalize_version("V1.2.3_beta+build 4").unwrap(),
        "1.2.3.beta+build.4"
    );
    assert_eq!(normalize_version("").unwrap(), "1.0.0");

    assert_eq!(debian_arch_from_binary(BinaryArch::X86_64), "amd64");
    assert_eq!(debian_arch_from_binary(BinaryArch::X86), "i386");
    assert_eq!(debian_arch_from_binary(BinaryArch::Arm64), "arm64");
    assert_eq!(debian_arch_from_binary(BinaryArch::Arm32), "armhf");
    assert_eq!(debian_arch_from_binary(BinaryArch::AnyCpu), "all");
    assert!(normalize_architecture("mips64el").is_err());

    // Header injection in single-line field rejected
    let mut bad = base_control("acme-app", "1.0.0", "amd64");
    bad.homepage = Some("https://acme.example\nDepends: evil".to_string());
    assert!(serialize_control(&bad, 10).is_err());

    // Multiline Description folds safely without creating top-level headers
    let mut desc_inject = base_control("acme-app", "1.0.0", "amd64");
    desc_inject.depends.clear();
    desc_inject.maintainer = String::new();
    desc_inject.description = "Line1\nDepends: evil-pkg\nMaintainer: Hacker".to_string();
    let serialized = serialize_control(&desc_inject, 10).unwrap();
    let parsed = parse_control(&serialized).unwrap();
    assert!(!parsed.contains_key("Depends"));
    assert_eq!(
        parsed["Maintainer"],
        "Exe2Deb Packager <exe2deb@localhost>"
    );
    assert_eq!(
        parsed["Description"],
        "Line1\nDepends: evil-pkg\nMaintainer: Hacker"
    );
}

#[test]
fn desktop_escaping_handles_xdg_tokens_and_uri_schemes() {
    let mut spec = DesktopEntrySpec::new(
        "acme-app",
        "Acme %U; $HOME \"Quote\"",
        "/opt/Acme App/acme %U.exe",
    );
    spec.uri_schemes = vec!["myapp".to_string()];
    spec.startup_wm_class = Some("Line1\r\nLine2".to_string());
    let rendered = render_desktop_entry(&spec).unwrap();
    assert!(rendered.contains("StartupWMClass=Line1 Line2\n"));
    assert!(rendered.contains("MimeType=x-scheme-handler/myapp;\n"));
    assert!(rendered.contains("Exec=\"/opt/Acme App/acme %%U.exe\" %u\n"));
}

#[test]
fn rejects_unsupported_arch_collisions_missing_filepath_and_bad_scripts() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("should_not_exist.deb");

    // Unsupported arch
    let mut bad_arch = full_desktop_artifact(CompressionKind::Xz);
    bad_arch.control.architecture = "mips64el".to_string();
    assert!(DebBuilder::build(&bad_arch, &out).is_err());
    assert!(!out.exists());

    // Duplicate path
    let mut dup = full_desktop_artifact(CompressionKind::Xz);
    dup.files.push(DebFileEntry {
        package_path: "usr/bin/acme-studio".to_string(),
        mode: 0o755,
        contents: DebFileSource::Bytes(b"dup".to_vec()),
    });
    assert!(DebBuilder::build(&dup, &out).is_err());
    assert!(!out.exists());

    // File/dir collision
    let mut collide = full_desktop_artifact(CompressionKind::Xz);
    collide.files.push(DebFileEntry {
        package_path: "opt/acme-studio".to_string(),
        mode: 0o644,
        contents: DebFileSource::Bytes(b"file-where-dir-is".to_vec()),
    });
    assert!(DebBuilder::build(&collide, &out).is_err());
    assert!(!out.exists());

    // Missing FilePath
    let mut missing_src = full_desktop_artifact(CompressionKind::Xz);
    missing_src.files[0].contents =
        DebFileSource::FilePath(tmp.path().join("does_not_exist.bin"));
    assert!(DebBuilder::build(&missing_src, &out).is_err());
    assert!(!out.exists());

    // Script missing set -e / containing bashism / rm -rf /
    for bad_script in [
        "#!/bin/sh\necho missing-errexit\n",
        "#!/bin/sh\nset -e\n[[ -f /tmp/x ]]\n",
        "#!/bin/sh\nset -e\nrm -rf /\n",
        "#!/bin/sh\nset -e\nrm -rf /opt/exe2deb-core\n",
    ] {
        let mut bad_scr = full_desktop_artifact(CompressionKind::Xz);
        bad_scr.scripts.postrm = Some(bad_script.to_string());
        assert!(DebBuilder::build(&bad_scr, &out).is_err());
        assert!(!out.exists());
    }
}

/// Helper to build a custom raw `.deb` from raw ar members for tamper-detection tests.
fn write_raw_ar(path: &Path, members: &[(&str, &[u8])]) {
    let mut ar_builder = ar::Builder::new(Vec::new());
    for (name, data) in members {
        let mut h = ar::Header::new(name.as_bytes().to_vec(), data.len() as u64);
        h.set_mode(0o100644);
        ar_builder.append(&h, *data).unwrap();
    }
    let bytes = ar_builder.into_inner().unwrap();
    std::fs::write(path, bytes).unwrap();
}

fn read_ar_members(path: &Path) -> Vec<(String, Vec<u8>)> {
    let raw = std::fs::read(path).unwrap();
    let mut arch = ar::Archive::new(Cursor::new(raw));
    let mut out = Vec::new();
    while let Some(entry_res) = arch.next_entry() {
        let mut entry = entry_res.unwrap();
        let name = std::str::from_utf8(entry.header().identifier())
            .unwrap()
            .to_string();
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).unwrap();
        out.push((name, buf));
    }
    out
}

type TarTestEntry<'a> = (&'a str, u32, u64, u64, tar::EntryType, &'a [u8], Option<&'a str>);

fn repack_tar_gz(files: &[TarTestEntry<'_>]) -> Vec<u8> {
    let mut tb = tar::Builder::new(Vec::new());
    for &(name, mode, uid, gid, etype, data, link) in files {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(etype);
        h.set_mode(mode);
        h.set_uid(uid);
        h.set_gid(gid);
        h.set_username(if uid == 0 { "root" } else { "user" }).unwrap();
        h.set_groupname(if gid == 0 { "root" } else { "user" }).unwrap();
        h.set_mtime(0);
        h.set_size(if etype == tar::EntryType::Regular {
            data.len() as u64
        } else {
            0
        });
        if let Some(target) = link {
            tb.append_link(&mut h, name, target).unwrap();
        } else {
            tb.append_data(&mut h, name, data).unwrap();
        }
    }
    let tar_bytes = tb.into_inner().unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar_bytes).unwrap();
    gz.finish().unwrap()
}

#[test]
fn verify_deb_detects_all_tamper_mutations() {
    let tmp = TempDir::new().unwrap();
    let good_deb = tmp.path().join("good.deb");
    DebBuilder::build(&full_desktop_artifact(CompressionKind::Gzip), &good_deb).unwrap();
    let members = read_ar_members(&good_deb);
    let ctrl_gz = &members[1].1;
    let data_gz = &members[2].1;

    // 1. Bad ar magic
    let bad_magic = tmp.path().join("bad_magic.deb");
    let mut raw = std::fs::read(&good_deb).unwrap();
    raw[0] = b'X';
    std::fs::write(&bad_magic, raw).unwrap();
    assert!(verify_deb(&bad_magic).is_err());

    // 2. Wrong debian-binary
    let bad_ver = tmp.path().join("bad_ver.deb");
    write_raw_ar(
        &bad_ver,
        &[
            ("debian-binary", b"3.0\n"),
            ("control.tar.gz", ctrl_gz),
            ("data.tar.gz", data_gz),
        ],
    );
    assert!(verify_deb(&bad_ver).is_err());

    // 3. Reversed ar order
    let bad_order = tmp.path().join("bad_order.deb");
    write_raw_ar(
        &bad_order,
        &[
            ("debian-binary", b"2.0\n"),
            ("data.tar.gz", data_gz),
            ("control.tar.gz", ctrl_gz),
        ],
    );
    assert!(verify_deb(&bad_order).is_err());

    // 4. Non-zero uid/gid in data.tar
    let non_root = tmp.path().join("non_root.deb");
    let bad_data = repack_tar_gz(&[(
        "usr/bin/a",
        0o755,
        1000,
        1000,
        tar::EntryType::Regular,
        b"hi",
        None,
    )]);
    let min_ctrl = repack_tar_gz(&[
        (
            "control",
            0o644,
            0,
            0,
            tar::EntryType::Regular,
            b"Package: test-pkg\nVersion: 1.0.0\nArchitecture: amd64\nMaintainer: T <t@t>\nInstalled-Size: 1\nDescription: Test\n",
            None,
        ),
        (
            "md5sums",
            0o644,
            0,
            0,
            tar::EntryType::Regular,
            b"49f68a5c8493ec2c0bf489821c21fc3b  usr/bin/a\n",
            None,
        ),
    ]);
    write_raw_ar(
        &non_root,
        &[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &min_ctrl),
            ("data.tar.gz", &bad_data),
        ],
    );
    assert!(verify_deb(&non_root).is_err());

    // 5. md5sums mismatch
    let bad_md5 = tmp.path().join("bad_md5.deb");
    let ok_data = repack_tar_gz(&[(
        "usr/bin/a",
        0o755,
        0,
        0,
        tar::EntryType::Regular,
        b"hi",
        None,
    )]);
    let wrong_md5_ctrl = repack_tar_gz(&[
        (
            "control",
            0o644,
            0,
            0,
            tar::EntryType::Regular,
            b"Package: test-pkg\nVersion: 1.0.0\nArchitecture: amd64\nMaintainer: T <t@t>\nInstalled-Size: 1\nDescription: Test\n",
            None,
        ),
        (
            "md5sums",
            0o644,
            0,
            0,
            tar::EntryType::Regular,
            b"00000000000000000000000000000000  usr/bin/a\n",
            None,
        ),
    ]);
    write_raw_ar(
        &bad_md5,
        &[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &wrong_md5_ctrl),
            ("data.tar.gz", &ok_data),
        ],
    );
    assert!(verify_deb(&bad_md5).is_err());

    // 6. ./ prefix in md5sums
    let dot_md5 = tmp.path().join("dot_md5.deb");
    let dot_md5_ctrl = repack_tar_gz(&[
        (
            "control",
            0o644,
            0,
            0,
            tar::EntryType::Regular,
            b"Package: test-pkg\nVersion: 1.0.0\nArchitecture: amd64\nMaintainer: T <t@t>\nInstalled-Size: 1\nDescription: Test\n",
            None,
        ),
        (
            "md5sums",
            0o644,
            0,
            0,
            tar::EntryType::Regular,
            b"49f68a5c8493ec2c0bf489821c21fc3b  ./usr/bin/a\n",
            None,
        ),
    ]);
    write_raw_ar(
        &dot_md5,
        &[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &dot_md5_ctrl),
            ("data.tar.gz", &ok_data),
        ],
    );
    assert!(verify_deb(&dot_md5).is_err());

    // 7. Missing Installed-Size
    let missing_size = tmp.path().join("missing_size.deb");
    let no_sz_ctrl = repack_tar_gz(&[
        (
            "control",
            0o644,
            0,
            0,
            tar::EntryType::Regular,
            b"Package: test-pkg\nVersion: 1.0.0\nArchitecture: amd64\nMaintainer: T <t@t>\nDescription: Test\n",
            None,
        ),
        (
            "md5sums",
            0o644,
            0,
            0,
            tar::EntryType::Regular,
            b"49f68a5c8493ec2c0bf489821c21fc3b  usr/bin/a\n",
            None,
        ),
    ]);
    write_raw_ar(
        &missing_size,
        &[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &no_sz_ctrl),
            ("data.tar.gz", &ok_data),
        ],
    );
    assert!(verify_deb(&missing_size).is_err());

    // 8. Script missing set -e
    let no_sete = tmp.path().join("no_sete.deb");
    let no_sete_ctrl = repack_tar_gz(&[
        (
            "control",
            0o644,
            0,
            0,
            tar::EntryType::Regular,
            b"Package: test-pkg\nVersion: 1.0.0\nArchitecture: amd64\nMaintainer: T <t@t>\nInstalled-Size: 1\nDescription: Test\n",
            None,
        ),
        (
            "md5sums",
            0o644,
            0,
            0,
            tar::EntryType::Regular,
            b"49f68a5c8493ec2c0bf489821c21fc3b  usr/bin/a\n",
            None,
        ),
        (
            "postinst",
            0o755,
            0,
            0,
            tar::EntryType::Regular,
            b"#!/bin/sh\necho ok\n",
            None,
        ),
    ]);
    write_raw_ar(
        &no_sete,
        &[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &no_sete_ctrl),
            ("data.tar.gz", &ok_data),
        ],
    );
    assert!(verify_deb(&no_sete).is_err());

    // 9. Symlink traversal in data.tar
    let bad_link = tmp.path().join("bad_link.deb");
    let bad_link_data = repack_tar_gz(&[(
        "usr/bin/a",
        0o777,
        0,
        0,
        tar::EntryType::Symlink,
        b"",
        Some("../../etc/shadow"),
    )]);
    let empty_ctrl = repack_tar_gz(&[(
        "control",
        0o644,
        0,
        0,
        tar::EntryType::Regular,
        b"Package: test-pkg\nVersion: 1.0.0\nArchitecture: amd64\nMaintainer: T <t@t>\nInstalled-Size: 0\nDescription: Test\n",
        None,
    )]);
    write_raw_ar(
        &bad_link,
        &[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &empty_ctrl),
            ("data.tar.gz", &bad_link_data),
        ],
    );
    assert!(verify_deb(&bad_link).is_err());

    // 10. Executable .desktop in data.tar (0755)
    let exec_desktop = tmp.path().join("exec_desktop.deb");
    let desktop_bytes = b"[Desktop Entry]\nType=Application\nName=T\nExec=/usr/bin/t\n";
    let md5_hex = {
        use md5::{Digest, Md5};
        hex::encode(Md5::digest(desktop_bytes))
    };
    let exec_desktop_data = repack_tar_gz(&[(
        "usr/share/applications/test.desktop",
        0o755,
        0,
        0,
        tar::EntryType::Regular,
        desktop_bytes,
        None,
    )]);
    let exec_desktop_md5 = format!("{md5_hex}  usr/share/applications/test.desktop\n");
    let exec_desktop_ctrl = repack_tar_gz(&[
        (
            "control",
            0o644,
            0,
            0,
            tar::EntryType::Regular,
            b"Package: test-pkg\nVersion: 1.0.0\nArchitecture: amd64\nMaintainer: T <t@t>\nInstalled-Size: 1\nDescription: Test\n",
            None,
        ),
        (
            "md5sums",
            0o644,
            0,
            0,
            tar::EntryType::Regular,
            exec_desktop_md5.as_bytes(),
            None,
        ),
    ]);
    write_raw_ar(
        &exec_desktop,
        &[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &exec_desktop_ctrl),
            ("data.tar.gz", &exec_desktop_data),
        ],
    );
    assert!(verify_deb(&exec_desktop).is_err());

    // Ensure unused import warning doesn't trigger
    let _: BTreeMap<String, String> = BTreeMap::new();
}

#[test]
fn verify_deb_rejects_malformed_desktop_exec_and_missing_ar_padding() {
    let tmp = TempDir::new().unwrap();

    // 1. Malformed Exec= lines in .desktop (including the old `\\\` bug, unclosed quote,
    //    unescaped reserved ';' / '$' outside quotes, unescaped '$' inside quotes, unknown '%Z')
    let bad_execs = [
        "Exec=\"/opt/Acme %%U; \\\\$HOME \\\\\"Quote\\\\\" \\\\\\ path/app.exe\" %u",
        "Exec=\"/opt/unclosed",
        "Exec=/opt/app;evil",
        "Exec=/opt/$HOME/app",
        "Exec=\"/opt/$HOME/app\"",
        "Exec=/opt/app %Z",
        "Exec=\"\"",
    ];

    for (idx, exec_line) in bad_execs.iter().enumerate() {
        let deb_path = tmp.path().join(format!("bad_exec_{idx}.deb"));
        let desktop_str = format!(
            "[Desktop Entry]\nVersion=1.0\nType=Application\nName=Test\n{exec_line}\nStartupWMClass=Test\n"
        );
        let desktop_bytes = desktop_str.as_bytes();
        let md5_hex = {
            use md5::{Digest, Md5};
            hex::encode(Md5::digest(desktop_bytes))
        };
        let data_gz = repack_tar_gz(&[(
            "usr/share/applications/test.desktop",
            0o644,
            0,
            0,
            tar::EntryType::Regular,
            desktop_bytes,
            None,
        )]);
        let md5sums = format!("{md5_hex}  usr/share/applications/test.desktop\n");
        let ctrl_gz = repack_tar_gz(&[
            (
                "control",
                0o644,
                0,
                0,
                tar::EntryType::Regular,
                b"Package: test-pkg\nVersion: 1.0.0\nArchitecture: amd64\nMaintainer: T <t@t>\nInstalled-Size: 1\nDescription: Test\n",
                None,
            ),
            (
                "md5sums",
                0o644,
                0,
                0,
                tar::EntryType::Regular,
                md5sums.as_bytes(),
                None,
            ),
        ]);
        write_raw_ar(
            &deb_path,
            &[
                ("debian-binary", b"2.0\n"),
                ("control.tar.gz", &ctrl_gz),
                ("data.tar.gz", &data_gz),
            ],
        );
        assert!(
            verify_deb(&deb_path).is_err(),
            "verify_deb must reject malformed Exec=: {exec_line}"
        );
    }

    // 2. Odd-sized last ar member missing trailing '\n' padding byte
    let mut odd_payload = b"x".to_vec();
    let mut odd_data_gz = Vec::new();
    for len in 1..64 {
        odd_payload.resize(len, b'a');
        let candidate = repack_tar_gz(&[(
            "usr/bin/a",
            0o755,
            0,
            0,
            tar::EntryType::Regular,
            &odd_payload,
            None,
        )]);
        if candidate.len() % 2 == 1 {
            odd_data_gz = candidate;
            break;
        }
    }
    assert_eq!(
        odd_data_gz.len() % 2,
        1,
        "expected to find odd-sized gzip payload"
    );
    let md5_hex = {
        use md5::{Digest, Md5};
        hex::encode(Md5::digest(&odd_payload))
    };
    let md5sums = format!("{md5_hex}  usr/bin/a\n");
    let ctrl_gz = repack_tar_gz(&[
        (
            "control",
            0o644,
            0,
            0,
            tar::EntryType::Regular,
            b"Package: test-pkg\nVersion: 1.0.0\nArchitecture: amd64\nMaintainer: T <t@t>\nInstalled-Size: 1\nDescription: Test\n",
            None,
        ),
        (
            "md5sums",
            0o644,
            0,
            0,
            tar::EntryType::Regular,
            md5sums.as_bytes(),
            None,
        ),
    ]);
    let odd_deb = tmp.path().join("odd_padded.deb");
    write_raw_ar(
        &odd_deb,
        &[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &ctrl_gz),
            ("data.tar.gz", &odd_data_gz),
        ],
    );
    assert!(verify_deb(&odd_deb).is_ok());

    let mut truncated = std::fs::read(&odd_deb).unwrap();
    assert_eq!(truncated.pop(), Some(b'\n'));
    let missing_pad_deb = tmp.path().join("missing_pad.deb");
    std::fs::write(&missing_pad_deb, truncated).unwrap();
    assert!(
        verify_deb(&missing_pad_deb).is_err(),
        "verify_deb must reject odd-sized last ar member missing trailing '\\n'"
    );
}

#[test]
#[ignore = "requires WSL2 Ubuntu with dpkg-deb, ar, md5sum, desktop-file-validate, sh"]
fn wsl2_ubuntu_dpkg_deb_cross_verify() {
    let tmp = TempDir::new().unwrap();
    for compression in [
        CompressionKind::Xz,
        CompressionKind::Zstd,
        CompressionKind::Gzip,
    ] {
        let mut artifact = full_desktop_artifact(compression);
        // Replace .desktop with backslash-containing exec, exec_args, and keywords
        let mut spec = DesktopEntrySpec::new(
            "acme-studio",
            "Acme %U; $HOME \"Quote\"",
            "/opt/Acme %U; $HOME \"Quote\" \\ path/app.exe",
        );
        spec.exec_args = vec![
            r"--flag=C:\Program Files\App\$test\".to_string(),
            r"arg\with\slash".to_string(),
        ];
        spec.comment = Some("Acme %U; $HOME \"Quote\"".to_string());
        spec.startup_wm_class = Some("AcmeLine1\nAcmeLine2".to_string());
        spec.categories = vec!["Utility".to_string(), "Graphics".to_string()];
        spec.uri_schemes = vec!["acmeauth".to_string(), "ACMEAUTH://".to_string()];
        spec.keywords = vec![r"win\app".to_string(), "wine".to_string()];
        let desktop_entry = desktop_deb_entry(&spec).unwrap();
        for entry in &mut artifact.files {
            if entry.package_path == "usr/share/applications/acme-studio.desktop" {
                *entry = desktop_entry.clone();
            }
        }

        // Add an odd-byte file, a space-containing path, and a >100-char path
        artifact.files.push(DebFileEntry {
            package_path: "opt/acme-studio/assets/my data file.txt".to_string(),
            mode: 0o644,
            contents: DebFileSource::Bytes(b"odd".to_vec()),
        });
        artifact.files.push(DebFileEntry {
            package_path: format!("opt/acme-studio/{}long.txt", "segment_".repeat(14)),
            mode: 0o644,
            contents: DebFileSource::Bytes(b"12345".to_vec()),
        });

        let deb_name = format!("acme_{compression:?}.deb");
        let deb_path = tmp.path().join(&deb_name);
        DebBuilder::build(&artifact, &deb_path).unwrap();
        let report = verify_deb(&deb_path).unwrap();
        assert!(report.warnings.is_empty(), "warnings: {:?}", report.warnings);

        let win_str = deb_path.to_string_lossy().replace('\\', "/");
        let wsl_deb = if let Some((drive, rest)) = win_str.split_once(':') {
            format!("/mnt/{}{}", drive.to_ascii_lowercase(), rest)
        } else {
            win_str
        };

        let ext = match compression {
            CompressionKind::Xz => "xz",
            CompressionKind::Zstd => "zst",
            CompressionKind::Gzip => "gz",
        };

        let script = format!(
            "set -e
             WORK=$(mktemp -d /tmp/exe2deb_m2_XXXXXX)
             trap 'rm -rf \"$WORK\"' EXIT
             ar t '{wsl_deb}' > \"$WORK/ar_t.txt\"
             cat \"$WORK/ar_t.txt\"
             test \"$(tr '\\n' ' ' < \"$WORK/ar_t.txt\")\" = 'debian-binary control.tar.{ext} data.tar.{ext} '
             dpkg-deb --info '{wsl_deb}'
             dpkg-deb --contents '{wsl_deb}' > \"$WORK/contents.txt\"
             cat \"$WORK/contents.txt\"
             if grep -qv 'root/root' \"$WORK/contents.txt\"; then
                 echo 'ERROR: non-root/root entry in dpkg-deb --contents' >&2
                 exit 1
             fi
             dpkg-deb --extract '{wsl_deb}' \"$WORK/ext\"
             dpkg-deb --control '{wsl_deb}' \"$WORK/ctrl\"
             (cd \"$WORK/ext\" && md5sum -c \"$WORK/ctrl/md5sums\")
             desktop-file-validate --warn-kde \"$WORK/ext/usr/share/applications/acme-studio.desktop\"
             sh -n \"$WORK/ctrl/postinst\" \"$WORK/ctrl/prerm\" \"$WORK/ctrl/postrm\"
             "
        );

        let output = std::process::Command::new("wsl")
            .args(["-d", "Ubuntu", "--exec", "sh", "-c", &script])
            .output()
            .expect("failed to launch wsl");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "WSL2 cross-verify failed for {compression:?}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
        );
        // Ensure desktop-file-validate emitted 0 warnings as well as exit 0
        assert!(
            !stderr.contains("warning:") && !stdout.contains("warning:"),
            "desktop-file-validate emitted warning for {compression:?}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
        );
    }
}
