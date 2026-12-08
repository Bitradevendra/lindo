#![allow(dead_code)]

use std::collections::BTreeMap;
use std::process::Command;

use manifest::{
    APP_MANIFEST_SCHEMA_VERSION, AppManifest, BinaryArch, CompatConfig, DxTier, EngineKind,
    ExecConfig, PackageMeta,
};
use tempfile::TempDir;

#[path = "../src/casefold.rs"]
mod casefold;
#[path = "../src/graphics.rs"]
mod graphics;
#[path = "../src/launcher.rs"]
mod launcher;
#[path = "../src/manifest.rs"]
mod manifest;
#[path = "../src/prefix.rs"]
mod prefix;
#[path = "../src/registry.rs"]
mod registry;
#[path = "../src/wine.rs"]
mod wine;

fn exe2deb_run_bin() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("EXE2DEB_RUN_TEST_BIN")
        && !p.is_empty()
    {
        return std::path::PathBuf::from(p);
    }
    let compiled = std::path::PathBuf::from(env!("CARGO_BIN_EXE_exe2deb-run"));
    if compiled.is_file() {
        return compiled;
    }
    #[cfg(unix)]
    {
        let raw = env!("CARGO_BIN_EXE_exe2deb-run");
        let bytes = raw.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            let drive = (bytes[0] as char).to_ascii_lowercase();
            let rest = raw[3..].replace('\\', "/");
            let wsl_path = std::path::PathBuf::from(format!("/mnt/{drive}/{rest}"));
            if wsl_path.is_file() {
                return wsl_path;
            }
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(deps_dir) = exe.parent()
        && let Some(profile_dir) = deps_dir.parent()
    {
        let sibling = profile_dir.join(if cfg!(windows) {
            "exe2deb-run.exe"
        } else {
            "exe2deb-run"
        });
        if sibling.is_file() {
            return sibling;
        }
    }
    compiled
}

fn write_manifest(dir: &std::path::Path, core_manifest: &AppManifest) -> std::path::PathBuf {
    let path = dir.join("app.toml");
    std::fs::write(&path, core_manifest.to_toml_string().unwrap()).unwrap();
    path
}

fn sample_core_manifest(pkg: &str, engine: EngineKind) -> AppManifest {
    AppManifest {
        schema_version: APP_MANIFEST_SCHEMA_VERSION,
        package: PackageMeta {
            name: pkg.to_string(),
            version: "1.2.3".to_string(),
            display_name: "Demo App".to_string(),
            description: "Synthetic M4 test app".to_string(),
            maintainer: None,
            homepage: None,
        },
        engine,
        execution: ExecConfig {
            entrypoint: "app.exe".to_string(),
            args: vec!["--flag".to_string()],
            working_dir: None,
            arch: BinaryArch::X86_64,
            runtime_slot: "default".to_string(),
            virtual_desktop: Some("1280x720".to_string()),
            uri_schemes: vec!["demoapp".to_string()],
            com_ports: vec!["COM1=/dev/ttyUSB0".to_string()],
        },
        compatibility: CompatConfig {
            dll_overrides: BTreeMap::from([("customdll".to_string(), "native".to_string())]),
            dx_tier: DxTier::Dxvk,
            needs_webview2: true,
            needs_dotnet_framework: Some("4.8".to_string()),
            needs_vcredist: vec!["vcrun2022".to_string()],
            needs_mfplat: true,
            run_as_invoker: true,
            dpi_aware: true,
            extra_reg_file: Some("install.reg".to_string()),
            auto_update_suppress: true,
        },
    }
}

#[test]
fn test_casefold_userspace_resolution_and_traversal_rejection() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("drive_c");
    std::fs::create_dir_all(root.join("Program Files/MyApp/Assets")).unwrap();
    let target = root.join("Program Files/MyApp/Assets/Logo.PNG");
    std::fs::write(&target, b"png").unwrap();

    let resolved =
        casefold::resolve_case_insensitive_path(&root, r"program files\MYAPP\assets\logo.png")
            .unwrap();
    assert_eq!(resolved, std::fs::canonicalize(&target).unwrap());

    for bad in [
        "",
        "../outside",
        "Program Files/../../etc/passwd",
        "/etc/passwd",
        r"C:\Windows\System32",
        "bad\0path",
    ] {
        assert!(
            casefold::resolve_case_insensitive_path(&root, bad).is_err(),
            "should reject unsafe path: {bad:?}"
        );
    }

    assert!(casefold::unicode_eq_ignore_case(
        "CAFÉ 日本語.DLL",
        "Café 日本語.dll"
    ));
    assert!(casefold::unicode_eq_ignore_case("ä_test.dll", "Ä_Test.dll"));

    let unicode_file = root.join("Program Files/MyApp/Assets/Café 日本語.dll");
    let umlaut_file = root.join("Program Files/MyApp/Assets/Ä_Test.dll");
    std::fs::write(&unicode_file, b"u1").unwrap();
    std::fs::write(&umlaut_file, b"u2").unwrap();
    assert_eq!(
        casefold::resolve_case_insensitive_path(&root, "program files/myapp/assets/CAFÉ 日本語.DLL")
            .unwrap(),
        std::fs::canonicalize(&unicode_file).unwrap()
    );
    assert_eq!(
        casefold::resolve_case_insensitive_path(&root, "program files/myapp/assets/ä_test.dll")
            .unwrap(),
        std::fs::canonicalize(&umlaut_file).unwrap()
    );

    assert_eq!(
        casefold::try_resolve_case_insensitive_path(&root, "program files/myapp/missing.dll")
            .unwrap(),
        casefold::CasefoldLookup::NotFound
    );

    #[cfg(unix)]
    {
        let outside = dir.path().join("outside_secret");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("passwd"), b"secret").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("escape_dir")).unwrap();
        std::os::unix::fs::symlink("/nonexistent_broken_target_xyz", root.join("broken_link"))
            .unwrap();

        assert!(casefold::try_resolve_case_insensitive_path(&root, "escape_dir").is_err());
        assert!(casefold::try_resolve_case_insensitive_path(&root, "escape_dir/passwd").is_err());
        assert!(casefold::try_resolve_case_insensitive_path(&root, "broken_link").is_err());
    }
}

#[test]
fn test_casefold_symlink_projection_creates_lowercase_tree() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    let shadow = dir.path().join("shadow");
    std::fs::create_dir_all(src.join("SubDir")).unwrap();
    std::fs::write(src.join("SubDir/Readme.TXT"), b"hello").unwrap();
    std::fs::write(src.join("SubDir/Café 日本語.dll"), b"cafe").unwrap();
    std::fs::write(src.join("SubDir/Ä_Test.dll"), b"umlaut").unwrap();

    #[cfg(unix)]
    {
        let outside_file = dir.path().join("secret.txt");
        std::fs::write(&outside_file, b"top-secret").unwrap();
        std::os::unix::fs::symlink(&outside_file, src.join("evil_link")).unwrap();
        std::os::unix::fs::symlink("/nonexistent_broken_target_xyz", src.join("broken_link"))
            .unwrap();
    }

    let report = casefold::build_symlink_projection(&src, &shadow).unwrap();
    assert_eq!(report.dirs_created, 1);
    assert_eq!(report.links_created, 3);
    let projected = shadow.join("subdir/readme.txt");
    assert!(projected.exists());
    assert_eq!(std::fs::read(&projected).unwrap(), b"hello");
    assert!(shadow.join("subdir/café 日本語.dll").exists());
    assert!(shadow.join("subdir/ä_test.dll").exists());

    #[cfg(unix)]
    {
        assert_eq!(report.symlinks_skipped, 2);
        assert!(std::fs::symlink_metadata(shadow.join("evil_link")).is_err());
        assert!(std::fs::symlink_metadata(shadow.join("broken_link")).is_err());
    }

    // Overlapping shadow inside source must be rejected
    assert!(casefold::build_symlink_projection(&src, &src.join("inner")).is_err());
}

#[test]
fn test_hardlink_tree_preserves_mutable_hives_and_reset_prefix_protects_base() {
    let dir = TempDir::new().unwrap();
    let roots = prefix::PrefixRoots {
        base_root: dir.path().join("bases"),
        prefix_root: dir.path().join("prefixes"),
        cache_root: dir.path().join("cache"),
    };

    let base_slot = roots.base_root.join("default");
    std::fs::create_dir_all(base_slot.join("drive_c/windows/system32")).unwrap();
    std::fs::create_dir_all(base_slot.join("drive_c/users/Public")).unwrap();
    std::fs::write(
        base_slot.join("drive_c/windows/system32/kernel32.dll"),
        b"dll-bytes",
    )
    .unwrap();
    std::fs::write(base_slot.join("system.reg"), b"REGEDIT4\n;base\n").unwrap();
    std::fs::write(base_slot.join("user.reg"), b"REGEDIT4\n;user\n").unwrap();
    std::fs::write(
        base_slot.join("drive_c/users/Public/note.txt"),
        b"base-user",
    )
    .unwrap();

    let app_root = roots.prefix_root.join("demo-app");
    let merged = app_root.join("prefix");
    let ok = prefix::materialize_hardlink_tree(&base_slot, &merged).unwrap();
    assert!(ok);

    // Mutating system.reg and user files in app prefix must NOT mutate base prefix!
    std::fs::write(merged.join("system.reg"), b"MODIFIED-APP-REG").unwrap();
    std::fs::write(merged.join("drive_c/users/Public/note.txt"), b"app-user").unwrap();
    assert_eq!(
        std::fs::read(base_slot.join("system.reg")).unwrap(),
        b"REGEDIT4\n;base\n"
    );
    assert_eq!(
        std::fs::read(base_slot.join("drive_c/users/Public/note.txt")).unwrap(),
        b"base-user"
    );

    // On Unix, verify immutable DLL shares inode with base while mutable hive does not.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let base_dll_ino =
            std::fs::metadata(base_slot.join("drive_c/windows/system32/kernel32.dll"))
                .unwrap()
                .ino();
        let app_dll_ino =
            std::fs::metadata(merged.join("drive_c/windows/system32/kernel32.dll"))
                .unwrap()
                .ino();
        assert_eq!(base_dll_ino, app_dll_ino);

        let base_reg_ino = std::fs::metadata(base_slot.join("system.reg")).unwrap().ino();
        let app_reg_ino = std::fs::metadata(merged.join("system.reg")).unwrap().ino();
        assert_ne!(base_reg_ino, app_reg_ino);
    }

    // Write prefix_meta.json and test status + reset-prefix base safety.
    let meta = prefix::PrefixMeta {
        schema_version: prefix::PREFIX_META_SCHEMA_VERSION,
        package: "demo-app".to_string(),
        slot: "default".to_string(),
        strategy: prefix::OverlayStrategy::HardlinkTree,
        casefold_strategy: casefold::CasefoldStrategy::UserspaceResolver,
        machine_guid: "11111111-2222-4333-8444-555555555555".to_string(),
        dpapi_seed: "abcd".to_string(),
        applied_reg_checksums: BTreeMap::new(),
        mounted_by_runner: false,
    };
    meta.save(&app_root.join("prefix_meta.json")).unwrap();

    let st = prefix::status(Some("demo-app"), &roots).unwrap();
    assert_eq!(st.prefixes.len(), 1);
    assert_eq!(st.bases.len(), 1);

    let reset = prefix::reset_prefix("demo-app", &roots).unwrap();
    assert_eq!(reset.package, "demo-app");
    assert!(!app_root.exists());
    assert!(
        base_slot.join("drive_c/windows/system32/kernel32.dll").is_file(),
        "reset-prefix must NEVER touch shared base prefix"
    );

    // Unknown or invalid package names fail cleanly
    assert!(prefix::status(Some("nonexistent-pkg-xyz"), &roots).is_err());
    assert!(prefix::reset_prefix("nonexistent-pkg-xyz", &roots).is_err());
    assert!(prefix::reset_prefix("../etc", &roots).is_err());
}

#[test]
fn test_graphics_cascade_and_registry_generation() {
    let caps_none = graphics::GraphicsCapabilities {
        vulkan_available: false,
        dxvk_available: false,
        vkd3d_available: false,
        opengl_available: true,
    };
    let plan = graphics::resolve_graphics_plan(manifest::DxTier::Vkd3dProton, true, &caps_none);
    assert_eq!(plan.effective, manifest::DxTier::WineD3d);
    assert!(plan.fallback_reason.is_some());

    let caps_sw = graphics::GraphicsCapabilities {
        vulkan_available: false,
        dxvk_available: false,
        vkd3d_available: false,
        opengl_available: false,
    };
    let plan_sw = graphics::resolve_graphics_plan(manifest::DxTier::Dxvk, true, &caps_sw);
    assert_eq!(plan_sw.effective, manifest::DxTier::SoftwareLlvmpipe);
    assert_eq!(
        plan_sw.env.get("LIBGL_ALWAYS_SOFTWARE").map(String::as_str),
        Some("1")
    );

    let caps_dxvk = graphics::GraphicsCapabilities {
        vulkan_available: true,
        dxvk_available: true,
        vkd3d_available: false,
        opengl_available: true,
    };
    let plan_dxvk = graphics::resolve_graphics_plan(manifest::DxTier::Dxvk, true, &caps_dxvk);
    assert_eq!(plan_dxvk.effective, manifest::DxTier::Dxvk);

    let run_manifest =
        manifest::AppManifest::from_toml_str(&toml::to_string_pretty(&sample_core_manifest("demo-app", EngineKind::WineOverlay)).unwrap())
            .unwrap();
    let overrides = registry::build_dll_override_map(&run_manifest, &plan_dxvk);
    assert_eq!(overrides.get("d3d11").map(String::as_str), Some("native,builtin"));
    assert_eq!(overrides.get("customdll").map(String::as_str), Some("native"));
    assert_eq!(overrides.get("WebView2Loader").map(String::as_str), Some("native,builtin"));
    assert_eq!(overrides.get("mfplat").map(String::as_str), Some("native,builtin"));
    assert_eq!(overrides.get("updater.exe").map(String::as_str), Some(""));

    let env = registry::build_compat_env(&run_manifest, &plan_dxvk, &overrides);
    assert_eq!(
        env.get("__COMPAT_LAYER").map(String::as_str),
        Some("RunAsInvoker")
    );

    let reg = registry::generate_compat_reg(
        &run_manifest,
        "12345678-1234-4123-8123-1234567890ab",
        144,
        &overrides,
    );
    assert!(reg.starts_with("Windows Registry Editor Version 5.00"));
    assert!(reg.contains("\"MachineGuid\"=\"12345678-1234-4123-8123-1234567890ab\""));
    assert!(reg.contains("\"Arial\"=\"Liberation Sans\""));
    assert!(reg.contains("\"LogPixels\"=dword:00000090"));
    assert!(reg.contains("EdgeUpdate\\Clients"));
    assert!(reg.contains("NoAutoUpdate"));

    // Virtual desktop validation
    assert_eq!(
        graphics::format_virtual_desktop_args("demo-app", "1280x720").unwrap(),
        vec!["explorer", "/desktop=demo-app,1280x720"]
    );
    assert!(graphics::validate_virtual_desktop("not-a-size").is_err());
    assert!(graphics::validate_virtual_desktop("10x10").is_err());
    assert!(graphics::validate_virtual_desktop("+1280x+720").is_err());
    assert!(graphics::validate_virtual_desktop("+1280x720").is_err());
    assert!(graphics::validate_virtual_desktop("1280x+720").is_err());
    assert!(graphics::validate_virtual_desktop("-1280x720").is_err());
    assert!(graphics::validate_virtual_desktop("1280 x 720").is_err());

    // SHA-256 known vector ("abc")
    assert_eq!(
        registry::sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn test_winepath_translation_and_com_port_validation() {
    let dir = TempDir::new().unwrap();
    let prefix_dir = dir.path().join("prefix");
    std::fs::create_dir_all(prefix_dir.join("drive_c/users/Public")).unwrap();
    let doc = prefix_dir.join("drive_c/users/Public/My File — Café.txt");
    std::fs::write(&doc, b"hi").unwrap();

    let win_inside = launcher::translate_arg_to_windows(
        doc.to_str().unwrap(),
        &prefix_dir,
        None,
        false,
    );
    assert_eq!(win_inside, r"C:\users\Public\My File — Café.txt");

    let outside = launcher::translate_arg_to_windows(
        "/opt/shared/report file.pdf",
        &prefix_dir,
        None,
        false,
    );
    assert!(outside.starts_with("Z:\\"), "got {outside}");
    assert!(outside.contains("report file.pdf"));

    let quoted = launcher::translate_arg_to_windows(
        "/opt/shared/my \"quoted\" — Café.txt",
        &prefix_dir,
        None,
        false,
    );
    assert!(quoted.starts_with("Z:\\"), "got {quoted}");
    assert!(quoted.contains("my \"quoted\" — Café.txt"));

    // Flags stay untouched
    assert_eq!(
        launcher::translate_arg_to_windows("--portable", &prefix_dir, None, false),
        "--portable"
    );
    assert_eq!(
        launcher::translate_arg_to_windows("/S", &prefix_dir, None, false),
        "/S"
    );

    // COM port wiring & validation
    let wired = launcher::wire_com_ports(&prefix_dir, &["COM1=/dev/ttyUSB0".to_string()]).unwrap();
    assert_eq!(wired.len(), 1);
    assert_eq!(wired[0].port, "com1");
    assert_eq!(wired[0].device_path, "/dev/ttyUSB0");
    assert!(
        std::fs::symlink_metadata(prefix_dir.join("dosdevices/com1")).is_ok()
    );

    assert!(launcher::parse_com_port_spec("COM99=/dev/ttyS0").is_err());
    assert!(launcher::parse_com_port_spec("COM1=../../etc/passwd").is_err());
    assert!(launcher::parse_com_port_spec("COM1=/etc/passwd").is_err());
    assert!(launcher::parse_com_port_spec("COM1=/dev/").is_err());
    assert!(launcher::parse_com_port_spec("COM1=/dev/../etc/passwd").is_err());
    assert!(launcher::parse_com_port_spec("COM1=/run/../../etc/passwd").is_err());
    assert_eq!(
        launcher::parse_com_port_spec("COM2=/run/serial/tty0")
            .unwrap()
            .device_path,
        "/run/serial/tty0"
    );
}

#[test]
fn test_exe2deb_run_cli_dry_run_all_engines_and_boundaries() {
    let bin = exe2deb_run_bin();
    let dir = TempDir::new().unwrap();

    for (idx, engine) in [
        EngineKind::WineOverlay,
        EngineKind::DosBox,
        EngineKind::Otvdm,
        EngineKind::VmRemoteApp,
        EngineKind::NativeElectron,
        EngineKind::NativeJava,
        EngineKind::NativeDotnet,
        EngineKind::NativePython,
    ]
    .into_iter()
    .enumerate()
    {
        let sub = dir.path().join(format!("app_{idx}"));
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(
            sub.join("install.reg"),
            "Windows Registry Editor Version 5.00\r\n",
        )
        .unwrap();
        let manifest_path = write_manifest(&sub, &sample_core_manifest("dryrun-app", engine));

        let out = Command::new(&bin)
            .args([
                "launch",
                manifest_path.to_str().unwrap(),
                "--dry-run",
                "--",
                "--extra",
            ])
            .env("EXE2DEB_BASE_ROOT", dir.path().join("bases"))
            .env("EXE2DEB_PREFIX_ROOT", dir.path().join("prefixes"))
            .env("EXE2DEB_CACHE_ROOT", dir.path().join("cache"))
            .output()
            .unwrap();

        assert!(
            out.status.success(),
            "engine {engine} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("pkg=dryrun-app"), "{stdout}");
        assert!(stdout.contains("vdesk=1280x720"), "{stdout}");
        assert!(stdout.contains("--extra"), "{stdout}");
    }

    // Missing manifest -> non-zero, no panic
    let missing = Command::new(&bin)
        .args(["launch", "/nonexistent/path/app.toml", "--dry-run"])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(!String::from_utf8_lossy(&missing.stderr).contains("panicked at"));

    // Corrupt TOML -> non-zero, no panic
    let bad_toml = dir.path().join("bad.toml");
    std::fs::write(&bad_toml, "schema_version = [unclosed\n").unwrap();
    let corrupt = Command::new(&bin)
        .args(["launch", bad_toml.to_str().unwrap(), "--dry-run"])
        .output()
        .unwrap();
    assert!(!corrupt.status.success());
    assert!(!String::from_utf8_lossy(&corrupt.stderr).contains("panicked at"));

    // status / reset-prefix unknown package -> non-zero, "not found", no panic
    let st_unknown = Command::new(&bin)
        .args(["status", "nonexistent-pkg-xyz"])
        .env("EXE2DEB_BASE_ROOT", dir.path().join("bases"))
        .env("EXE2DEB_PREFIX_ROOT", dir.path().join("prefixes"))
        .output()
        .unwrap();
    assert!(!st_unknown.status.success());
    assert!(
        String::from_utf8_lossy(&st_unknown.stderr)
            .to_ascii_lowercase()
            .contains("not found")
    );

    let rst_unknown = Command::new(&bin)
        .args(["reset-prefix", "nonexistent-pkg-xyz"])
        .env("EXE2DEB_BASE_ROOT", dir.path().join("bases"))
        .env("EXE2DEB_PREFIX_ROOT", dir.path().join("prefixes"))
        .output()
        .unwrap();
    assert!(!rst_unknown.status.success());
    assert!(
        String::from_utf8_lossy(&rst_unknown.stderr)
            .to_ascii_lowercase()
            .contains("not found")
    );

    // init-base with missing wine binary -> non-zero, no panic
    let init_missing = Command::new(&bin)
        .args(["init-base", "--wine-bin", dir.path().join("missing-wine").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!init_missing.status.success());
    assert!(!String::from_utf8_lossy(&init_missing.stderr).contains("panicked at"));
}

#[test]
fn test_wine_slot_routing_and_prepare_prefix_lifecycle() {
    let dir = TempDir::new().unwrap();
    let roots = prefix::PrefixRoots {
        base_root: dir.path().join("bases"),
        prefix_root: dir.path().join("prefixes"),
        cache_root: dir.path().join("cache"),
    };
    let base_slot = roots.base_root.join("wine-9");
    std::fs::create_dir_all(base_slot.join("drive_c/windows/system32")).unwrap();
    std::fs::write(base_slot.join("system.reg"), b"REGEDIT4\n;base\n").unwrap();

    // Runtime slot routing across Wine slots & alternate engines
    let mut core_m = sample_core_manifest("slot-app", EngineKind::WineOverlay);
    core_m.execution.runtime_slot = "wine-9".to_string();
    let run_m = manifest::AppManifest::from_toml_str(&toml::to_string_pretty(&core_m).unwrap()).unwrap();
    let res_wine9 = wine::resolve_runtime(&run_m);
    assert_eq!(res_wine9.slot_kind, wine::RuntimeSlotKind::Wine9);
    assert_eq!(res_wine9.winearch.as_deref(), Some("win64"));

    let res_legacy = wine::resolve_wine_slot(manifest::BinaryArch::X86, "legacy-i386");
    assert_eq!(res_legacy.slot_kind, wine::RuntimeSlotKind::LegacyI386);
    assert_eq!(res_legacy.winearch.as_deref(), Some("win32"));

    let res_proton = wine::resolve_wine_slot(manifest::BinaryArch::X86_64, "proton-ge");
    assert_eq!(res_proton.slot_kind, wine::RuntimeSlotKind::ProtonGe);
    assert_eq!(res_proton.extra_env.get("PROTON_NO_ESYNC").map(String::as_str), Some("0"));

    // prepare_prefix creates pool, meta, skeleton, and MachineGuid
    let prep = prefix::prepare_prefix("slot-app", "wine-9", &roots, false).unwrap();
    assert_eq!(prep.meta.package, "slot-app");
    assert_eq!(prep.meta.slot, "wine-9");
    assert!(prep.pool.dxvk_cache.is_dir());
    assert!(prep.pool.mono.is_dir());
    assert!(prep.pool.gecko.is_dir());
    assert!(prep.pool.fonts.is_dir());
    assert!(prep.layout.merged_dir.join("drive_c/windows/system32").is_dir());

    // extra_reg_file path traversal must be rejected
    let app_dir = dir.path().join("app");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::write(app_dir.join("install.reg"), "Windows Registry Editor Version 5.00\r\n").unwrap();
    assert!(registry::resolve_extra_reg_path(&app_dir, "install.reg").is_ok());
    assert!(registry::resolve_extra_reg_path(&app_dir, "../outside.reg").is_err());
}

#[test]
fn test_fuse_overlayfs_already_mounted_vs_mounted_now_and_teardown() {
    let dir = TempDir::new().unwrap();
    let roots = prefix::PrefixRoots {
        base_root: dir.path().join("bases"),
        prefix_root: dir.path().join("prefixes"),
        cache_root: dir.path().join("cache"),
    };
    std::fs::create_dir_all(roots.base_root.join("default")).unwrap();
    let layout = prefix::PrefixLayout::for_pkg("fuse-app", "default", &roots).unwrap();

    // Unavailable when /dev/fuse is absent
    let out_unavail =
        prefix::try_fuse_overlayfs_inner(&layout, || false, |_| false).unwrap();
    assert_eq!(out_unavail, prefix::FuseMountOutcome::Unavailable);

    // parse_proc_mounts_contains checks exact mountpoint field
    let sample_mounts = format!(
        "fuse-overlayfs {} fuse.fuse-overlayfs rw 0 0\n",
        layout.merged_dir.display()
    );
    assert!(prefix::parse_proc_mounts_contains(
        &sample_mounts,
        &layout.merged_dir
    ));
    assert!(!prefix::parse_proc_mounts_contains(
        &sample_mounts,
        &dir.path().join("other")
    ));

    // Octal escapes in /proc/self/mounts (\040 space, \011 tab, \012 newline, \134 backslash)
    assert_eq!(
        prefix::unescape_proc_mounts_field(r"/home/My\040User/Café\011Dir\134sub"),
        "/home/My User/Café\tDir\\sub"
    );
    let spaced_mounts = concat!(
        "fuse-overlayfs /home/My\\040User/.local/share/exe2deb/prefixes/app/prefix fuse.fuse-overlayfs rw 0 0\n",
        "fuse-overlayfs /mnt/tab\\011nl\\012bs\\134/prefix fuse.fuse-overlayfs rw 0 0\n"
    );
    assert!(prefix::parse_proc_mounts_contains(
        spaced_mounts,
        std::path::Path::new("/home/My User/.local/share/exe2deb/prefixes/app/prefix")
    ));
    assert!(prefix::parse_proc_mounts_contains(
        spaced_mounts,
        std::path::Path::new("/mnt/tab\tnl\nbs\\/prefix")
    ));
    assert!(!prefix::parse_proc_mounts_contains(
        spaced_mounts,
        std::path::Path::new("/home/My User/.local/share/exe2deb/prefixes/other/prefix")
    ));

    // Teardown with mounted_now == false (AlreadyMounted) must NOT unmount
    let pool = prefix::ensure_profile_pool(&roots).unwrap();
    let meta = prefix::PrefixMeta {
        schema_version: prefix::PREFIX_META_SCHEMA_VERSION,
        package: "fuse-app".to_string(),
        slot: "default".to_string(),
        strategy: prefix::OverlayStrategy::FuseOverlayFs,
        casefold_strategy: casefold::CasefoldStrategy::UserspaceResolver,
        machine_guid: "11111111-2222-4333-8444-555555555555".to_string(),
        dpapi_seed: "abcd".to_string(),
        applied_reg_checksums: BTreeMap::new(),
        mounted_by_runner: true,
    };
    let mut prep_existing = prefix::PreparedPrefix {
        layout: layout.clone(),
        meta: meta.clone(),
        pool: pool.clone(),
        mounted_now: false,
    };
    let mut unmount_called = false;
    prep_existing.teardown_with(
        |_| {
            unmount_called = true;
            Ok(())
        },
        |_| true,
    );
    assert!(!unmount_called, "AlreadyMounted must not unmount active mount");

    // Teardown with mounted_now == true (MountedNow) MUST unmount
    let mut prep_mine = prefix::PreparedPrefix {
        layout,
        meta,
        pool,
        mounted_now: true,
    };
    let mut unmount_called_mine = false;
    prep_mine.teardown_with(
        |_| {
            unmount_called_mine = true;
            Ok(())
        },
        |_| true,
    );
    assert!(unmount_called_mine, "MountedNow must unmount on teardown");
    assert!(!prep_mine.mounted_now);
    assert!(!prep_mine.meta.mounted_by_runner);
}

#[test]
fn test_hardlink_tree_symlink_idempotency_and_exdev_fallback() {
    let dir = TempDir::new().unwrap();
    let base_dir = dir.path().join("base");
    let merged_dir = dir.path().join("merged");
    std::fs::create_dir_all(base_dir.join("drive_c/windows/system32")).unwrap();
    std::fs::create_dir_all(base_dir.join("dosdevices")).unwrap();
    std::fs::write(
        base_dir.join("drive_c/windows/system32/kernel32.dll"),
        b"dll",
    )
    .unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../drive_c", base_dir.join("dosdevices/c:")).unwrap();
        std::os::unix::fs::symlink("/nonexistent_d", base_dir.join("dosdevices/d:")).unwrap();
    }

    assert!(prefix::materialize_hardlink_tree(&base_dir, &merged_dir).unwrap());
    // Second run over non-empty destination with symlinks must succeed idempotently without EEXIST
    assert!(prefix::materialize_hardlink_tree(&base_dir, &merged_dir).unwrap());

    // EXDEV (errno 18) on first hardlink must cleanly return Ok(false) so prepare_prefix falls back to FullCopy
    let merged_exdev = dir.path().join("merged_exdev");
    let exdev_ok = prefix::materialize_hardlink_tree_with(&base_dir, &merged_exdev, |_, _| {
        Err(std::io::Error::from_raw_os_error(18))
    })
    .unwrap();
    assert!(!exdev_ok, "EXDEV should trigger clean FullCopy fallback");
}

#[test]
fn test_launcher_containment_and_dry_run_extra_reg_rejection() {
    let dir = TempDir::new().unwrap();
    let app_dir = dir.path().join("app");
    let outside_dir = dir.path().join("outside");
    let prefix_dir = dir.path().join("prefixes/sec-app/prefix");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::create_dir_all(prefix_dir.join("drive_c")).unwrap();
    std::fs::write(app_dir.join("install.reg"), "Windows Registry Editor Version 5.00\r\n")
        .unwrap();
    std::fs::write(outside_dir.join("secret.reg"), "Windows Registry Editor Version 5.00\r\n")
        .unwrap();
    std::fs::write(outside_dir.join("passwd"), b"root").unwrap();

    let roots = prefix::PrefixRoots {
        base_root: dir.path().join("bases"),
        prefix_root: dir.path().join("prefixes"),
        cache_root: dir.path().join("cache"),
    };

    // Absolute entrypoint & working_dir outside app_root / drive_c rejected
    let mut abs_ep = sample_core_manifest("sec-app", EngineKind::WineOverlay);
    abs_ep.execution.entrypoint = outside_dir.join("passwd").display().to_string();
    let run_abs_ep =
        manifest::AppManifest::from_toml_str(&toml::to_string_pretty(&abs_ep).unwrap()).unwrap();
    let m_path = app_dir.join("app.toml");
    assert!(launcher::resolve_entrypoint(&run_abs_ep, &m_path, &prefix_dir).is_err());

    let mut abs_wd = sample_core_manifest("sec-app", EngineKind::WineOverlay);
    abs_wd.execution.working_dir = Some(outside_dir.display().to_string());
    let run_abs_wd =
        manifest::AppManifest::from_toml_str(&toml::to_string_pretty(&abs_wd).unwrap()).unwrap();
    assert!(launcher::resolve_working_dir(&run_abs_wd, &m_path, &prefix_dir).is_err());

    // On Windows, verify real C:\ host paths outside app_root / drive_c are ALWAYS rejected
    // (even when TEMP is on another drive), while host paths inside app_root stay in app_root.
    #[cfg(windows)]
    {
        if let Some(sys_root) = std::env::var_os("SystemRoot") {
            let sys32 = std::path::PathBuf::from(sys_root).join("System32");
            if sys32.is_dir() {
                let mut host_wd = sample_core_manifest("sec-app", EngineKind::WineOverlay);
                host_wd.execution.working_dir = Some(sys32.display().to_string());
                let run_host_wd =
                    manifest::AppManifest::from_toml_str(&toml::to_string_pretty(&host_wd).unwrap())
                        .unwrap();
                assert!(launcher::resolve_working_dir(&run_host_wd, &m_path, &prefix_dir).is_err());

                let cmd_exe = sys32.join("cmd.exe");
                if cmd_exe.is_file() {
                    let mut host_ep = sample_core_manifest("sec-app", EngineKind::WineOverlay);
                    host_ep.execution.entrypoint = cmd_exe.display().to_string();
                    let run_host_ep = manifest::AppManifest::from_toml_str(
                        &toml::to_string_pretty(&host_ep).unwrap(),
                    )
                    .unwrap();
                    assert!(
                        launcher::resolve_entrypoint(&run_host_ep, &m_path, &prefix_dir).is_err()
                    );
                }
            }
        }

        std::fs::write(app_dir.join("local.exe"), b"MZ").unwrap();
        let mut inside_ep = sample_core_manifest("sec-app", EngineKind::WineOverlay);
        inside_ep.execution.entrypoint = app_dir.join("local.exe").display().to_string();
        let run_inside_ep = manifest::AppManifest::from_toml_str(
            &toml::to_string_pretty(&inside_ep).unwrap(),
        )
        .unwrap();
        let (resolved_inside, _) =
            launcher::resolve_entrypoint(&run_inside_ep, &m_path, &prefix_dir).unwrap();
        assert_eq!(
            resolved_inside,
            std::fs::canonicalize(app_dir.join("local.exe")).unwrap()
        );
    }

    // Legitimate Wine C:\... -> drive_c mapping (both dry-run missing and existing casefolded)
    let mut wine_c_m = sample_core_manifest("sec-app", EngineKind::WineOverlay);
    wine_c_m.execution.working_dir = Some(r"C:\Program Files\Demo".to_string());
    wine_c_m.execution.entrypoint = r"C:\Program Files\Demo\App.exe".to_string();
    let run_wine_c =
        manifest::AppManifest::from_toml_str(&toml::to_string_pretty(&wine_c_m).unwrap()).unwrap();
    let dry_wd = launcher::resolve_working_dir(&run_wine_c, &m_path, &prefix_dir).unwrap();
    assert_eq!(dry_wd, prefix_dir.join("drive_c").join("Program Files").join("Demo"));
    let (dry_ep, dry_win_ep) =
        launcher::resolve_entrypoint(&run_wine_c, &m_path, &prefix_dir).unwrap();
    assert_eq!(
        dry_ep,
        prefix_dir
            .join("drive_c")
            .join("Program Files")
            .join("Demo")
            .join("App.exe")
    );
    assert_eq!(dry_win_ep, r"C:\Program Files\Demo\App.exe");

    std::fs::create_dir_all(prefix_dir.join("drive_c/program files/demo")).unwrap();
    std::fs::write(prefix_dir.join("drive_c/program files/demo/app.exe"), b"MZ").unwrap();
    let found_wd = launcher::resolve_working_dir(&run_wine_c, &m_path, &prefix_dir).unwrap();
    assert_eq!(
        found_wd,
        std::fs::canonicalize(prefix_dir.join("drive_c/program files/demo")).unwrap()
    );
    let (found_ep, found_win_ep) =
        launcher::resolve_entrypoint(&run_wine_c, &m_path, &prefix_dir).unwrap();
    assert_eq!(
        found_ep,
        std::fs::canonicalize(prefix_dir.join("drive_c/program files/demo/app.exe")).unwrap()
    );
    assert_eq!(found_win_ep, r"C:\program files\demo\app.exe");

    // Unsafe Wine / host paths rejected
    for bad_ep in [
        "/etc/passwd",
        r"Z:\etc\passwd",
        r"C:\..\outside\passwd",
        "C:",
        r"D:\App.exe",
    ] {
        let mut m = sample_core_manifest("sec-app", EngineKind::WineOverlay);
        m.execution.entrypoint = bad_ep.to_string();
        let rm = manifest::AppManifest::from_toml_str(&toml::to_string_pretty(&m).unwrap()).unwrap();
        assert!(
            launcher::resolve_entrypoint(&rm, &m_path, &prefix_dir).is_err(),
            "should reject entrypoint: {bad_ep}"
        );
    }

    // Dry-run rejects extra_reg_file traversal
    let mut bad_reg = sample_core_manifest("sec-app", EngineKind::WineOverlay);
    bad_reg.compatibility.extra_reg_file = Some("../outside/secret.reg".to_string());
    let run_bad_reg =
        manifest::AppManifest::from_toml_str(&toml::to_string_pretty(&bad_reg).unwrap()).unwrap();
    let dry_opts = launcher::LaunchOptions {
        dry_run: true,
        ..Default::default()
    };
    assert!(launcher::build_and_maybe_execute(&run_bad_reg, &m_path, &dry_opts, &roots).is_err());

    // Dry-run rejects COM1=/etc/passwd and +1280x+720
    let mut bad_com = sample_core_manifest("sec-app", EngineKind::WineOverlay);
    bad_com.execution.com_ports = vec!["COM1=/etc/passwd".to_string()];
    let run_bad_com =
        manifest::AppManifest::from_toml_str(&toml::to_string_pretty(&bad_com).unwrap()).unwrap();
    assert!(launcher::build_and_maybe_execute(&run_bad_com, &m_path, &dry_opts, &roots).is_err());

    let mut bad_vd = sample_core_manifest("sec-app", EngineKind::WineOverlay);
    bad_vd.execution.virtual_desktop = Some("+1280x+720".to_string());
    let run_bad_vd =
        manifest::AppManifest::from_toml_str(&toml::to_string_pretty(&bad_vd).unwrap()).unwrap();
    assert!(launcher::build_and_maybe_execute(&run_bad_vd, &m_path, &dry_opts, &roots).is_err());

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_dir, app_dir.join("escape_dir")).unwrap();
        std::os::unix::fs::symlink("/nonexistent_broken_xyz", app_dir.join("broken_link")).unwrap();

        let mut sym_wd = sample_core_manifest("sec-app", EngineKind::WineOverlay);
        sym_wd.execution.working_dir = Some("escape_dir".to_string());
        let run_sym_wd =
            manifest::AppManifest::from_toml_str(&toml::to_string_pretty(&sym_wd).unwrap())
                .unwrap();
        assert!(launcher::resolve_working_dir(&run_sym_wd, &m_path, &prefix_dir).is_err());

        sym_wd.execution.working_dir = Some("escape_dir/sub".to_string());
        let run_sym_wd_sub =
            manifest::AppManifest::from_toml_str(&toml::to_string_pretty(&sym_wd).unwrap())
                .unwrap();
        assert!(launcher::resolve_working_dir(&run_sym_wd_sub, &m_path, &prefix_dir).is_err());

        let mut sym_ep = sample_core_manifest("sec-app", EngineKind::WineOverlay);
        sym_ep.execution.entrypoint = "escape_dir/passwd".to_string();
        let run_sym_ep =
            manifest::AppManifest::from_toml_str(&toml::to_string_pretty(&sym_ep).unwrap())
                .unwrap();
        assert!(launcher::resolve_entrypoint(&run_sym_ep, &m_path, &prefix_dir).is_err());

        sym_ep.execution.entrypoint = "broken_link/app.exe".to_string();
        let run_broken_ep =
            manifest::AppManifest::from_toml_str(&toml::to_string_pretty(&sym_ep).unwrap())
                .unwrap();
        assert!(launcher::resolve_entrypoint(&run_broken_ep, &m_path, &prefix_dir).is_err());
    }
}

#[cfg(unix)]
#[test]
fn test_otvdm_dosbox_fallback_skips_regedit_and_wine_runs_regedit() {
    use std::os::unix::fs::PermissionsExt;

    if std::path::Path::new("/usr/bin/otvdm").exists()
        || std::path::Path::new("/usr/bin/wine").exists()
        || std::path::Path::new("/usr/bin/wine64").exists()
    {
        return;
    }

    let bin = exe2deb_run_bin();
    let dir = TempDir::new().unwrap();
    let app_dir = dir.path().join("app");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::write(app_dir.join("app.exe"), b"NE").unwrap();
    std::fs::write(
        app_dir.join("install.reg"),
        "Windows Registry Editor Version 5.00\r\n",
    )
    .unwrap();
    let mut m = sample_core_manifest("otvdm-dosbox", EngineKind::Otvdm);
    m.execution.virtual_desktop = None;
    m.execution.com_ports = Vec::new();
    let manifest_path = write_manifest(&app_dir, &m);

    // Case A: Only `dosbox` in PATH -> must skip `regedit /S` and invoke `-exit <entrypoint>`
    let shim_dosbox = dir.path().join("shim_dosbox");
    std::fs::create_dir_all(&shim_dosbox).unwrap();
    let dosbox_log = dir.path().join("dosbox.log");
    let dosbox_script = shim_dosbox.join("dosbox");
    std::fs::write(
        &dosbox_script,
        format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n", dosbox_log.display()),
    )
    .unwrap();
    std::fs::set_permissions(&dosbox_script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let res_db = Command::new(&bin)
        .args(["launch", manifest_path.to_str().unwrap()])
        .env("PATH", &shim_dosbox)
        .env("EXE2DEB_SLOTS_DIR", dir.path().join("empty_slots"))
        .env("EXE2DEB_BASE_ROOT", dir.path().join("bases_db"))
        .env("EXE2DEB_PREFIX_ROOT", dir.path().join("prefixes_db"))
        .env("EXE2DEB_CACHE_ROOT", dir.path().join("cache_db"))
        .output()
        .unwrap();
    assert!(
        res_db.status.success(),
        "dosbox fallback launch failed: {}",
        String::from_utf8_lossy(&res_db.stderr)
    );
    let db_log = std::fs::read_to_string(&dosbox_log).unwrap();
    assert!(!db_log.contains("regedit"), "dosbox must skip regedit: {db_log}");
    assert!(db_log.contains("-exit"), "dosbox must pass -exit: {db_log}");
    assert!(db_log.contains("app.exe"), "{db_log}");

    let db_meta: prefix::PrefixMeta = serde_json::from_str(
        &std::fs::read_to_string(dir.path().join("prefixes_db/otvdm-dosbox/prefix_meta.json"))
            .unwrap(),
    )
    .unwrap();
    assert!(db_meta.applied_reg_checksums.is_empty());

    // Case B: `wine` in PATH -> must run `regedit /S` for compat + install.reg
    let shim_wine = dir.path().join("shim_wine");
    std::fs::create_dir_all(&shim_wine).unwrap();
    let wine_log = dir.path().join("wine.log");
    let wine_script = shim_wine.join("wine");
    std::fs::write(
        &wine_script,
        format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n", wine_log.display()),
    )
    .unwrap();
    std::fs::set_permissions(&wine_script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let res_w = Command::new(&bin)
        .args(["launch", manifest_path.to_str().unwrap()])
        .env("PATH", &shim_wine)
        .env("EXE2DEB_SLOTS_DIR", dir.path().join("empty_slots"))
        .env("EXE2DEB_BASE_ROOT", dir.path().join("bases_w"))
        .env("EXE2DEB_PREFIX_ROOT", dir.path().join("prefixes_w"))
        .env("EXE2DEB_CACHE_ROOT", dir.path().join("cache_w"))
        .output()
        .unwrap();
    assert!(
        res_w.status.success(),
        "wine fallback launch failed: {}",
        String::from_utf8_lossy(&res_w.stderr)
    );
    let w_log = std::fs::read_to_string(&wine_log).unwrap();
    assert!(w_log.contains("regedit /S"), "{w_log}");
    assert!(w_log.contains("exe2deb_compat.reg"), "{w_log}");
    assert!(w_log.contains("exe2deb_install.reg"), "{w_log}");
}

#[cfg(unix)]
#[test]
fn test_chattr_f_runs_on_empty_drive_c_and_persists_across_relaunch() {
    use std::os::unix::fs::PermissionsExt;

    let bin = exe2deb_run_bin();
    let dir = TempDir::new().unwrap();
    let app_dir = dir.path().join("app");
    let bases = dir.path().join("bases");
    let prefixes = dir.path().join("prefixes");
    let cache = dir.path().join("cache");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::create_dir_all(bases.join("default/drive_c/windows/system32")).unwrap();
    std::fs::write(
        bases.join("default/drive_c/windows/system32/kernel32.dll"),
        b"dll",
    )
    .unwrap();
    std::fs::write(app_dir.join("app.exe"), b"MZ").unwrap();
    std::fs::write(
        app_dir.join("install.reg"),
        "Windows Registry Editor Version 5.00\r\n",
    )
    .unwrap();
    let manifest_path = write_manifest(&app_dir, &sample_core_manifest("chattr-app", EngineKind::WineOverlay));

    let shim = dir.path().join("shim");
    std::fs::create_dir_all(&shim).unwrap();
    let chattr_log = dir.path().join("chattr.log");
    let chattr_script = shim.join("chattr");
    // Fail like real ext4 ENOTEMPTY if target directory is non-empty!
    std::fs::write(
        &chattr_script,
        format!(
            "#!/bin/sh\nif [ -n \"$(ls -A \"$2\")\" ]; then echo ENOTEMPTY >&2; exit 1; fi\nprintf '%s\\n' \"$*\" >> '{}'\n",
            chattr_log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&chattr_script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let wine_script = shim.join("wine");
    std::fs::write(&wine_script, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&wine_script, std::fs::Permissions::from_mode(0o755)).unwrap();

    for run in [1, 2] {
        let res = Command::new(&bin)
            .args(["launch", manifest_path.to_str().unwrap()])
            .env("PATH", format!("{}:/bin:/usr/bin", shim.display()))
            .env("EXE2DEB_DISABLE_FUSE_OVERLAYFS", "1")
            .env("EXE2DEB_DISABLE_REFLINK", "1")
            .env("EXE2DEB_BASE_ROOT", &bases)
            .env("EXE2DEB_PREFIX_ROOT", &prefixes)
            .env("EXE2DEB_CACHE_ROOT", &cache)
            .output()
            .unwrap();
        assert!(
            res.status.success(),
            "run #{run} failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        let meta: prefix::PrefixMeta = serde_json::from_str(
            &std::fs::read_to_string(prefixes.join("chattr-app/prefix_meta.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(meta.casefold_strategy, casefold::CasefoldStrategy::KernelChattrF);
    }

    let c_log = std::fs::read_to_string(&chattr_log).unwrap();
    assert!(c_log.contains("+F"), "{c_log}");
    assert!(c_log.contains("drive_c"), "{c_log}");
}
