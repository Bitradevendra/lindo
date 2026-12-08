#![allow(dead_code)]

use std::collections::BTreeMap;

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

fn make_manifest(pkg: &str, entrypoint: &str, arch: BinaryArch, slot: &str) -> manifest::AppManifest {
    let core = AppManifest {
        schema_version: APP_MANIFEST_SCHEMA_VERSION,
        package: PackageMeta {
            name: pkg.to_string(),
            version: "1.0.0".to_string(),
            display_name: "Tier5 App".to_string(),
            description: "Tier5 runtime test".to_string(),
            maintainer: None,
            homepage: None,
        },
        engine: EngineKind::WineOverlay,
        execution: ExecConfig {
            entrypoint: entrypoint.to_string(),
            args: Vec::new(),
            working_dir: None,
            arch,
            runtime_slot: slot.to_string(),
            virtual_desktop: None,
            uri_schemes: Vec::new(),
            com_ports: Vec::new(),
        },
        compatibility: CompatConfig {
            dll_overrides: BTreeMap::from([
                ("d3d11".to_string(), "native".to_string()),
                ("dxgi".to_string(), "native".to_string()),
                ("custom".to_string(), "native".to_string()),
            ]),
            dx_tier: DxTier::Dxvk,
            needs_webview2: false,
            needs_dotnet_framework: None,
            needs_vcredist: Vec::new(),
            needs_mfplat: false,
            run_as_invoker: true,
            dpi_aware: false,
            extra_reg_file: None,
            auto_update_suppress: true,
        },
    };
    AppManifest::from_toml_str(&core.to_toml_string().unwrap()).unwrap()
}

#[test]
fn gap05_fallback_to_wined3d_or_llvmpipe_keeps_builtin_dx_overrides() {
    let m = make_manifest("dxapp", "files/app.exe", BinaryArch::X86_64, "default");

    let caps_wined3d = graphics::GraphicsCapabilities {
        vulkan_available: false,
        dxvk_available: false,
        vkd3d_available: false,
        opengl_available: true,
    };
    let gfx_wined3d = graphics::resolve_graphics_plan(manifest::DxTier::Dxvk, false, &caps_wined3d);
    assert_eq!(gfx_wined3d.effective, manifest::DxTier::WineD3d);
    let overrides = registry::build_dll_override_map(&m, &gfx_wined3d);
    assert_eq!(overrides.get("d3d11").map(String::as_str), Some("builtin"));
    assert_eq!(overrides.get("dxgi").map(String::as_str), Some("builtin"));
    assert_eq!(overrides.get("custom").map(String::as_str), Some("native"));

    let caps_llvmpipe = graphics::GraphicsCapabilities {
        vulkan_available: false,
        dxvk_available: false,
        vkd3d_available: false,
        opengl_available: false,
    };
    let gfx_llvm = graphics::resolve_graphics_plan(manifest::DxTier::Dxvk, false, &caps_llvmpipe);
    assert_eq!(gfx_llvm.effective, manifest::DxTier::SoftwareLlvmpipe);
    let overrides_llvm = registry::build_dll_override_map(&m, &gfx_llvm);
    assert_eq!(overrides_llvm.get("d3d11").map(String::as_str), Some("builtin"));
    assert_eq!(overrides_llvm.get("dxgi").map(String::as_str), Some("builtin"));
    assert_eq!(overrides_llvm.get("custom").map(String::as_str), Some("native"));
}

#[test]
fn gap08_default_working_dir_resolves_to_entrypoint_parent() {
    let dir = TempDir::new().unwrap();
    let app_dir = dir.path().join("opt/exe2deb/apps/portable");
    std::fs::create_dir_all(app_dir.join("files/bin")).unwrap();
    std::fs::write(app_dir.join("files/bin/PortableApp.exe"), b"MZ").unwrap();
    let m_path = app_dir.join("app.toml");
    let m = make_manifest("portable", "files/bin/PortableApp.exe", BinaryArch::X86_64, "default");
    let pref_dir = dir.path().join("prefix");

    let wd = launcher::resolve_working_dir(&m, &m_path, &pref_dir).unwrap();
    assert_eq!(
        std::fs::canonicalize(&wd).unwrap(),
        std::fs::canonicalize(app_dir.join("files/bin")).unwrap()
    );
}

#[test]
fn gap09_and_gap14_runtime_winearch_and_prefix_and_casefold_resilience() {
    let dir = TempDir::new().unwrap();

    // GAP-14: predict_overlay_strategy probes app_root.parent() when app_root doesn't exist yet
    let roots = prefix::PrefixRoots {
        base_root: dir.path().join("bases"),
        prefix_root: dir.path().join("prefixes"),
        cache_root: dir.path().join("cache"),
    };
    std::fs::create_dir_all(roots.base_root.join("default")).unwrap();
    std::fs::create_dir_all(&roots.prefix_root).unwrap();
    let layout = prefix::PrefixLayout::for_pkg("freshapp", "default", &roots).unwrap();
    assert!(!layout.app_root.exists());
    let _strat = prefix::predict_overlay_strategy(&layout);

    // GAP-14: materialize_full_copy handles pre-existing broken symlinks without failing
    #[cfg(unix)]
    {
        let base = dir.path().join("base");
        let merged = dir.path().join("merged");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&merged).unwrap();
        std::fs::write(base.join("file.txt"), b"hello").unwrap();
        std::os::unix::fs::symlink("/nonexistent_target", merged.join("file.txt")).unwrap();
        prefix::materialize_full_copy(Some(&base), &merged).unwrap();
        assert!(std::fs::symlink_metadata(merged.join("file.txt")).is_ok());
        assert_eq!(
            std::fs::read_link(merged.join("file.txt")).unwrap(),
            std::path::Path::new("/nonexistent_target")
        );

        // GAP-14: build_symlink_projection replaces broken symlinks in shadow
        let src = dir.path().join("cf_src");
        let shadow = dir.path().join("cf_shadow");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&shadow).unwrap();
        std::fs::write(src.join("Data.TXT"), b"data").unwrap();
        std::os::unix::fs::symlink("/nonexistent_stale_target", shadow.join("data.txt")).unwrap();
        let rep = casefold::build_symlink_projection(&src, &shadow).unwrap();
        assert_eq!(rep.links_created, 1);
        assert_eq!(std::fs::read(shadow.join("data.txt")).unwrap(), b"data");

        // GAP-09: apply_reg_idempotent passes WINEARCH to wine regedit /S
        use std::os::unix::fs::PermissionsExt;
        let wine_mock = dir.path().join("mock_wine.sh");
        let log_file = dir.path().join("wine_env.log");
        std::fs::write(
            &wine_mock,
            format!(
                "#!/bin/sh\necho \"WINEARCH=$WINEARCH ARGS=$*\" >> \"{}\"\nexit 0\n",
                log_file.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&wine_mock).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&wine_mock, perms).unwrap();

        let pdir = dir.path().join("p_reg");
        std::fs::create_dir_all(&pdir).unwrap();
        let meta_path = dir.path().join("meta.json");
        let mut meta = prefix::PrefixMeta {
            schema_version: prefix::PREFIX_META_SCHEMA_VERSION,
            package: "legacyapp".to_string(),
            slot: "legacy-i386".to_string(),
            strategy: prefix::OverlayStrategy::FullCopy,
            casefold_strategy: casefold::CasefoldStrategy::UserspaceResolver,
            machine_guid: "00000000-0000-4000-8000-000000000000".to_string(),
            dpapi_seed: "00000000000000000000000000000000".to_string(),
            applied_reg_checksums: BTreeMap::new(),
            mounted_by_runner: false,
        };
        let first = registry::apply_reg_idempotent(
            &wine_mock,
            &pdir,
            &mut meta,
            &meta_path,
            "compat",
            "Windows Registry Editor Version 5.00\r\n",
            Some("win32"),
        )
        .unwrap();
        assert_eq!(first, registry::RegApplyOutcome::Applied);
        let logged = std::fs::read_to_string(&log_file).unwrap();
        assert!(logged.contains("WINEARCH=win32"), "logged={logged}");

        let second = registry::apply_reg_idempotent(
            &wine_mock,
            &pdir,
            &mut meta,
            &meta_path,
            "compat",
            "Windows Registry Editor Version 5.00\r\n",
            Some("win32"),
        )
        .unwrap();
        assert_eq!(second, registry::RegApplyOutcome::SkippedUnchanged);
    }

    // GAP-09 (Windows host coverage): apply_reg_idempotent passes WINEARCH via .cmd shim
    #[cfg(windows)]
    {
        let wine_mock = dir.path().join("mock_wine.cmd");
        let log_file = dir.path().join("wine_env_win.log");
        std::fs::write(
            &wine_mock,
            format!(
                "@echo off\r\necho WINEARCH=%WINEARCH% ARGS=%*>> \"{}\"\r\nexit /b 0\r\n",
                log_file.display()
            ),
        )
        .unwrap();

        let pdir = dir.path().join("p_reg_win");
        std::fs::create_dir_all(&pdir).unwrap();
        let meta_path = dir.path().join("meta_win.json");
        let mut meta = prefix::PrefixMeta {
            schema_version: prefix::PREFIX_META_SCHEMA_VERSION,
            package: "legacyapp".to_string(),
            slot: "legacy-i386".to_string(),
            strategy: prefix::OverlayStrategy::FullCopy,
            casefold_strategy: casefold::CasefoldStrategy::UserspaceResolver,
            machine_guid: "00000000-0000-4000-8000-000000000000".to_string(),
            dpapi_seed: "00000000000000000000000000000000".to_string(),
            applied_reg_checksums: BTreeMap::new(),
            mounted_by_runner: false,
        };
        let first = registry::apply_reg_idempotent(
            &wine_mock,
            &pdir,
            &mut meta,
            &meta_path,
            "compat",
            "Windows Registry Editor Version 5.00\r\n",
            Some("win32"),
        )
        .unwrap();
        assert_eq!(first, registry::RegApplyOutcome::Applied);
        let logged = std::fs::read_to_string(&log_file).unwrap();
        assert!(logged.contains("WINEARCH=win32"), "logged={logged}");

        let second = registry::apply_reg_idempotent(
            &wine_mock,
            &pdir,
            &mut meta,
            &meta_path,
            "compat",
            "Windows Registry Editor Version 5.00\r\n",
            Some("win32"),
        )
        .unwrap();
        assert_eq!(second, registry::RegApplyOutcome::SkippedUnchanged);
    }
}
