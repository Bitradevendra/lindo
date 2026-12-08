#![allow(dead_code)]

use std::collections::BTreeMap;

use exe2deb_core::model::{
    APP_MANIFEST_SCHEMA_VERSION, AppManifest as CoreAppManifest, BinaryArch, CompatConfig,
    DxTier, EngineKind, ExecConfig, PackageMeta,
};

#[path = "../../exe2deb-run/src/manifest.rs"]
mod run_manifest;

#[test]
fn test_app_manifest_toml_roundtrip_parity_between_core_and_run() {
    let mut dll_overrides = BTreeMap::new();
    dll_overrides.insert("d3d11".to_string(), "native,builtin".to_string());
    dll_overrides.insert("mscoree".to_string(), "builtin".to_string());

    let core_manifest = CoreAppManifest {
        schema_version: APP_MANIFEST_SCHEMA_VERSION,
        package: PackageMeta {
            name: "demo-app".to_string(),
            version: "2.3.4.5".to_string(),
            display_name: "Demo App".to_string(),
            description: "Synthetic demo app".to_string(),
            maintainer: Some("exe2deb <team@example.invalid>".to_string()),
            homepage: Some("https://example.invalid/demo".to_string()),
        },
        engine: EngineKind::WineOverlay,
        execution: ExecConfig {
            entrypoint: "demo.exe".to_string(),
            args: vec!["--portable".to_string()],
            working_dir: Some("C:\\Program Files\\Demo".to_string()),
            arch: BinaryArch::X86_64,
            runtime_slot: "wine-9".to_string(),
            virtual_desktop: Some("1280x720".to_string()),
            uri_schemes: vec!["demoapp".to_string()],
            com_ports: vec!["com1".to_string()],
        },
        compatibility: CompatConfig {
            dll_overrides,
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
    };

    let toml_str = toml::to_string_pretty(&core_manifest).expect("serialize core AppManifest");
    let parsed_run = run_manifest::AppManifest::from_toml_str(&toml_str)
        .expect("exe2deb-run parses core AppManifest TOML");

    assert_eq!(parsed_run.schema_version, 1);
    assert_eq!(parsed_run.package.name, core_manifest.package.name);
    assert_eq!(parsed_run.package.version, core_manifest.package.version);
    assert_eq!(parsed_run.execution.entrypoint, core_manifest.execution.entrypoint);
    assert_eq!(parsed_run.execution.runtime_slot, "wine-9");
    assert!(parsed_run.compatibility.needs_webview2);
    assert_eq!(parsed_run.compatibility.dx_tier, run_manifest::DxTier::Dxvk);

    let reserialized = parsed_run.to_toml_string().unwrap();
    let reparsed_core: CoreAppManifest =
        toml::from_str(&reserialized).expect("core re-parses runner TOML");
    assert_eq!(reparsed_core, core_manifest);
}
