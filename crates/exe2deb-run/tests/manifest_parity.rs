#![allow(dead_code)]

use std::collections::BTreeMap;
use std::process::Command;

use tempfile::TempDir;

#[path = "../src/manifest.rs"]
mod manifest;

use manifest::{
    APP_MANIFEST_SCHEMA_VERSION, AppManifest, BinaryArch, CompatConfig, DxTier, EngineKind,
    ExecConfig, PackageMeta,
};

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

#[test]
fn test_run_manifest_toml_roundtrip() {
    let mut dll_overrides = BTreeMap::new();
    dll_overrides.insert("d3d11".to_string(), "native,builtin".to_string());
    dll_overrides.insert("mscoree".to_string(), "builtin".to_string());

    let original = AppManifest {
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

    let toml_str = original.to_toml_string().expect("serialize AppManifest");
    let reparsed = AppManifest::from_toml_str(&toml_str).expect("parse AppManifest");
    assert_eq!(reparsed, original);
}

#[test]
fn test_exe2deb_run_cli_dry_run_and_doctor() {
    let manifest = AppManifest {
        package: PackageMeta {
            name: "sample-app".to_string(),
            version: "1.0.0".to_string(),
            display_name: "Sample App".to_string(),
            description: "Sample".to_string(),
            ..Default::default()
        },
        execution: ExecConfig {
            entrypoint: "sample.exe".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };

    let dir = TempDir::new().unwrap();
    let manifest_path = dir.path().join("app.toml");
    std::fs::write(&manifest_path, manifest.to_toml_string().unwrap()).unwrap();

    let bin = exe2deb_run_bin();

    let dry_out = Command::new(&bin)
        .args([
            "launch",
            manifest_path.to_str().unwrap(),
            "--dry-run",
            "--virtual-desktop",
            "1024x768",
            "--",
            "--flag",
        ])
        .output()
        .unwrap();
    assert!(
        dry_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&dry_out.stdout);
    assert!(stdout.contains("pkg=sample-app"));
    assert!(stdout.contains("vdesk=1024x768"));

    let doc_out = Command::new(&bin).args(["doctor", "--json"]).output().unwrap();
    assert!(doc_out.status.success());
    let doc_json: serde_json::Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert!(doc_json.get("tools").is_some());
}
