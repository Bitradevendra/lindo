#[path = "../../../tests/fixtures/mod.rs"]
mod fixtures;

use std::process::Command;

use exe2deb_core::model::{CompatTier, EngineKind, InspectionReport};
use tempfile::TempDir;

#[test]
fn test_cli_inspect_json_and_human_output() {
    let tmp = TempDir::new().unwrap();
    let exe_path = tmp.path().join("demo_setup.exe");
    let nsis_bytes = fixtures::build_nsis_setup_exe();
    std::fs::write(&exe_path, nsis_bytes).unwrap();

    let bin = env!("CARGO_BIN_EXE_exe2deb");

    let json_out = Command::new(bin)
        .args(["inspect", exe_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run exe2deb inspect --json");
    assert!(
        json_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let report: InspectionReport =
        serde_json::from_slice(&json_out.stdout).expect("valid InspectionReport JSON");
    assert_eq!(report.score.tier, CompatTier::High);
    assert_eq!(report.recommended_engine, EngineKind::WineOverlay);
    assert!(report.has_overlay);
    assert!(report.overlay_size > 0);
    assert_eq!(
        report.overlay_size,
        report.pe_metadata.as_ref().unwrap().overlay_size
    );

    let human_out = Command::new(bin)
        .args(["inspect", exe_path.to_str().unwrap()])
        .output()
        .expect("run exe2deb inspect");
    assert!(human_out.status.success());
    let text = String::from_utf8_lossy(&human_out.stdout);
    assert!(text.contains("exe2deb Inspection Report"));
    assert!(text.contains("NSIS"));
}

#[test]
fn test_cli_inspect_unsupported_still_exits_zero_and_missing_file_nonzero() {
    let tmp = TempDir::new().unwrap();
    let ac_path = tmp.path().join("anticheat.exe");
    std::fs::write(&ac_path, fixtures::build_anticheat_exe()).unwrap();

    let bin = env!("CARGO_BIN_EXE_exe2deb");

    let ac_out = Command::new(bin)
        .args(["inspect", ac_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(ac_out.status.success());
    let report: InspectionReport = serde_json::from_slice(&ac_out.stdout).unwrap();
    assert_eq!(report.score.tier, CompatTier::Unsupported);

    let missing_out = Command::new(bin)
        .args(["inspect", tmp.path().join("missing.exe").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!missing_out.status.success());

    for subcmd in ["convert", "build-core", "doctor"] {
        let help = Command::new(bin).args([subcmd, "--help"]).output().unwrap();
        assert!(help.status.success(), "{subcmd} --help failed");
    }
    let doctor_human = Command::new(bin).args(["doctor"]).output().unwrap();
    assert!(
        doctor_human.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&doctor_human.stderr)
    );
    assert!(String::from_utf8_lossy(&doctor_human.stdout).contains("exe2deb Doctor Diagnostics"));

    let doctor_json = Command::new(bin).args(["doctor", "--json"]).output().unwrap();
    assert!(
        doctor_json.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&doctor_json.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&doctor_json.stdout).expect("valid doctor JSON");
    assert!(parsed.is_object());
}
