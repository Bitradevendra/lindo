pub mod compat;
pub mod icons;
pub mod pe;
pub mod runtime_detect;

use std::path::Path;

use sha2::{Digest, Sha256};

use crate::error::{Exe2DebError, Result};
use crate::model::{BinaryFormat, BundledRuntime, InspectionReport, InstallerKind};

/// Inspect a Windows executable, installer, or archive on disk using the offline NativeAppIndex.
pub fn inspect_path(path: &Path) -> Result<InspectionReport> {
    inspect_path_with_options(path, false)
}

/// Inspect a file on disk, optionally refreshing the NativeAppIndex over HTTP (`ureq`).
pub fn inspect_path_with_options(path: &Path, refresh_index: bool) -> Result<InspectionReport> {
    let bytes = std::fs::read(path).map_err(|e| Exe2DebError::io_path(path, e))?;
    inspect_bytes_with_options(Some(path), &bytes, refresh_index)
}

/// Inspect an in-memory binary buffer (optionally associated with a filesystem path for companion file probes).
pub fn inspect_bytes_with_options(
    path: Option<&Path>,
    bytes: &[u8],
    refresh_index: bool,
) -> Result<InspectionReport> {
    let display_path = path.unwrap_or_else(|| Path::new("<memory>"));
    if bytes.is_empty() {
        return Err(Exe2DebError::UnsupportedFormat {
            path: display_path.to_path_buf(),
            detail: "file is empty".to_string(),
        });
    }

    let pe_analysis = pe::analyze_pe_bytes(bytes)?;
    let detection = runtime_detect::detect_runtime_and_installer(path, bytes, Some(&pe_analysis));

    if (pe_analysis.format == BinaryFormat::MsiCfbf || pe_analysis.format == BinaryFormat::Unknown)
        && detection.installer == InstallerKind::None
        && detection.runtime == BundledRuntime::None
    {
        let detail = if pe_analysis.format == BinaryFormat::MsiCfbf {
            detection
                .notes
                .first()
                .cloned()
                .unwrap_or_else(|| "CFBF container is not a valid MSI package".to_string())
        } else {
            "unrecognized binary or container format".to_string()
        };
        return Err(Exe2DebError::UnsupportedFormat {
            path: display_path.to_path_buf(),
            detail,
        });
    }

    let import_cats = compat::categorize_imports(&pe_analysis.imports);
    let kernel_drivers =
        compat::detect_kernel_drivers_and_anticheat(bytes, Some(&pe_analysis), path);

    let index = compat::NativeAppIndex::load_with_refresh(None, None, refresh_index);
    let mut lookup_candidates: Vec<String> = Vec::new();
    if let Some(ref meta) = pe_analysis.metadata {
        if let Some(ref prod) = meta.product_name {
            lookup_candidates.push(prod.clone());
        }
        if let Some(ref orig) = meta.original_filename {
            lookup_candidates.push(orig.clone());
        }
    }
    if let Some(stem) = path.and_then(|p| p.file_stem()).and_then(|s| s.to_str()) {
        lookup_candidates.push(stem.to_string());
    }
    for hit in &kernel_drivers {
        lookup_candidates.push(hit.indicator.clone());
    }
    let candidate_refs: Vec<&str> = lookup_candidates.iter().map(String::as_str).collect();
    let native_linux_alternative = index.lookup(&candidate_refs);

    let assessment = compat::score_compatibility(
        display_path,
        Some(&pe_analysis),
        &detection,
        &import_cats,
        &kernel_drivers,
        native_linux_alternative.as_ref(),
    );

    let mut warnings = detection.notes.clone();
    warnings.extend(assessment.warnings);

    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let sha256 = hex::encode(hasher.finalize());

    let overlay_size = pe_analysis.metadata.as_ref().map_or(0, |m| m.overlay_size);
    let has_overlay = overlay_size > 0;

    Ok(InspectionReport {
        input_path: display_path.to_path_buf(),
        file_size: bytes.len() as u64,
        sha256,
        binary_format: pe_analysis.format,
        arch: pe_analysis.arch,
        installer_kind: detection.installer,
        bundled_runtime: detection.runtime,
        is_upx_packed: detection.packer.is_upx,
        has_overlay,
        overlay_size,
        packer: detection.packer,
        imports: pe_analysis.imports,
        pe_metadata: pe_analysis.metadata,
        kernel_drivers,
        native_linux_alternative,
        score: assessment.score,
        recommended_engine: assessment.recommended_engine,
        fallback_plan: assessment.fallback_plan,
        conversion_plan: assessment.conversion_plan,
        warnings,
    })
}
