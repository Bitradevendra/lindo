use std::io::Cursor;

use icoextract_rs::{ExtractedIcon, ExtractedImage, IconExtractor};
use image::imageops::FilterType;
use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};

use crate::analyzer::pe::ensure_aligned_4;
use crate::error::{Exe2DebError, Result};

pub const HICOLOR_SIZES: [u32; 6] = [16, 32, 48, 64, 128, 256];

const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";

#[derive(Debug, Clone)]
pub struct ExtractedIconSet {
    pub pngs: Vec<(u32, Vec<u8>)>,
    pub used_fallback: bool,
    pub source_frame_count: usize,
}

#[derive(Clone)]
struct DecodedFrame {
    width: u32,
    height: u32,
    bit_count: u16,
    image: DynamicImage,
}

/// Extract PE `RT_GROUP_ICON` frames into standard Linux hicolor PNG sizes `[16, 32, 48, 64, 128, 256]`.
/// Falls back cleanly to a generated badge icon if the binary has no icons or is a non-PE format.
pub fn extract_icons_png(pe_bytes: &[u8]) -> Result<ExtractedIconSet> {
    let aligned = ensure_aligned_4(pe_bytes);
    let extractor = match IconExtractor::from_bytes(&aligned) {
        Ok(ext) => ext,
        Err(
            icoextract_rs::Error::NoIconsAvailable { .. }
            | icoextract_rs::Error::UnsupportedExecutableType(_)
            | icoextract_rs::Error::CorruptPe { .. }
            | icoextract_rs::Error::UnknownExecutable { .. },
        ) => {
            return fallback_icon_set();
        }
        Err(err) => {
            tracing::warn!("IconExtractor failed ({err}); generating fallback icon set");
            return fallback_icon_set();
        }
    };

    let groups = match extractor.list_group_icons() {
        Ok(g) if !g.is_empty() => g,
        _ => return fallback_icon_set(),
    };

    // Pick group index with largest max-dimension icon (default 0).
    let mut best_group_idx = 0usize;
    let mut best_area = 0u64;
    for (idx, group) in groups.iter().enumerate() {
        let max_area = group
            .images()
            .iter()
            .map(|e| u64::from(e.width()) * u64::from(e.height()))
            .max()
            .unwrap_or(0);
        if max_area > best_area {
            best_area = max_area;
            best_group_idx = idx;
        }
    }

    let extracted = match extractor.icon_by_index(best_group_idx) {
        Ok(icon) => icon,
        Err(err) => {
            tracing::warn!("Failed reading group icon #{best_group_idx}: {err}");
            return fallback_icon_set();
        }
    };

    let source_frame_count = extracted.images().len();
    let mut decoded = Vec::new();
    for frame in extracted.images() {
        match decode_frame(&extracted, frame) {
            Ok(df) => decoded.push(df),
            Err(err) => {
                tracing::warn!(
                    "Skipping malformed RT_ICON frame (id={:?}): {err}",
                    frame.info().resource_id()
                );
            }
        }
    }

    if decoded.is_empty() {
        return fallback_icon_set();
    }

    let mut pngs = Vec::with_capacity(HICOLOR_SIZES.len());
    for target in HICOLOR_SIZES {
        let best = select_best_frame(&decoded, target);
        let img = if best.image.width() == target && best.image.height() == target {
            best.image.clone()
        } else {
            best.image.resize_exact(target, target, FilterType::Lanczos3)
        };
        let mut buf = Vec::new();
        img.write_to(&mut Cursor::new(&mut buf), ImageFormat::Png)
            .map_err(|e| Exe2DebError::Icon(format!("PNG encode error for {target}x{target}: {e}")))?;
        pngs.push((target, buf));
    }

    Ok(ExtractedIconSet {
        pngs,
        used_fallback: false,
        source_frame_count,
    })
}

fn decode_frame(icon: &ExtractedIcon, frame: &ExtractedImage) -> Result<DecodedFrame> {
    let raw = frame.bytes();
    let info = frame.info();
    let image = if raw.starts_with(PNG_MAGIC) {
        // Decode Vista+ PNG-compressed RT_ICON entries directly via ImageFormat::Png
        // so non-RGBA8 PNGs (e.g. indexed/RGB8) do not trigger image's IcoDecoder PngNotRgba error.
        image::load_from_memory_with_format(raw, ImageFormat::Png)
            .map_err(|e| Exe2DebError::Icon(format!("PNG RT_ICON decode failed: {e}")))?
    } else {
        let single = ExtractedIcon::new(icon.resource_id().clone(), vec![frame.clone()]);
        let ico_bytes = single
            .to_ico_bytes()
            .map_err(|e| Exe2DebError::Icon(format!("ICO wrap failed: {e}")))?;
        image::load_from_memory_with_format(&ico_bytes, ImageFormat::Ico)
            .map_err(|e| Exe2DebError::Icon(format!("DIB RT_ICON decode failed: {e}")))?
    };

    Ok(DecodedFrame {
        width: image.width().max(u32::from(info.width())),
        height: image.height().max(u32::from(info.height())),
        bit_count: info.bit_count(),
        image,
    })
}

fn select_best_frame(frames: &[DecodedFrame], target: u32) -> &DecodedFrame {
    // 1. Exact match with highest bit depth
    if let Some(exact) = frames
        .iter()
        .filter(|f| f.width == target && f.height == target)
        .max_by_key(|f| f.bit_count)
    {
        return exact;
    }

    // 2. Smallest frame >= target (minimizes downscale blur), tie-breaking on bit depth
    if let Some(larger) = frames
        .iter()
        .filter(|f| f.width >= target && f.height >= target)
        .min_by_key(|f| (u64::from(f.width) * u64::from(f.height), std::cmp::Reverse(f.bit_count)))
    {
        return larger;
    }

    // 3. Largest available frame
    frames
        .iter()
        .max_by_key(|f| (u64::from(f.width) * u64::from(f.height), f.bit_count))
        .expect("frames verified non-empty")
}

fn fallback_icon_set() -> Result<ExtractedIconSet> {
    let mut pngs = Vec::with_capacity(HICOLOR_SIZES.len());
    for size in HICOLOR_SIZES {
        pngs.push((size, generate_fallback_icon(size)?));
    }
    Ok(ExtractedIconSet {
        pngs,
        used_fallback: true,
        source_frame_count: 0,
    })
}

/// Generate a crisp rounded-square slate-blue fallback PNG icon of `size x size`.
pub fn generate_fallback_icon(size: u32) -> Result<Vec<u8>> {
    let s = size.max(1);
    let margin = (s as f32) * 0.06;
    let radius = (s as f32) * 0.20;
    let max_coord = (s as f32) - margin;

    let img = RgbaImage::from_fn(s, s, |x, y| {
        let fx = x as f32 + 0.5;
        let fy = y as f32 + 0.5;

        let dx = if fx < margin + radius {
            (margin + radius) - fx
        } else if fx > max_coord - radius {
            fx - (max_coord - radius)
        } else {
            0.0
        };
        let dy = if fy < margin + radius {
            (margin + radius) - fy
        } else if fy > max_coord - radius {
            fy - (max_coord - radius)
        } else {
            0.0
        };

        let in_box = fx >= margin
            && fx <= max_coord
            && fy >= margin
            && fy <= max_coord
            && (dx * dx + dy * dy <= radius * radius);

        if !in_box {
            return Rgba([0, 0, 0, 0]);
        }

        // Subtle vertical gradient slate-blue badge with inner glyph diamond/box
        let t = ((fy - margin) / (max_coord - margin)).clamp(0.0, 1.0);
        let r = (36.0 + t * 22.0) as u8;
        let g = (84.0 + t * 38.0) as u8;
        let b = (166.0 + t * 44.0) as u8;

        let nx = (fx / s as f32) - 0.5;
        let ny = (fy / s as f32) - 0.5;
        if nx.abs() + ny.abs() <= 0.22 && (nx.abs() + ny.abs() >= 0.12 || nx.abs() <= 0.05) {
            Rgba([244, 248, 255, 255])
        } else {
            Rgba([r, g, b, 255])
        }
    });

    let mut buf = Vec::new();
    DynamicImage::ImageRgba8(img)
        .write_to(&mut Cursor::new(&mut buf), ImageFormat::Png)
        .map_err(|e| Exe2DebError::Icon(format!("fallback PNG encode failed: {e}")))?;
    Ok(buf)
}
