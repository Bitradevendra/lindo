use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::casefold::find_binary_in_path;
use crate::manifest::DxTier;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphicsCapabilities {
    pub vulkan_available: bool,
    pub dxvk_available: bool,
    pub vkd3d_available: bool,
    pub opengl_available: bool,
}

impl GraphicsCapabilities {
    pub fn probe() -> Self {
        let vulkan_available = probe_vulkan_available();
        let dxvk_available = probe_dxvk_available();
        let vkd3d_available = probe_vkd3d_available();
        let opengl_available = probe_opengl_available();
        Self {
            vulkan_available,
            dxvk_available,
            vkd3d_available,
            opengl_available,
        }
    }
}

fn probe_vulkan_available() -> bool {
    if let Ok(val) = std::env::var("EXE2DEB_VULKAN_AVAILABLE") {
        return val == "1" || val.eq_ignore_ascii_case("true");
    }
    let icd_dirs = ["/usr/share/vulkan/icd.d", "/etc/vulkan/icd.d"];
    let has_icd = icd_dirs.iter().any(|dir| {
        std::fs::read_dir(dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| {
                let p = e.path();
                p.extension().and_then(|s| s.to_str()) == Some("json")
                    && !p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.contains("lvp"))
            })
    });
    has_icd || find_binary_in_path("vulkaninfo").is_some()
}

fn probe_dxvk_available() -> bool {
    if let Ok(val) = std::env::var("EXE2DEB_DXVK_AVAILABLE") {
        return val == "1" || val.eq_ignore_ascii_case("true");
    }
    [
        "/opt/exe2deb-core/dxvk",
        "/usr/share/dxvk",
        "/usr/lib/dxvk",
    ]
    .iter()
    .any(|p| Path::new(p).is_dir())
}

fn probe_vkd3d_available() -> bool {
    if let Ok(val) = std::env::var("EXE2DEB_VKD3D_AVAILABLE") {
        return val == "1" || val.eq_ignore_ascii_case("true");
    }
    [
        "/opt/exe2deb-core/vkd3d-proton",
        "/usr/share/vkd3d-proton",
        "/usr/lib/vkd3d",
    ]
    .iter()
    .any(|p| Path::new(p).is_dir())
}

fn probe_opengl_available() -> bool {
    if let Ok(val) = std::env::var("EXE2DEB_OPENGL_AVAILABLE") {
        return val == "1" || val.eq_ignore_ascii_case("true");
    }
    if std::env::var_os("LIBGL_ALWAYS_SOFTWARE").as_deref() == Some("1".as_ref()) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        Path::new("/dev/dri").is_dir()
            || std::env::var_os("DISPLAY").is_some()
            || std::env::var_os("WAYLAND_DISPLAY").is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayEnv {
    pub backend: String,
    pub dpi: u32,
    pub wayland: bool,
    pub x11: bool,
    pub env: BTreeMap<String, String>,
}

/// Detect Wayland vs XWayland/X11 session and resolve DPI (`LogPixels`).
pub fn detect_display_and_dpi(dpi_aware: bool) -> DisplayEnv {
    let wayland_disp = std::env::var("WAYLAND_DISPLAY").ok().filter(|s| !s.is_empty());
    let x11_disp = std::env::var("DISPLAY").ok().filter(|s| !s.is_empty());
    let wayland = wayland_disp.is_some();
    let x11 = x11_disp.is_some();

    let backend = match (wayland, x11) {
        (true, true) => "xwayland".to_string(),
        (true, false) => "wayland".to_string(),
        (false, true) => "x11".to_string(),
        (false, false) => "headless".to_string(),
    };

    let explicit_dpi = std::env::var("EXE2DEB_DPI")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&d| (72..=384).contains(&d));

    let scale_factor = std::env::var("GDK_SCALE")
        .ok()
        .or_else(|| std::env::var("QT_SCALE_FACTOR").ok())
        .and_then(|v| v.trim().parse::<f32>().ok())
        .filter(|s| s.is_finite() && *s >= 1.0 && *s <= 4.0)
        .unwrap_or(1.0);

    let dpi = if let Some(d) = explicit_dpi {
        d
    } else if dpi_aware && scale_factor > 1.0 {
        ((96.0 * scale_factor).round() as u32).clamp(96, 384)
    } else {
        96
    };

    let mut env = BTreeMap::new();
    if wayland && !x11 {
        // Wine's experimental native Wayland driver can be selected when X11 DISPLAY is absent.
        env.insert("WINE_WAYLAND_HINT".to_string(), "1".to_string());
    }
    if dpi_aware {
        env.insert("EXE2DEB_LOG_PIXELS".to_string(), dpi.to_string());
    }

    DisplayEnv {
        backend,
        dpi,
        wayland,
        x11,
        env,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphicsPlan {
    pub requested: DxTier,
    pub effective: DxTier,
    pub fallback_reason: Option<String>,
    pub dll_overrides: BTreeMap<String, String>,
    pub env: BTreeMap<String, String>,
    pub display: DisplayEnv,
}

/// Resolve the DirectX translation cascade (`Vkd3dProton -> Dxvk -> WineD3d -> SoftwareLlvmpipe`).
pub fn resolve_graphics_plan(
    requested: DxTier,
    dpi_aware: bool,
    caps: &GraphicsCapabilities,
) -> GraphicsPlan {
    let display = detect_display_and_dpi(dpi_aware);
    let mut env = display.env.clone();
    let mut dll_overrides = BTreeMap::new();
    let mut fallback_reason = None;

    let effective = match requested {
        DxTier::Vkd3dProton => {
            if caps.vulkan_available && caps.vkd3d_available {
                DxTier::Vkd3dProton
            } else if caps.opengl_available {
                fallback_reason = Some(
                    "VKD3D-Proton / Vulkan ICD unavailable; falling back to WineD3D".to_string(),
                );
                DxTier::WineD3d
            } else {
                fallback_reason = Some(
                    "VKD3D-Proton and hardware OpenGL unavailable; falling back to SoftwareLlvmpipe"
                        .to_string(),
                );
                DxTier::SoftwareLlvmpipe
            }
        }
        DxTier::Dxvk => {
            if caps.vulkan_available && caps.dxvk_available {
                DxTier::Dxvk
            } else if caps.opengl_available {
                fallback_reason =
                    Some("DXVK / Vulkan ICD unavailable; falling back to WineD3D".to_string());
                DxTier::WineD3d
            } else {
                fallback_reason = Some(
                    "DXVK and hardware OpenGL unavailable; falling back to SoftwareLlvmpipe"
                        .to_string(),
                );
                DxTier::SoftwareLlvmpipe
            }
        }
        DxTier::WineD3d => {
            if caps.opengl_available {
                DxTier::WineD3d
            } else {
                fallback_reason = Some(
                    "Hardware OpenGL / display unavailable; falling back to SoftwareLlvmpipe"
                        .to_string(),
                );
                DxTier::SoftwareLlvmpipe
            }
        }
        DxTier::SoftwareLlvmpipe => DxTier::SoftwareLlvmpipe,
        DxTier::None => DxTier::None,
    };

    match effective {
        DxTier::Vkd3dProton => {
            dll_overrides.insert("d3d12".to_string(), "native,builtin".to_string());
            dll_overrides.insert("d3d12core".to_string(), "native,builtin".to_string());
            dll_overrides.insert("dxgi".to_string(), "native,builtin".to_string());
            env.insert("VKD3D_CONFIG".to_string(), "dxr11".to_string());
        }
        DxTier::Dxvk => {
            for dll in ["d3d9", "d3d10core", "d3d11", "dxgi"] {
                dll_overrides.insert(dll.to_string(), "native,builtin".to_string());
            }
            env.insert("DXVK_LOG_LEVEL".to_string(), "warn".to_string());
        }
        DxTier::WineD3d => {
            for dll in ["d3d9", "d3d10core", "d3d11", "d3d12", "dxgi"] {
                dll_overrides.insert(dll.to_string(), "builtin".to_string());
            }
        }
        DxTier::SoftwareLlvmpipe => {
            for dll in ["d3d9", "d3d10core", "d3d11", "d3d12", "dxgi"] {
                dll_overrides.insert(dll.to_string(), "builtin".to_string());
            }
            env.insert("LIBGL_ALWAYS_SOFTWARE".to_string(), "1".to_string());
            env.insert("GALLIUM_DRIVER".to_string(), "llvmpipe".to_string());
        }
        DxTier::None => {}
    }

    GraphicsPlan {
        requested,
        effective,
        fallback_reason,
        dll_overrides,
        env,
        display,
    }
}

pub fn dx_tier_label(tier: DxTier) -> &'static str {
    match tier {
        DxTier::None => "none",
        DxTier::WineD3d => "wined3d",
        DxTier::Dxvk => "dxvk",
        DxTier::Vkd3dProton => "vkd3d-proton",
        DxTier::SoftwareLlvmpipe => "llvmpipe",
    }
}

/// Validate a Wine Virtual Desktop dimension string (`WxH`, e.g. `1280x720`).
pub fn validate_virtual_desktop(raw: &str) -> Result<(u32, u32)> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let Some((w_str, h_str)) = lower.split_once('x') else {
        bail!(
            "invalid virtual desktop '{}': expected <WIDTH>x<HEIGHT> (e.g. 1280x720)",
            raw
        );
    };
    if w_str.is_empty() || !w_str.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid virtual desktop width in '{}'", raw);
    }
    if h_str.is_empty() || !h_str.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid virtual desktop height in '{}'", raw);
    }
    let w: u32 = w_str.parse().map_err(|_| {
        anyhow::anyhow!("invalid virtual desktop width in '{}'", raw)
    })?;
    let h: u32 = h_str.parse().map_err(|_| {
        anyhow::anyhow!("invalid virtual desktop height in '{}'", raw)
    })?;
    if !(320..=7680).contains(&w) || !(240..=4320).contains(&h) {
        bail!(
            "virtual desktop '{}': dimensions {}x{} out of supported bounds (320x240 .. 7680x4320)",
            raw,
            w,
            h
        );
    }
    Ok((w, h))
}

/// Format Wine's `explorer /desktop=<desktop_name>,<WxH>` argument safely.
pub fn format_virtual_desktop_args(pkg: &str, raw_vdesk: &str) -> Result<Vec<String>> {
    let (w, h) = validate_virtual_desktop(raw_vdesk)?;
    let safe_name: String = pkg
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    let desktop_id = if safe_name.is_empty() {
        "exe2deb".to_string()
    } else {
        safe_name
    };
    Ok(vec![
        "explorer".to_string(),
        format!("/desktop={desktop_id},{w}x{h}"),
    ])
}
