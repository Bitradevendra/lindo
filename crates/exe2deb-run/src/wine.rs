use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::casefold::find_binary_in_path;
use crate::manifest::{AppManifest, BinaryArch, EngineKind};
use crate::prefix::validate_slot_name;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuntimeSlotKind {
    DefaultWow64,
    Wine9,
    ProtonGe,
    LegacyI386,
    DosBox,
    Otvdm,
    VmRemoteApp,
    NativeRuntime,
    CustomWine,
}

impl fmt::Display for RuntimeSlotKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::DefaultWow64 => "default-wow64",
            Self::Wine9 => "wine-9",
            Self::ProtonGe => "proton-ge",
            Self::LegacyI386 => "legacy-i386",
            Self::DosBox => "dosbox",
            Self::Otvdm => "otvdm",
            Self::VmRemoteApp => "vm-remoteapp",
            Self::NativeRuntime => "native-runtime",
            Self::CustomWine => "custom-wine",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeResolution {
    pub engine: EngineKind,
    pub slot_name: String,
    pub slot_kind: RuntimeSlotKind,
    pub binary_path: Option<PathBuf>,
    pub fallback_binary_hint: String,
    pub winearch: Option<String>,
    pub winepath_bin: Option<PathBuf>,
    pub wineserver_bin: Option<PathBuf>,
    pub extra_env: BTreeMap<String, String>,
    pub notes: String,
}

impl RuntimeResolution {
    pub fn effective_binary_str(&self) -> String {
        self.binary_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| self.fallback_binary_hint.clone())
    }
}

pub fn binary_arch_label(arch: BinaryArch) -> &'static str {
    match arch {
        BinaryArch::X86 => "x86",
        BinaryArch::X86_64 => "x86_64",
        BinaryArch::Arm64 => "arm64",
        BinaryArch::Arm32 => "arm32",
        BinaryArch::X86_16 => "x86_16",
        BinaryArch::AnyCpu => "anycpu",
        BinaryArch::Unknown => "unknown",
    }
}

/// Select `WINEARCH` (`win64` for WoW64 `default` / `X86_64`, `win32` for `legacy-i386` / `X86_16`).
pub fn select_winearch(arch: BinaryArch, slot: &str) -> &'static str {
    if slot.eq_ignore_ascii_case("legacy-i386")
        || matches!(arch, BinaryArch::X86_16)
        || std::env::var("EXE2DEB_FORCE_WIN32").as_deref() == Ok("1")
    {
        "win32"
    } else {
        "win64"
    }
}

fn slot_search_dirs(slot: &str) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(root) = std::env::var_os("EXE2DEB_SLOTS_DIR").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(root).join(slot).join("bin"));
    }
    dirs.push(PathBuf::from("/opt/exe2deb-core/slots").join(slot).join("bin"));
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        dirs.push(
            PathBuf::from(xdg)
                .join("exe2deb/slots")
                .join(slot)
                .join("bin"),
        );
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        dirs.push(
            PathBuf::from(home)
                .join(".local/share/exe2deb/slots")
                .join(slot)
                .join("bin"),
        );
    }
    dirs
}

fn find_in_slot_or_path(slot: &str, names: &[&str]) -> Option<PathBuf> {
    for dir in slot_search_dirs(slot) {
        for name in names {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for name in names {
        if let Some(found) = find_binary_in_path(name) {
            return Some(found);
        }
    }
    for sys_dir in ["/usr/bin", "/usr/local/bin"] {
        for name in names {
            let cand = Path::new(sys_dir).join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn find_companion_tool(wine_bin: Option<&Path>, tool_name: &str) -> Option<PathBuf> {
    if let Some(bin) = wine_bin
        && let Some(parent) = bin.parent()
    {
        let sibling = parent.join(tool_name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    find_binary_in_path(tool_name)
}

/// Resolve the target runtime binary, slot kind, and architecture environment for `manifest`.
pub fn resolve_runtime(manifest: &AppManifest) -> RuntimeResolution {
    let raw_slot = if manifest.execution.runtime_slot.trim().is_empty() {
        "default"
    } else {
        manifest.execution.runtime_slot.trim()
    };
    let slot = if validate_slot_name(raw_slot).is_ok() {
        raw_slot.to_string()
    } else {
        "default".to_string()
    };

    match manifest.engine {
        EngineKind::WineOverlay => resolve_wine_slot(manifest.execution.arch, &slot),
        EngineKind::DosBox => {
            let bin = find_in_slot_or_path("dosbox", &["dosbox", "dosbox-x", "dosbox-staging"]);
            RuntimeResolution {
                engine: EngineKind::DosBox,
                slot_name: "dosbox".to_string(),
                slot_kind: RuntimeSlotKind::DosBox,
                binary_path: bin,
                fallback_binary_hint: "dosbox".to_string(),
                winearch: None,
                winepath_bin: None,
                wineserver_bin: None,
                extra_env: BTreeMap::new(),
                notes: "DOS / 16-bit LE/LX routed to DOSBox".to_string(),
            }
        }
        EngineKind::Otvdm => {
            let otvdm_bin =
                find_in_slot_or_path("otvdm", &["otvdm", "winevdm", "otvdmw.exe"]);
            if otvdm_bin.is_some() {
                RuntimeResolution {
                    engine: EngineKind::Otvdm,
                    slot_name: "otvdm".to_string(),
                    slot_kind: RuntimeSlotKind::Otvdm,
                    binary_path: otvdm_bin,
                    fallback_binary_hint: "otvdm".to_string(),
                    winearch: Some("win32".to_string()),
                    winepath_bin: None,
                    wineserver_bin: None,
                    extra_env: BTreeMap::new(),
                    notes: "Win16 NE binary routed to OTVDM/winevdm".to_string(),
                }
            } else if let Some(wine_bin) = find_in_slot_or_path(&slot, &["wine", "wine64"]) {
                let winepath_bin = find_companion_tool(Some(&wine_bin), "winepath");
                let wineserver_bin = find_companion_tool(Some(&wine_bin), "wineserver");
                RuntimeResolution {
                    engine: EngineKind::Otvdm,
                    slot_name: "otvdm".to_string(),
                    slot_kind: RuntimeSlotKind::Otvdm,
                    binary_path: Some(wine_bin),
                    fallback_binary_hint: "otvdm".to_string(),
                    winearch: Some("win32".to_string()),
                    winepath_bin,
                    wineserver_bin,
                    extra_env: BTreeMap::new(),
                    notes: "Win16 NE OTVDM slot (wine fallback)".to_string(),
                }
            } else if let Some(dosbox_bin) = find_binary_in_path("dosbox")
                .or_else(|| find_binary_in_path("dosbox-x"))
                .or_else(|| find_binary_in_path("dosbox-staging"))
            {
                RuntimeResolution {
                    engine: EngineKind::Otvdm,
                    slot_name: "otvdm".to_string(),
                    slot_kind: RuntimeSlotKind::DosBox,
                    binary_path: Some(dosbox_bin),
                    fallback_binary_hint: "dosbox".to_string(),
                    winearch: None,
                    winepath_bin: None,
                    wineserver_bin: None,
                    extra_env: BTreeMap::new(),
                    notes: "Win16 NE OTVDM slot fell back to DOSBox".to_string(),
                }
            } else {
                RuntimeResolution {
                    engine: EngineKind::Otvdm,
                    slot_name: "otvdm".to_string(),
                    slot_kind: RuntimeSlotKind::Otvdm,
                    binary_path: None,
                    fallback_binary_hint: "otvdm".to_string(),
                    winearch: Some("win32".to_string()),
                    winepath_bin: None,
                    wineserver_bin: None,
                    extra_env: BTreeMap::new(),
                    notes: "Win16 NE OTVDM slot (otvdm/wine/dosbox missing)".to_string(),
                }
            }
        }
        EngineKind::VmRemoteApp => {
            let bin =
                find_in_slot_or_path("vm-remoteapp", &["xfreerdp", "xfreerdp3", "qemu-system-x86_64"]);
            RuntimeResolution {
                engine: EngineKind::VmRemoteApp,
                slot_name: "vm-remoteapp".to_string(),
                slot_kind: RuntimeSlotKind::VmRemoteApp,
                binary_path: bin,
                fallback_binary_hint: "xfreerdp".to_string(),
                winearch: None,
                winepath_bin: None,
                wineserver_bin: None,
                extra_env: BTreeMap::new(),
                notes: "Ring-0/kernel-driver escalation routed to QEMU/KVM + FreeRDP RemoteApp"
                    .to_string(),
            }
        }
        EngineKind::NativeElectron => {
            let bin = find_binary_in_path("electron")
                .or_else(|| find_binary_in_path("electron32"))
                .or_else(|| find_binary_in_path("node"));
            RuntimeResolution {
                engine: EngineKind::NativeElectron,
                slot_name: "native-electron".to_string(),
                slot_kind: RuntimeSlotKind::NativeRuntime,
                binary_path: bin,
                fallback_binary_hint: "electron".to_string(),
                winearch: None,
                winepath_bin: None,
                wineserver_bin: None,
                extra_env: BTreeMap::new(),
                notes: "Engine 1 native Linux Electron runtime".to_string(),
            }
        }
        EngineKind::NativeJava => {
            let bin = find_binary_in_path("java");
            RuntimeResolution {
                engine: EngineKind::NativeJava,
                slot_name: "native-java".to_string(),
                slot_kind: RuntimeSlotKind::NativeRuntime,
                binary_path: bin,
                fallback_binary_hint: "java".to_string(),
                winearch: None,
                winepath_bin: None,
                wineserver_bin: None,
                extra_env: BTreeMap::new(),
                notes: "Engine 1 native Linux JVM runtime".to_string(),
            }
        }
        EngineKind::NativeDotnet => {
            let bin = find_binary_in_path("dotnet");
            RuntimeResolution {
                engine: EngineKind::NativeDotnet,
                slot_name: "native-dotnet".to_string(),
                slot_kind: RuntimeSlotKind::NativeRuntime,
                binary_path: bin,
                fallback_binary_hint: "dotnet".to_string(),
                winearch: None,
                winepath_bin: None,
                wineserver_bin: None,
                extra_env: BTreeMap::new(),
                notes: "Engine 1 native Linux .NET runtime".to_string(),
            }
        }
        EngineKind::NativePython => {
            let bin = find_binary_in_path("python3").or_else(|| find_binary_in_path("python"));
            RuntimeResolution {
                engine: EngineKind::NativePython,
                slot_name: "native-python".to_string(),
                slot_kind: RuntimeSlotKind::NativeRuntime,
                binary_path: bin,
                fallback_binary_hint: "python3".to_string(),
                winearch: None,
                winepath_bin: None,
                wineserver_bin: None,
                extra_env: BTreeMap::new(),
                notes: "Engine 1 native Linux Python 3 runtime".to_string(),
            }
        }
    }
}

pub fn resolve_wine_slot(arch: BinaryArch, slot: &str) -> RuntimeResolution {
    let slot_kind = match slot.to_ascii_lowercase().as_str() {
        "default" | "wow64" | "amd64-wow64" => RuntimeSlotKind::DefaultWow64,
        "wine-9" | "wine9" => RuntimeSlotKind::Wine9,
        "proton-ge" | "proton" => RuntimeSlotKind::ProtonGe,
        "legacy-i386" | "i386" | "win32" => RuntimeSlotKind::LegacyI386,
        _ => RuntimeSlotKind::CustomWine,
    };

    let winearch = select_winearch(arch, slot).to_string();
    let mut extra_env = BTreeMap::new();
    extra_env.insert("WINEARCH".to_string(), winearch.clone());

    let mut binary_path = None;
    if let Some(env_bin) = std::env::var_os("EXE2DEB_WINE_BIN").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(env_bin);
        if p.is_file() {
            binary_path = Some(p);
        }
    }

    if binary_path.is_none() {
        binary_path = match slot_kind {
            RuntimeSlotKind::DefaultWow64 => find_in_slot_or_path("default", &["wine", "wine64"]),
            RuntimeSlotKind::Wine9 => {
                find_in_slot_or_path("wine-9", &["wine", "wine64"])
                    .or_else(|| find_binary_in_path("wine"))
                    .or_else(|| find_binary_in_path("wine64"))
            }
            RuntimeSlotKind::ProtonGe => {
                extra_env.insert("PROTON_NO_ESYNC".to_string(), "0".to_string());
                find_in_slot_or_path("proton-ge", &["wine", "proton", "wine64"])
                    .or_else(|| find_binary_in_path("wine"))
                    .or_else(|| find_binary_in_path("wine64"))
            }
            RuntimeSlotKind::LegacyI386 => {
                find_in_slot_or_path("legacy-i386", &["wine", "wine32"])
                    .or_else(|| find_binary_in_path("wine"))
                    .or_else(|| find_binary_in_path("wine64"))
            }
            RuntimeSlotKind::CustomWine => find_in_slot_or_path(slot, &["wine", "wine64"])
                .or_else(|| find_binary_in_path("wine"))
                .or_else(|| find_binary_in_path("wine64")),
            _ => find_binary_in_path("wine").or_else(|| find_binary_in_path("wine64")),
        };
    }

    let winepath_bin = find_companion_tool(binary_path.as_deref(), "winepath");
    let wineserver_bin = find_companion_tool(binary_path.as_deref(), "wineserver");

    let notes = match slot_kind {
        RuntimeSlotKind::DefaultWow64 => {
            format!("WoW64 Wine slot (WINEARCH={winearch}, arch={})", binary_arch_label(arch))
        }
        RuntimeSlotKind::Wine9 => format!("Wine-9 slot (WINEARCH={winearch})"),
        RuntimeSlotKind::ProtonGe => format!("Proton-GE slot (WINEARCH={winearch})"),
        RuntimeSlotKind::LegacyI386 => "Legacy i386 32-bit Wine fallback (WINEARCH=win32)".to_string(),
        RuntimeSlotKind::CustomWine => format!("Custom Wine slot '{slot}' (WINEARCH={winearch})"),
        _ => "Wine runtime".to_string(),
    };

    RuntimeResolution {
        engine: EngineKind::WineOverlay,
        slot_name: slot.to_string(),
        slot_kind,
        binary_path,
        fallback_binary_hint: "wine".to_string(),
        winearch: Some(winearch),
        winepath_bin,
        wineserver_bin,
        extra_env,
        notes,
    }
}
