use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};
use ureq::Agent;
use walkdir::WalkDir;

use crate::analyzer::pe::PeAnalysis;
use crate::analyzer::runtime_detect::{RuntimeDetection, find_bytes_ci, find_utf16le_ci};
use crate::model::{
    APP_MANIFEST_SCHEMA_VERSION, AppManifest, ArchiveKind, BinaryArch, BinaryFormat,
    BundledRuntime, CompatConfig, CompatScore, CompatTier, ConversionPlan, DxTier, EngineKind,
    ExecConfig, FallbackChain, FallbackStep, ImportEntry, InstallerKind, KernelDriverHit,
    KernelDriverKind, NativeLinuxMatch, PackageMeta, PythonBundlerKind, UacLevel,
};

pub const DEFAULT_NATIVE_INDEX_URL: &str =
    "https://raw.githubusercontent.com/exe2deb/native-index/main/index.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ImportCategory {
    VcRuntime,
    DotNetClr,
    EdgeWebView2,
    DirectX9,
    DirectX10_11,
    DirectX12,
    MediaFoundation,
    SetupApiDrivers,
    CryptoDpapi,
    ServiceControl,
    SerialCom,
}

/// Categorize Win32/PE imports into actionable Wine/runtime compatibility buckets.
pub fn categorize_imports(imports: &[ImportEntry]) -> Vec<ImportCategory> {
    let mut cats = std::collections::BTreeSet::new();

    for imp in imports {
        let dll = imp.dll.to_ascii_lowercase();
        let funcs_lower: Vec<String> = imp
            .functions
            .iter()
            .map(|f| f.to_ascii_lowercase())
            .collect();

        if dll.starts_with("vcruntime140")
            || dll.starts_with("vcruntime120")
            || dll.starts_with("msvcp140")
            || dll.starts_with("msvcp120")
            || dll.starts_with("msvcr100")
            || dll.starts_with("msvcr110")
            || dll.starts_with("msvcr120")
            || dll == "ucrtbase.dll"
            || dll.starts_with("api-ms-win-crt-")
        {
            cats.insert(ImportCategory::VcRuntime);
        }

        if dll == "mscoree.dll"
            || funcs_lower
                .iter()
                .any(|f| f == "_corexemain" || f == "_cordllmain")
        {
            cats.insert(ImportCategory::DotNetClr);
        }

        if dll == "webview2loader.dll" {
            cats.insert(ImportCategory::EdgeWebView2);
        }

        if dll == "d3d9.dll" || dll.starts_with("d3dx9_") {
            cats.insert(ImportCategory::DirectX9);
        }

        if dll == "d3d10.dll"
            || dll == "d3d10_1.dll"
            || dll == "d3d11.dll"
            || dll == "dxgi.dll"
            || dll.starts_with("d3dx10_")
            || dll.starts_with("d3dx11_")
        {
            cats.insert(ImportCategory::DirectX10_11);
        }

        if dll == "d3d12.dll" || dll == "d3d12core.dll" {
            cats.insert(ImportCategory::DirectX12);
        }

        if dll == "mfplat.dll"
            || dll == "mf.dll"
            || dll == "mfreadwrite.dll"
            || dll == "evr.dll"
        {
            cats.insert(ImportCategory::MediaFoundation);
        }

        if dll == "setupapi.dll"
            || dll == "newdev.dll"
            || dll == "winusb.dll"
            || dll == "cfgmgr32.dll"
        {
            cats.insert(ImportCategory::SetupApiDrivers);
        }

        if dll == "crypt32.dll"
            && funcs_lower
                .iter()
                .any(|f| f == "cryptprotectdata" || f == "cryptunprotectdata")
        {
            cats.insert(ImportCategory::CryptoDpapi);
        }

        if dll == "advapi32.dll"
            && funcs_lower.iter().any(|f| {
                f == "createservicea"
                    || f == "createservicew"
                    || f == "openscmanagera"
                    || f == "openscmanagerw"
                    || f == "startservicea"
                    || f == "startservicew"
            })
        {
            cats.insert(ImportCategory::ServiceControl);
        }

        if dll == "kernel32.dll"
            && funcs_lower
                .iter()
                .any(|f| f == "setupcomm" || f == "setcommstate" || f == "getcommstate")
        {
            cats.insert(ImportCategory::SerialCom);
        }
    }

    cats.into_iter().collect()
}

/// Detect Ring-0 `.sys` kernel drivers, hardware drivers, and kernel anti-cheat systems.
pub fn detect_kernel_drivers_and_anticheat(
    bytes: &[u8],
    pe: Option<&PeAnalysis>,
    path: Option<&Path>,
) -> Vec<KernelDriverHit> {
    let mut hits = Vec::new();
    let mut seen = std::collections::HashSet::new();

    let mut push_hit = |kind: KernelDriverKind, indicator: String, detail: String| {
        let key = format!("{kind:?}:{indicator}");
        if seen.insert(key) {
            hits.push(KernelDriverHit {
                kind,
                indicator,
                detail,
            });
        }
    };

    // 1. Is the file itself a native Ring-0 .sys driver?
    let is_sys_ext = path
        .and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("sys"));
    let is_native_subsys = pe
        .and_then(|p| p.metadata.as_ref())
        .and_then(|m| m.subsystem)
        == Some(1);
    let imports_kernel = pe.is_some_and(|p| {
        p.imports.iter().any(|i| {
            let d = i.dll.to_ascii_lowercase();
            d == "ntoskrnl.exe"
                || d == "hal.dll"
                || d == "wdmsec.sys"
                || d == "wdfldr.sys"
                || d == "ndis.sys"
                || d == "fltmgr.sys"
        })
    });

    if is_sys_ext || is_native_subsys || imports_kernel {
        push_hit(
            KernelDriverKind::Ring0SysBinary,
            "IMAGE_SUBSYSTEM_NATIVE/.sys".to_string(),
            "Binary is a Windows Ring-0 kernel driver (cannot execute under user-space Wine)".to_string(),
        );
    }

    // 2. Service Control Manager + driver/service indicators
    let has_scm = pe.is_some_and(|p| {
        p.imports.iter().any(|i| {
            i.dll.eq_ignore_ascii_case("advapi32.dll")
                && i.functions.iter().any(|f| {
                    f.eq_ignore_ascii_case("CreateServiceA")
                        || f.eq_ignore_ascii_case("CreateServiceW")
                })
        })
    });

    // 3. Hard-block kernel anti-cheat signatures (boundary-aware to avoid substring false positives)
    let hard_ac: [(&str, &str, bool); 14] = [
        ("vgk.sys", "Riot Vanguard kernel anti-cheat", true),
        ("vgc.exe", "Riot Vanguard service", true),
        ("nProtect GameGuard", "nProtect GameGuard kernel anti-cheat", false),
        ("npggNT", "nProtect GameGuard kernel driver", false),
        ("GameGuard.des", "nProtect GameGuard binary", true),
        ("GameMon.des", "nProtect GameGuard monitor", true),
        ("npgg9x", "nProtect GameGuard legacy driver", false),
        ("GameGuard", "nProtect GameGuard kernel anti-cheat", false),
        ("faceit.sys", "FACEIT kernel anti-cheat", true),
        ("FACEITClient", "FACEIT anti-cheat client", false),
        ("FACEITService", "FACEIT anti-cheat service", false),
        ("FACEIT", "FACEIT anti-cheat", true),
        ("mhyprot", "miHoYo kernel anti-cheat", false),
        ("HoYoKProtect", "HoYoverse kernel anti-cheat", false),
    ];
    for (sig, desc, require_non_alnum_after) in hard_ac {
        if contains_bounded_ascii_or_utf16_ci(bytes, sig, require_non_alnum_after) {
            push_hit(
                KernelDriverKind::HardBlockAntiCheat,
                sig.to_string(),
                format!("{desc} requires Windows kernel ring-0 access"),
            );
        }
    }

    // 4. Proton-bridgeable / VM anti-cheat signatures
    let bridgeable_ac: [(&str, &str, bool); 4] = [
        (
            "EasyAntiCheat_EOS",
            "Easy Anti-Cheat EOS (requires Linux EOS runtime or VM)",
            false,
        ),
        (
            "EasyAntiCheat",
            "Easy Anti-Cheat (requires Linux EAC runtime or VM)",
            false,
        ),
        (
            "BEDaisy.sys",
            "BattlEye kernel driver (requires BattlEye Proton bridge or VM)",
            true,
        ),
        (
            "BattlEye",
            "BattlEye anti-cheat (requires BattlEye Proton bridge or VM)",
            false,
        ),
    ];
    for (sig, desc, require_non_alnum_after) in bridgeable_ac {
        if contains_bounded_ascii_or_utf16_ci(bytes, sig, require_non_alnum_after) {
            push_hit(
                KernelDriverKind::ProtonBridgeableAntiCheat,
                sig.to_string(),
                desc.to_string(),
            );
        }
    }

    // 5. Known hardware / network Ring-0 .sys drivers
    let hw_drivers = [
        ("WinRing0x64.sys", "WinRing0 64-bit hardware I/O driver"),
        ("WinRing0.sys", "WinRing0 hardware I/O driver"),
        ("npcap.sys", "Npcap packet capture kernel driver (native Linux libpcap/wireshark alternative)"),
        ("wpcap.dll", "WinPcap/Npcap packet capture wrapper"),
        ("packet.dll", "WinPcap/Npcap packet driver interface"),
        ("inpoutx64.sys", "InpOutx64 direct port I/O driver"),
        ("inpout32", "InpOut32 direct port I/O driver"),
        ("AsIO.sys", "ASUS Ring-0 hardware I/O driver"),
        ("ene.sys", "ENE RGB hardware I/O driver"),
        ("rtport.sys", "Ring-0 hardware port driver"),
        ("speedfan.sys", "SpeedFan hardware sensor driver"),
    ];
    for (sig, desc) in hw_drivers {
        let req_non_alnum = sig.ends_with(".sys") || sig.ends_with(".dll");
        if contains_bounded_ascii_or_utf16_ci(bytes, sig, req_non_alnum) {
            push_hit(
                KernelDriverKind::HardwareSysDriver,
                sig.to_string(),
                desc.to_string(),
            );
        }
    }

    // 6. Generic *.sys references paired with CreateService / DriverEntry / device path
    let has_driver_context = has_scm
        || contains_ascii_or_utf16_ci(bytes, "DriverEntry")
        || find_bytes_ci(bytes, b"\\\\.\\").is_some();
    if has_driver_context {
        let ascii_lossy = String::from_utf8_lossy(bytes);
        if let Ok(re) = Regex::new(r"(?i)\b([A-Za-z0-9_.-]{2,32}\.sys)\b") {
            for cap in re.captures_iter(&ascii_lossy).take(16) {
                if let Some(m) = cap.get(1) {
                    let sym = m.as_str();
                    let lower = sym.to_ascii_lowercase();
                    if lower != "ntoskrnl.sys" && lower != "win32k.sys" {
                        push_hit(
                            KernelDriverKind::KernelServiceDriver,
                            sym.to_string(),
                            format!("References kernel driver '{sym}' alongside service/device registration"),
                        );
                    }
                }
            }
        }
    }

    // 7. Sibling *.sys files on disk (immediate directory only, skipping OS system dirs)
    if let Some(p) = path
        && let Some(parent) = p.parent()
        && !is_os_system_dir(parent)
    {
        for entry in WalkDir::new(parent)
            .max_depth(1)
            .follow_links(false)
            .into_iter()
            .filter_map(std::result::Result::ok)
        {
            if entry.file_type().is_file()
                && entry.path() != p
                && entry
                    .path()
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("sys"))
            {
                let name = entry.file_name().to_string_lossy().to_string();
                push_hit(
                    KernelDriverKind::HardwareSysDriver,
                    name.clone(),
                    format!("Sibling Ring-0 driver file '{name}' found next to executable"),
                );
            }
        }
    }

    hits
}

/// Recursively scan an unpacked payload tree for `*.sys` kernel driver files.
pub fn scan_tree_for_kernel_drivers(root: &Path) -> Vec<KernelDriverHit> {
    let mut hits = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if !root.is_dir() || is_os_system_dir(root) {
        return hits;
    }

    let mut entries: Vec<PathBuf> = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(std::result::Result::ok)
        .filter(|e| {
            e.file_type().is_file()
                && !is_os_system_dir(e.path())
                && e.path()
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("sys"))
        })
        .map(|e| e.into_path())
        .collect();
    entries.sort();

    for path in entries {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("driver.sys")
            .to_string();
        let key = format!("HardwareSysDriver:{rel}");
        if seen.insert(key) {
            hits.push(KernelDriverHit {
                kind: KernelDriverKind::HardwareSysDriver,
                indicator: name,
                detail: format!("Ring-0 driver file '{rel}' found in unpacked payload tree"),
            });
        }
    }

    hits
}

fn is_os_system_dir(dir: &Path) -> bool {
    let norm = dir
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    norm == "/windows"
        || norm == "windows"
        || norm.ends_with("/windows")
        || norm.ends_with("/windows/system32")
        || norm.contains("/windows/system32/")
        || norm.ends_with("/windows/syswow64")
        || norm.contains("/windows/syswow64/")
        || norm.ends_with("/windows/winsxs")
        || norm.contains("/windows/winsxs/")
}

fn contains_ascii_or_utf16_ci(bytes: &[u8], needle: &str) -> bool {
    find_bytes_ci(bytes, needle.as_bytes()).is_some() || find_utf16le_ci(bytes, needle)
}

fn contains_bounded_ascii_or_utf16_ci(
    bytes: &[u8],
    needle: &str,
    require_non_alnum_after: bool,
) -> bool {
    let needle_bytes = needle.as_bytes();
    let nlen = needle_bytes.len();
    if nlen == 0 {
        return false;
    }

    let is_end_ok = |b: u8| {
        if require_non_alnum_after {
            !b.is_ascii_alphanumeric()
        } else {
            !b.is_ascii_alphabetic()
        }
    };

    if bytes.len() >= nlen {
        for off in 0..=bytes.len() - nlen {
            if bytes[off..off + nlen].eq_ignore_ascii_case(needle_bytes) {
                let prev_ok = off == 0 || !bytes[off - 1].is_ascii_alphanumeric();
                let next_ok = off + nlen == bytes.len() || is_end_ok(bytes[off + nlen]);
                if prev_ok && next_ok {
                    return true;
                }
            }
        }
    }

    let plen = nlen.saturating_mul(2);
    if plen > 0 && bytes.len() >= plen {
        for off in 0..=bytes.len() - plen {
            let matches_u16 = bytes[off..off + plen]
                .chunks_exact(2)
                .zip(needle_bytes.iter())
                .all(|(wc, &nb)| wc[1] == 0 && wc[0].eq_ignore_ascii_case(&nb));
            if matches_u16 {
                let prev_ok = off < 2
                    || bytes[off - 1] != 0
                    || !bytes[off - 2].is_ascii_alphanumeric();
                let next_ok = off + plen + 2 > bytes.len()
                    || bytes[off + plen + 1] != 0
                    || is_end_ok(bytes[off + plen]);
                if prev_ok && next_ok {
                    return true;
                }
            }
        }
    }

    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IndexSource {
    Builtin,
    Cached,
    RemoteRefreshed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeAppEntry {
    pub id: String,
    pub match_names: Vec<String>,
    pub display_name: String,
    pub debian_packages: Vec<String>,
    pub flatpak_id: Option<String>,
    pub install_hint: String,
    pub url: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NativeAppIndex {
    entries: Vec<NativeAppEntry>,
    source: IndexSource,
}

impl NativeAppIndex {
    /// Curated built-in offline index of 28 common cross-platform Linux native applications.
    pub fn builtin() -> Self {
        let entries = vec![
            entry("vlc", &["vlc", "vlc media player"], "VLC Media Player", &["vlc"], Some("org.videolan.VLC"), "sudo apt install vlc", Some("https://www.videolan.org/"), None),
            entry("discord", &["discord"], "Discord", &[], Some("com.discordapp.Discord"), "flatpak install flathub com.discordapp.Discord", Some("https://discord.com/download"), Some("Official Linux .deb available")),
            entry("obs-studio", &["obs", "obs-studio", "obs studio"], "OBS Studio", &["obs-studio"], Some("com.obsproject.Studio"), "sudo apt install obs-studio", Some("https://obsproject.com/"), None),
            entry("vscode", &["vscode", "visual studio code", "code setup"], "Visual Studio Code", &["code"], Some("com.visualstudio.code"), "flatpak install flathub com.visualstudio.code", Some("https://code.visualstudio.com/"), Some("Official Microsoft .deb repo available")),
            entry("7-zip", &["7-zip", "7zip", "7z"], "7-Zip", &["7zip"], None, "sudo apt install 7zip", Some("https://www.7-zip.org/"), None),
            entry("firefox", &["firefox", "mozilla firefox"], "Mozilla Firefox", &["firefox"], Some("org.mozilla.firefox"), "sudo apt install firefox", Some("https://www.mozilla.org/firefox/"), None),
            entry("gimp", &["gimp", "gnu image manipulation"], "GIMP", &["gimp"], Some("org.gimp.GIMP"), "sudo apt install gimp", Some("https://www.gimp.org/"), None),
            entry("blender", &["blender"], "Blender", &["blender"], Some("org.blender.Blender"), "sudo apt install blender", Some("https://www.blender.org/"), None),
            entry("libreoffice", &["libreoffice"], "LibreOffice", &["libreoffice"], Some("org.libreoffice.LibreOffice"), "sudo apt install libreoffice", Some("https://www.libreoffice.org/"), None),
            entry("audacity", &["audacity"], "Audacity", &["audacity"], Some("org.audacityteam.Audacity"), "sudo apt install audacity", Some("https://www.audacityteam.org/"), None),
            entry("inkscape", &["inkscape"], "Inkscape", &["inkscape"], Some("org.inkscape.Inkscape"), "sudo apt install inkscape", Some("https://inkscape.org/"), None),
            entry("krita", &["krita"], "Krita", &["krita"], Some("org.kde.krita"), "sudo apt install krita", Some("https://krita.org/"), None),
            entry("telegram", &["telegram", "telegram desktop"], "Telegram Desktop", &["telegram-desktop"], Some("org.telegram.desktop"), "sudo apt install telegram-desktop", Some("https://desktop.telegram.org/"), None),
            entry("signal", &["signal", "signal desktop"], "Signal Desktop", &["signal-desktop"], Some("org.signal.Signal"), "flatpak install flathub org.signal.Signal", Some("https://signal.org/download/"), Some("Official Signal APT repo available")),
            entry("spotify", &["spotify"], "Spotify", &["spotify-client"], Some("com.spotify.Client"), "flatpak install flathub com.spotify.Client", Some("https://www.spotify.com/download/linux/"), None),
            entry("steam", &["steam", "steam setup"], "Steam", &["steam-installer"], Some("com.valvesoftware.Steam"), "sudo apt install steam-installer", Some("https://store.steampowered.com/"), None),
            entry("wireshark", &["wireshark", "npcap"], "Wireshark", &["wireshark"], Some("org.wireshark.Wireshark"), "sudo apt install wireshark", Some("https://www.wireshark.org/"), Some("Replaces Windows npcap.sys with native Linux libpcap")),
            entry("keepassxc", &["keepassxc"], "KeePassXC", &["keepassxc"], Some("org.keepassxc.KeePassXC"), "sudo apt install keepassxc", Some("https://keepassxc.org/"), None),
            entry("filezilla", &["filezilla"], "FileZilla", &["filezilla"], Some("org.filezillaproject.Filezilla"), "sudo apt install filezilla", Some("https://filezilla-project.org/"), None),
            entry("thunderbird", &["thunderbird", "mozilla thunderbird"], "Thunderbird", &["thunderbird"], Some("org.mozilla.Thunderbird"), "sudo apt install thunderbird", Some("https://www.thunderbird.net/"), None),
            entry("git", &["git", "git for windows"], "Git", &["git"], None, "sudo apt install git", Some("https://git-scm.com/"), None),
            entry("python", &["python", "python launcher"], "Python 3", &["python3"], None, "sudo apt install python3", Some("https://www.python.org/"), None),
            entry("nodejs", &["nodejs", "node.js"], "Node.js", &["nodejs"], None, "sudo apt install nodejs", Some("https://nodejs.org/"), None),
            entry("handbrake", &["handbrake"], "HandBrake", &["handbrake"], Some("fr.handbrake.ghb"), "sudo apt install handbrake", Some("https://handbrake.fr/"), None),
            entry("qbittorrent", &["qbittorrent"], "qBittorrent", &["qbittorrent"], Some("org.qbittorrent.qBittorrent"), "sudo apt install qbittorrent", Some("https://www.qbittorrent.org/"), None),
            entry("putty", &["putty"], "PuTTY", &["putty"], None, "sudo apt install putty", Some("https://www.chiark.greenend.org.uk/~sgtatham/putty/"), None),
            entry("zoom", &["zoom", "zoom workplace"], "Zoom Workplace", &[], Some("us.zoom.Zoom"), "flatpak install flathub us.zoom.Zoom", Some("https://zoom.us/download"), Some("Official Zoom .deb available")),
            entry("slack", &["slack"], "Slack", &[], Some("com.slack.Slack"), "flatpak install flathub com.slack.Slack", Some("https://slack.com/downloads/linux"), Some("Official Slack .deb available")),
        ];
        Self {
            entries,
            source: IndexSource::Builtin,
        }
    }

    pub fn entries(&self) -> &[NativeAppEntry] {
        &self.entries
    }

    pub fn source(&self) -> IndexSource {
        self.source
    }

    pub fn default_cache_path() -> Option<PathBuf> {
        if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
            && !xdg.is_empty()
        {
            return Some(PathBuf::from(xdg).join("exe2deb").join("native-index.json"));
        }
        if let Ok(local_app) = std::env::var("LOCALAPPDATA")
            && !local_app.is_empty()
        {
            return Some(
                PathBuf::from(local_app)
                    .join("exe2deb")
                    .join("native-index.json"),
            );
        }
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".cache").join("exe2deb").join("native-index.json"))
    }

    /// Load built-in + optional cached index, and optionally refresh via HTTP with graceful fallback.
    pub fn load_with_refresh(
        cache_path: Option<&Path>,
        url: Option<&str>,
        refresh: bool,
    ) -> Self {
        let mut index = Self::builtin();
        let resolved_cache = cache_path.map(Path::to_path_buf).or_else(Self::default_cache_path);

        if let Some(ref cpath) = resolved_cache
            && let Ok(raw) = std::fs::read_to_string(cpath)
            && let Ok(cached) = serde_json::from_str::<Vec<NativeAppEntry>>(&raw)
            && !cached.is_empty()
        {
            index.merge_entries(cached);
            index.source = IndexSource::Cached;
        }

        if refresh {
            let target_url = url.unwrap_or(DEFAULT_NATIVE_INDEX_URL);
            let config = Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(5)))
                .build();
            let agent = Agent::new_with_config(config);

            match agent.get(target_url).call() {
                Ok(mut resp) => match resp.body_mut().read_to_string() {
                    Ok(body) => match serde_json::from_str::<Vec<NativeAppEntry>>(&body) {
                        Ok(remote) if !remote.is_empty() => {
                            if let Some(ref cpath) = resolved_cache {
                                if let Some(parent) = cpath.parent() {
                                    let _ = std::fs::create_dir_all(parent);
                                }
                                let tmp = cpath.with_extension("json.tmp");
                                if let Ok(json) = serde_json::to_string_pretty(&remote)
                                    && std::fs::write(&tmp, json).is_ok()
                                {
                                    let _ = std::fs::rename(&tmp, cpath);
                                }
                            }
                            index.merge_entries(remote);
                            index.source = IndexSource::RemoteRefreshed;
                        }
                        Ok(_) => {
                            tracing::warn!("Remote native index returned empty list; keeping local entries");
                        }
                        Err(e) => {
                            tracing::warn!("Failed parsing remote native index JSON: {e}");
                        }
                    },
                    Err(e) => {
                        tracing::warn!("Failed reading remote native index body: {e}");
                    }
                },
                Err(e) => {
                    tracing::warn!("Native index HTTP refresh failed ({target_url}): {e}");
                }
            }
        }

        index
    }

    fn merge_entries(&mut self, incoming: Vec<NativeAppEntry>) {
        for item in incoming {
            if let Some(existing) = self.entries.iter_mut().find(|e| e.id == item.id) {
                *existing = item;
            } else {
                self.entries.push(item);
            }
        }
    }

    /// Match product names, filenames, or kernel driver hints (e.g., `npcap.sys`) against the index.
    pub fn lookup(&self, candidates: &[&str]) -> Option<NativeLinuxMatch> {
        let normalized_candidates: Vec<(String, Vec<String>)> = candidates
            .iter()
            .map(|c| {
                let lower = c.trim().to_ascii_lowercase();
                let tokens = tokenize(&lower);
                (lower, tokens)
            })
            .filter(|(l, _)| !l.is_empty())
            .collect();

        for entry in &self.entries {
            for pattern in &entry.match_names {
                let pat = pattern.to_ascii_lowercase();
                let pat_tokens = tokenize(&pat);
                for (cand, cand_tokens) in &normalized_candidates {
                    let exact = cand == &pat;
                    let multi_word_sub = pat.contains(' ') && cand.contains(&pat);
                    let token_seq_match = if pat_tokens.len() == 1 {
                        let pat_tok = &pat_tokens[0];
                        cand_tokens.first() == Some(pat_tok)
                            && (cand_tokens.len() == 1
                                || cand_tokens[1..]
                                    .iter()
                                    .all(|t| is_release_qualifier_token(t)))
                    } else {
                        !pat_tokens.is_empty()
                            && cand_tokens
                                .windows(pat_tokens.len())
                                .any(|w| w == pat_tokens.as_slice())
                    };

                    if exact || multi_word_sub || token_seq_match {
                        return Some(NativeLinuxMatch {
                            app_id: entry.id.clone(),
                            display_name: entry.display_name.clone(),
                            apt_package: entry.debian_packages.first().cloned(),
                            flatpak_id: entry.flatpak_id.clone(),
                            install_hint: entry.install_hint.clone(),
                            url: entry.url.clone(),
                            notes: entry.note.clone(),
                        });
                    }
                }
            }
        }
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn entry(
    id: &str,
    match_names: &[&str],
    display_name: &str,
    debian_packages: &[&str],
    flatpak_id: Option<&str>,
    install_hint: &str,
    url: Option<&str>,
    note: Option<&str>,
) -> NativeAppEntry {
    NativeAppEntry {
        id: id.to_string(),
        match_names: match_names.iter().map(|s| (*s).to_string()).collect(),
        display_name: display_name.to_string(),
        debian_packages: debian_packages.iter().map(|s| (*s).to_string()).collect(),
        flatpak_id: flatpak_id.map(str::to_string),
        install_hint: install_hint.to_string(),
        url: url.map(str::to_string),
        note: note.map(str::to_string),
    }
}

fn tokenize(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

fn is_release_qualifier_token(tok: &str) -> bool {
    tok.bytes().all(|b| b.is_ascii_digit())
        || (tok.starts_with('v')
            && tok.len() > 1
            && tok[1..].bytes().all(|b| b.is_ascii_digit()))
        || matches!(
            tok,
            "exe"
                | "msi"
                | "sys"
                | "dll"
                | "setup"
                | "installer"
                | "portable"
                | "desktop"
                | "x64"
                | "x86"
                | "amd64"
                | "arm64"
                | "win32"
                | "win64"
                | "bit"
                | "rc"
                | "beta"
                | "alpha"
        )
}

pub struct CompatibilityAssessment {
    pub score: CompatScore,
    pub recommended_engine: EngineKind,
    pub fallback_plan: Vec<FallbackChain>,
    pub conversion_plan: ConversionPlan,
    pub warnings: Vec<String>,
}

/// Score pre-flight compatibility, select optimal engine cascade, and draft an `AppManifest` + `ConversionPlan`.
pub fn score_compatibility(
    input_path: &Path,
    pe: Option<&PeAnalysis>,
    detection: &RuntimeDetection,
    import_cats: &[ImportCategory],
    kernel_drivers: &[KernelDriverHit],
    native_match: Option<&NativeLinuxMatch>,
) -> CompatibilityAssessment {
    let mut blockers = Vec::new();
    let mut mitigations = Vec::new();
    let mut warnings = Vec::new();

    let format = pe.map(|p| p.format).unwrap_or(BinaryFormat::Unknown);
    let arch = pe.map(|p| p.arch).unwrap_or(BinaryArch::Unknown);
    let meta = pe.and_then(|p| p.metadata.as_ref());

    let has_hard_block = kernel_drivers.iter().any(|h| {
        matches!(
            h.kind,
            KernelDriverKind::Ring0SysBinary | KernelDriverKind::HardBlockAntiCheat
        )
    });
    let has_hw_driver = kernel_drivers.iter().any(|h| {
        matches!(
            h.kind,
            KernelDriverKind::HardwareSysDriver
                | KernelDriverKind::KernelServiceDriver
                | KernelDriverKind::ProtonBridgeableAntiCheat
        )
    });

    let dx_tier = if import_cats.contains(&ImportCategory::DirectX12) {
        DxTier::Vkd3dProton
    } else if import_cats.contains(&ImportCategory::DirectX9)
        || import_cats.contains(&ImportCategory::DirectX10_11)
    {
        DxTier::Dxvk
    } else {
        DxTier::None
    };

    let needs_webview2 = import_cats.contains(&ImportCategory::EdgeWebView2);
    let needs_mfplat = import_cats.contains(&ImportCategory::MediaFoundation);
    let needs_uac_patch = meta.is_some_and(|m| {
        matches!(
            m.uac_level,
            UacLevel::RequireAdministrator | UacLevel::HighestAvailable
        )
    });

    let mut needs_vcredist = Vec::new();
    if import_cats.contains(&ImportCategory::VcRuntime) {
        let imports = pe.map(|p| p.imports.as_slice()).unwrap_or(&[]);
        if imports
            .iter()
            .any(|i| i.dll.to_ascii_lowercase().contains("140"))
        {
            needs_vcredist.push("vcrun2022".to_string());
        }
        if imports
            .iter()
            .any(|i| i.dll.to_ascii_lowercase().contains("120"))
        {
            needs_vcredist.push("vcrun2013".to_string());
        }
        if needs_vcredist.is_empty() {
            needs_vcredist.push("vcrun2022".to_string());
        }
    }

    let needs_dotnet_framework = match &detection.runtime {
        BundledRuntime::DotnetFramework { clr_version, .. } => {
            Some(clr_version.clone().unwrap_or_else(|| "4.8".to_string()))
        }
        _ if import_cats.contains(&ImportCategory::DotNetClr) => Some("4.8".to_string()),
        _ => None,
    };

    let mut required_wine_tricks = needs_vcredist.clone();
    if needs_dotnet_framework.is_some() {
        required_wine_tricks.push("dotnet48_or_mono".to_string());
    }
    if needs_webview2 {
        required_wine_tricks.push("webview2".to_string());
    }
    if needs_mfplat {
        required_wine_tricks.push("winegstreamer_mf".to_string());
    }

    // Determine tier, numeric score, and recommended engine.
    let (tier, numeric, recommended_engine, summary) = if has_hard_block {
        for hit in kernel_drivers {
            blockers.push(format!("{}: {}", hit.indicator, hit.detail));
        }
        if let Some(nat) = native_match {
            mitigations.push(format!(
                "Native Linux alternative '{}' available: {}",
                nat.display_name, nat.install_hint
            ));
        }
        mitigations.push("Escalate via Engine 4 QEMU/KVM + FreeRDP RemoteApp profile".to_string());
        (
            CompatTier::Unsupported,
            10,
            EngineKind::VmRemoteApp,
            "Ring-0 kernel driver or hard-blocked anti-cheat detected; Wine cannot run kernel modules".to_string(),
        )
    } else if has_hw_driver {
        for hit in kernel_drivers {
            blockers.push(format!("{}: {}", hit.indicator, hit.detail));
        }
        if let Some(nat) = native_match {
            mitigations.push(format!(
                "Prefer native Linux alternative '{}': {}",
                nat.display_name, nat.install_hint
            ));
        }
        mitigations.push("Use Engine 4 Micro-VM (QEMU/KVM + xfreerdp RemoteApp) for Ring-0 driver access".to_string());
        (
            CompatTier::VmRequired,
            25,
            EngineKind::VmRemoteApp,
            "Requires Windows kernel driver or anti-cheat bridge; Engine 4 Micro-VM recommended".to_string(),
        )
    } else if matches!(
        format,
        BinaryFormat::Elf | BinaryFormat::MachO
    ) {
        blockers.push(format!("Input is already {format}, not a Windows executable"));
        (
            CompatTier::Unsupported,
            0,
            EngineKind::WineOverlay,
            format!("Non-Windows binary format ({format})"),
        )
    } else if format == BinaryFormat::Ne16 {
        mitigations.push("Route 16-bit Win16 NE binary through OTVDM (winevdm) -> Wine 32-bit -> DOSBox".to_string());
        (
            CompatTier::Low,
            45,
            EngineKind::Otvdm,
            "16-bit Windows NE executable; requires OTVDM / DOSBox compatibility layer".to_string(),
        )
    } else if matches!(format, BinaryFormat::DosMz | BinaryFormat::Le | BinaryFormat::Lx) {
        mitigations.push("Route legacy DOS / 32-bit DOS-extender executable through DOSBox".to_string());
        (
            CompatTier::Low,
            50,
            EngineKind::DosBox,
            "Legacy DOS / LE / LX executable; DOSBox engine recommended".to_string(),
        )
    } else {
        match &detection.runtime {
            BundledRuntime::Electron {
                detected_by_strings_only: false,
                ..
            } if matches!(detection.installer, InstallerKind::None) => {
                mitigations.push("Engine 1 Native Runtime Swap: repackage app.asar onto native Linux Electron".to_string());
                (
                    CompatTier::NativeSwap,
                    98,
                    EngineKind::NativeElectron,
                    "Electron application with local resources/app; zero-Wine native Linux swap".to_string(),
                )
            }
            BundledRuntime::JavaWrapper { .. }
                if matches!(detection.installer, InstallerKind::None) =>
            {
                mitigations.push("Engine 1 Native Runtime Swap: extract embedded JAR and run on Linux JRE".to_string());
                (
                    CompatTier::NativeSwap,
                    96,
                    EngineKind::NativeJava,
                    "Java application wrapper; zero-Wine native Linux JRE swap".to_string(),
                )
            }
            BundledRuntime::DotnetSingleFile {
                is_pure_il: true, ..
            } if matches!(detection.installer, InstallerKind::None) => {
                mitigations.push("Engine 1 Native Runtime Swap: run pure-IL .NET assembly on native Linux dotnet-runtime".to_string());
                (
                    CompatTier::NativeSwap,
                    95,
                    EngineKind::NativeDotnet,
                    "Pure-IL .NET 6/8+ single-file app; zero-Wine native Linux .NET swap".to_string(),
                )
            }
            BundledRuntime::PythonBundler {
                bundler: PythonBundlerKind::PyInstaller | PythonBundlerKind::CxFreeze,
                has_native_win_extensions: false,
                ..
            } if matches!(detection.installer, InstallerKind::None) => {
                mitigations.push("Engine 1 Native Runtime Swap: extract pure-Python bundle onto Linux python3".to_string());
                (
                    CompatTier::NativeSwap,
                    92,
                    EngineKind::NativePython,
                    "Pure-Python bundle without Windows .pyd/.dll extensions; native Linux swap".to_string(),
                )
            }
            _ => {
                let mut points: i32 = 88;
                let mut downgrades = 0usize;

                if !matches!(detection.installer, InstallerKind::None)
                    && matches!(
                        detection.runtime,
                        BundledRuntime::Electron {
                            detected_by_strings_only: false,
                            ..
                        } | BundledRuntime::JavaWrapper { .. }
                            | BundledRuntime::DotnetSingleFile {
                                is_pure_il: true,
                                ..
                            }
                            | BundledRuntime::PythonBundler {
                                bundler: PythonBundlerKind::PyInstaller
                                    | PythonBundlerKind::CxFreeze,
                                has_native_win_extensions: false,
                                ..
                            }
                    )
                {
                    mitigations.push(
                        "Installer wrapper detected; unpack outer installer via Engine 2 before evaluating Engine 1 native swap"
                            .to_string(),
                    );
                }

                if matches!(
                    detection.installer,
                    InstallerKind::WixBurn { .. } | InstallerKind::InstallShield { .. }
                ) {
                    points -= 16;
                    downgrades += 1;
                    mitigations.push("Complex installer wrapper: try static unpacker first, escalate to Engine 3 Xvfb+Wine sandbox capture".to_string());
                }
                if matches!(detection.runtime, BundledRuntime::DotnetFramework { .. }) {
                    points -= 14;
                    downgrades += 1;
                    mitigations.push("Install Wine Mono or dotnet48 in prefix for .NET Framework compatibility".to_string());
                }
                if matches!(
                    detection.runtime,
                    BundledRuntime::DotnetSingleFile {
                        is_pure_il: false,
                        ..
                    }
                ) {
                    points -= 14;
                    downgrades += 1;
                    mitigations.push("WindowsDesktop/Win32 native .NET single-file bundle: route through WineOverlay".to_string());
                }
                if matches!(
                    detection.runtime,
                    BundledRuntime::Electron {
                        detected_by_strings_only: true,
                        ..
                    }
                ) {
                    points -= 25;
                    downgrades += 2;
                    warnings.push("Electron executable lacks sibling resources/app.asar; cannot perform direct Engine 1 swap without installer unpack".to_string());
                }
                if needs_webview2 {
                    points -= 12;
                    downgrades += 1;
                    mitigations.push("Configure EdgeUpdate WebView2 registry & SwiftShader fallback".to_string());
                }
                if import_cats.contains(&ImportCategory::DirectX12) {
                    points -= 12;
                    downgrades += 1;
                    mitigations.push("DirectX 12 detected: route through VKD3D-Proton with llvmpipe warning".to_string());
                }
                if needs_mfplat {
                    points -= 10;
                    downgrades += 1;
                    mitigations.push("Media Foundation detected: verify winegstreamer / gst-plugins".to_string());
                }
                if needs_uac_patch {
                    points -= 5;
                    downgrades += 1;
                    mitigations.push("UAC elevation requested: patch RT_MANIFEST to asInvoker and set __COMPAT_LAYER=RunAsInvoker".to_string());
                }
                if import_cats.contains(&ImportCategory::SetupApiDrivers) {
                    points -= 18;
                    downgrades += 2;
                    warnings.push("Imports setupapi/hardware APIs; hardware access may be restricted under Wine".to_string());
                }
                if detection.packer.is_upx {
                    mitigations.push("Decompress UPX binary (`upx -d`) before packaging for better xz/zstd ratio".to_string());
                }
                if !needs_vcredist.is_empty() {
                    mitigations.push(format!(
                        "VC++ Runtime (vcruntime / vcredist) detected: provision {} in Wine prefix",
                        needs_vcredist.join(", ")
                    ));
                }

                let tier = if downgrades >= 3 || points < 55 {
                    CompatTier::Low
                } else if downgrades >= 1 || points < 78 {
                    CompatTier::Medium
                } else {
                    CompatTier::High
                };

                let clamped = points.clamp(30, 94) as u8;
                let msg = match tier {
                    CompatTier::High => "High-confidence WineOverlay conversion (standard Win32/installer)",
                    CompatTier::Medium => "Medium-confidence WineOverlay conversion (extra runtime/DX mitigations needed)",
                    _ => "Low-confidence conversion (multiple compatibility blockers; Engine 3 sandbox or Engine 4 VM fallback advised)",
                };

                (tier, clamped, EngineKind::WineOverlay, msg.to_string())
            }
        }
    };

    if import_cats.contains(&ImportCategory::CryptoDpapi) {
        mitigations.push("DPAPI detected: persist stable MachineGuid in prefix registry".to_string());
    }
    if import_cats.contains(&ImportCategory::SerialCom) {
        mitigations.push("Serial/COM APIs detected: map /dev/ttyUSB* / /dev/ttyACM* to dosdevices/comN".to_string());
    }
    if meta.is_some_and(|m| m.is_signed) && needs_uac_patch {
        warnings.push("Binary is Authenticode-signed; default UAC handling preserves signature and uses RUNASINVOKER".to_string());
    }

    let fallback_chains = build_fallback_chains(
        recommended_engine,
        &detection.installer,
        dx_tier,
        needs_uac_patch,
        meta.is_some_and(|m| m.is_signed),
    );

    let pkg_name = derive_debian_package_name(
        meta.and_then(|m| m.product_name.as_deref()),
        input_path,
    );
    let pkg_ver = derive_debian_version(
        meta.and_then(|m| m.file_version.as_deref())
            .or_else(|| meta.and_then(|m| m.product_version.as_deref())),
    );
    let display_name = meta
        .and_then(|m| m.product_name.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            input_path
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "Windows Application".to_string())
        });
    let description = meta
        .and_then(|m| m.file_description.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{display_name} packaged via exe2deb"));

    let runtime_dependencies = match recommended_engine {
        EngineKind::NativeElectron => vec!["electron".to_string()],
        EngineKind::NativeJava => vec!["default-jre".to_string()],
        EngineKind::NativeDotnet => vec!["dotnet-runtime-8.0".to_string()],
        EngineKind::NativePython => vec!["python3".to_string()],
        EngineKind::DosBox => vec!["dosbox".to_string()],
        EngineKind::Otvdm => vec!["exe2deb-core".to_string(), "wine".to_string()],
        EngineKind::VmRemoteApp => vec!["exe2deb-core".to_string(), "freerdp2-x11".to_string()],
        EngineKind::WineOverlay => vec!["exe2deb-core".to_string()],
    };

    let entrypoint = input_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "app.exe".to_string());

    let suggested_manifest = AppManifest {
        schema_version: APP_MANIFEST_SCHEMA_VERSION,
        package: PackageMeta {
            name: pkg_name.clone(),
            version: pkg_ver.clone(),
            display_name,
            description,
            maintainer: None,
            homepage: None,
        },
        engine: recommended_engine,
        execution: ExecConfig {
            entrypoint,
            args: Vec::new(),
            working_dir: None,
            arch,
            runtime_slot: "default".to_string(),
            virtual_desktop: None,
            uri_schemes: Vec::new(),
            com_ports: if import_cats.contains(&ImportCategory::SerialCom) {
                vec!["com1".to_string()]
            } else {
                Vec::new()
            },
        },
        compatibility: CompatConfig {
            dll_overrides: BTreeMap::new(),
            dx_tier,
            needs_webview2,
            needs_dotnet_framework,
            needs_vcredist,
            needs_mfplat,
            run_as_invoker: true,
            dpi_aware: false,
            extra_reg_file: None,
            auto_update_suppress: true,
        },
    };

    let conversion_plan = ConversionPlan {
        primary_engine: recommended_engine,
        suggested_package_name: pkg_name,
        suggested_version: pkg_ver,
        suggested_arch: arch,
        dx_tier,
        needs_upx_decompress: detection.packer.is_upx,
        needs_uac_patch,
        required_wine_tricks,
        suggested_manifest,
        runtime_dependencies,
        fallback_chains: fallback_chains.clone(),
    };

    CompatibilityAssessment {
        score: CompatScore {
            tier,
            numeric,
            summary,
            blockers,
            mitigations,
        },
        recommended_engine,
        fallback_plan: fallback_chains,
        conversion_plan,
        warnings,
    }
}

fn build_fallback_chains(
    primary_engine: EngineKind,
    installer: &InstallerKind,
    dx_tier: DxTier,
    needs_uac_patch: bool,
    is_signed: bool,
) -> Vec<FallbackChain> {
    let mut chains = Vec::new();

    // 1. Unpacker chain
    let unpack_steps = match installer {
        InstallerKind::Nsis { .. } => vec![
            FallbackStep {
                tier: "primary".to_string(),
                strategy: "nsis-pure-rust".to_string(),
                notes: "Extract NSIS installer directly using pure-Rust `nsis` crate".to_string(),
            },
            FallbackStep {
                tier: "fallback_1".to_string(),
                strategy: "7z-cli".to_string(),
                notes: "Fallback to `7z x` if custom NSIS compression fails".to_string(),
            },
            FallbackStep {
                tier: "fallback_2".to_string(),
                strategy: "xvfb-wine-silent (/S)".to_string(),
                notes: "Engine 3 dynamic sandbox capture".to_string(),
            },
        ],
        InstallerKind::InnoSetup { .. } => vec![
            FallbackStep {
                tier: "primary".to_string(),
                strategy: "innospect-pure-rust".to_string(),
                notes: "Parse Inno Setup headers via `innospect`".to_string(),
            },
            FallbackStep {
                tier: "fallback_1".to_string(),
                strategy: "innoextract-cli".to_string(),
                notes: "Extract Inno payload via `innoextract`".to_string(),
            },
            FallbackStep {
                tier: "fallback_2".to_string(),
                strategy: "xvfb-wine-silent (/VERYSILENT)".to_string(),
                notes: "Engine 3 dynamic sandbox capture".to_string(),
            },
        ],
        InstallerKind::Msi => vec![
            FallbackStep {
                tier: "primary".to_string(),
                strategy: "msi+cab-pure-rust".to_string(),
                notes: "Extract MSI tables and embedded/external CABs".to_string(),
            },
            FallbackStep {
                tier: "fallback_1".to_string(),
                strategy: "msiextract-cli".to_string(),
                notes: "Fallback to `msitools` `msiextract`".to_string(),
            },
            FallbackStep {
                tier: "fallback_2".to_string(),
                strategy: "xvfb-wine-msiexec (/qn)".to_string(),
                notes: "Engine 3 dynamic sandbox capture".to_string(),
            },
        ],
        InstallerKind::WixBurn { .. } | InstallerKind::InstallShield { .. } => vec![
            FallbackStep {
                tier: "primary".to_string(),
                strategy: "cabextract/unshield/7z-cli".to_string(),
                notes: "Probe Burn/InstallShield containers statically".to_string(),
            },
            FallbackStep {
                tier: "fallback_1".to_string(),
                strategy: "xvfb-wine-silent".to_string(),
                notes: "Engine 3 ephemeral Xvfb+Wine FS/Registry diff".to_string(),
            },
            FallbackStep {
                tier: "fallback_2".to_string(),
                strategy: "xvfb-wine-interactive".to_string(),
                notes: "Engine 3 guided interactive capture".to_string(),
            },
        ],
        InstallerKind::SevenZipSfx { .. }
        | InstallerKind::ZipSfx
        | InstallerKind::RawArchive {
            format: ArchiveKind::SevenZip | ArchiveKind::Zip | ArchiveKind::Cab,
        } => vec![
            FallbackStep {
                tier: "primary".to_string(),
                strategy: "pure-rust-archive".to_string(),
                notes: "Extract via `sevenz-rust2` / `zip` / `cab`".to_string(),
            },
            FallbackStep {
                tier: "fallback_1".to_string(),
                strategy: "7z-cli / cabextract".to_string(),
                notes: "External archive CLI fallback".to_string(),
            },
        ],
        InstallerKind::None => vec![FallbackStep {
            tier: "primary".to_string(),
            strategy: "direct-portable".to_string(),
            notes: "No installer wrapper detected; bundle executable directly".to_string(),
        }],
    };
    chains.push(FallbackChain {
        domain: "unpacker".to_string(),
        steps: unpack_steps,
    });

    // 2. Runtime chain
    let runtime_steps = match primary_engine {
        EngineKind::NativeElectron
        | EngineKind::NativeJava
        | EngineKind::NativeDotnet
        | EngineKind::NativePython => vec![
            FallbackStep {
                tier: "primary".to_string(),
                strategy: format!("{primary_engine}"),
                notes: "Engine 1 zero-Wine native Linux runtime swap".to_string(),
            },
            FallbackStep {
                tier: "fallback_1".to_string(),
                strategy: "WineOverlay".to_string(),
                notes: "Fallback to Engine 2 WoW64 Wine if native runtime encounters Windows-only assumptions".to_string(),
            },
        ],
        EngineKind::Otvdm => vec![
            FallbackStep {
                tier: "primary".to_string(),
                strategy: "Otvdm (winevdm)".to_string(),
                notes: "Run 16-bit Win16 NE binary inside OTVDM".to_string(),
            },
            FallbackStep {
                tier: "fallback_1".to_string(),
                strategy: "DosBox + Win3.1".to_string(),
                notes: "Legacy 16-bit fallback".to_string(),
            },
            FallbackStep {
                tier: "fallback_2".to_string(),
                strategy: "VmRemoteApp".to_string(),
                notes: "Engine 4 Micro-VM escalation".to_string(),
            },
        ],
        EngineKind::DosBox => vec![
            FallbackStep {
                tier: "primary".to_string(),
                strategy: "DosBox".to_string(),
                notes: "Execute DOS/LE/LX binary under DOSBox".to_string(),
            },
            FallbackStep {
                tier: "fallback_1".to_string(),
                strategy: "VmRemoteApp".to_string(),
                notes: "Engine 4 Micro-VM escalation".to_string(),
            },
        ],
        EngineKind::VmRemoteApp => vec![FallbackStep {
            tier: "primary".to_string(),
            strategy: "QEMU/KVM + xfreerdp RemoteApp".to_string(),
            notes: "Engine 4 Micro-VM profile for Ring-0/anti-cheat isolation".to_string(),
        }],
        EngineKind::WineOverlay => vec![
            FallbackStep {
                tier: "primary".to_string(),
                strategy: "WineOverlay (WoW64)".to_string(),
                notes: "Shared read-only core prefix + fuse-overlayfs / reflink / hardlink".to_string(),
            },
            FallbackStep {
                tier: "fallback_1".to_string(),
                strategy: "WineOverlay (wine-9 / proton-ge slot)".to_string(),
                notes: "Alternate runtime slot if default Wine regresses".to_string(),
            },
            FallbackStep {
                tier: "fallback_2".to_string(),
                strategy: "VmRemoteApp".to_string(),
                notes: "Engine 4 Micro-VM fallback".to_string(),
            },
        ],
    };
    chains.push(FallbackChain {
        domain: "runtime".to_string(),
        steps: runtime_steps,
    });

    // 3. Graphics chain
    let gfx_steps = match dx_tier {
        DxTier::Vkd3dProton => vec![
            FallbackStep {
                tier: "primary".to_string(),
                strategy: "vkd3d-proton".to_string(),
                notes: "DirectX 12 over Vulkan".to_string(),
            },
            FallbackStep {
                tier: "fallback_1".to_string(),
                strategy: "wined3d".to_string(),
                notes: "OpenGL translation fallback".to_string(),
            },
            FallbackStep {
                tier: "fallback_2".to_string(),
                strategy: "llvmpipe".to_string(),
                notes: "Software Mesa rasterizer when GPU/Vulkan unavailable".to_string(),
            },
        ],
        DxTier::Dxvk => vec![
            FallbackStep {
                tier: "primary".to_string(),
                strategy: "dxvk".to_string(),
                notes: "DirectX 9/10/11 over Vulkan".to_string(),
            },
            FallbackStep {
                tier: "fallback_1".to_string(),
                strategy: "wined3d".to_string(),
                notes: "WineD3D OpenGL fallback".to_string(),
            },
            FallbackStep {
                tier: "fallback_2".to_string(),
                strategy: "llvmpipe".to_string(),
                notes: "Software Mesa rasterizer fallback".to_string(),
            },
        ],
        _ => vec![
            FallbackStep {
                tier: "primary".to_string(),
                strategy: "wined3d".to_string(),
                notes: "Standard GDI / WineD3D rendering".to_string(),
            },
            FallbackStep {
                tier: "fallback_1".to_string(),
                strategy: "virtual-desktop + llvmpipe".to_string(),
                notes: "XWayland/Virtual Desktop compatibility fallback".to_string(),
            },
        ],
    };
    chains.push(FallbackChain {
        domain: "graphics".to_string(),
        steps: gfx_steps,
    });

    // 4. UAC chain
    if needs_uac_patch {
        let primary_uac = if is_signed {
            "__COMPAT_LAYER=RunAsInvoker (preserve Authenticode signature)"
        } else {
            "in-place RT_MANIFEST patch (requireAdministrator -> asInvoker)"
        };
        chains.push(FallbackChain {
            domain: "uac".to_string(),
            steps: vec![
                FallbackStep {
                    tier: "primary".to_string(),
                    strategy: primary_uac.to_string(),
                    notes: "Eliminates UAC elevation prompt without shifting PE sections".to_string(),
                },
                FallbackStep {
                    tier: "fallback_1".to_string(),
                    strategy: "__COMPAT_LAYER=RunAsInvoker".to_string(),
                    notes: "Runtime Wine environment override".to_string(),
                },
            ],
        });
    }

    chains
}

/// Normalize an arbitrary app name/filename into a valid Debian package name (`[a-z0-9+.-]+`).
pub fn derive_debian_package_name(product_name: Option<&str>, path: &Path) -> String {
    let raw = product_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            path.file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "winapp".to_string())
        });

    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '+' || c == '.' {
            out.push(c);
            prev_dash = false;
        } else if (c == '-' || c.is_ascii_whitespace() || c == '_') && !prev_dash && !out.is_empty()
        {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') || out.ends_with('.') {
        out.pop();
    }
    if out.is_empty() {
        return "winapp".to_string();
    }
    if !out.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()) {
        out.insert(0, 'x');
    }
    if out.len() < 2 {
        out.push('0');
    }
    out
}

/// Normalize a Windows version string into a Debian-policy-compliant version starting with a digit.
pub fn derive_debian_version(raw: Option<&str>) -> String {
    let Some(v) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "1.0.0".to_string();
    };
    let mut cleaned = String::new();
    for ch in v.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '+' || ch == '~' || ch == '-' {
            cleaned.push(ch);
        } else if ch == ',' || ch.is_ascii_whitespace() {
            cleaned.push('.');
        }
    }
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", ".");
    }
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '-');
    if trimmed.is_empty() {
        return "1.0.0".to_string();
    }
    if trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        trimmed.to_string()
    } else {
        format!("0~{trimmed}")
    }
}
