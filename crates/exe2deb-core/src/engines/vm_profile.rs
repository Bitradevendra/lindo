use std::path::Path;

use serde::Serialize;
use walkdir::WalkDir;

use crate::deb::normalize::normalize_architecture;
use crate::engines::{
    ConvertOptions, app_toml_deb_entry, build_and_verify_deb_atomically,
    build_standard_metadata_files, make_control, normalize_runtime_slot, parse_com_port_spec,
    posix_single_quote, resolve_pkg_and_version, validate_uri_scheme, validate_virtual_desktop,
};
use crate::error::{Exe2DebError, Result};
use crate::model::{
    APP_MANIFEST_SCHEMA_VERSION, AppManifest, CompatConfig, DebArtifact, DebBuildSummary,
    DebFileEntry, DebFileSource, DebVerifyReport, DxTier, EngineKind, ExecConfig,
    InspectionReport, PackageMeta,
};
use crate::unpacker::{UnpackResult, render_install_reg, sanitize_rel_path};

#[derive(Debug, Serialize)]
struct VmProfileDoc {
    schema_version: u32,
    package: String,
    display_name: String,
    runtime_slot: String,
    default_image_path: String,
    memory_mib: u32,
    vcpus: u32,
    rdp_host: String,
    rdp_port: u16,
    smb_share_dir: String,
    guest_program: String,
    guest_alias: String,
    detected_blockers: Vec<String>,
    com_ports: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
pub fn build_vm_profile_deb(
    input_path: &Path,
    payload_root: &Path,
    entrypoint_rel: &Path,
    is_unpacked_tree: bool,
    report: &InspectionReport,
    unpack_info: Option<&UnpackResult>,
    opts: &ConvertOptions,
    out_path: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<(DebBuildSummary, DebVerifyReport)> {
    let (pkg, version, display_name, description) =
        resolve_pkg_and_version(input_path, report, unpack_info, opts)?;

    let ep_rel_clean = sanitize_rel_path(&entrypoint_rel.to_string_lossy()).ok_or_else(|| {
        Exe2DebError::Unpack {
            backend: "vm-profile".to_string(),
            detail: format!("invalid entrypoint relative path '{}'", entrypoint_rel.display()),
        }
    })?;
    let ep_rel_fwd = ep_rel_clean.to_string_lossy().replace('\\', "/");

    let mut staged_files: Vec<DebFileEntry> = Vec::new();
    let mut icon_source_bytes: Option<Vec<u8>> = None;

    if is_unpacked_tree {
        for entry in WalkDir::new(payload_root).follow_links(false) {
            let entry = entry.map_err(|e| Exe2DebError::Unpack {
                backend: "vm-profile".to_string(),
                detail: format!("failed walking '{}': {e}", payload_root.display()),
            })?;
            if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(payload_root)
                .map_err(|e| Exe2DebError::Unpack {
                    backend: "vm-profile".to_string(),
                    detail: e.to_string(),
                })?;
            let Some(clean_rel) = sanitize_rel_path(&rel.to_string_lossy()) else {
                continue;
            };
            let rel_fwd = clean_rel.to_string_lossy().replace('\\', "/");
            let bytes =
                std::fs::read(entry.path()).map_err(|e| Exe2DebError::io_path(entry.path(), e))?;
            if rel_fwd.eq_ignore_ascii_case(&ep_rel_fwd) {
                icon_source_bytes = Some(bytes.clone());
            }
            let lower = rel_fwd.to_ascii_lowercase();
            let mode = if lower.ends_with(".exe") || lower.ends_with(".bat") {
                0o755
            } else {
                0o644
            };
            staged_files.push(DebFileEntry {
                package_path: format!("opt/exe2deb/apps/{pkg}/files/{rel_fwd}"),
                mode,
                contents: DebFileSource::Bytes(bytes),
            });
        }
    } else {
        let bytes = std::fs::read(input_path).map_err(|e| Exe2DebError::io_path(input_path, e))?;
        icon_source_bytes = Some(bytes.clone());
        let lower = ep_rel_fwd.to_ascii_lowercase();
        let mode = if lower.ends_with(".exe") || lower.ends_with(".bat") {
            0o755
        } else {
            0o644
        };
        staged_files.push(DebFileEntry {
            package_path: format!("opt/exe2deb/apps/{pkg}/files/{ep_rel_fwd}"),
            mode,
            contents: DebFileSource::Bytes(bytes),
        });
    }

    if icon_source_bytes.is_none() {
        icon_source_bytes = std::fs::read(input_path).ok();
    }

    let mut shortcut_args: Vec<String> = Vec::new();
    let mut working_dir: Option<String> = None;
    if let Some(unpack) = unpack_info
        && let Some(sc) = unpack.shortcuts.iter().find(|s| {
            let t = s.target_rel_path.replace('\\', "/");
            t.eq_ignore_ascii_case(&ep_rel_fwd)
                || t.rsplit('/').next().is_some_and(|fnm| {
                    ep_rel_fwd
                        .rsplit('/')
                        .next()
                        .is_some_and(|e| fnm.eq_ignore_ascii_case(e))
                })
        })
    {
        shortcut_args = sc.args.clone();
        if let Some(ref wd) = sc.working_dir
            && let Some(clean_wd) = sanitize_rel_path(wd)
        {
            working_dir = Some(format!(
                "files/{}",
                clean_wd.to_string_lossy().replace('\\', "/")
            ));
        }
    }

    let uri_schemes: Vec<String> = opts
        .uri_schemes
        .iter()
        .filter_map(|s| validate_uri_scheme(s).ok())
        .collect();

    let mut com_ports = report
        .conversion_plan
        .suggested_manifest
        .execution
        .com_ports
        .clone();
    let explicit_com_ports = !opts.com_ports.is_empty();
    if explicit_com_ports {
        com_ports = opts.com_ports.clone();
    }

    let runtime_slot = match opts.runtime_slot.as_deref() {
        Some(raw) => normalize_runtime_slot(raw)?,
        None => "vm-kvm".to_string(),
    };

    let virtual_desktop = opts.virtual_desktop.as_deref().and_then(|v| {
        validate_virtual_desktop(v)
            .ok()
            .map(|(w, h)| format!("{w}x{h}"))
    });

    let suppress_auto_update = if opts.no_auto_update {
        true
    } else {
        report
            .conversion_plan
            .suggested_manifest
            .compatibility
            .auto_update_suppress
    };

    let extra_reg_file = if let Some(unpack) = unpack_info
        && !unpack.registry_entries.is_empty()
    {
        let reg_text = render_install_reg(
            &unpack.registry_entries,
            opts.dpi,
            suppress_auto_update,
            Some(&display_name),
        );
        staged_files.push(DebFileEntry {
            package_path: format!("opt/exe2deb/apps/{pkg}/install.reg"),
            mode: 0o644,
            contents: DebFileSource::Bytes(reg_text.into_bytes()),
        });
        Some("install.reg".to_string())
    } else {
        None
    };

    let manifest = AppManifest {
        schema_version: APP_MANIFEST_SCHEMA_VERSION,
        package: PackageMeta {
            name: pkg.clone(),
            version: version.clone(),
            display_name: display_name.clone(),
            description: description.clone(),
            maintainer: Some("Exe2Deb Packager <exe2deb@localhost>".to_string()),
            homepage: None,
        },
        engine: EngineKind::VmRemoteApp,
        execution: ExecConfig {
            entrypoint: format!("files/{ep_rel_fwd}"),
            args: shortcut_args.clone(),
            working_dir,
            arch: report.arch,
            runtime_slot: runtime_slot.clone(),
            virtual_desktop: virtual_desktop.clone(),
            uri_schemes: uri_schemes.clone(),
            com_ports: com_ports.clone(),
        },
        compatibility: CompatConfig {
            dx_tier: opts.dx_tier.unwrap_or(DxTier::None),
            run_as_invoker: true,
            dpi_aware: opts.dpi.is_some(),
            extra_reg_file,
            auto_update_suppress: suppress_auto_update,
            ..CompatConfig::default()
        },
    };
    staged_files.push(app_toml_deb_entry(&pkg, &manifest)?);

    let guest_program = format!("\\\\10.0.2.4\\qemu\\{}", ep_rel_fwd.replace('/', "\\"));
    let guest_alias = format!("||{pkg}");
    let app_files_dir = format!("/opt/exe2deb/apps/{pkg}/files");
    let blockers: Vec<String> = report
        .kernel_drivers
        .iter()
        .map(|d| format!("{:?}: {} ({})", d.kind, d.indicator, d.detail))
        .collect();

    if !blockers.is_empty() {
        warnings.push(format!(
            "Engine 4 Micro-VM profile generated due to kernel-level requirements ({})",
            blockers.join("; ")
        ));
    }

    // 1. remoteapp.rdp
    let rdp_text = render_remoteapp_rdp(&pkg, &display_name, virtual_desktop.as_deref());
    staged_files.push(DebFileEntry {
        package_path: format!("opt/exe2deb/apps/{pkg}/remoteapp.rdp"),
        mode: 0o644,
        contents: DebFileSource::Bytes(rdp_text.into_bytes()),
    });

    // 2. vm-profile.toml
    let vm_doc = VmProfileDoc {
        schema_version: 1,
        package: pkg.clone(),
        display_name: display_name.clone(),
        runtime_slot,
        default_image_path: "/var/lib/exe2deb/vm/win10-remoteapp.qcow2".to_string(),
        memory_mib: 2048,
        vcpus: 2,
        rdp_host: "127.0.0.1".to_string(),
        rdp_port: 3389,
        smb_share_dir: app_files_dir.clone(),
        guest_program: guest_program.clone(),
        guest_alias,
        detected_blockers: blockers.clone(),
        com_ports: com_ports.clone(),
    };
    let vm_profile_toml = toml::to_string_pretty(&vm_doc)?;
    staged_files.push(DebFileEntry {
        package_path: format!("opt/exe2deb/apps/{pkg}/vm-profile.toml"),
        mode: 0o644,
        contents: DebFileSource::Bytes(vm_profile_toml.into_bytes()),
    });

    // 3. vm-guest-setup.md + /usr/share/doc/<pkg>/README.Debian
    let guide_md = render_vm_guest_setup_guide(
        &pkg,
        &display_name,
        &ep_rel_fwd,
        &guest_program,
        &app_files_dir,
        &blockers,
    );
    staged_files.push(DebFileEntry {
        package_path: format!("opt/exe2deb/apps/{pkg}/vm-guest-setup.md"),
        mode: 0o644,
        contents: DebFileSource::Bytes(guide_md.as_bytes().to_vec()),
    });
    staged_files.push(DebFileEntry {
        package_path: format!("usr/share/doc/{pkg}/README.Debian"),
        mode: 0o644,
        contents: DebFileSource::Bytes(guide_md.into_bytes()),
    });

    // 4. POSIX /usr/bin/<pkg> launcher
    let vm_script = render_vm_launcher_script(
        &pkg,
        &display_name,
        &app_files_dir,
        &guest_program,
        &shortcut_args,
        virtual_desktop.as_deref(),
        &com_ports,
        explicit_com_ports,
    );
    staged_files.push(DebFileEntry {
        package_path: format!("usr/bin/{pkg}"),
        mode: 0o755,
        contents: DebFileSource::Bytes(vm_script.into_bytes()),
    });

    let wm_class = ep_rel_clean
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&pkg);
    let (meta_files, scripts, lintian_overrides) = build_standard_metadata_files(
        &pkg,
        &display_name,
        wm_class,
        &description,
        icon_source_bytes.as_deref(),
        &uri_schemes,
        report,
    )?;
    staged_files.extend(meta_files);

    let architecture = if let Some(ref raw_arch) = opts.arch_override {
        normalize_architecture(raw_arch)?
    } else {
        "amd64".to_string()
    };

    let mut depends = vec![
        "qemu-system-x86".to_string(),
        "freerdp2-x11 | freerdp3-x11".to_string(),
    ];
    if !opts.standalone {
        depends.push("exe2deb-core".to_string());
    }

    let artifact = DebArtifact {
        control: make_control(pkg, version, architecture, depends, description, None),
        files: staged_files,
        scripts,
        compression: opts.compression,
        lintian_overrides,
        conffiles: Vec::new(),
    };

    build_and_verify_deb_atomically(&artifact, out_path)
}

fn render_remoteapp_rdp(
    pkg: &str,
    display_name: &str,
    virtual_desktop: Option<&str>,
) -> String {
    let clean_name: String = display_name
        .chars()
        .filter(|&c| !c.is_control())
        .collect();
    let mut lines = vec![
        "screen mode id:i:1".to_string(),
        "use multimon:i:0".to_string(),
        "full address:s:127.0.0.1".to_string(),
        "server port:i:3389".to_string(),
        "remoteapplicationmode:i:1".to_string(),
        format!("remoteapplicationprogram:s:||{pkg}"),
        format!("remoteapplicationname:s:{clean_name}"),
        "drivestoredirect:s:*".to_string(),
        "redirectclipboard:i:1".to_string(),
        "audiomode:i:0".to_string(),
        "authentication level:i:0".to_string(),
    ];
    if let Some(vdesk) = virtual_desktop
        && let Ok((w, h)) = validate_virtual_desktop(vdesk)
    {
        lines.push(format!("desktopwidth:i:{w}"));
        lines.push(format!("desktopheight:i:{h}"));
    }
    lines.push(String::new());
    lines.join("\n")
}

fn render_vm_guest_setup_guide(
    pkg: &str,
    display_name: &str,
    ep_rel_fwd: &str,
    guest_program: &str,
    app_files_dir: &str,
    blockers: &[String],
) -> String {
    let blocker_section = if blockers.is_empty() {
        "- Requested explicitly via `--vm-profile` / `--engine vm`.".to_string()
    } else {
        blockers
            .iter()
            .map(|b| format!("- {b}"))
            .collect::<Vec<_>>()
            .join("\n")
    };

    format!(
        "# {display_name} (`{pkg}`) — Micro-VM RemoteApp Setup\n\n\
         ## Why Micro-VM Profile Is Used\n\
         {blocker_section}\n\n\
         ## 1. Prepare a Windows Guest QCOW2 Image\n\
         Place a Windows 10/11 QCOW2 image at `/var/lib/exe2deb/vm/win10-remoteapp.qcow2`\n\
         (or override via `EXE2DEB_VM_IMAGE=/path/to/win10.qcow2`).\n\n\
         ## 2. Enable RDP & RemoteApp Inside the Windows Guest\n\
         1. Enable Remote Desktop in Windows Settings (`fDenyTSConnections = 0`).\n\
         2. Enable unlisted RemoteApps in the guest registry (PowerShell as Administrator):\n\
            ```\n\
            reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Terminal Server\\TSAppAllowList\" /v fDisabledAllowList /t REG_DWORD /d 1 /f\n\
            ```\n\
         3. Payload files are shared automatically from `{app_files_dir}` via QEMU SMB\n\
            (`{guest_program}`) and FreeRDP drive redirection (`\\\\tsclient\\exe2deb\\{ep_win}`).\n\n\
         ## 3. Environment Overrides\n\
         - `EXE2DEB_VM_IMAGE`: Path to QCOW2 image (default `/var/lib/exe2deb/vm/win10-remoteapp.qcow2`)\n\
         - `EXE2DEB_VM_MEMORY`: Guest RAM in MiB (default `2048`)\n\
         - `EXE2DEB_VM_CPUS`: Guest vCPU count (default `2`)\n\
         - `EXE2DEB_VM_RDP_HOST`: Guest RDP host (default `127.0.0.1`)\n\
         - `EXE2DEB_VM_RDP_PORT`: Forwarded host RDP port (default `3389`)\n\
         - `EXE2DEB_VM_USER` / `EXE2DEB_VM_PASS`: Optional RDP login credentials\n\
         - `EXE2DEB_VM_HEADLESS`: Set `0` to show QEMU window instead of `-display none`\n",
        ep_win = ep_rel_fwd.replace('/', "\\")
    )
}

fn format_windows_cmdline_args(args: &[String]) -> String {
    args.iter()
        .filter_map(|raw| {
            let cleaned: String = raw
                .chars()
                .filter(|&c| c != '\0' && c != '\r' && c != '\n')
                .collect();
            if cleaned.is_empty() {
                return None;
            }
            if cleaned.chars().any(|c| c.is_whitespace() || c == '"') {
                let escaped = cleaned.replace('"', "\\\"");
                Some(format!("\"{escaped}\""))
            } else {
                Some(cleaned)
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[allow(clippy::too_many_arguments)]
fn render_vm_launcher_script(
    pkg: &str,
    display_name: &str,
    app_files_dir: &str,
    guest_program: &str,
    shortcut_args: &[String],
    virtual_desktop: Option<&str>,
    com_ports: &[String],
    explicit_com_ports: bool,
) -> String {
    let pkg_q = posix_single_quote(pkg);
    let display_q = posix_single_quote(display_name);
    let files_dir_q = posix_single_quote(app_files_dir);
    let guest_prog_q = posix_single_quote(guest_program);
    let guest_args_str = format_windows_cmdline_args(shortcut_args);
    let guest_args_decl = if guest_args_str.is_empty() {
        String::new()
    } else {
        format!("GUEST_ARGS={}\n", posix_single_quote(&guest_args_str))
    };
    let app_cmd_flag = if guest_args_str.is_empty() {
        String::new()
    } else {
        " \"/app:cmd:$GUEST_ARGS\"".to_string()
    };
    let readme_q = posix_single_quote(&format!("/usr/share/doc/{pkg}/README.Debian"));

    let size_flag = if let Some(vdesk) = virtual_desktop
        && let Ok((w, h)) = validate_virtual_desktop(vdesk)
    {
        format!("/size:{w}x{h}")
    } else {
        "/dynamic-resolution".to_string()
    };

    let mut serial_devices = Vec::new();
    for spec in com_ports {
        if let Ok((_port, dev)) = parse_com_port_spec(spec) {
            serial_devices.push(dev);
        }
    }
    let mut explicit_serial_args = String::new();
    let mut guarded_serial_block = String::new();
    if explicit_com_ports {
        for dev in &serial_devices {
            let dev_q = posix_single_quote(dev);
            explicit_serial_args.push_str(&format!(" -serial {dev_q}"));
        }
    } else {
        for dev in &serial_devices {
            let dev_q = posix_single_quote(dev);
            guarded_serial_block.push_str(&format!(
                "    if [ -c {dev_q} ] && [ -r {dev_q} ] && [ -w {dev_q} ]; then\n\
                 \x20       set -- \"$@\" -serial {dev_q}\n\
                 \x20   fi\n"
            ));
        }
    }

    let vm_launch_block = if explicit_com_ports || serial_devices.is_empty() {
        format!(
            "    if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then\n\
             \x20       qemu-system-x86_64 -enable-kvm -cpu host -m \"$VM_MEM\" -smp \"$VM_CPUS\" \\\n\
             \x20           -drive \"file=$VM_IMG,if=virtio\" \\\n\
             \x20           -netdev \"user,id=net0,hostfwd=tcp:$RDP_HOST:$RDP_PORT-:3389,smb=$APP_FILES_DIR\" \\\n\
             \x20           -device e1000,netdev=net0{explicit_serial_args} -display \"$DISPLAY_MODE\" -daemonize -pidfile \"$PID_FILE\"\n\
             \x20   else\n\
             \x20       echo \"warning: /dev/kvm unavailable; falling back to QEMU TCG software emulation\" >&2\n\
             \x20       qemu-system-x86_64 -accel tcg -m \"$VM_MEM\" -smp \"$VM_CPUS\" \\\n\
             \x20           -drive \"file=$VM_IMG,if=virtio\" \\\n\
             \x20           -netdev \"user,id=net0,hostfwd=tcp:$RDP_HOST:$RDP_PORT-:3389,smb=$APP_FILES_DIR\" \\\n\
             \x20           -device e1000,netdev=net0{explicit_serial_args} -display \"$DISPLAY_MODE\" -daemonize -pidfile \"$PID_FILE\"\n\
             \x20   fi"
        )
    } else {
        format!(
            "    start_vm() {{\n\
             \x20       set -- -m \"$VM_MEM\" -smp \"$VM_CPUS\" \\\n\
             \x20           -drive \"file=$VM_IMG,if=virtio\" \\\n\
             \x20           -netdev \"user,id=net0,hostfwd=tcp:$RDP_HOST:$RDP_PORT-:3389,smb=$APP_FILES_DIR\" \\\n\
             \x20           -device e1000,netdev=net0 -display \"$DISPLAY_MODE\" -daemonize -pidfile \"$PID_FILE\"\n\
             {guarded_serial_block}\
             \x20       if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then\n\
             \x20           qemu-system-x86_64 -enable-kvm -cpu host \"$@\"\n\
             \x20       else\n\
             \x20           echo \"warning: /dev/kvm unavailable; falling back to QEMU TCG software emulation\" >&2\n\
             \x20           qemu-system-x86_64 -accel tcg \"$@\"\n\
             \x20       fi\n\
             \x20   }}\n\
             \x20   start_vm"
        )
    };

    format!(
        "#!/bin/sh\n\
         set -eu\n\
         PKG={pkg_q}\n\
         DISPLAY_NAME={display_q}\n\
         APP_FILES_DIR={files_dir_q}\n\
         GUEST_PROGRAM={guest_prog_q}\n\
         {guest_args_decl}\
         README_PATH={readme_q}\n\
         VM_IMG=\"${{EXE2DEB_VM_IMAGE:-/var/lib/exe2deb/vm/win10-remoteapp.qcow2}}\"\n\
         VM_MEM=\"${{EXE2DEB_VM_MEMORY:-2048}}\"\n\
         VM_CPUS=\"${{EXE2DEB_VM_CPUS:-2}}\"\n\
         RDP_HOST=\"${{EXE2DEB_VM_RDP_HOST:-127.0.0.1}}\"\n\
         RDP_PORT=\"${{EXE2DEB_VM_RDP_PORT:-3389}}\"\n\
         STATE_DIR=\"${{XDG_STATE_HOME:-$HOME/.local/state}}/exe2deb/vm\"\n\
         PID_FILE=\"$STATE_DIR/$PKG.pid\"\n\
         \n\
         FREERDP_BIN=\"$(command -v xfreerdp3 || command -v xfreerdp || true)\"\n\
         if [ -z \"$FREERDP_BIN\" ]; then\n\
             echo \"error: neither xfreerdp3 nor xfreerdp found in PATH (install freerdp2-x11 or freerdp3-x11)\" >&2\n\
             exit 1\n\
         fi\n\
         \n\
         VM_RUNNING=0\n\
         if command -v nc >/dev/null 2>&1 && nc -z \"$RDP_HOST\" \"$RDP_PORT\" >/dev/null 2>&1; then\n\
             VM_RUNNING=1\n\
         elif [ -f \"$PID_FILE\" ] && kill -0 \"$(cat \"$PID_FILE\" 2>/dev/null || echo 0)\" 2>/dev/null; then\n\
             VM_RUNNING=1\n\
         fi\n\
         \n\
         if [ \"$VM_RUNNING\" -eq 0 ]; then\n\
             if [ ! -f \"$VM_IMG\" ]; then\n\
                 echo \"error: Micro-VM disk image not found at $VM_IMG (see $README_PATH)\" >&2\n\
                 exit 1\n\
             fi\n\
             if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then\n\
                 echo \"error: qemu-system-x86_64 not found in PATH (install qemu-system-x86)\" >&2\n\
                 exit 1\n\
             fi\n\
             mkdir -p \"$STATE_DIR\"\n\
             DISPLAY_MODE=\"none\"\n\
             if [ \"${{EXE2DEB_VM_HEADLESS:-1}}\" = \"0\" ]; then\n\
                 DISPLAY_MODE=\"gtk\"\n\
             fi\n\
             {vm_launch_block}\n\
             if command -v nc >/dev/null 2>&1; then\n\
                 _wait=0\n\
                 while [ \"$_wait\" -lt 30 ]; do\n\
                     if nc -z \"$RDP_HOST\" \"$RDP_PORT\" >/dev/null 2>&1; then\n\
                         break\n\
                     fi\n\
                     sleep 1\n\
                     _wait=$((_wait + 1))\n\
                 done\n\
             else\n\
                 sleep 2\n\
             fi\n\
         fi\n\
         \n\
         case \"$FREERDP_BIN\" in\n\
             *xfreerdp3) CERT_FLAG=\"/cert:ignore\" ;;\n\
             *) CERT_FLAG=\"/cert-ignore\" ;;\n\
         esac\n\
         \n\
         if [ -n \"${{EXE2DEB_VM_USER:-}}\" ] && [ -n \"${{EXE2DEB_VM_PASS:-}}\" ]; then\n\
             exec \"$FREERDP_BIN\" \"/v:$RDP_HOST:$RDP_PORT\" \"/u:$EXE2DEB_VM_USER\" \"/p:$EXE2DEB_VM_PASS\" \\\n\
                 \"/app:program:$GUEST_PROGRAM\"{app_cmd_flag} \"/app:name:$DISPLAY_NAME\" \\\n\
                 \"/drive:exe2deb,$APP_FILES_DIR\" {size_flag} \"$CERT_FLAG\" \"$@\"\n\
         else\n\
             exec \"$FREERDP_BIN\" \"/v:$RDP_HOST:$RDP_PORT\" \\\n\
                 \"/app:program:$GUEST_PROGRAM\"{app_cmd_flag} \"/app:name:$DISPLAY_NAME\" \\\n\
                 \"/drive:exe2deb,$APP_FILES_DIR\" {size_flag} \"$CERT_FLAG\" \"$@\"\n\
         fi\n"
    )
}
