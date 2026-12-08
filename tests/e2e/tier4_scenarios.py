"""Tier 4: 8 real-world multi-feature end-to-end workload scenarios."""

from __future__ import annotations

import json
import os
import re
import unittest
from pathlib import Path

import deb_verify
import fixtures
from harness import (
    BinaryNotFoundError,
    E2EContext,
    TestSpec,
    discover_exe2deb,
    get_shared_context,
    is_elf_binary,
    parse_json_output,
    parse_toml_file,
    to_wsl_path,
)


def _find_app_toml(ext_dir: Path) -> Path:
    for name in ("app.toml", "manifest.toml"):
        hits = list(ext_dir.rglob(name))
        if hits:
            return hits[0]
    raise AssertionError(f"No app.toml/manifest.toml found in {ext_dir}")


def t4_sc_01(ctx: E2EContext) -> None:
    """Electron Desktop App -> Native Swap -> WSL2 dpkg-deb."""
    with ctx.workdir("T4-SC-01") as wd:
        exe, _asar = fixtures.make_electron_app(wd / "electron_app", app_name="NoteElectron")
        insp = ctx.inspect(exe, json_output=True)
        assert insp.returncode == 0, insp.combined
        iblob = json.dumps(parse_json_output(insp)).lower()
        assert "electron" in iblob and "native" in iblob, iblob

        out_dir = wd / "out"
        out_dir.mkdir()
        conv = ctx.convert(exe, out_dir)
        assert conv.returncode == 0, conv.combined
        deb = ctx.locate_deb(out_dir)
        ver, ext = deb_verify.verify_deb(
            deb, wd, require_desktop=True, require_wmclass=True, docker_check=True, require_docker=ctx.require_docker
        )
        assert "electron" in ver.control.get("Depends", "").lower(), ver.control
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert "electron" in str(toml_data.get("engine", "")).lower(), toml_data
        pngs = [k for k in ver.data_files if k.startswith("usr/share/icons/hicolor/") and k.endswith(".png")]
        assert pngs, "Expected hicolor PNG icons extracted from Electron PE"


def t4_sc_02(ctx: E2EContext) -> None:
    """Launch4j Java GUI App -> Native Swap -> WSL2 dpkg-deb."""
    with ctx.workdir("T4-SC-02") as wd:
        exe = wd / "JavaStudio.exe"
        exe.write_bytes(fixtures.make_launch4j_jar(app_name="JavaStudio", is_64=False))
        insp = ctx.inspect(exe, json_output=True)
        assert insp.returncode == 0, insp.combined
        iblob = json.dumps(parse_json_output(insp)).lower()
        assert any(t in iblob for t in ("launch4j", "java", "jar")), iblob

        out_dir = wd / "out"
        out_dir.mkdir()
        conv = ctx.convert(exe, out_dir)
        assert conv.returncode == 0, conv.combined
        deb = ctx.locate_deb(out_dir)
        ver, ext = deb_verify.verify_deb(deb, wd, require_desktop=True, require_wmclass=True)
        deps = ver.control.get("Depends", "").lower()
        assert any(j in deps for j in ("default-jre", "openjdk", "java")), deps
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert "java" in str(toml_data.get("engine", "")).lower(), toml_data


def t4_sc_03(ctx: E2EContext) -> None:
    """Portable Win32 GUI App (UAC requireAdministrator + Vista PNG + OAuth URI) -> Engine 2."""
    with ctx.workdir("T4-SC-03") as wd:
        exe = wd / "AcmeClient.exe"
        exe.write_bytes(
            fixtures.build_pe(
                is_64=True,
                subsystem=2,
                imports={
                    "KERNEL32.dll": ["ExitProcess", "GetModuleHandleW"],
                    "USER32.dll": ["MessageBoxW"],
                    "d3d11.dll": ["D3D11CreateDevice"],
                    "VCRUNTIME140.dll": ["memcpy"],
                    "WebView2Loader.dll": ["CreateCoreWebView2Environment"],
                },
                uac_level="requireAdministrator",
                icon_mode="png",
                version_info={
                    "ProductName": "Acme Client",
                    "FileVersion": "3.2.1.0",
                    "CompanyName": "Acme Software",
                },
            )
        )
        out_dir = wd / "out"
        out_dir.mkdir()
        conv = ctx.convert(exe, out_dir, extra_args=["--uri-scheme", "acmeauth", "--dx-tier", "dxvk"])
        assert conv.returncode == 0, conv.combined
        deb = ctx.locate_deb(out_dir)
        ver, ext = deb_verify.verify_deb(
            deb, wd, require_desktop=True, require_wmclass=True, docker_check=True, require_docker=ctx.require_docker
        )
        toml_data = parse_toml_file(_find_app_toml(ext))
        compat = toml_data.get("compatibility", {})
        exec_cfg = toml_data.get("execution", {})
        vcredist = compat.get("needs_vcredist")
        assert isinstance(vcredist, list) and any(
            isinstance(v, str) and "vcrun" in v.lower() for v in vcredist
        ), compat
        assert compat.get("needs_webview2") is True, compat
        assert compat.get("run_as_invoker") is True, compat
        assert "acmeauth" in exec_cfg.get("uri_schemes", []), exec_cfg
        assert "x-scheme-handler/acmeauth" in "\n".join(ver.desktop_files.values())
        packaged_pe = list(ext.rglob("AcmeClient.exe"))
        assert packaged_pe and b"requireAdministrator" not in packaged_pe[0].read_bytes()
        assert b"asInvoker" in packaged_pe[0].read_bytes()
        for s in ("postinst", "prerm", "postrm"):
            assert s in ver.scripts


def t4_sc_04(ctx: E2EContext) -> None:
    """Multi-File Archive with .lnk Shortcut + Virtual Desktop + WineD3D."""
    with ctx.workdir("T4-SC-04") as wd:
        lnk = fixtures.make_lnk(
            target_path=r"C:\Program Files\Game\bin\GameLauncher.exe",
            relative_path=r"bin\GameLauncher.exe",
            working_dir="bin",
            arguments="-windowed",
        )
        zf = wd / "GameBundle.zip"
        zf.write_bytes(
            fixtures.make_zip_app(
                app_name="Unused",
                extra_files={
                    "bin/GameLauncher.exe": fixtures.build_pe(
                        is_64=False,
                        version_info={"ProductName": "Indie Quest", "FileVersion": "1.1.0.0"},
                    ),
                    "data/assets.dat": b"ASSET_DATA_" * 64,
                    "Launch Game.lnk": lnk,
                },
            )
        )
        out_dir = wd / "out"
        out_dir.mkdir()
        conv = ctx.convert(zf, out_dir, extra_args=["--virtual-desktop", "1280x720", "--dx-tier", "wined3d"])
        assert conv.returncode == 0, conv.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = deb_verify.verify_deb(deb, wd, require_desktop=True)
        toml_data = parse_toml_file(_find_app_toml(ext))
        blob = json.dumps(toml_data).lower()
        assert "gamelauncher.exe" in blob, toml_data
        assert "-windowed" in blob, toml_data
        assert toml_data["execution"].get("virtual_desktop") == "1280x720", toml_data
        assert "wined3d" in str(toml_data["compatibility"].get("dx_tier", "")).lower(), toml_data


def t4_sc_05(ctx: E2EContext) -> None:
    """.sys Kernel Driver / Anti-Cheat App -> Inspect Block + Engine 4 VM Profile."""
    with ctx.workdir("T4-SC-05") as wd:
        pe = wd / "AntiCheatClient.exe"
        pe.write_bytes(fixtures.make_anticheat_pe())
        insp = ctx.inspect(pe, json_output=True)
        assert insp.returncode == 0, insp.combined
        iblob = json.dumps(parse_json_output(insp)).lower()
        assert any(t in iblob for t in ("unsupported", "driver", "anti", "vm")), iblob

        out_dir = wd / "out"
        out_dir.mkdir()
        conv = ctx.convert(pe, out_dir, extra_args=["--vm-profile"])
        assert conv.returncode == 0, conv.combined
        deb = ctx.locate_deb(out_dir)
        ver, ext = deb_verify.verify_deb(deb, wd, require_desktop=True)
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert "vm" in str(toml_data.get("engine", "")).lower(), toml_data
        assert any(k in ver.control.get("Depends", "").lower() for k in ("qemu", "freerdp")), ver.control


def t4_sc_06(ctx: E2EContext) -> None:
    """build-core + Shared App .deb Co-Verification & WSL2 exe2deb-run --dry-run."""
    with ctx.workdir("T4-SC-06") as wd:
        core_dir = wd / "core"
        core_dir.mkdir()
        bres = ctx.build_core(core_dir)
        assert bres.returncode == 0, bres.combined
        core_deb = ctx.locate_deb(core_dir)
        core_ver, core_ext = deb_verify.verify_deb(core_deb, wd, require_desktop=False)

        pe = wd / "CoVerifiedApp.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        app_dir = wd / "app"
        app_dir.mkdir()
        cres = ctx.convert(pe, app_dir)
        assert cres.returncode == 0, cres.combined
        app_deb = ctx.locate_deb(app_dir)
        app_ver, app_ext = deb_verify.verify_deb(app_deb, wd, require_desktop=True)

        core_pkg = core_ver.control["Package"]
        assert core_pkg in app_ver.control.get("Depends", ""), (
            f"App Depends {app_ver.control.get('Depends')!r} does not reference core package {core_pkg!r}"
        )

        run_elf = ctx.extract_run_from_core_deb(core_deb, wd)
        dres = ctx.run_supervisor(["doctor", "--json"], work_dir=wd, run_wsl_path=run_elf)
        assert dres.returncode == 0, dres.combined
        assert isinstance(parse_json_output(dres), dict)

        app_toml = _find_app_toml(app_ext)
        lres = ctx.run_supervisor(
            ["launch", to_wsl_path(app_toml), "--dry-run"], work_dir=wd, run_wsl_path=run_elf
        )
        assert lres.returncode == 0, lres.combined
        assert lres.stdout.strip(), "Expected non-empty dry-run invocation plan"


def t4_sc_07(ctx: E2EContext) -> None:
    """.NET 8 Single-File Apphost + Dirty Unicode Filename + zstd Compression."""
    with ctx.workdir("T4-SC-07") as wd:
        pe = wd / "Acme Studio_v2.4! (x64).exe"
        pe.write_bytes(fixtures.make_dotnet_singlefile(app_name="AcmeStudio"))
        out_dir = wd / "out"
        out_dir.mkdir()
        conv = ctx.convert(pe, out_dir, extra_args=["--compression", "zstd"])
        assert conv.returncode == 0, conv.combined
        deb = ctx.locate_deb(out_dir)
        ver, ext = deb_verify.verify_deb(deb, wd, require_desktop=True)
        assert ver.members == ["debian-binary", "control.tar.zst", "data.tar.zst"], ver.members
        assert deb_verify.PKG_RE.match(ver.control["Package"]), ver.control["Package"]
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert "dotnet" in str(toml_data.get("engine", "")).lower(), toml_data


def t4_sc_08(ctx: E2EContext) -> None:
    """Shared vs --standalone + COM Ports + DPI + No-Auto-Update + Registry Lifecycle."""
    with ctx.workdir("T4-SC-08") as wd:
        pe = wd / "SerialTool.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, overlay=b"PAYLOAD_" * 512))

        shared_dir = wd / "shared"
        shared_dir.mkdir()
        r1 = ctx.convert(
            pe,
            shared_dir,
            extra_args=["--com-ports", "COM1=/dev/ttyUSB0", "--dpi", "144", "--no-auto-update"],
        )
        assert r1.returncode == 0, r1.combined
        shared_deb = ctx.locate_deb(shared_dir)
        s_ver, s_ext = deb_verify.verify_deb(shared_deb, wd, require_desktop=True)

        solo_dir = wd / "solo"
        solo_dir.mkdir()
        r2 = ctx.convert(
            pe,
            solo_dir,
            extra_args=["--standalone", "--com-ports", "COM1=/dev/ttyUSB0", "--dpi", "144", "--no-auto-update"],
        )
        assert r2.returncode == 0, r2.combined
        solo_deb = ctx.locate_deb(solo_dir)
        solo_ver, _ = deb_verify.verify_deb(solo_deb, wd, require_desktop=True)

        assert "exe2deb-core" in s_ver.control.get("Depends", ""), s_ver.control
        assert "exe2deb-core" not in solo_ver.control.get("Depends", ""), solo_ver.control
        assert shared_deb.stat().st_size <= solo_deb.stat().st_size, (
            f"Expected shared .deb ({shared_deb.stat().st_size}B) <= standalone ({solo_deb.stat().st_size}B)"
        )

        reg_hits = list(s_ext.rglob("install.reg"))
        assert reg_hits, "Expected install.reg inside shared .deb"
        reg_txt = reg_hits[0].read_text(encoding="utf-8", errors="replace")
        assert "LogPixels" in reg_txt or "144" in reg_txt or "MachineGuid" in reg_txt, reg_txt
        assert "postrm" in s_ver.scripts


def get_tests() -> list[TestSpec]:
    return [
        TestSpec("T4-SC-01", 4, "UF05", "Electron Desktop App -> Native Swap -> WSL2 dpkg-deb", t4_sc_01),
        TestSpec("T4-SC-02", 4, "UF05", "Launch4j Java GUI -> Native Swap -> WSL2 dpkg-deb", t4_sc_02),
        TestSpec("T4-SC-03", 4, "UF12", "Portable Win32 GUI (UAC + PNG + URI + DXVK)", t4_sc_03),
        TestSpec("T4-SC-04", 4, "UF06", "Multi-File ZIP + .lnk Shortcut + Virtual Desktop + WineD3D", t4_sc_04),
        TestSpec("T4-SC-05", 4, "UF08", ".sys/Anti-Cheat -> Inspect Block + Engine 4 VM Profile", t4_sc_05),
        TestSpec("T4-SC-06", 4, "UF13", "build-core + shared app .deb + WSL2 exe2deb-run --dry-run", t4_sc_06),
        TestSpec("T4-SC-07", 4, "UF10", ".NET 8 Single-File + Dirty Unicode + zstd Compression", t4_sc_07),
        TestSpec("T4-SC-08", 4, "UF07", "Shared vs --standalone + COM/DPI/NoAutoUpdate + Registry", t4_sc_08),
    ]


class Tier4ScenarioTests(unittest.TestCase):
    """Unittest adapter for Tier 4 scenarios."""

    _ctx: E2EContext | None = None

    @classmethod
    def setUpClass(cls) -> None:
        if discover_exe2deb() is None:
            if os.environ.get("EXE2DEB_E2E_REQUIRE_LIVE") == "1":
                raise BinaryNotFoundError("exe2deb binary missing in live mode")
            raise unittest.SkipTest("exe2deb binary not found (run run_e2e.py --mode live to fail closed)")
        cls._ctx = get_shared_context()


def _attach_unittest_methods() -> None:
    for spec in get_tests():
        def _make_method(s: TestSpec):
            def _test(self: Tier4ScenarioTests) -> None:
                assert self._ctx is not None
                s.fn(self._ctx)
            _test.__doc__ = f"{s.test_id}: {s.title}"
            return _test
        method_name = f"test_{spec.test_id.lower().replace('-', '_')}"
        setattr(Tier4ScenarioTests, method_name, _make_method(spec))


_attach_unittest_methods()
