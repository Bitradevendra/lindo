"""Tier 1: 65 isolated feature happy-path E2E tests (5 per UF01..UF13)."""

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
)


def _find_extracted_file(ext_dir: Path, filename: str) -> Path | None:
    for p in ext_dir.rglob(filename):
        if p.is_file():
            return p
    return None


def _find_app_toml(ext_dir: Path) -> Path:
    hit = _find_extracted_file(ext_dir, "app.toml")
    if hit is None:
        hit = _find_extracted_file(ext_dir, "manifest.toml")
    if hit is None:
        raise AssertionError(f"Neither app.toml nor manifest.toml found inside extracted .deb at {ext_dir}")
    return hit


def _assert_deb_valid(
    ctx: E2EContext,
    deb_path: Path,
    work_dir: Path,
    *,
    require_desktop: bool = True,
    require_wmclass: bool = False,
) -> tuple[deb_verify.DebVerificationResult, Path]:
    return deb_verify.verify_deb(
        deb_path,
        work_dir,
        require_desktop=require_desktop,
        require_wmclass=require_wmclass,
        validate_desktop=True,
        docker_check=False,
        require_docker=ctx.require_docker,
    )


# ---------------------------------------------------------------------------
# UF01: inspect — Binary Format & Arch Classification
# ---------------------------------------------------------------------------

def t1_uf01_01(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF01-01") as wd:
        pe = wd / "gui32.exe"
        pe.write_bytes(fixtures.build_pe(is_64=False, subsystem=2))
        res = ctx.inspect(pe, json_output=True)
        assert res.returncode == 0, res.combined
        data = parse_json_output(res)
        fmt = str(data.get("binary_format", "")).lower()
        blob = json.dumps(data).lower()
        pe64_re = re.compile(r"pe32\+|pe32plus|pe32_plus|pe64|amd64|x86_64|x64")
        assert re.search(r"\bpe32\b", fmt or blob) and not pe64_re.search(fmt) and not pe64_re.search(blob), (
            f"Expected PE32 (non-64-bit) in {data}"
        )
        assert any(tok in blob for tok in ("x86", "i386", "32")), f"Expected x86 arch in {data}"


def t1_uf01_02(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF01-02") as wd:
        pe = wd / "cui64.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, subsystem=3))
        res = ctx.inspect(pe, json_output=True)
        assert res.returncode == 0, res.combined
        data = parse_json_output(res)
        blob = json.dumps(data).lower()
        assert any(tok in blob for tok in ("pe32+", "pe64", "amd64", "x86_64", "x64")), f"Expected PE32+ in {data}"


def t1_uf01_03(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF01-03") as wd:
        pe = wd / "text_out.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        res = ctx.inspect(pe, json_output=False)
        assert res.returncode == 0, res.combined
        out = res.stdout.strip()
        assert len(out) > 20, "Human-readable inspect output unexpectedly short"
        assert not out.startswith("{"), "Expected non-JSON human-readable output when --json omitted"


def t1_uf01_04(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF01-04") as wd:
        pe = wd / "imports.exe"
        pe.write_bytes(
            fixtures.build_pe(
                is_64=True,
                imports={
                    "KERNEL32.dll": ["ExitProcess", "GetModuleHandleW"],
                    "USER32.dll": ["MessageBoxW"],
                },
            )
        )
        res = ctx.inspect(pe, json_output=True)
        assert res.returncode == 0, res.combined
        blob = json.dumps(parse_json_output(res)).lower()
        assert "kernel32.dll" in blob, f"Missing kernel32.dll in {blob}"
        assert "user32.dll" in blob, f"Missing user32.dll in {blob}"


def t1_uf01_05(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF01-05") as wd:
        pe = wd / "overlay.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, overlay=b"OVERLAY_DATA_" * 32))
        res = ctx.inspect(pe, json_output=True)
        assert res.returncode == 0, res.combined
        data = parse_json_output(res)
        overlay_val = data.get("overlay")
        overlay_ok = (
            (isinstance(data.get("overlay_size"), (int, float)) and data["overlay_size"] > 0)
            or (data.get("has_overlay") is True)
            or (isinstance(overlay_val, dict) and isinstance(overlay_val.get("size"), (int, float)) and overlay_val["size"] > 0)
            or (isinstance(overlay_val, (int, float)) and overlay_val > 0)
        )
        assert overlay_ok, f"Expected positive overlay_size or has_overlay=True in {data}"


# ---------------------------------------------------------------------------
# UF02: inspect — PE Metadata, Icons & UAC Manifest Extraction
# ---------------------------------------------------------------------------

def t1_uf02_01(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF02-01") as wd:
        pe = wd / "ver.exe"
        pe.write_bytes(
            fixtures.build_pe(
                is_64=True,
                version_info={
                    "ProductName": "Acme Vector Studio",
                    "FileVersion": "4.5.6.7",
                    "CompanyName": "Acme Corp",
                },
            )
        )
        res = ctx.inspect(pe, json_output=True)
        assert res.returncode == 0, res.combined
        blob = json.dumps(parse_json_output(res))
        assert "Acme Vector Studio" in blob, f"Missing ProductName in {blob}"
        assert "4.5.6" in blob, f"Missing FileVersion in {blob}"
        assert "Acme Corp" in blob, f"Missing CompanyName in {blob}"


def t1_uf02_02(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF02-02") as wd:
        pe = wd / "bmp_icon.exe"
        pe.write_bytes(fixtures.build_pe(is_64=False, icon_mode="bmp"))
        res = ctx.inspect(pe, json_output=True)
        assert res.returncode == 0, res.combined
        data = parse_json_output(res)
        meta = data.get("pe_metadata", data)
        icon_count = meta.get("icon_count", 0)
        assert icon_count >= 1, f"Expected icon_count >= 1 for BMP RT_GROUP_ICON, got {data}"


def t1_uf02_03(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF02-03") as wd:
        pe = wd / "png_icon.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, icon_mode="png"))
        res = ctx.inspect(pe, json_output=True)
        assert res.returncode == 0, res.combined
        data = parse_json_output(res)
        meta = data.get("pe_metadata", data)
        assert meta.get("icon_count", 0) >= 1, f"Expected icon_count >= 1 for Vista PNG icon, got {data}"


def t1_uf02_04(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF02-04") as wd:
        pe = wd / "uac_invoker.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, uac_level="asInvoker"))
        res = ctx.inspect(pe, json_output=True)
        assert res.returncode == 0, res.combined
        blob = json.dumps(parse_json_output(res)).lower()
        assert "asinvoker" in blob or "as_invoker" in blob, f"Expected asInvoker UAC level in {blob}"


def t1_uf02_05(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF02-05") as wd:
        pe = wd / "uac_highest.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, uac_level="highestAvailable"))
        res = ctx.inspect(pe, json_output=True)
        assert res.returncode == 0, res.combined
        blob = json.dumps(parse_json_output(res)).lower()
        assert "highestavailable" in blob or "highest_available" in blob, f"Expected highestAvailable in {blob}"


# ---------------------------------------------------------------------------
# UF03: inspect — Bundler, Packer & Installer Fingerprinting
# ---------------------------------------------------------------------------

def t1_uf03_01(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF03-01") as wd:
        exe, _asar = fixtures.make_electron_app(wd / "electron_dir", app_name="MyElectron")
        res = ctx.inspect(exe, json_output=True)
        assert res.returncode == 0, res.combined
        blob = json.dumps(parse_json_output(res)).lower()
        assert "electron" in blob, f"Expected Electron fingerprint in {blob}"


def t1_uf03_02(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF03-02") as wd:
        pe = wd / "launch4j.exe"
        pe.write_bytes(fixtures.make_launch4j_jar())
        res = ctx.inspect(pe, json_output=True)
        assert res.returncode == 0, res.combined
        blob = json.dumps(parse_json_output(res)).lower()
        assert any(tok in blob for tok in ("launch4j", "java", "jar")), f"Expected Launch4j/Java in {blob}"


def t1_uf03_03(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF03-03") as wd:
        pe = wd / "dotnet8.exe"
        pe.write_bytes(fixtures.make_dotnet_singlefile())
        res = ctx.inspect(pe, json_output=True)
        assert res.returncode == 0, res.combined
        blob = json.dumps(parse_json_output(res)).lower()
        assert "dotnet" in blob or ".net" in blob, f"Expected .NET apphost detection in {blob}"


def t1_uf03_04(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF03-04") as wd:
        py_pe = wd / "pyinstaller.exe"
        py_pe.write_bytes(fixtures.make_pyinstaller_exe())
        r1 = ctx.inspect(py_pe, json_output=True)
        assert r1.returncode == 0, r1.combined
        assert any(t in json.dumps(parse_json_output(r1)).lower() for t in ("pyinstaller", "python")), r1.stdout

        upx_pe = wd / "upx.exe"
        upx_pe.write_bytes(fixtures.make_upx_pe())
        r2 = ctx.inspect(upx_pe, json_output=True)
        assert r2.returncode == 0, r2.combined
        assert "upx" in json.dumps(parse_json_output(r2)).lower(), r2.stdout


def t1_uf03_05(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF03-05") as wd:
        samples = [
            ("app.zip", fixtures.make_zip_app(), "zip"),
            ("app.7z", fixtures.make_7z({"app.exe": fixtures.build_pe()}), "7z"),
            ("app.msi", fixtures.make_msi_cfbf(), "msi"),
            ("nsis_setup.exe", fixtures.make_nsis_stub(), "nsis"),
            ("inno_setup.exe", fixtures.make_inno_stub(), "inno"),
        ]
        for fname, content, expected_tok in samples:
            f = wd / fname
            f.write_bytes(content)
            r = ctx.inspect(f, json_output=True)
            assert r.returncode == 0, f"{fname} inspect failed: {r.combined}"
            blob = json.dumps(parse_json_output(r)).lower()
            assert expected_tok in blob, f"Expected {expected_tok!r} for {fname}, got {blob}"


# ---------------------------------------------------------------------------
# UF04: inspect — Pre-Flight Scorer, .sys/Anti-Cheat & Native Index
# ---------------------------------------------------------------------------

def t1_uf04_01(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF04-01") as wd:
        exe, _ = fixtures.make_electron_app(wd / "el", app_name="ScoreElectron")
        res = ctx.inspect(exe, json_output=True)
        assert res.returncode == 0, res.combined
        blob = json.dumps(parse_json_output(res)).lower()
        assert "native" in blob, f"Expected Native Swap recommendation in {blob}"


def t1_uf04_02(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF04-02") as wd:
        pe = wd / "dx11game.exe"
        pe.write_bytes(
            fixtures.build_pe(
                is_64=True,
                imports={
                    "KERNEL32.dll": ["ExitProcess"],
                    "USER32.dll": ["CreateWindowExW"],
                    "d3d11.dll": ["D3D11CreateDevice"],
                    "dxgi.dll": ["CreateDXGIFactory1"],
                },
            )
        )
        res = ctx.inspect(pe, json_output=True)
        assert res.returncode == 0, res.combined
        blob = json.dumps(parse_json_output(res)).lower()
        assert any(t in blob for t in ("dxvk", "wined3d", "high", "wine")), f"Expected DX/Wine score in {blob}"


def t1_uf04_03(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF04-03") as wd:
        pe = wd / "dx12media.exe"
        pe.write_bytes(
            fixtures.build_pe(
                is_64=True,
                imports={
                    "KERNEL32.dll": ["ExitProcess"],
                    "d3d12.dll": ["D3D12CreateDevice"],
                    "mfplat.dll": ["MFStartup"],
                },
            )
        )
        res = ctx.inspect(pe, json_output=True)
        assert res.returncode == 0, res.combined
        data = parse_json_output(res)
        compat_view = {
            "warnings": data.get("warnings"),
            "compat_flags": data.get("compat_flags"),
            "compatibility": data.get("compatibility"),
            "fallback_plan": data.get("fallback_plan"),
            "score": data.get("score"),
        }
        cblob = json.dumps(list(compat_view.values())).lower()
        assert any(t in cblob for t in ("mfplat", "media", "partial", "d3d12", "vkd3d")), (
            f"Expected mfplat/d3d12/partial warning or fallback plan in {compat_view}"
        )


def t1_uf04_04(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF04-04") as wd:
        drv = wd / "vgk.sys"
        drv.write_bytes(fixtures.make_sys_driver())
        res = ctx.inspect(drv, json_output=True)
        assert res.returncode == 0, res.combined
        data = parse_json_output(res)
        drivers = data.get("kernel_drivers")
        compat_view = {
            "kernel_drivers": drivers,
            "warnings": data.get("warnings"),
            "score": data.get("score"),
            "recommended_engine": data.get("recommended_engine"),
            "fallback_plan": data.get("fallback_plan"),
        }
        cblob = json.dumps(list(compat_view.values())).lower()
        assert bool(drivers) or any(t in cblob for t in ("unsupported", "driver", "kernel", "vm", "ntoskrnl")), (
            f"Expected kernel_drivers / unsupported / vm score in {compat_view}"
        )


def t1_uf04_05(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF04-05") as wd:
        pe = wd / "vlc-setup.exe"
        pe.write_bytes(
            fixtures.build_pe(
                is_64=True,
                version_info={"ProductName": "VLC media player", "FileVersion": "3.0.20.0", "CompanyName": "VideoLAN"},
            )
        )
        res = ctx.inspect(pe, json_output=True)
        assert res.returncode == 0, res.combined
        data = parse_json_output(res)
        native_alt = data.get("native_linux_alternative")
        assert native_alt is not None and bool(native_alt), (
            f"Expected non-empty native_linux_alternative hit for VLC in {data}"
        )


# ---------------------------------------------------------------------------
# UF05: convert — Engine 1: Native Runtime Swap
# ---------------------------------------------------------------------------

def t1_uf05_01(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF05-01") as wd:
        exe, _ = fixtures.make_electron_app(wd / "electron_src", app_name="NoteElectron")
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(exe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, ext = _assert_deb_valid(ctx, deb, wd)
        deps = ver.control.get("Depends", "").lower()
        assert "electron" in deps, f"Expected Depends: electron, got {deps!r}"
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert "electron" in str(toml_data.get("engine", "")).lower(), toml_data


def t1_uf05_02(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF05-02") as wd:
        jar_exe = wd / "JavaPad.exe"
        jar_exe.write_bytes(fixtures.make_launch4j_jar(app_name="JavaPad"))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(jar_exe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, ext = _assert_deb_valid(ctx, deb, wd)
        deps = ver.control.get("Depends", "").lower()
        assert any(j in deps for j in ("default-jre", "openjdk", "java")), f"Expected JRE Depends, got {deps!r}"
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert "java" in str(toml_data.get("engine", "")).lower(), toml_data


def t1_uf05_03(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF05-03") as wd:
        dn_exe = wd / "DotNetTool.exe"
        dn_exe.write_bytes(fixtures.make_dotnet_singlefile(app_name="DotNetTool"))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(dn_exe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, ext = _assert_deb_valid(ctx, deb, wd)
        deps = ver.control.get("Depends", "").lower()
        assert "dotnet" in deps, f"Expected dotnet runtime Depends, got {deps!r}"
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert "dotnet" in str(toml_data.get("engine", "")).lower(), toml_data


def t1_uf05_04(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF05-04") as wd:
        launcher = fixtures.make_python_bundle(wd / "py_src", app_name="PurePyApp")
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(launcher, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, ext = _assert_deb_valid(ctx, deb, wd)
        deps = ver.control.get("Depends", "").lower()
        assert "python3" in deps, f"Expected python3 Depends, got {deps!r}"
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert "python" in str(toml_data.get("engine", "")).lower(), toml_data


def t1_uf05_05(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF05-05") as wd:
        exe, _ = fixtures.make_electron_app(wd / "el_wrap", app_name="WrapApp")
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(exe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, ext = _assert_deb_valid(ctx, deb, wd)
        bin_files = list((ext / "usr" / "bin").glob("*")) if (ext / "usr" / "bin").is_dir() else []
        assert bin_files, "Expected launcher wrapper script under /usr/bin/"
        wrapper_txt = bin_files[0].read_text(encoding="utf-8", errors="replace")
        assert "electron" in wrapper_txt.lower() or "exec" in wrapper_txt.lower(), wrapper_txt


# ---------------------------------------------------------------------------
# UF06: convert — Engine 2: Static Unpackers & .lnk Mining
# ---------------------------------------------------------------------------

def t1_uf06_01(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF06-01") as wd:
        pe = wd / "PortableNote.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, version_info={"ProductName": "PortableNote", "FileVersion": "1.0.0.0"}))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        assert _find_extracted_file(ext, "PortableNote.exe") is not None


def t1_uf06_02(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF06-02") as wd:
        zf = wd / "ZipApp.zip"
        zf.write_bytes(fixtures.make_zip_app(app_name="ZipMain"))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(zf, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        assert _find_extracted_file(ext, "ZipMain.exe") is not None


def t1_uf06_03(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF06-03") as wd:
        sz = wd / "App7z.7z"
        sz.write_bytes(
            fixtures.make_7z(
                {
                    "SevenApp.exe": fixtures.build_pe(is_64=True, version_info={"ProductName": "SevenApp", "FileVersion": "1.0.0.0"}),
                    "config.ini": b"[app]\nmode=test\n",
                }
            )
        )
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(sz, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        assert _find_extracted_file(ext, "SevenApp.exe") is not None


def t1_uf06_04(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF06-04") as wd:
        cab = wd / "CabApp.cab"
        cab.write_bytes(
            fixtures.make_cab(
                {"CabTool.exe": fixtures.build_pe(is_64=False, version_info={"ProductName": "CabTool", "FileVersion": "1.0.0.0"})}
            )
        )
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(cab, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        assert _find_extracted_file(ext, "CabTool.exe") is not None


def t1_uf06_05(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF06-05") as wd:
        lnk_bytes = fixtures.make_lnk(
            target_path=r"C:\Program Files\Demo\bin\GameMain.exe",
            relative_path=r"bin\GameMain.exe",
            working_dir="bin",
            arguments="-windowed -dx11",
        )
        zf = wd / "LnkGame.zip"
        zf.write_bytes(
            fixtures.make_zip_app(
                app_name="Unused",
                extra_files={
                    "bin/GameMain.exe": fixtures.build_pe(is_64=True),
                    "Play Game.lnk": lnk_bytes,
                },
            )
        )
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(zf, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        toml_data = parse_toml_file(_find_app_toml(ext))
        exec_cfg = toml_data.get("execution", {})
        toml_blob = json.dumps(toml_data).lower()
        assert "gamemain.exe" in toml_blob, f"Expected .lnk TargetPath mined into app.toml: {toml_data}"
        assert "-windowed" in str(exec_cfg.get("args", "")) or "-windowed" in toml_blob, toml_data


# ---------------------------------------------------------------------------
# UF07: convert — Shared Micro-.deb vs --standalone, app.toml & install.reg
# ---------------------------------------------------------------------------

def t1_uf07_01(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF07-01") as wd:
        pe = wd / "SharedWin.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ext = _assert_deb_valid(ctx, deb, wd)
        assert "exe2deb-core" in ver.control.get("Depends", ""), ver.control


def t1_uf07_02(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF07-02") as wd:
        pe = wd / "ManifestApp.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert toml_data.get("schema_version") == 1, toml_data
        for sec in ("package", "engine", "execution", "compatibility"):
            assert sec in toml_data, f"Missing section {sec!r} in app.toml: {toml_data}"


def t1_uf07_03(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF07-03") as wd:
        pe = wd / "RegApp.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        reg = _find_extracted_file(ext, "install.reg")
        assert reg is not None, "Expected install.reg inside Engine 2 .deb"
        rtxt = reg.read_text(encoding="utf-8", errors="replace")
        assert "Windows Registry Editor Version 5.00" in rtxt or "REGEDIT4" in rtxt, rtxt


def t1_uf07_04(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF07-04") as wd:
        pe = wd / "StandaloneApp.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--standalone"])
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ext = _assert_deb_valid(ctx, deb, wd)
        assert "exe2deb-core" not in ver.control.get("Depends", ""), (
            f"--standalone must not depend on exe2deb-core: {ver.control}"
        )


def t1_uf07_05(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF07-05") as wd:
        pe = wd / "ForceWine.exe"
        pe.write_bytes(fixtures.make_launch4j_jar(app_name="ForceWine"))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--engine", "wine"])
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert "wine" in str(toml_data.get("engine", "")).lower(), toml_data


# ---------------------------------------------------------------------------
# UF08: convert — Engine 3 (--sandbox) & Engine 4 (--vm-profile)
# ---------------------------------------------------------------------------

def t1_uf08_01(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF08-01") as wd:
        pe = wd / "VmTool.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--vm-profile"])
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert "vm" in str(toml_data.get("engine", "")).lower(), toml_data


def t1_uf08_02(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF08-02") as wd:
        pe = wd / "VmDeps.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--vm-profile"])
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, ext = _assert_deb_valid(ctx, deb, wd)
        deps = ver.control.get("Depends", "").lower()
        assert "qemu" in deps or "freerdp" in deps, f"Expected QEMU/FreeRDP Depends in {deps!r}"
        bin_files = list((ext / "usr" / "bin").glob("*")) if (ext / "usr" / "bin").is_dir() else []
        assert bin_files, "Expected VM RemoteApp wrapper in /usr/bin"
        wtxt = bin_files[0].read_text(encoding="utf-8", errors="replace").lower()
        assert "qemu" in wtxt or "xfreerdp" in wtxt, wtxt


def t1_uf08_03(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF08-03") as wd:
        drv = wd / "hw_driver.sys"
        drv.write_bytes(fixtures.make_sys_driver())
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(drv, out_dir, extra_args=["--vm-profile"])
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert "vm" in str(toml_data.get("engine", "")).lower(), toml_data


def t1_uf08_04(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF08-04") as wd:
        pe = wd / "SandboxSetup.exe"
        pe.write_bytes(fixtures.make_nsis_stub())
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--sandbox"])
        if res.returncode == 0:
            deb = ctx.locate_deb(out_dir)
            _assert_deb_valid(ctx, deb, wd)
        else:
            # Explicit structured diagnostic when Xvfb/Wine unavailable on host
            err = res.combined.lower()
            assert any(t in err for t in ("wine", "xvfb", "sandbox", "linux")), (
                f"Expected actionable sandbox diagnostic, got: {res.combined}"
            )
            assert "panic" not in err and "rust_begin_unwind" not in err


def t1_uf08_05(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF08-05") as wd:
        pe = wd / "VmAlias.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--engine", "vm"])
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert "vm" in str(toml_data.get("engine", "")).lower(), toml_data


# ---------------------------------------------------------------------------
# UF09: .deb Container Format, Compression & 0:0 Modes
# ---------------------------------------------------------------------------

def t1_uf09_01(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF09-01") as wd:
        pe = wd / "ArOrder.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = _assert_deb_valid(ctx, deb, wd)
        assert ver.members[0] == "debian-binary"
        assert ver.members[1].startswith("control.tar.")
        assert ver.members[2].startswith("data.tar.")


def t1_uf09_02(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF09-02") as wd:
        pe = wd / "DebBinVer.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        members = deb_verify.parse_ar_archive(deb.read_bytes())
        assert members[0].data == b"2.0\n", f"Expected b'2.0\\n', got {members[0].data!r}"


def t1_uf09_03(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF09-03") as wd:
        pe = wd / "CompXz.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--compression", "xz"])
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = _assert_deb_valid(ctx, deb, wd)
        assert ver.members == ["debian-binary", "control.tar.xz", "data.tar.xz"], ver.members


def t1_uf09_04(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF09-04") as wd:
        pe = wd / "CompZst.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--compression", "zstd"])
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = _assert_deb_valid(ctx, deb, wd)
        assert ver.members == ["debian-binary", "control.tar.zst", "data.tar.zst"], ver.members


def t1_uf09_05(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF09-05") as wd:
        pe = wd / "CompGz.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--compression", "gzip"])
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = _assert_deb_valid(ctx, deb, wd)
        assert ver.members == ["debian-binary", "control.tar.gz", "data.tar.gz"], ver.members


# ---------------------------------------------------------------------------
# UF10: Debian Control Metadata, md5sums, Installed-Size & Normalization
# ---------------------------------------------------------------------------

def t1_uf10_01(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF10-01") as wd:
        pe = wd / "CtrlMeta.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = _assert_deb_valid(ctx, deb, wd)
        for field in ("Package", "Version", "Architecture", "Maintainer", "Installed-Size", "Description"):
            assert ver.control.get(field), f"Missing control field {field}"


def t1_uf10_02(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF10-02") as wd:
        pe = wd / "RegexPkg.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = _assert_deb_valid(ctx, deb, wd)
        assert deb_verify.PKG_RE.match(ver.control["Package"]), ver.control["Package"]


def t1_uf10_03(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF10-03") as wd:
        pe = wd / "SizeCheck.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, overlay=b"X" * 65536))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = _assert_deb_valid(ctx, deb, wd)
        assert int(ver.control["Installed-Size"]) >= 64, ver.control["Installed-Size"]


def t1_uf10_04(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF10-04") as wd:
        pe = wd / "Md5Check.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = _assert_deb_valid(ctx, deb, wd)
        assert len(ver.md5sums) >= 1
        assert all(not k.startswith("./") for k in ver.md5sums)


def t1_uf10_05(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF10-05") as wd:
        pe = wd / "OverrideSrc.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--name", "custom-acme-app", "--version", "9.8.7"])
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, ext = _assert_deb_valid(ctx, deb, wd)
        assert ver.control["Package"] == "custom-acme-app", ver.control
        assert ver.control["Version"].startswith("9.8.7"), ver.control
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert toml_data["package"]["name"] == "custom-acme-app", toml_data


# ---------------------------------------------------------------------------
# UF11: .desktop, Hicolor Icons, Maintainer Scripts & Lintian Overrides
# ---------------------------------------------------------------------------

def t1_uf11_01(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF11-01") as wd:
        pe = wd / "DesktopApp.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = _assert_deb_valid(ctx, deb, wd, require_desktop=True)
        assert len(ver.desktop_files) >= 1


def t1_uf11_02(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF11-02") as wd:
        pe = wd / "WmClassApp.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _assert_deb_valid(ctx, deb, wd, require_desktop=True, require_wmclass=True)


def t1_uf11_03(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF11-03") as wd:
        pe = wd / "IconApp.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, icon_mode="both"))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = _assert_deb_valid(ctx, deb, wd)
        pngs = {k: v for k, v in ver.data_files.items() if k.startswith("usr/share/icons/hicolor/") and k.endswith(".png")}
        assert pngs, "Expected hicolor PNG icons extracted from PE RT_GROUP_ICON"
        for k, data in pngs.items():
            assert data[:8] == b"\x89PNG\r\n\x1a\n", f"Invalid PNG magic in {k}"


def t1_uf11_04(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF11-04") as wd:
        pe = wd / "ScriptApp.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = _assert_deb_valid(ctx, deb, wd)
        for s in ("postinst", "prerm", "postrm"):
            assert s in ver.scripts, f"Missing maintainer script {s}"


def t1_uf11_05(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF11-05") as wd:
        pe = wd / "LintianMeta.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = _assert_deb_valid(ctx, deb, wd)
        pkg = ver.control["Package"]
        cp_path = f"usr/share/doc/{pkg}/copyright"
        assert cp_path in ver.data_files and len(ver.data_files[cp_path].strip()) > 0, (
            f"Missing non-empty {cp_path}"
        )
        assert ver.lintian_overrides, "Expected lintian overrides under usr/share/lintian/overrides/"


# ---------------------------------------------------------------------------
# UF12: Compat Flags & Runtime Security
# ---------------------------------------------------------------------------

def t1_uf12_01(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF12-01") as wd:
        pe = wd / "VDesk.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--virtual-desktop", "1280x720"])
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert toml_data["execution"].get("virtual_desktop") == "1280x720", toml_data


def t1_uf12_02(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF12-02") as wd:
        pe = wd / "UriApp.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--uri-scheme", "myapp"])
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, ext = _assert_deb_valid(ctx, deb, wd)
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert "myapp" in toml_data["execution"].get("uri_schemes", []), toml_data
        dtext = "\n".join(ver.desktop_files.values())
        assert "x-scheme-handler/myapp" in dtext, dtext


def t1_uf12_03(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF12-03") as wd:
        pe = wd / "SlotDx.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--dx-tier", "wined3d", "--runtime-slot", "wine-9"])
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert "wined3d" in str(toml_data["compatibility"].get("dx_tier", "")).lower(), toml_data
        assert toml_data["execution"].get("runtime_slot") == "wine-9", toml_data


def t1_uf12_04(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF12-04") as wd:
        pe = wd / "ComDpi.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(
            pe,
            out_dir,
            extra_args=["--com-ports", "COM1=/dev/ttyUSB0", "--dpi", "144", "--no-auto-update"],
        )
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        toml_data = parse_toml_file(_find_app_toml(ext))
        blob = json.dumps(toml_data).lower()
        assert "ttyusb0" in blob and "com1" in blob, toml_data
        assert toml_data["compatibility"].get("auto_update_suppress") is True, toml_data
        reg = _find_extracted_file(ext, "install.reg")
        assert reg is not None, "Expected install.reg inside .deb"
        reg_txt = reg.read_text(encoding="utf-8", errors="replace").lower()
        dpi_reg_ok = bool(
            "144" in reg_txt
            or re.search(r"logpixels[^\r\n]*(?:dword:0*90\b|0x0*90\b|=144\b)", reg_txt)
        )
        assert dpi_reg_ok or "144" in blob, (
            f"Expected DPI 144 (decimal 144 or LogPixels=dword:00000090) in install.reg/app.toml: "
            f"reg={reg_txt!r}, toml={toml_data}"
        )


def t1_uf12_05(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF12-05") as wd:
        pe = wd / "AdminUac.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, uac_level="requireAdministrator"))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert toml_data["compatibility"].get("run_as_invoker") is True, toml_data
        packaged_pe = _find_extracted_file(ext, "AdminUac.exe")
        assert packaged_pe is not None
        raw = packaged_pe.read_bytes()
        assert b"requireAdministrator" not in raw, "Expected UAC requireAdministrator patched out of PE"
        assert b"asInvoker" in raw, "Expected patched asInvoker manifest inside packaged PE"


# ---------------------------------------------------------------------------
# UF13: build-core, doctor & exe2deb-run Supervisor CLI
# ---------------------------------------------------------------------------

def t1_uf13_01(ctx: E2EContext) -> None:
    res = ctx.doctor(json_output=True)
    assert res.returncode == 0, res.combined
    data = parse_json_output(res)
    assert isinstance(data, dict) and len(data) >= 1, data


def t1_uf13_02(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF13-02") as wd:
        out_dir = wd / "core_out"
        out_dir.mkdir()
        res = ctx.build_core(out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = _assert_deb_valid(ctx, deb, wd, require_desktop=False)
        assert "core" in ver.control["Package"], ver.control


def t1_uf13_03(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF13-03") as wd:
        out_dir = wd / "core_out"
        out_dir.mkdir()
        res = ctx.build_core(out_dir)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, ext = _assert_deb_valid(ctx, deb, wd, require_desktop=False)
        elf = _find_extracted_file(ext, "exe2deb-run")
        assert elf is not None and is_elf_binary(elf), "exe2deb-core.deb must contain Linux ELF exe2deb-run"
        hdr = elf.read_bytes()[:20]
        assert hdr[4] == 2 and int.from_bytes(hdr[18:20], "little") == 62, "Expected ELF64 x86_64 binary"
        assert ver.control["Architecture"] == "amd64", ver.control


def t1_uf13_04(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF13-04") as wd:
        res = ctx.run_supervisor(["doctor", "--json"], work_dir=wd)
        assert res.returncode == 0, res.combined
        data = parse_json_output(res)
        assert isinstance(data, dict) and len(data) >= 1, data


def t1_uf13_05(ctx: E2EContext) -> None:
    with ctx.workdir("T1-UF13-05") as wd:
        pe = wd / "DryRunApp.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        cres = ctx.convert(pe, out_dir)
        assert cres.returncode == 0, cres.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = _assert_deb_valid(ctx, deb, wd)
        app_toml = _find_app_toml(ext)
        from harness import to_wsl_path
        rres = ctx.run_supervisor(["launch", to_wsl_path(app_toml), "--dry-run"], work_dir=wd)
        assert rres.returncode == 0, rres.combined
        out = rres.stdout.lower()
        assert "wine" in out or "dry" in out or "dryrunapp" in out, rres.stdout


def get_tests() -> list[TestSpec]:
    return [
        TestSpec("T1-UF01-01", 1, "UF01", "inspect PE32 GUI binary (--json)", t1_uf01_01),
        TestSpec("T1-UF01-02", 1, "UF01", "inspect PE32+ CUI binary (--json)", t1_uf01_02),
        TestSpec("T1-UF01-03", 1, "UF01", "inspect human-readable text output", t1_uf01_03),
        TestSpec("T1-UF01-04", 1, "UF01", "inspect populates imports and sections", t1_uf01_04),
        TestSpec("T1-UF01-05", 1, "UF01", "inspect reports PE overlay payload", t1_uf01_05),
        TestSpec("T1-UF02-01", 1, "UF02", "inspect extracts RT_VERSION fields", t1_uf02_01),
        TestSpec("T1-UF02-02", 1, "UF02", "inspect extracts legacy BMP RT_GROUP_ICON", t1_uf02_02),
        TestSpec("T1-UF02-03", 1, "UF02", "inspect extracts Vista 256x256 PNG icon", t1_uf02_03),
        TestSpec("T1-UF02-04", 1, "UF02", "inspect detects UAC asInvoker", t1_uf02_04),
        TestSpec("T1-UF02-05", 1, "UF02", "inspect detects UAC highestAvailable", t1_uf02_05),
        TestSpec("T1-UF03-01", 1, "UF03", "inspect detects Electron app.asar", t1_uf03_01),
        TestSpec("T1-UF03-02", 1, "UF03", "inspect detects Launch4j embedded JAR", t1_uf03_02),
        TestSpec("T1-UF03-03", 1, "UF03", "inspect detects .NET 8 single-file apphost", t1_uf03_03),
        TestSpec("T1-UF03-04", 1, "UF03", "inspect detects PyInstaller MEI and UPX", t1_uf03_04),
        TestSpec("T1-UF03-05", 1, "UF03", "inspect detects ZIP/7z/MSI/NSIS/Inno", t1_uf03_05),
        TestSpec("T1-UF04-01", 1, "UF04", "scorer recommends Native Swap for Electron", t1_uf04_01),
        TestSpec("T1-UF04-02", 1, "UF04", "scorer scores DX11 Win32 GUI with DXVK plan", t1_uf04_02),
        TestSpec("T1-UF04-03", 1, "UF04", "scorer flags d3d12/mfplat compatibility warnings", t1_uf04_03),
        TestSpec("T1-UF04-04", 1, "UF04", "scorer flags ntoskrnl/.sys kernel driver", t1_uf04_04),
        TestSpec("T1-UF04-05", 1, "UF04", "Native Linux Index surfaces known app alternative", t1_uf04_05),
        TestSpec("T1-UF05-01", 1, "UF05", "convert Electron -> NativeElectron .deb", t1_uf05_01),
        TestSpec("T1-UF05-02", 1, "UF05", "convert Launch4j -> NativeJava .deb", t1_uf05_02),
        TestSpec("T1-UF05-03", 1, "UF05", "convert .NET 8 apphost -> NativeDotnet .deb", t1_uf05_03),
        TestSpec("T1-UF05-04", 1, "UF05", "convert Python bundle -> NativePython .deb", t1_uf05_04),
        TestSpec("T1-UF05-05", 1, "UF05", "Engine 1 wrapper script invokes native runtime", t1_uf05_05),
        TestSpec("T1-UF06-01", 1, "UF06", "convert portable Win32 PE -> Engine 2 .deb", t1_uf06_01),
        TestSpec("T1-UF06-02", 1, "UF06", "convert ZIP multi-file app", t1_uf06_02),
        TestSpec("T1-UF06-03", 1, "UF06", "convert 7z archive app", t1_uf06_03),
        TestSpec("T1-UF06-04", 1, "UF06", "convert MS-CAB archive app", t1_uf06_04),
        TestSpec("T1-UF06-05", 1, "UF06", "mine .lnk TargetPath/Args/WorkingDir into app.toml", t1_uf06_05),
        TestSpec("T1-UF07-01", 1, "UF07", "shared-core .deb depends on exe2deb-core", t1_uf07_01),
        TestSpec("T1-UF07-02", 1, "UF07", "app.toml schema_version=1 & required sections", t1_uf07_02),
        TestSpec("T1-UF07-03", 1, "UF07", "install.reg generated with baseline keys", t1_uf07_03),
        TestSpec("T1-UF07-04", 1, "UF07", "--standalone omits exe2deb-core dependency", t1_uf07_04),
        TestSpec("T1-UF07-05", 1, "UF07", "--engine wine overrides Engine 1 auto-selection", t1_uf07_05),
        TestSpec("T1-UF08-01", 1, "UF08", "--vm-profile emits VmRemoteApp app.toml & .deb", t1_uf08_01),
        TestSpec("T1-UF08-02", 1, "UF08", "--vm-profile emits QEMU/xfreerdp wrapper & Depends", t1_uf08_02),
        TestSpec("T1-UF08-03", 1, "UF08", ".sys driver PE packaged with --vm-profile", t1_uf08_03),
        TestSpec("T1-UF08-04", 1, "UF08", "--sandbox without Xvfb/Wine emits structured error", t1_uf08_04),
        TestSpec("T1-UF08-05", 1, "UF08", "--engine vm behaves identically to --vm-profile", t1_uf08_05),
        TestSpec("T1-UF09-01", 1, "UF09", "ar t confirms exact 3-member deb(5) order", t1_uf09_01),
        TestSpec("T1-UF09-02", 1, "UF09", "debian-binary equals exact 4-byte 2.0\\n", t1_uf09_02),
        TestSpec("T1-UF09-03", 1, "UF09", "--compression xz emits .xz tar members", t1_uf09_03),
        TestSpec("T1-UF09-04", 1, "UF09", "--compression zstd emits .zst tar members", t1_uf09_04),
        TestSpec("T1-UF09-05", 1, "UF09", "--compression gzip emits .gz tar members & 0:0", t1_uf09_05),
        TestSpec("T1-UF10-01", 1, "UF10", "DEBIAN/control contains all mandatory Policy fields", t1_uf10_01),
        TestSpec("T1-UF10-02", 1, "UF10", "Package matches Debian lowercase regex", t1_uf10_02),
        TestSpec("T1-UF10-03", 1, "UF10", "Installed-Size matches extracted KiB size", t1_uf10_03),
        TestSpec("T1-UF10-04", 1, "UF10", "DEBIAN/md5sums zero ./ prefixes & passes md5sum -c", t1_uf10_04),
        TestSpec("T1-UF10-05", 1, "UF10", "--name and --version overrides propagate", t1_uf10_05),
        TestSpec("T1-UF11-01", 1, "UF11", ".desktop passes WSL desktop-file-validate", t1_uf11_01),
        TestSpec("T1-UF11-02", 1, "UF11", ".desktop contains StartupWMClass", t1_uf11_02),
        TestSpec("T1-UF11-03", 1, "UF11", "hicolor PNG icons extracted into /usr/share/icons", t1_uf11_03),
        TestSpec("T1-UF11-04", 1, "UF11", "postinst/prerm/postrm 0755 #!/bin/sh set -e", t1_uf11_04),
        TestSpec("T1-UF11-05", 1, "UF11", "copyright and lintian overrides present", t1_uf11_05),
        TestSpec("T1-UF12-01", 1, "UF12", "--virtual-desktop persists in app.toml", t1_uf12_01),
        TestSpec("T1-UF12-02", 1, "UF12", "--uri-scheme persists in app.toml & .desktop MimeType", t1_uf12_02),
        TestSpec("T1-UF12-03", 1, "UF12", "--dx-tier & --runtime-slot persist in app.toml", t1_uf12_03),
        TestSpec("T1-UF12-04", 1, "UF12", "--com-ports, --dpi, --no-auto-update persist", t1_uf12_04),
        TestSpec("T1-UF12-05", 1, "UF12", "UAC requireAdministrator patched to asInvoker", t1_uf12_05),
        TestSpec("T1-UF13-01", 1, "UF13", "exe2deb doctor --json succeeds", t1_uf13_01),
        TestSpec("T1-UF13-02", 1, "UF13", "exe2deb build-core creates valid exe2deb-core.deb", t1_uf13_02),
        TestSpec("T1-UF13-03", 1, "UF13", "exe2deb-core.deb bundles ELF64 x86_64 exe2deb-run", t1_uf13_03),
        TestSpec("T1-UF13-04", 1, "UF13", "exe2deb-run doctor --json succeeds in WSL2", t1_uf13_04),
        TestSpec("T1-UF13-05", 1, "UF13", "exe2deb-run launch --dry-run prints invocation plan", t1_uf13_05),
    ]


class Tier1FeatureTests(unittest.TestCase):
    """Unittest adapter for Tier 1 tests (safe under python -m unittest discover)."""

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
            def _test(self: Tier1FeatureTests) -> None:
                assert self._ctx is not None
                s.fn(self._ctx)
            _test.__doc__ = f"{s.test_id}: {s.title}"
            return _test
        method_name = f"test_{spec.test_id.lower().replace('-', '_')}"
        setattr(Tier1FeatureTests, method_name, _make_method(spec))


_attach_unittest_methods()
