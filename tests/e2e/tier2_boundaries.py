"""Tier 2: 65 boundary, negative, corner-case & security E2E tests (5 per UF01..UF13)."""

from __future__ import annotations

import json
import os
import re
import shlex
import unittest
from pathlib import Path

import deb_verify
import fixtures
from harness import (
    BinaryNotFoundError,
    CmdResult,
    E2EContext,
    TestSpec,
    discover_exe2deb,
    get_shared_context,
    parse_json_output,
    parse_toml_file,
    run_wsl,
    to_wsl_path,
)


def _assert_no_panic(res: CmdResult) -> None:
    low = res.combined.lower()
    assert "panicked at" not in low, f"Rust panic detected: {res.combined}"
    assert "rust_begin_unwind" not in low, f"Rust unwind detected: {res.combined}"


def _find_app_toml(ext_dir: Path) -> Path:
    for name in ("app.toml", "manifest.toml"):
        hits = list(ext_dir.rglob(name))
        if hits:
            return hits[0]
    raise AssertionError(f"No app.toml/manifest.toml found in {ext_dir}")


def _assert_safe_wrappers(
    ext_dir: Path,
    *,
    check_rm_injection: bool = False,
    check_home_injection: bool = False,
) -> None:
    bin_dir = ext_dir / "usr" / "bin"
    if not bin_dir.is_dir():
        return
    for wrapper in bin_dir.iterdir():
        if not wrapper.is_file():
            continue
        sh_res = run_wsl(["sh", "-n", to_wsl_path(wrapper)], timeout=15)
        assert sh_res.returncode == 0, f"Wrapper {wrapper.name} failed sh -n: {sh_res.combined}"
        wtxt = wrapper.read_text(encoding="utf-8", errors="replace")
        for line in wtxt.splitlines():
            sline = line.strip()
            if not sline or sline.startswith("#"):
                continue
            if check_rm_injection:
                try:
                    lex = shlex.shlex(sline, posix=True, punctuation_chars=True)
                    lex.whitespace_split = True
                    tokens = list(lex)
                    for idx, tok in enumerate(tokens[:-1]):
                        if tok in (";", "&&", "||") and tokens[idx + 1] == "rm":
                            raise AssertionError(
                                f"Unquoted shell command injection '; rm' in {wrapper.name}: {sline!r}"
                            )
                except ValueError:
                    pass
            if check_home_injection and "$HOME" in sline:
                if "Acme" in sline or "Quote" in sline:
                    # Must be single-quoted or backslash-escaped so $HOME does not expand
                    assert r"\$HOME" in sline or "'" in sline, (
                        f"Unescaped $HOME injection from ProductName in {wrapper.name}: {sline!r}"
                    )


# ---------------------------------------------------------------------------
# UF01: inspect Format & Arch Boundaries
# ---------------------------------------------------------------------------

def t2_uf01_01(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF01-01") as wd:
        f = wd / "empty.exe"
        f.write_bytes(fixtures.make_empty_file())
        res = ctx.inspect(f, json_output=True)
        _assert_no_panic(res)
        assert res.returncode != 0, "0-byte file must fail inspect"
        assert res.combined.strip(), "Expected clear error message for 0-byte file"


def t2_uf01_02(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF01-02") as wd:
        f = wd / "truncated.exe"
        f.write_bytes(fixtures.make_truncated_pe())
        res = ctx.inspect(f, json_output=True)
        _assert_no_panic(res)
        assert res.returncode != 0, "Truncated PE must fail cleanly"


def t2_uf01_03(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF01-03") as wd:
        f = wd / "win16.exe"
        f.write_bytes(fixtures.make_ne16())
        res = ctx.inspect(f, json_output=True)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        blob = json.dumps(parse_json_output(res)).lower()
        assert "ne" in blob or "16" in blob or "otvdm" in blob, f"Expected NE16 classification: {blob}"
        assert '"binary_format": "pe32"' not in blob


def t2_uf01_04(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF01-04") as wd:
        le_f = wd / "vxd.exe"
        le_f.write_bytes(fixtures.make_le())
        r1 = ctx.inspect(le_f, json_output=True)
        _assert_no_panic(r1)
        assert r1.returncode == 0, r1.combined
        b1 = json.dumps(parse_json_output(r1)).lower()
        assert any(t in b1 for t in ("le", "lx", "dosbox")), b1

        mz_f = wd / "dos.exe"
        mz_f.write_bytes(fixtures.make_dos_mz())
        r2 = ctx.inspect(mz_f, json_output=True)
        _assert_no_panic(r2)
        assert r2.returncode == 0, r2.combined
        b2 = json.dumps(parse_json_output(r2)).lower()
        assert any(t in b2 for t in ("mz", "dos", "dosbox")), b2


def t2_uf01_05(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF01-05") as wd:
        f = wd / "garbage.bin"
        f.write_bytes(fixtures.make_garbage_file())
        res = ctx.inspect(f, json_output=True)
        _assert_no_panic(res)
        assert res.returncode != 0, "Random garbage bytes must fail inspect cleanly"


# ---------------------------------------------------------------------------
# UF02: inspect Metadata, Icons & UAC Boundaries
# ---------------------------------------------------------------------------

def t2_uf02_01(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF02-01") as wd:
        pe = wd / "no_rsrc.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, include_rsrc=False))
        res = ctx.inspect(pe, json_output=True)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        data = parse_json_output(res)
        meta = data.get("pe_metadata", data)
        assert meta.get("icon_count", 0) == 0, data


def t2_uf02_02(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF02-02") as wd:
        pe = wd / "admin.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, uac_level="requireAdministrator"))
        res = ctx.inspect(pe, json_output=True)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        blob = json.dumps(parse_json_output(res)).lower()
        assert "requireadministrator" in blob or "require_administrator" in blob, blob


def t2_uf02_03(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF02-03") as wd:
        pe = wd / "bad_manifest.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, raw_manifest=b"<assembly><broken_unclosed_xml"))
        res = ctx.inspect(pe, json_output=True)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined


def t2_uf02_04(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF02-04") as wd:
        pe = wd / "corrupt_icon.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, icon_mode="corrupt_group"))
        res = ctx.inspect(pe, json_output=True)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined


def t2_uf02_05(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF02-05") as wd:
        pe = wd / "unicode_ver.exe"
        pe.write_bytes(
            fixtures.build_pe(
                is_64=True,
                version_info={
                    "ProductName": "Café Studio 日本語 🚀",
                    "FileVersion": "2.0.0.1",
                    "CompanyName": "Ümlaut & Co.",
                },
            )
        )
        res = ctx.inspect(pe, json_output=True)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        data = parse_json_output(res)
        blob = json.dumps(data, ensure_ascii=False)
        assert "Café" in blob or "Studio" in blob, blob


# ---------------------------------------------------------------------------
# UF03: inspect Bundler, Packer & Installer Boundaries
# ---------------------------------------------------------------------------

def t2_uf03_01(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF03-01") as wd:
        exe, _ = fixtures.make_electron_app(wd / "bad_el", corrupt_asar=True)
        res = ctx.inspect(exe, json_output=True)
        _assert_no_panic(res)
        # Should either warn/skip corrupt ASAR or return clean error, never OOM/panic
        assert res.returncode in (0, 1)


def t2_uf03_02(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF03-02") as wd:
        pe = wd / "fake_upx.exe"
        pe.write_bytes(fixtures.make_upx_pe(fake_outside=True))
        res = ctx.inspect(pe, json_output=True)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined


def t2_uf03_03(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF03-03") as wd:
        pe = wd / "mixed_dotnet_fw.exe"
        pe.write_bytes(fixtures.make_dotnet_framework(mixed_native=True))
        res = ctx.inspect(pe, json_output=True)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        data = parse_json_output(res)
        rec = str(data.get("recommended_engine", "")).lower()
        assert "nativedotnet" not in rec and "native_dotnet" not in rec, data


def t2_uf03_04(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF03-04") as wd:
        pe = wd / "zip_not_jar.exe"
        pe.write_bytes(fixtures.make_launch4j_jar(zip_without_manifest=True))
        res = ctx.inspect(pe, json_output=True)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        data = parse_json_output(res)
        rec = str(data.get("recommended_engine", "")).lower()
        assert "nativejava" not in rec and "native_java" not in rec, data


def t2_uf03_05(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF03-05") as wd:
        zf = wd / "empty.zip"
        zf.write_bytes(fixtures.make_zip_app(empty=True))
        res = ctx.inspect(zf, json_output=True)
        _assert_no_panic(res)
        # Either clean error or warning for empty archive
        if res.returncode == 0:
            data = parse_json_output(res)
            warnings_list = data.get("warnings") or []
            wblob = json.dumps({"warnings": warnings_list, "error": data.get("error")}).lower()
            assert warnings_list and any(t in wblob for t in ("empty", "no entries", "invalid", "corrupt", "archive")), (
                f"Expected non-empty archive warning for empty.zip when rc==0, got {data}"
            )


# ---------------------------------------------------------------------------
# UF04: inspect Scorer, .sys/Anti-Cheat & Native Index Boundaries
# ---------------------------------------------------------------------------

def t2_uf04_01(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF04-01") as wd:
        pe = wd / "eac_game.exe"
        pe.write_bytes(fixtures.make_anticheat_pe())
        res = ctx.inspect(pe, json_output=True)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        blob = json.dumps(parse_json_output(res)).lower()
        assert any(t in blob for t in ("unsupported", "anti", "driver", "vm")), blob


def t2_uf04_02(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF04-02") as wd:
        pe = wd / "driver_loader.exe"
        pe.write_bytes(
            fixtures.build_pe(
                is_64=True,
                imports={"KERNEL32.dll": ["CreateFileW"], "ntoskrnl.exe": ["IoCreateDevice"]},
                overlay=b"service=mydrv.sys\x00",
            )
        )
        res = ctx.inspect(pe, json_output=True)
        _assert_no_panic(res)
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
        assert bool(drivers) or any(t in cblob for t in ("ntoskrnl", "driver", "kernel", "unsupported", "vm")), (
            f"Expected kernel_drivers or driver warning/score in {compat_view}"
        )


def t2_uf04_03(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF04-03") as wd:
        pe = wd / "multi_compat.exe"
        pe.write_bytes(
            fixtures.build_pe(
                is_64=True,
                imports={
                    "KERNEL32.dll": ["ExitProcess"],
                    "WebView2Loader.dll": ["CreateCoreWebView2Environment"],
                    "VCRUNTIME140.dll": ["memcpy"],
                    "mfplat.dll": ["MFStartup"],
                },
            )
        )
        res = ctx.inspect(pe, json_output=True)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        data = parse_json_output(res)
        compat_view = {
            "warnings": data.get("warnings"),
            "compatibility": data.get("compatibility"),
            "compat_flags": data.get("compat_flags"),
            "fallback_plan": data.get("fallback_plan"),
            "score": data.get("score"),
        }
        cblob = json.dumps(list(compat_view.values())).lower()
        assert "webview2" in cblob, f"Expected webview2 detection in {compat_view}"
        assert "vcruntime" in cblob or "vcredist" in cblob, f"Expected vcredist/vcruntime detection in {compat_view}"
        assert "mfplat" in cblob or "media" in cblob, f"Expected mfplat/media detection in {compat_view}"


def t2_uf04_04(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF04-04") as wd:
        pe = wd / "zxq_unknown_99481.exe"
        pe.write_bytes(
            fixtures.build_pe(
                is_64=True,
                version_info={"ProductName": "ZxqUnknownApp99481", "FileVersion": "1.0.0.0"},
            )
        )
        res = ctx.inspect(pe, json_output=True)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        data = parse_json_output(res)
        assert data.get("native_linux_alternative") is None, data


def t2_uf04_05(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF04-05") as wd:
        pe = wd / "App (v1.0) — Café!.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        res = ctx.inspect(pe, json_output=True)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined


# ---------------------------------------------------------------------------
# UF05: convert Engine 1 Boundaries
# ---------------------------------------------------------------------------

def t2_uf05_01(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF05-01") as wd:
        pe = wd / "PlainCpp.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--engine", "native"])
        _assert_no_panic(res)
        assert res.returncode != 0, "Forcing --engine native on plain Win32 PE must fail"


def t2_uf05_02(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF05-02") as wd:
        exe, _ = fixtures.make_electron_app(wd / "empty_el", empty_asar=True)
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(exe, out_dir, extra_args=["--engine", "native"])
        _assert_no_panic(res)
        assert res.returncode != 0, "Empty app.asar must fail native Electron conversion"


def t2_uf05_03(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF05-03") as wd:
        pe = wd / "CorruptJar.exe"
        pe.write_bytes(fixtures.make_launch4j_jar(corrupt_jar=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--engine", "native"])
        _assert_no_panic(res)
        assert res.returncode != 0, "Corrupt JAR overlay with --engine native must fail cleanly"
        assert not list(out_dir.glob("*.deb")), "Must not leave broken .deb on failure"


def t2_uf05_04(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF05-04") as wd:
        pe = wd / "NetFw.exe"
        pe.write_bytes(fixtures.make_dotnet_framework())
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = deb_verify.verify_deb(deb, wd)
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert "dotnet" not in str(toml_data.get("engine", "")).lower(), toml_data


def t2_uf05_05(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF05-05") as wd:
        exe, _ = fixtures.make_electron_app(wd / "mixed_case_el", app_name="CaseElectron", mixed_case=True)
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(exe, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        deb_verify.verify_deb(deb, wd)


# ---------------------------------------------------------------------------
# UF06: convert Engine 2 Unpacker & Security Boundaries
# ---------------------------------------------------------------------------

def t2_uf06_01(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF06-01") as wd:
        zf = wd / "traversal.zip"
        zf.write_bytes(fixtures.make_zip_app(app_name="SafeApp", traversal=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(zf, out_dir)
        _assert_no_panic(res)
        if res.returncode == 0:
            deb = ctx.locate_deb(out_dir)
            ver, ext = deb_verify.verify_deb(deb, wd)
            for rel in ver.data_files:
                assert "etc/passwd" not in rel and "tmp/evil.txt" not in rel and ".." not in rel, (
                    f"Path traversal escaped into .deb: {rel}"
                )
            safe_hits = [p for p in ext.rglob("SafeApp.exe") if p.is_file()]
            assert safe_hits, f"Benign SafeApp.exe was dropped during traversal sanitization in {ext}"


def t2_uf06_02(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF06-02") as wd:
        zf = wd / "symlink_escape.zip"
        zf.write_bytes(fixtures.make_zip_app(app_name="SafeApp", symlink_traversal=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(zf, out_dir)
        _assert_no_panic(res)
        if res.returncode == 0:
            deb = ctx.locate_deb(out_dir)
            ver, ext = deb_verify.verify_deb(deb, wd)
            for link_path, target in ver.symlinks.items():
                target_parts = target.replace("\\", "/").split("/")
                assert ".." not in target_parts and not target.startswith(("/", "\\")), (
                    f"Unsafe symlink in .deb: {link_path} -> {target}"
                )
            for link_path, target in ver.hardlinks.items():
                target_parts = target.replace("\\", "/").split("/")
                assert ".." not in target_parts and not target.startswith(("/", "\\")), (
                    f"Unsafe hardlink in .deb: {link_path} -> {target}"
                )
            cont_res = run_wsl(["dpkg-deb", "--contents", to_wsl_path(deb)], timeout=20)
            assert cont_res.returncode == 0, cont_res.combined
            for line in cont_res.stdout.splitlines():
                if " -> " in line or " link to " in line or line.lstrip().startswith(("l", "h")):
                    assert ".." not in line and "/etc/" not in line, (
                        f"Unsafe link entry in dpkg-deb --contents: {line}"
                    )
            safe_hits = [p for p in ext.rglob("SafeApp.exe") if p.is_file()]
            assert safe_hits, f"Benign SafeApp.exe was dropped during symlink sanitization in {ext}"


def t2_uf06_03(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF06-03") as wd:
        zf = wd / "multi.zip"
        zf.write_bytes(fixtures.make_zip_app(app_name="RealMainApp", multi_exe=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(zf, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = deb_verify.verify_deb(deb, wd)
        toml_blob = json.dumps(parse_toml_file(_find_app_toml(ext))).lower()
        assert "realmainapp.exe" in toml_blob, f"Selected uninstaller instead of main app: {toml_blob}"


def t2_uf06_04(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF06-04") as wd:
        for fname, content in [("bad.7z", fixtures.make_corrupt_7z()), ("bad.cab", fixtures.make_corrupt_cab())]:
            f = wd / fname
            f.write_bytes(content)
            out_dir = wd / f"out_{fname.replace('.', '_')}"
            out_dir.mkdir()
            res = ctx.convert(f, out_dir)
            _assert_no_panic(res)
            assert res.returncode != 0, f"Corrupt {fname} must fail cleanly"


def t2_uf06_05(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF06-05") as wd:
        lnk = fixtures.make_lnk(
            target_path=r"C:\Missing\NoSuch.exe",
            relative_path=r"NoSuch.exe",
            arguments='--flag "hello world"; rm -rf /tmp/x',
        )
        zf = wd / "weird_lnk.zip"
        zf.write_bytes(
            fixtures.make_zip_app(
                app_name="ActualApp",
                extra_files={"BadShortcut.lnk": lnk},
            )
        )
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(zf, out_dir)
        _assert_no_panic(res)
        if res.returncode == 0:
            deb = ctx.locate_deb(out_dir)
            _ver, ext = deb_verify.verify_deb(deb, wd)
            toml_data = parse_toml_file(_find_app_toml(ext))
            assert toml_data.get("schema_version") == 1, toml_data
            _assert_safe_wrappers(ext, check_rm_injection=True)


# ---------------------------------------------------------------------------
# UF07: convert Path, I/O & Normalization Boundaries
# ---------------------------------------------------------------------------

def t2_uf07_01(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF07-01") as wd:
        missing = wd / "does_not_exist.exe"
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(missing, out_dir)
        _assert_no_panic(res)
        assert res.returncode != 0


def t2_uf07_02(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF07-02") as wd:
        pe = wd / "App.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        # Colliding regular file where directory expected
        bad_out = wd / "not_a_dir" / "sub" / "app.deb"
        (wd / "not_a_dir").write_text("file blocking dir", encoding="utf-8")
        res = ctx.convert(pe, bad_out)
        _assert_no_panic(res)
        assert res.returncode != 0


def t2_uf07_03(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF07-03") as wd:
        pe = wd / "My App_v1.0! (x64).exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, include_rsrc=False))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = deb_verify.verify_deb(deb, wd)
        assert deb_verify.PKG_RE.match(ver.control["Package"]), ver.control["Package"]


def t2_uf07_04(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF07-04") as wd:
        pe = wd / "NoVer.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, include_rsrc=False))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = deb_verify.verify_deb(deb, wd)
        assert deb_verify.VER_RE.match(ver.control["Version"]), ver.control["Version"]


def t2_uf07_05(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF07-05") as wd:
        in_dir = wd / "src dir Café"
        in_dir.mkdir()
        pe = in_dir / "Tést App.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out dir — build"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        deb_verify.verify_deb(deb, wd)


# ---------------------------------------------------------------------------
# UF08: Engine 3 & 4 Boundaries
# ---------------------------------------------------------------------------

def t2_uf08_01(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF08-01") as wd:
        pe = wd / "Conflict.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--vm-profile", "--engine", "native"])
        _assert_no_panic(res)
        assert res.returncode != 0, "Conflicting --vm-profile + --engine native must be rejected"


def t2_uf08_02(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF08-02") as wd:
        drv = wd / "bad_driver.sys"
        drv.write_bytes(fixtures.make_sys_driver())
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(drv, out_dir)
        _assert_no_panic(res)
        if res.returncode == 0:
            deb = ctx.locate_deb(out_dir)
            _ver, ext = deb_verify.verify_deb(deb, wd)
            toml_data = parse_toml_file(_find_app_toml(ext))
            assert "vm" in str(toml_data.get("engine", "")).lower(), (
                f".sys driver must not silently produce WineOverlay .deb: {toml_data}"
            )
        else:
            low = res.combined.lower()
            assert any(t in low for t in ("driver", "kernel", "vm", "unsupported")), res.combined


def t2_uf08_03(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF08-03") as wd:
        pe = wd / "Setup.exe"
        pe.write_bytes(fixtures.make_nsis_stub())
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--sandbox"])
        _assert_no_panic(res)
        if res.returncode != 0:
            assert res.combined.strip(), "Sandbox failure must explain missing Xvfb/Wine"


def t2_uf08_04(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF08-04") as wd:
        pe = wd / "Combo.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--vm-profile", "--standalone"])
        _assert_no_panic(res)
        if res.returncode == 0:
            deb = ctx.locate_deb(out_dir)
            deb_verify.verify_deb(deb, wd)


def t2_uf08_05(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF08-05") as wd:
        pe = wd / "VmVerify.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--vm-profile"])
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        deb_verify.verify_deb(deb, wd, require_desktop=True)


# ---------------------------------------------------------------------------
# UF09: .deb Container & Compression Boundaries
# ---------------------------------------------------------------------------

def t2_uf09_01(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF09-01") as wd:
        pe = wd / "BadComp.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--compression", "lz4"])
        _assert_no_panic(res)
        assert res.returncode != 0, "Invalid --compression lz4 must be rejected"


def t2_uf09_02(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF09-02") as wd:
        zf = wd / "tiny_asset.zip"
        zf.write_bytes(
            fixtures.make_zip_app(
                app_name="TinyAssetApp",
                extra_files={"empty.dat": b"", "one.bin": b"A"},
            )
        )
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(zf, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        deb_verify.verify_deb(deb, wd)


def t2_uf09_03(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF09-03") as wd:
        # Exercise multiple payload sizes to hit odd-length ar member padding
        for idx, sz in enumerate((1, 3, 7)):
            pe = wd / f"OddPad{idx}.exe"
            pe.write_bytes(fixtures.build_pe(is_64=True, overlay=b"Z" * sz))
            out_dir = wd / f"out_{idx}"
            out_dir.mkdir()
            res = ctx.convert(pe, out_dir, extra_args=["--compression", "gzip"])
            assert res.returncode == 0, res.combined
            deb = ctx.locate_deb(out_dir)
            deb_verify.verify_deb(deb, wd)


def t2_uf09_04(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF09-04") as wd:
        long_rel = ("deep_segment_" * 7) + "payload.txt"  # > 100 chars
        zf = wd / "longpath.zip"
        zf.write_bytes(
            fixtures.make_zip_app(
                app_name="LongPathApp",
                extra_files={long_rel: b"long path payload"},
            )
        )
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(zf, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = deb_verify.verify_deb(deb, wd)
        assert any(long_rel in k for k in ver.data_files), "Long >100-char path truncated or lost"


def t2_uf09_05(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF09-05") as wd:
        zf = wd / "spaces.zip"
        zf.write_bytes(
            fixtures.make_zip_app(
                app_name="SpaceApp",
                extra_files={"assets/my data file.txt": b"spaced asset content"},
            )
        )
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(zf, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = deb_verify.verify_deb(deb, wd)
        assert any("my data file.txt" in k for k in ver.data_files), "Space filename lost in tar/md5sums"


# ---------------------------------------------------------------------------
# UF10: Control Metadata & Normalization Boundaries
# ---------------------------------------------------------------------------

def t2_uf10_01(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF10-01") as wd:
        pe = wd / "DirtyName.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--name", "___App!!@@2026"])
        _assert_no_panic(res)
        if res.returncode == 0:
            deb = ctx.locate_deb(out_dir)
            ver, _ = deb_verify.verify_deb(deb, wd)
            assert deb_verify.PKG_RE.match(ver.control["Package"]), ver.control["Package"]


def t2_uf10_02(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF10-02") as wd:
        pe = wd / "DirtyVer.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--version", "v1.2.3_beta+build 4"])
        _assert_no_panic(res)
        if res.returncode == 0:
            deb = ctx.locate_deb(out_dir)
            ver, _ = deb_verify.verify_deb(deb, wd)
            assert deb_verify.VER_RE.match(ver.control["Version"]), ver.control["Version"]


def t2_uf10_03(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF10-03") as wd:
        pe = wd / "BadArch.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--arch", "mips64el"])
        _assert_no_panic(res)
        assert res.returncode != 0, "Unsupported --arch mips64el must be rejected"


def t2_uf10_04(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF10-04") as wd:
        pe = wd / "InjectMeta.exe"
        pe.write_bytes(
            fixtures.build_pe(
                is_64=True,
                version_info={
                    "ProductName": "SafeTool",
                    "FileVersion": "1.0.0.0",
                    "FileDescription": "Line1\nDepends: evil-pkg\nMaintainer: Hacker",
                },
            )
        )
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = deb_verify.verify_deb(deb, wd)
        assert "evil-pkg" not in ver.control.get("Depends", ""), (
            f"Control header injection succeeded!\n{ver.control_raw}"
        )


def t2_uf10_05(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF10-05") as wd:
        pe = wd / "EmptyVerStrings.exe"
        pe.write_bytes(
            fixtures.build_pe(
                is_64=True,
                version_info={"ProductName": "", "FileVersion": "", "CompanyName": ""},
            )
        )
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = deb_verify.verify_deb(deb, wd)
        assert ver.control.get("Maintainer") and ver.control.get("Description") and ver.control.get("Version")


# ---------------------------------------------------------------------------
# UF11: .desktop, Icons & Maintainer Script Boundaries
# ---------------------------------------------------------------------------

def t2_uf11_01(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF11-01") as wd:
        pe = wd / "NoIconApp.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True, include_icons=False))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        deb_verify.verify_deb(deb, wd, require_desktop=True)


def t2_uf11_02(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF11-02") as wd:
        pe = wd / "WeirdMeta.exe"
        pe.write_bytes(
            fixtures.build_pe(
                is_64=True,
                version_info={
                    "ProductName": 'Acme %U; $HOME "Quote"',
                    "FileVersion": "1.0.0.0",
                },
            )
        )
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = deb_verify.verify_deb(deb, wd, require_desktop=True)
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert toml_data.get("schema_version") == 1, toml_data
        _assert_safe_wrappers(ext, check_home_injection=True)


def t2_uf11_03(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF11-03") as wd:
        pe = wd / "BashismCheck.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = deb_verify.verify_deb(deb, wd)
        for sname, (_mode, sbytes) in ver.scripts.items():
            stext = sbytes.decode("utf-8", errors="replace")
            assert "[[" not in stext and "function " not in stext, f"Bashism detected in {sname}:\n{stext}"


def t2_uf11_04(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF11-04") as wd:
        pe = wd / "PurgeSafety.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = deb_verify.verify_deb(deb, wd)
        assert "postrm" in ver.scripts
        postrm_txt = ver.scripts["postrm"][1].decode("utf-8", errors="replace")
        assert not deb_verify.RM_ROOT_RE.search(postrm_txt), postrm_txt


def t2_uf11_05(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF11-05") as wd:
        pe = wd / "WmClassSafe.exe"
        pe.write_bytes(
            fixtures.build_pe(
                is_64=True,
                version_info={"ProductName": "Line1\nLine2", "FileVersion": "1.0.0.0"},
            )
        )
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        ver, _ = deb_verify.verify_deb(deb, wd, require_desktop=True, require_wmclass=True)
        for dtxt in ver.desktop_files.values():
            m = re.search(r"^StartupWMClass=(.*)$", dtxt, re.MULTILINE)
            assert m and m.group(1).strip() and "\n" not in m.group(1), dtxt


# ---------------------------------------------------------------------------
# UF12: Compat Flags & Runtime Security Boundaries
# ---------------------------------------------------------------------------

def t2_uf12_01(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF12-01") as wd:
        pe = wd / "BadVdesk.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--virtual-desktop", "invalid_res"])
        _assert_no_panic(res)
        assert res.returncode != 0, "Invalid --virtual-desktop value must be rejected"


def t2_uf12_02(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF12-02") as wd:
        pe = wd / "BadUri.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--uri-scheme", "bad scheme!"])
        _assert_no_panic(res)
        assert res.returncode != 0, "Invalid RFC 3986 --uri-scheme must be rejected"


def t2_uf12_03(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF12-03") as wd:
        pe = wd / "BadDx.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir, extra_args=["--dx-tier", "vulkan99"])
        _assert_no_panic(res)
        assert res.returncode != 0, "Invalid --dx-tier vulkan99 must be rejected"


def t2_uf12_04(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF12-04") as wd:
        pe = wd / "BadDpi.exe"
        pe.write_bytes(fixtures.build_pe(is_64=True))
        out_dir = wd / "out"
        out_dir.mkdir()
        for bad_dpi in ("0", "99999"):
            res = ctx.convert(pe, out_dir, extra_args=["--dpi", bad_dpi])
            _assert_no_panic(res)
            assert res.returncode != 0, f"Out-of-range --dpi {bad_dpi} must be rejected"


def t2_uf12_05(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF12-05") as wd:
        # Malformed/packed manifest mentioning requireAdministrator; fallback must set run_as_invoker=true
        pe = wd / "PackedAdmin.exe"
        pe.write_bytes(
            fixtures.build_pe(
                is_64=True,
                raw_manifest=b"<assembly><requestedExecutionLevel level='requireAdministrator'",
            )
        )
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.convert(pe, out_dir)
        _assert_no_panic(res)
        assert res.returncode == 0, res.combined
        deb = ctx.locate_deb(out_dir)
        _ver, ext = deb_verify.verify_deb(deb, wd)
        toml_data = parse_toml_file(_find_app_toml(ext))
        assert toml_data["compatibility"].get("run_as_invoker") is True, toml_data


# ---------------------------------------------------------------------------
# UF13: build-core, doctor & exe2deb-run Boundaries
# ---------------------------------------------------------------------------

def t2_uf13_01(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF13-01") as wd:
        blocker = wd / "blocker_file"
        blocker.write_text("x", encoding="utf-8")
        res = ctx.build_core(blocker / "core.deb")
        _assert_no_panic(res)
        assert res.returncode != 0


def t2_uf13_02(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF13-02") as wd:
        out_dir = wd / "out"
        out_dir.mkdir()
        res = ctx.build_core(out_dir, extra_args=["--run-bin", str(wd / "missing_elf")])
        _assert_no_panic(res)
        assert res.returncode != 0


def t2_uf13_03(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF13-03") as wd:
        res = ctx.run_supervisor(["launch", "/nonexistent/path/app.toml", "--dry-run"], work_dir=wd)
        _assert_no_panic(res)
        assert res.returncode != 0


def t2_uf13_04(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF13-04") as wd:
        bad_toml = wd / "corrupt.toml"
        bad_toml.write_text("schema_version = [unclosed\n", encoding="utf-8")
        res = ctx.run_supervisor(["launch", to_wsl_path(bad_toml), "--dry-run"], work_dir=wd)
        _assert_no_panic(res)
        assert res.returncode != 0


def t2_uf13_05(ctx: E2EContext) -> None:
    with ctx.workdir("T2-UF13-05") as wd:
        r1 = ctx.run_supervisor(["status", "nonexistent-pkg-xyz"], work_dir=wd)
        _assert_no_panic(r1)
        r2 = ctx.run_supervisor(["reset-prefix", "nonexistent-pkg-xyz"], work_dir=wd)
        _assert_no_panic(r2)
        assert r1.returncode != 0 or "not" in r1.combined.lower()
        assert r2.returncode != 0 or "not" in r2.combined.lower()


def get_tests() -> list[TestSpec]:
    return [
        TestSpec("T2-UF01-01", 2, "UF01", "0-byte empty file fails inspect cleanly", t2_uf01_01),
        TestSpec("T2-UF01-02", 2, "UF01", "truncated PE fails inspect cleanly", t2_uf01_02),
        TestSpec("T2-UF01-03", 2, "UF01", "NE16 Win16 classified distinctly from PE32", t2_uf01_03),
        TestSpec("T2-UF01-04", 2, "UF01", "LE and pure DOS MZ classified without panic", t2_uf01_04),
        TestSpec("T2-UF01-05", 2, "UF01", "random garbage bytes fail cleanly", t2_uf01_05),
        TestSpec("T2-UF02-01", 2, "UF02", "PE without .rsrc succeeds with icon_count=0", t2_uf02_01),
        TestSpec("T2-UF02-02", 2, "UF02", "PE with requireAdministrator flagged", t2_uf02_02),
        TestSpec("T2-UF02-03", 2, "UF02", "malformed RT_MANIFEST XML handled without crash", t2_uf02_03),
        TestSpec("T2-UF02-04", 2, "UF02", "corrupt RT_GROUP_ICON handled without crash", t2_uf02_04),
        TestSpec("T2-UF02-05", 2, "UF02", "Unicode CJK/emoji RT_VERSION emits valid UTF-8 JSON", t2_uf02_05),
        TestSpec("T2-UF03-01", 2, "UF03", "oversized corrupt ASAR pickle does not OOM/panic", t2_uf03_01),
        TestSpec("T2-UF03-02", 2, "UF03", "fake UPX! marker outside section handled safely", t2_uf03_02),
        TestSpec("T2-UF03-03", 2, "UF03", ".NET Framework + native imports not treated as Engine 1", t2_uf03_03),
        TestSpec("T2-UF03-04", 2, "UF03", "ZIP overlay without MANIFEST.MF not misidentified as JAR", t2_uf03_04),
        TestSpec("T2-UF03-05", 2, "UF03", "empty 0-file ZIP handled gracefully", t2_uf03_05),
        TestSpec("T2-UF04-01", 2, "UF04", "kernel anti-cheat imports flagged as Unsupported/VM", t2_uf04_01),
        TestSpec("T2-UF04-02", 2, "UF04", ".sys driver + ntoskrnl flagged in kernel_drivers", t2_uf04_02),
        TestSpec("T2-UF04-03", 2, "UF04", "WebView2 + vcruntime140 + mfplat all flagged", t2_uf04_03),
        TestSpec("T2-UF04-04", 2, "UF04", "unknown random app has no false Native Index hit", t2_uf04_04),
        TestSpec("T2-UF04-05", 2, "UF04", "Unicode and spaces in input path succeed", t2_uf04_05),
        TestSpec("T2-UF05-01", 2, "UF05", "--engine native on plain Win32 PE fails cleanly", t2_uf05_01),
        TestSpec("T2-UF05-02", 2, "UF05", "empty app.asar fails native Electron conversion", t2_uf05_02),
        TestSpec("T2-UF05-03", 2, "UF05", "corrupt JAR overlay fails without broken .deb", t2_uf05_03),
        TestSpec("T2-UF05-04", 2, "UF05", ".NET Framework routes to Wine, not NativeDotnet", t2_uf05_04),
        TestSpec("T2-UF05-05", 2, "UF05", "Electron ASAR mixed-case paths convert cleanly", t2_uf05_05),
        TestSpec("T2-UF06-01", 2, "UF06", "ZIP ../../etc/passwd path traversal blocked", t2_uf06_01),
        TestSpec("T2-UF06-02", 2, "UF06", "ZIP symlink traversal blocked safely", t2_uf06_02),
        TestSpec("T2-UF06-03", 2, "UF06", "multi-EXE ZIP skips unins000.exe for main EXE", t2_uf06_03),
        TestSpec("T2-UF06-04", 2, "UF06", "corrupt .7z and .cab fail cleanly", t2_uf06_04),
        TestSpec("T2-UF06-05", 2, "UF06", "missing-target .lnk with shell metachars safe", t2_uf06_05),
        TestSpec("T2-UF07-01", 2, "UF07", "missing input file fails cleanly", t2_uf07_01),
        TestSpec("T2-UF07-02", 2, "UF07", "file-colliding --out path returns clean I/O error", t2_uf07_02),
        TestSpec("T2-UF07-03", 2, "UF07", "dirty input filename normalized to Debian Package", t2_uf07_03),
        TestSpec("T2-UF07-04", 2, "UF07", "missing RT_VERSION falls back to valid Version", t2_uf07_04),
        TestSpec("T2-UF07-05", 2, "UF07", "Unicode & spaces in both input and --out paths", t2_uf07_05),
        TestSpec("T2-UF08-01", 2, "UF08", "--vm-profile + --engine native conflict rejected", t2_uf08_01),
        TestSpec("T2-UF08-02", 2, "UF08", ".sys driver without --vm-profile blocked or escalated", t2_uf08_02),
        TestSpec("T2-UF08-03", 2, "UF08", "--sandbox failure produces clean error without panic", t2_uf08_03),
        TestSpec("T2-UF08-04", 2, "UF08", "--vm-profile + --standalone deterministic behavior", t2_uf08_04),
        TestSpec("T2-UF08-05", 2, "UF08", "--vm-profile .deb passes full dpkg-deb verification", t2_uf08_05),
        TestSpec("T2-UF09-01", 2, "UF09", "invalid --compression lz4 rejected", t2_uf09_01),
        TestSpec("T2-UF09-02", 2, "UF09", "0-byte and 1-byte payload assets pack cleanly", t2_uf09_02),
        TestSpec("T2-UF09-03", 2, "UF09", "odd-length data.tar ar padding valid under wsl ar/dpkg-deb", t2_uf09_03),
        TestSpec("T2-UF09-04", 2, "UF09", ">100-char file path preserved without truncation", t2_uf09_04),
        TestSpec("T2-UF09-05", 2, "UF09", "spaces in payload filename preserved in tar & md5sums", t2_uf09_05),
        TestSpec("T2-UF10-01", 2, "UF10", "dirty --name normalized or rejected cleanly", t2_uf10_01),
        TestSpec("T2-UF10-02", 2, "UF10", "dirty --version normalized to valid Debian version", t2_uf10_02),
        TestSpec("T2-UF10-03", 2, "UF10", "unsupported --arch mips64el rejected", t2_uf10_03),
        TestSpec("T2-UF10-04", 2, "UF10", "multiline Description header injection neutralized", t2_uf10_04),
        TestSpec("T2-UF10-05", 2, "UF10", "empty RT_VERSION strings still yield valid control", t2_uf10_05),
        TestSpec("T2-UF11-01", 2, "UF11", "PE without icons still passes desktop-file-validate", t2_uf11_01),
        TestSpec("T2-UF11-02", 2, "UF11", "special chars %, ;, $, quotes escaped in .desktop", t2_uf11_02),
        TestSpec("T2-UF11-03", 2, "UF11", "maintainer scripts free of bashisms", t2_uf11_03),
        TestSpec("T2-UF11-04", 2, "UF11", "postrm free of unconditional rm -rf / hazard", t2_uf11_04),
        TestSpec("T2-UF11-05", 2, "UF11", ".desktop StartupWMClass non-empty and single-line", t2_uf11_05),
        TestSpec("T2-UF12-01", 2, "UF12", "invalid --virtual-desktop rejected", t2_uf12_01),
        TestSpec("T2-UF12-02", 2, "UF12", "invalid --uri-scheme rejected", t2_uf12_02),
        TestSpec("T2-UF12-03", 2, "UF12", "invalid --dx-tier rejected", t2_uf12_03),
        TestSpec("T2-UF12-04", 2, "UF12", "out-of-range --dpi 0 / 99999 rejected", t2_uf12_04),
        TestSpec("T2-UF12-05", 2, "UF12", "malformed requireAdministrator manifest enforces run_as_invoker", t2_uf12_05),
        TestSpec("T2-UF13-01", 2, "UF13", "build-core invalid --out returns clean error", t2_uf13_01),
        TestSpec("T2-UF13-02", 2, "UF13", "build-core missing --run-bin returns clean error", t2_uf13_02),
        TestSpec("T2-UF13-03", 2, "UF13", "exe2deb-run launch missing app.toml fails cleanly", t2_uf13_03),
        TestSpec("T2-UF13-04", 2, "UF13", "exe2deb-run launch corrupt TOML fails cleanly", t2_uf13_04),
        TestSpec("T2-UF13-05", 2, "UF13", "exe2deb-run status/reset-prefix unknown pkg handled cleanly", t2_uf13_05),
    ]


class Tier2BoundaryTests(unittest.TestCase):
    """Unittest adapter for Tier 2 tests."""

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
            def _test(self: Tier2BoundaryTests) -> None:
                assert self._ctx is not None
                s.fn(self._ctx)
            _test.__doc__ = f"{s.test_id}: {s.title}"
            return _test
        method_name = f"test_{spec.test_id.lower().replace('-', '_')}"
        setattr(Tier2BoundaryTests, method_name, _make_method(spec))


_attach_unittest_methods()
