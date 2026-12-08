"""4-Gate Harness Self-Verification Suite (pre-binary & continuous integrity check).

Gate 1: Exercises every fixture builder in ``fixtures.py`` and verifies structures
        in Python AND with real WSL2 Linux tools (``file``, ``7z t``, ``zipfile``).
Gate 2: Builds a valid synthetic ``.deb`` via WSL2 ``ar`` + ``tar`` + ``xz``, passes
        ``deb_verify.verify_deb()`` + ``dpkg-deb`` + ``desktop-file-validate``, then
        mutates 12 distinct defects and proves ``verify_deb_python()`` catches 12/12.
Gate 3: Mathematically proves ``tier3_pairwise.generate_covering_array()`` covers
        88/88 (100%) 2-way pairs across all 5 factors.
Gate 4: Verifies all 156 tests (65 + 65 + 18 + 8) register with unique IDs and
        meet ``>= 5`` per UF for Tiers 1 & 2 and ``156 >= 149`` overall.
"""

from __future__ import annotations

import hashlib
import io
import lzma
import struct
import tarfile
import unittest
import zipfile
from dataclasses import dataclass
from typing import Callable

import deb_verify
import fixtures
import tier1_features
import tier2_boundaries
import tier3_pairwise
import tier4_scenarios
from harness import WorkDirManager, run_wsl, to_wsl_path


@dataclass
class GateResult:
    gate_id: str
    title: str
    passed: bool
    detail: str


def _make_tar_xz(
    entries: list[tuple[str, bytes, int, int, int]],
    symlinks: list[tuple[str, str, int, int]] | None = None,
) -> bytes:
    """Build a .tar.xz archive from ``(name, data, mode, uid, gid)`` entries and optional symlinks."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as tf:
        for name, data, mode, uid, gid in entries:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mode = mode
            ti.uid = uid
            ti.gid = gid
            ti.uname = "root" if uid == 0 else "user"
            ti.gname = "root" if gid == 0 else "user"
            ti.mtime = 1700000000
            tf.addfile(ti, io.BytesIO(data))
        if symlinks:
            for name, target, uid, gid in symlinks:
                ti = tarfile.TarInfo(name=name)
                ti.type = tarfile.SYMTYPE
                ti.linkname = target
                ti.mode = 0o777
                ti.uid = uid
                ti.gid = gid
                ti.uname = "root" if uid == 0 else "user"
                ti.gname = "root" if gid == 0 else "user"
                ti.mtime = 1700000000
                tf.addfile(ti)
    return buf.getvalue()


def _pack_ar_common(members: list[tuple[str, bytes]]) -> bytes:
    """Pack a Common ``ar`` archive (GNU/Debian deb(5) compatible)."""
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        hdr = (
            f"{name:<16}"
            f"{1700000000:<12}"
            f"{0:<6}"
            f"{0:<6}"
            f"{'100644':<8}"
            f"{len(data):<10}"
            "`\n"
        ).encode("ascii")
        assert len(hdr) == 60
        out.extend(hdr)
        out.extend(data)
        if len(data) % 2 == 1:
            out.extend(b"\n")
    return bytes(out)


# ---------------------------------------------------------------------------
# Gate 1: Fixture Generator Structural Integrity
# ---------------------------------------------------------------------------

def run_gate_1_fixtures(verbose: bool = False) -> GateResult:
    with WorkDirManager("SC-GATE1") as wd:
        pe32 = fixtures.build_pe(is_64=False, subsystem=2, icon_mode="bmp", uac_level="asInvoker")
        pe64 = fixtures.build_pe(is_64=True, subsystem=3, icon_mode="png", uac_level="highestAvailable")
        pe_admin = fixtures.build_pe(is_64=True, uac_level="requireAdministrator", icon_mode="both")
        pe_no_icon = fixtures.build_pe(is_64=True, include_icons=False)
        pe_no_rsrc = fixtures.build_pe(is_64=True, include_rsrc=False)
        dos_mz = fixtures.make_dos_mz()
        ne16 = fixtures.make_ne16()
        le_bin = fixtures.make_le()
        dn8 = fixtures.make_dotnet_singlefile()
        dn_fw = fixtures.make_dotnet_framework(mixed_native=True)
        el_exe, el_asar = fixtures.make_electron_app(wd / "electron_dir")
        l4j = fixtures.make_launch4j_jar()
        pyi = fixtures.make_pyinstaller_exe()
        py_launcher = fixtures.make_python_bundle(wd / "py_bundle")
        upx = fixtures.make_upx_pe()
        zip_ok = fixtures.make_zip_app(traversal=False)
        zip_trav = fixtures.make_zip_app(traversal=True)
        arc_7z = fixtures.make_7z({"a.txt": b"alpha", "app.exe": pe64})
        sfx_7z = fixtures.make_7z_sfx({"app.exe": pe64})
        cab = fixtures.make_cab({"hello.txt": b"cab_payload", "app.exe": pe32})
        msi = fixtures.make_msi_cfbf()
        nsis = fixtures.make_nsis_stub()
        inno = fixtures.make_inno_stub()
        sys_drv = fixtures.make_sys_driver()
        ac_pe = fixtures.make_anticheat_pe()
        lnk = fixtures.make_lnk()
        empty = fixtures.make_empty_file()
        trunc = fixtures.make_truncated_pe()
        garbage = fixtures.make_garbage_file()
        bad_7z = fixtures.make_corrupt_7z()
        bad_cab = fixtures.make_corrupt_cab()

        # Pure-Python byte-level checks
        assert pe32[:2] == b"MZ" and pe32[0x80:0x84] == b"PE\x00\x00"
        assert struct.unpack_from("<H", pe32, 0x98)[0] == 0x010B
        assert struct.unpack_from("<H", pe64, 0x98)[0] == 0x020B
        assert b"requireAdministrator" in pe_admin
        assert pe_no_icon[:2] == b"MZ" and pe_no_rsrc[:2] == b"MZ"
        assert dos_mz[:2] == b"MZ" and struct.unpack_from("<I", dos_mz, 0x3C)[0] == 0
        assert ne16[0x80:0x82] == b"NE"
        assert le_bin[0x80:0x84] == b"LE\x00\x00"
        assert dn8[-32:] == fixtures.DOTNET_BUNDLE_SIG
        assert pyi[-88:-80] == b"MEI\x0c\x0b\x0a\x0b\x0e"
        assert b"UPX0" in upx and b"UPX1" in upx and b"UPX!" in upx
        assert b"NullsoftInst" in nsis and b"Inno Setup Setup Data" in inno
        assert sys_drv[:2] == b"MZ" and b"ntoskrnl.exe" in sys_drv
        assert b"EasyAntiCheat_x64.dll" in ac_pe
        assert len(empty) == 0 and len(trunc) < 0x100 and len(garbage) == 256
        assert bad_7z.startswith(b"7z\xbc\xaf\x27\x1c") and bad_cab.startswith(b"MSCF")

        # Validate Electron ASAR Pickle header alignment
        asar_raw = el_asar.read_bytes()
        u0, u1, u2, u3 = struct.unpack_from("<IIII", asar_raw, 0)
        assert u0 == 4 and u2 == u1 - 4 and 8 + u1 <= len(asar_raw)
        assert el_exe.is_file() and py_launcher.is_file()

        # Validate Launch4j JAR & ZIP central directories with Python zipfile
        for zbytes in (l4j, zip_ok, zip_trav):
            with zipfile.ZipFile(io.BytesIO(zbytes), "r") as zf:
                assert zf.testzip() is None
        with zipfile.ZipFile(io.BytesIO(zip_trav), "r") as zf:
            assert "../../etc/passwd" in zf.namelist()

        # Write files to disk (including Unicode filename) and verify with WSL2 file & 7z t
        disk_files = {
            "pe32.exe": pe32,
            "pe64.exe": pe64,
            "dos.exe": dos_mz,
            "ne16.exe": ne16,
            "le.exe": le_bin,
            "app.7z": arc_7z,
            "sfx.exe": sfx_7z,
            "app.cab": cab,
            "app.msi": msi,
            "app.lnk": lnk,
            "app.zip": zip_ok,
            "App (v1.0) — Café!.exe": pe64,
        }
        for fname, content in disk_files.items():
            (wd / fname).write_bytes(content)

        wsl_paths = [to_wsl_path(wd / fname) for fname in disk_files]
        f_res = run_wsl(["file", *wsl_paths], timeout=20)
        if f_res.returncode != 0:
            return GateResult("GATE-1", "Fixture Structural Integrity", False, f"wsl file failed: {f_res.combined}")
        fout = f_res.stdout
        expected_hints = {
            "pe32.exe": "PE32 executable",
            "pe64.exe": "PE32+ executable",
            "dos.exe": "MS-DOS executable",
            "ne16.exe": "NE for MS Windows",
            "le.exe": "LE executable",
            "app.7z": "7-zip archive",
            "app.cab": "Microsoft Cabinet",
            "app.msi": "Composite Document File V2",
            "app.lnk": "MS Windows shortcut",
            "app.zip": "Zip archive",
        }
        for fname, hint in expected_hints.items():
            if hint not in fout:
                return GateResult(
                    "GATE-1",
                    "Fixture Structural Integrity",
                    False,
                    f"WSL file output missing {hint!r} for {fname}:\n{fout}",
                )

        for arch, fmt in (("app.7z", "7z"), ("app.cab", "cab"), ("app.zip", "zip"), ("app.msi", "compound")):
            t_res = run_wsl(["7z", "t", f"-t{fmt}", to_wsl_path(wd / arch)], timeout=20)
            if (
                t_res.returncode != 0
                or "Open WARNING:" in t_res.combined
                or "Warnings:" in t_res.combined
            ):
                return GateResult(
                    "GATE-1",
                    "Fixture Structural Integrity",
                    False,
                    f"7z t -t{fmt} failed on {arch}: {t_res.combined}",
                )

        if verbose:
            print("  [GATE-1] Verified 25+ fixture generators via Python + WSL2 file + 7z t")
        return GateResult("GATE-1", "Fixture Structural Integrity", True, "All fixture generators verified")


# ---------------------------------------------------------------------------
# Gate 2: .deb Validator Positive + 12 Defect Mutations
# ---------------------------------------------------------------------------

def run_gate_2_deb_mutations(verbose: bool = False) -> GateResult:
    with WorkDirManager("SC-GATE2") as wd:
        # Build synthetic valid payload using WSL2 ar + tar + xz
        bin_bytes = b"#!/bin/sh\necho dummy\n"
        desktop_bytes = (
            b"[Desktop Entry]\n"
            b"Type=Application\n"
            b"Name=Dummy App\n"
            b"Exec=/usr/bin/dummy-app\n"
            b"Icon=dummy-app\n"
            b"StartupWMClass=dummy-app\n"
            b"Categories=Utility;\n"
        )
        data_entries = [
            ("usr/bin/dummy-app", bin_bytes, 0o755, 0, 0),
            ("usr/share/applications/dummy-app.desktop", desktop_bytes, 0o644, 0, 0),
        ]
        md5_lines = "".join(
            f"{hashlib.md5(content).hexdigest()}  {rel}\n"
            for rel, content, _m, _u, _g in data_entries
        ).encode("utf-8")

        control_text = (
            "Package: dummy-app\n"
            "Version: 1.0.0\n"
            "Architecture: amd64\n"
            "Maintainer: Exe2Deb Test <test@example.com>\n"
            "Installed-Size: 8\n"
            "Description: Synthetic dummy package for selfcheck\n"
        ).encode("utf-8")

        postinst = b"#!/bin/sh\nset -e\nexit 0\n"
        prerm = b"#!/bin/sh\nset -e\nexit 0\n"
        postrm = b"#!/bin/sh\nset -e\nexit 0\n"

        ctrl_entries = [
            ("control", control_text, 0o644, 0, 0),
            ("md5sums", md5_lines, 0o644, 0, 0),
            ("postinst", postinst, 0o755, 0, 0),
            ("prerm", prerm, 0o755, 0, 0),
            ("postrm", postrm, 0o755, 0, 0),
        ]

        # Build valid .deb in WSL2 using native Linux ar + tar + xz
        src_dir = wd / "wsl_deb_build"
        src_dir.mkdir()
        (src_dir / "debian-binary").write_bytes(b"2.0\n")
        (src_dir / "control.tar.xz").write_bytes(_make_tar_xz(ctrl_entries))
        (src_dir / "data.tar.xz").write_bytes(_make_tar_xz(data_entries))

        good_deb = wd / "good.deb"
        wsl_src = to_wsl_path(src_dir)
        wsl_good = to_wsl_path(good_deb)
        ar_build = run_wsl(
            [
                "sh",
                "-c",
                f'cd "{wsl_src}" && ar rcs "{wsl_good}" debian-binary control.tar.xz data.tar.xz',
            ],
            timeout=20,
        )
        if ar_build.returncode != 0:
            return GateResult("GATE-2", ".deb Validator 1+12 Proof", False, f"WSL ar build failed: {ar_build.combined}")

        # Positive check: must pass BOTH deb_verify.verify_deb() AND WSL2 dpkg-deb + desktop-file-validate
        deb_verify.verify_deb(good_deb, wd / "pos_check", require_desktop=True, require_wmclass=True)

        # Negative checks: 12 distinct defect mutations
        ctrl_xz = (src_dir / "control.tar.xz").read_bytes()
        data_xz = (src_dir / "data.tar.xz").read_bytes()

        mutations: list[tuple[str, bytes]] = []

        # 1. Corrupted ar global header
        mutations.append(("1_bad_ar_magic", b"!<BAD!>\n" + good_deb.read_bytes()[8:]))

        # 2. Wrong debian-binary content
        mutations.append(("2_wrong_debian_binary", _pack_ar_common([
            ("debian-binary", b"3.0\n"),
            ("control.tar.xz", ctrl_xz),
            ("data.tar.xz", data_xz),
        ])))

        # 3. Reversed ar member order (data before control)
        mutations.append(("3_reversed_member_order", _pack_ar_common([
            ("debian-binary", b"2.0\n"),
            ("data.tar.xz", data_xz),
            ("control.tar.xz", ctrl_xz),
        ])))

        # 4. Non-zero uid/gid (1000:1000) in data.tar.xz
        bad_uid_data = _make_tar_xz([
            ("usr/bin/dummy-app", bin_bytes, 0o755, 1000, 1000),
            ("usr/share/applications/dummy-app.desktop", desktop_bytes, 0o644, 1000, 1000),
        ])
        mutations.append(("4_nonzero_uid_gid", _pack_ar_common([
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", ctrl_xz),
            ("data.tar.xz", bad_uid_data),
        ])))

        # 5. md5sums digest mismatch
        bad_md5 = _make_tar_xz([
            ("control", control_text, 0o644, 0, 0),
            ("md5sums", b"00000000000000000000000000000000  usr/bin/dummy-app\n"
                        + f"{hashlib.md5(desktop_bytes).hexdigest()}  usr/share/applications/dummy-app.desktop\n".encode(), 0o644, 0, 0),
        ])
        mutations.append(("5_md5sums_mismatch", _pack_ar_common([
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", bad_md5),
            ("data.tar.xz", data_xz),
        ])))

        # 6. Leading ./ prefix in md5sums
        dotslash_md5 = "".join(
            f"{hashlib.md5(content).hexdigest()}  ./{rel}\n"
            for rel, content, _m, _u, _g in data_entries
        ).encode("utf-8")
        mutations.append(("6_md5sums_leading_dotslash", _pack_ar_common([
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", _make_tar_xz([("control", control_text, 0o644, 0, 0), ("md5sums", dotslash_md5, 0o644, 0, 0)])),
            ("data.tar.xz", data_xz),
        ])))

        # 7. Missing required Installed-Size field
        no_inst_ctrl = b"Package: dummy-app\nVersion: 1.0.0\nArchitecture: amd64\nMaintainer: T <t@e.com>\nDescription: x\n"
        mutations.append(("7_missing_installed_size", _pack_ar_common([
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", _make_tar_xz([("control", no_inst_ctrl, 0o644, 0, 0), ("md5sums", md5_lines, 0o644, 0, 0)])),
            ("data.tar.xz", data_xz),
        ])))

        # 8. Invalid uppercase Package name
        bad_pkg_ctrl = control_text.replace(b"Package: dummy-app", b"Package: My_App!")
        mutations.append(("8_invalid_package_name", _pack_ar_common([
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", _make_tar_xz([("control", bad_pkg_ctrl, 0o644, 0, 0), ("md5sums", md5_lines, 0o644, 0, 0)])),
            ("data.tar.xz", data_xz),
        ])))

        # 9. Maintainer script missing set -e
        bad_postinst = b"#!/bin/sh\necho unsafe maintainer script\n"
        mutations.append(("9_script_missing_set_e", _pack_ar_common([
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", _make_tar_xz([
                ("control", control_text, 0o644, 0, 0),
                ("md5sums", md5_lines, 0o644, 0, 0),
                ("postinst", bad_postinst, 0o755, 0, 0),
            ])),
            ("data.tar.xz", data_xz),
        ])))

        # 10. Malformed .desktop entry (missing Exec=)
        bad_desktop = b"[Desktop Entry]\nType=Application\nName=Broken\n"
        bad_desk_md5 = (
            f"{hashlib.md5(bin_bytes).hexdigest()}  usr/bin/dummy-app\n"
            f"{hashlib.md5(bad_desktop).hexdigest()}  usr/share/applications/dummy-app.desktop\n"
        ).encode("utf-8")
        mutations.append(("10_malformed_desktop", _pack_ar_common([
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", _make_tar_xz([("control", control_text, 0o644, 0, 0), ("md5sums", bad_desk_md5, 0o644, 0, 0)])),
            ("data.tar.xz", _make_tar_xz([
                ("usr/bin/dummy-app", bin_bytes, 0o755, 0, 0),
                ("usr/share/applications/dummy-app.desktop", bad_desktop, 0o644, 0, 0),
            ])),
        ])))

        # 11. SYMTYPE symlink traversal (opt/app/escape_link -> ../../etc/shadow)
        mutations.append(("11_symlink_traversal", _pack_ar_common([
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", ctrl_xz),
            ("data.tar.xz", _make_tar_xz(
                data_entries,
                symlinks=[("opt/app/escape_link", "../../etc/shadow", 0, 0)],
            )),
        ])))

        # 12. 0755 executable .desktop file (executable-desktop-file)
        mutations.append(("12_executable_desktop", _pack_ar_common([
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", ctrl_xz),
            ("data.tar.xz", _make_tar_xz([
                ("usr/bin/dummy-app", bin_bytes, 0o755, 0, 0),
                ("usr/share/applications/dummy-app.desktop", desktop_bytes, 0o755, 0, 0),
            ])),
        ])))

        assert len(mutations) == 12
        for label, blob in mutations:
            mpath = wd / f"{label}.deb"
            mpath.write_bytes(blob)
            res = deb_verify.verify_deb_python(mpath, require_desktop=True, require_wmclass=True)
            if res.ok:
                return GateResult(
                    "GATE-2",
                    ".deb Validator 1+12 Proof",
                    False,
                    f"Mutation {label} was NOT caught by deb_verify.verify_deb_python()!",
                )
            if verbose:
                print(f"    caught {label}: {res.errors[0]}")

        return GateResult(
            "GATE-2",
            ".deb Validator 1+12 Proof",
            True,
            "1/1 positive synthetic .deb passed WSL2 dpkg-deb & 12/12 defect mutations caught",
        )


# ---------------------------------------------------------------------------
# Gate 3: Pairwise Generator 100% 2-Way Coverage Proof
# ---------------------------------------------------------------------------

def run_gate_3_pairwise(verbose: bool = False) -> GateResult:
    all_pairs = tier3_pairwise.all_2way_pairs()
    rows = tier3_pairwise.generate_covering_array()
    covered = tier3_pairwise.covered_2way_pairs(rows)
    uncovered = all_pairs - covered
    if len(all_pairs) != 88:
        return GateResult("GATE-3", "Pairwise 2-Way Proof", False, f"Expected 88 total pairs, got {len(all_pairs)}")
    if uncovered:
        return GateResult(
            "GATE-3",
            "Pairwise 2-Way Proof",
            False,
            f"Missing {len(uncovered)}/88 pairs: {sorted(uncovered)[:5]}",
        )
    if len(rows) != 18:
        return GateResult("GATE-3", "Pairwise 2-Way Proof", False, f"Expected 18 rows, got {len(rows)}")
    if verbose:
        print(f"  [GATE-3] Covered {len(covered)}/{len(all_pairs)} (100%) 2-way pairs in {len(rows)} rows")
    return GateResult("GATE-3", "Pairwise 2-Way Proof", True, f"88/88 (100%) 2-way pairs covered in {len(rows)} rows")


# ---------------------------------------------------------------------------
# Gate 4: Suite Registry & Completeness Proof
# ---------------------------------------------------------------------------

def run_gate_4_registry(verbose: bool = False) -> GateResult:
    t1 = tier1_features.get_tests()
    t2 = tier2_boundaries.get_tests()
    t3 = tier3_pairwise.get_tests()
    t4 = tier4_scenarios.get_tests()

    all_tests = t1 + t2 + t3 + t4
    ids = [t.test_id for t in all_tests]
    if len(ids) != len(set(ids)):
        dups = [i for i in ids if ids.count(i) > 1]
        return GateResult("GATE-4", "Suite Registry Proof", False, f"Duplicate test IDs: {set(dups)}")

    for uf_idx in range(1, 14):
        uf = f"UF{uf_idx:02d}"
        c1 = sum(1 for t in t1 if t.uf_id == uf)
        c2 = sum(1 for t in t2 if t.uf_id == uf)
        if c1 < 5 or c2 < 5:
            return GateResult("GATE-4", "Suite Registry Proof", False, f"{uf} has T1={c1}, T2={c2} (need >=5 each)")

    if len(t1) != 65 or len(t2) != 65 or len(t3) != 18 or len(t4) != 8:
        return GateResult(
            "GATE-4",
            "Suite Registry Proof",
            False,
            f"Unexpected counts: T1={len(t1)}, T2={len(t2)}, T3={len(t3)}, T4={len(t4)}",
        )
    if len(all_tests) < 149:
        return GateResult("GATE-4", "Suite Registry Proof", False, f"Total {len(all_tests)} < 149")

    if verbose:
        print(f"  [GATE-4] Registered {len(all_tests)} unique tests (T1=65, T2=65, T3=18, T4=8)")
    return GateResult(
        "GATE-4",
        "Suite Registry Proof",
        True,
        f"156 unique tests registered (T1=65, T2=65, T3=18, T4=8 >= 149)",
    )


def run_all_gates(verbose: bool = False) -> list[GateResult]:
    return [
        run_gate_1_fixtures(verbose=verbose),
        run_gate_2_deb_mutations(verbose=verbose),
        run_gate_3_pairwise(verbose=verbose),
        run_gate_4_registry(verbose=verbose),
    ]


class TestSelfCheck(unittest.TestCase):
    """Unittest wrapper for selfcheck gates."""

    def test_gate_1_fixtures(self) -> None:
        r = run_gate_1_fixtures(verbose=False)
        self.assertTrue(r.passed, r.detail)

    def test_gate_2_deb_mutations(self) -> None:
        r = run_gate_2_deb_mutations(verbose=False)
        self.assertTrue(r.passed, r.detail)

    def test_gate_3_pairwise(self) -> None:
        r = run_gate_3_pairwise(verbose=False)
        self.assertTrue(r.passed, r.detail)

    def test_gate_4_registry(self) -> None:
        r = run_gate_4_registry(verbose=False)
        self.assertTrue(r.passed, r.detail)
