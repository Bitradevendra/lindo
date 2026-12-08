"""Tier 3: Programmatic 2-way covering-array generator & 18 pairwise E2E tests.

5-Factor Space (88 total 2-way pairs):
  - Engine (4): auto, native, wine, vm
  - Compression (3): xz, zstd, gzip
  - Packaging (2): shared, standalone
  - Arch (2): pe32, pe32+
  - CompatFlags (4): none, virtual-desktop, uri-scheme, dx-tier
"""

from __future__ import annotations

import itertools
import json
import os
import unittest
from dataclasses import dataclass

import deb_verify
import fixtures
from harness import (
    BinaryNotFoundError,
    E2EContext,
    TestSpec,
    discover_exe2deb,
    get_shared_context,
    parse_toml_file,
)


FACTORS: dict[str, tuple[str, ...]] = {
    "engine": ("auto", "native", "wine", "vm"),
    "compression": ("xz", "zstd", "gzip"),
    "packaging": ("shared", "standalone"),
    "arch": ("pe32", "pe32+"),
    "compat": ("none", "virtual-desktop", "uri-scheme", "dx-tier"),
}


@dataclass(frozen=True)
class PairwiseRow:
    test_id: str
    engine: str
    compression: str
    packaging: str
    arch: str
    compat: str

    def as_tuple(self) -> tuple[str, str, str, str, str]:
        return (self.engine, self.compression, self.packaging, self.arch, self.compat)


def all_2way_pairs() -> set[tuple[str, str, str, str]]:
    """Enumerate all 88 distinct 2-way factor-value pairs."""
    keys = list(FACTORS.keys())
    pairs: set[tuple[str, str, str, str]] = set()
    for i in range(len(keys)):
        for j in range(i + 1, len(keys)):
            k1, k2 = keys[i], keys[j]
            for v1 in FACTORS[k1]:
                for v2 in FACTORS[k2]:
                    pairs.add((k1, v1, k2, v2))
    return pairs


def covered_2way_pairs(rows: list[PairwiseRow]) -> set[tuple[str, str, str, str]]:
    keys = list(FACTORS.keys())
    covered: set[tuple[str, str, str, str]] = set()
    for row in rows:
        vals = row.as_tuple()
        for i in range(len(keys)):
            for j in range(i + 1, len(keys)):
                covered.add((keys[i], vals[i], keys[j], vals[j]))
    return covered


def generate_covering_array(target_rows: int = 18) -> list[PairwiseRow]:
    """Programmatically generate a deterministic 2-way covering array (100% coverage)."""
    keys = list(FACTORS.keys())
    all_candidates = list(
        itertools.product(
            FACTORS["engine"],
            FACTORS["compression"],
            FACTORS["packaging"],
            FACTORS["arch"],
            FACTORS["compat"],
        )
    )
    uncovered = all_2way_pairs()
    chosen: list[tuple[str, str, str, str, str]] = []

    def row_pairs(cand: tuple[str, str, str, str, str]) -> set[tuple[str, str, str, str]]:
        rp: set[tuple[str, str, str, str]] = set()
        for i in range(len(keys)):
            for j in range(i + 1, len(keys)):
                rp.add((keys[i], cand[i], keys[j], cand[j]))
        return rp

    # Greedy deterministic max-new-pairs selection
    while uncovered:
        best_cand = max(
            all_candidates,
            key=lambda c: (len(row_pairs(c) & uncovered), c not in chosen),
        )
        chosen.append(best_cand)
        uncovered -= row_pairs(best_cand)

    # Pad cleanly up to target_rows with distinct high-diversity configurations if < target_rows
    if len(chosen) < target_rows:
        for cand in all_candidates:
            if cand not in chosen:
                chosen.append(cand)
                if len(chosen) == target_rows:
                    break

    return [
        PairwiseRow(
            test_id=f"T3-PW-{idx + 1:02d}",
            engine=row[0],
            compression=row[1],
            packaging=row[2],
            arch=row[3],
            compat=row[4],
        )
        for idx, row in enumerate(chosen)
    ]


def _execute_pairwise_row(ctx: E2EContext, row: PairwiseRow) -> None:
    is_64 = row.arch == "pe32+"
    with ctx.workdir(row.test_id) as wd:
        # Dual-capable Launch4j PE32/PE32+ fixture works across auto, native, wine, and vm engines
        inp = wd / f"PairApp_{row.test_id}.exe"
        inp.write_bytes(fixtures.make_launch4j_jar(app_name=f"PairApp{row.test_id[-2:]}", is_64=is_64))

        out_dir = wd / "out"
        out_dir.mkdir()
        args = ["--engine", row.engine, "--compression", row.compression]
        if row.packaging == "standalone":
            args.append("--standalone")
        if row.compat == "virtual-desktop":
            args.extend(["--virtual-desktop", "1280x720"])
        elif row.compat == "uri-scheme":
            args.extend(["--uri-scheme", "pairapp"])
        elif row.compat == "dx-tier":
            args.extend(["--dx-tier", "wined3d"])

        res = ctx.convert(inp, out_dir, extra_args=args)
        assert res.returncode == 0, f"{row} failed: {res.combined}"
        deb = ctx.locate_deb(out_dir)
        ver, ext = deb_verify.verify_deb(deb, wd, require_desktop=True)

        # Verify compression member matches requested codec
        ext_map = {"xz": ".xz", "zstd": ".zst", "gzip": ".gz"}[row.compression]
        assert ver.members[1] == f"control.tar{ext_map}", ver.members
        assert ver.members[2] == f"data.tar{ext_map}", ver.members

        # Verify packaging mode
        deps = ver.control.get("Depends", "")
        if row.packaging == "standalone":
            assert "exe2deb-core" not in deps, f"standalone must omit exe2deb-core: {deps}"
        elif row.engine in ("wine",):
            assert "exe2deb-core" in deps, f"shared wine .deb must depend on exe2deb-core: {deps}"

        # Verify engine and compat persistence in app.toml / .desktop
        toml_files = list(ext.rglob("app.toml")) + list(ext.rglob("manifest.toml"))
        assert toml_files, "Expected app.toml inside converted .deb"
        toml_data = parse_toml_file(toml_files[0])
        engine_str = str(toml_data.get("engine", "")).lower()
        if row.engine == "native":
            assert "native" in engine_str or "java" in engine_str, toml_data
        elif row.engine == "wine":
            assert "wine" in engine_str, toml_data
        elif row.engine == "vm":
            assert "vm" in engine_str, toml_data

        if row.compat == "uri-scheme":
            dtext = "\n".join(ver.desktop_files.values())
            assert "x-scheme-handler/pairapp" in dtext, dtext
        elif row.compat == "virtual-desktop" and row.engine == "wine":
            assert toml_data["execution"].get("virtual_desktop") == "1280x720", toml_data
        elif row.compat == "dx-tier" and row.engine == "wine":
            assert "wined3d" in json.dumps(toml_data).lower(), toml_data


def get_tests() -> list[TestSpec]:
    specs: list[TestSpec] = []
    for row in generate_covering_array():
        def _make_fn(r: PairwiseRow):
            return lambda ctx: _execute_pairwise_row(ctx, r)
        specs.append(
            TestSpec(
                test_id=row.test_id,
                tier=3,
                uf_id="UF09",
                title=(
                    f"pairwise engine={row.engine} comp={row.compression} "
                    f"pkg={row.packaging} arch={row.arch} compat={row.compat}"
                ),
                fn=_make_fn(row),
            )
        )
    return specs


class Tier3PairwiseTests(unittest.TestCase):
    """Unittest adapter for Tier 3 pairwise tests."""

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
            def _test(self: Tier3PairwiseTests) -> None:
                assert self._ctx is not None
                s.fn(self._ctx)
            _test.__doc__ = f"{s.test_id}: {s.title}"
            return _test
        method_name = f"test_{spec.test_id.lower().replace('-', '_')}"
        setattr(Tier3PairwiseTests, method_name, _make_method(spec))


_attach_unittest_methods()
