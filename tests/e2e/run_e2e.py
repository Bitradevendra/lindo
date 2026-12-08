#!/usr/bin/env python3
"""Opaque-box E2E test suite runner for exe2deb.

Usage:
  python tests/e2e/run_e2e.py --tier selfcheck --mode selfcheck --verbose
  python tests/e2e/run_e2e.py --tier all --mode auto --verbose
  python tests/e2e/run_e2e.py --tier all --mode live --bin target/release/exe2deb.exe --verbose
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import traceback
from pathlib import Path

# Ensure sibling modules under tests/e2e/ resolve regardless of CWD
E2E_DIR = Path(__file__).resolve().parent
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

import selfcheck
import tier1_features
import tier2_boundaries
import tier3_pairwise
import tier4_scenarios
from harness import (
    WORK_ROOT,
    BinaryNotFoundError,
    E2EContext,
    TestOutcome,
    TestSkip,
    TestSpec,
    probe_env,
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="run_e2e.py",
        description="exe2deb Opaque-Box E2E Test Harness & 4-Tier Suite",
    )
    p.add_argument(
        "--tier",
        choices=("1", "2", "3", "4", "all", "selfcheck"),
        default="all",
        help="Test tier to run (default: all)",
    )
    p.add_argument(
        "--mode",
        choices=("live", "selfcheck", "auto"),
        default="auto",
        help="Execution mode: live (fail-closed if exe2deb missing), selfcheck, or auto",
    )
    p.add_argument("--bin", dest="bin_path", default=None, help="Explicit path to exe2deb CLI binary")
    p.add_argument("--run-bin", dest="run_bin_path", default=None, help="Explicit path to Linux exe2deb-run ELF")
    p.add_argument("--json-report", default=None, help="Write structured JSON report to this path")
    p.add_argument("--filter", dest="filter_regex", default=None, help="Regex filter on test_id, uf_id, or title")
    p.add_argument("--fail-fast", action="store_true", help="Stop immediately on first failure")
    p.add_argument("--keep-tmp", action="store_true", help="Keep per-test workdirs under tests/e2e/.work/")
    p.add_argument("--require-docker", action="store_true", help="Exit 2 if Docker daemon is unreachable")
    p.add_argument("--verbose", action="store_true", help="Verbose diagnostic output")
    return p


def _collect_tier_tests(tier: str) -> list[TestSpec]:
    tests: list[TestSpec] = []
    if tier in ("1", "all"):
        tests.extend(tier1_features.get_tests())
    if tier in ("2", "all"):
        tests.extend(tier2_boundaries.get_tests())
    if tier in ("3", "all"):
        tests.extend(tier3_pairwise.get_tests())
    if tier in ("4", "all"):
        tests.extend(tier4_scenarios.get_tests())
    return tests


def _run_selfcheck(verbose: bool) -> tuple[bool, list[dict[str, object]]]:
    print("=== Running Self-Check Gates (4 gates) ===")
    gates = selfcheck.run_all_gates(verbose=verbose)
    all_ok = True
    records: list[dict[str, object]] = []
    for g in gates:
        status = "PASS" if g.passed else "FAIL"
        if not g.passed:
            all_ok = False
        print(f"  [{status}] {g.gate_id} ({g.title}): {g.detail}")
        records.append(
            {"gate_id": g.gate_id, "title": g.title, "status": status, "detail": g.detail}
        )
    return all_ok, records


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        caps = probe_env(explicit_bin=args.bin_path, explicit_run_bin=args.run_bin_path)
    except BinaryNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.require_docker and not caps.docker_available:
        print(
            f"ERROR: --require-docker specified but Docker daemon is unreachable: {caps.docker_error}",
            file=sys.stderr,
        )
        return 2

    if not caps.wsl_available or not caps.wsl_tools.get("dpkg-deb"):
        print(
            "ERROR: WSL2 Ubuntu with dpkg-deb is required for .deb verification.",
            file=sys.stderr,
        )
        return 2

    if args.verbose:
        print("Environment Capabilities:")
        print(f"  exe2deb:     {caps.exe2deb_bin or 'NOT_FOUND'}")
        print(f"  exe2deb-run: {caps.exe2deb_run_wsl_path or 'NOT_FOUND (will extract from core deb if needed)'}")
        print(f"  WSL2 Ubuntu: {caps.wsl_available} (dpkg-deb={caps.wsl_tools.get('dpkg-deb')}, 7z={caps.wsl_tools.get('7z')})")
        print(f"  Docker:      {caps.docker_available} ({caps.docker_error or 'ready'})")

    # Determine effective execution mode (fail-closed for --mode live)
    run_selfcheck_flag = args.tier == "selfcheck" or args.mode in ("selfcheck", "auto")
    run_live_flag = False

    if args.tier == "selfcheck" or args.mode == "selfcheck":
        run_live_flag = False
    elif args.mode == "live":
        if caps.exe2deb_bin is None:
            print(
                "ERROR: --mode live requires an exe2deb binary (--bin, EXE2DEB_BIN, target/release, target/debug, or PATH), "
                "but none was found. Failing closed (exit 2).",
                file=sys.stderr,
            )
            return 2
        run_live_flag = True
        os.environ["EXE2DEB_E2E_REQUIRE_LIVE"] = "1"
    else:  # --mode auto
        if caps.exe2deb_bin is not None:
            run_live_flag = True
        else:
            print("INFO: mode=auto -> exe2deb binary not found; running selfcheck (live tests skipped).")

    gate_records: list[dict[str, object]] = []
    outcomes: list[TestOutcome] = []
    selfcheck_ok = True

    if run_selfcheck_flag:
        selfcheck_ok, gate_records = _run_selfcheck(verbose=args.verbose)

    live_ok = True
    if run_live_flag:
        specs = _collect_tier_tests(args.tier)
        if args.filter_regex:
            try:
                pat = re.compile(args.filter_regex, re.IGNORECASE)
            except re.error as exc:
                print(f"ERROR: Invalid --filter regex {args.filter_regex!r}: {exc}", file=sys.stderr)
                return 2
            specs = [
                s for s in specs
                if pat.search(s.test_id) or pat.search(s.uf_id) or pat.search(s.title)
            ]

        print(f"\n=== Running Live E2E Tests (count={len(specs)}, bin={caps.exe2deb_bin}) ===")
        ctx = E2EContext(
            caps=caps,
            keep_tmp=args.keep_tmp,
            require_docker=args.require_docker,
            verbose=args.verbose,
        )
        for spec in specs:
            t0 = time.perf_counter()
            try:
                spec.fn(ctx)
                dur = (time.perf_counter() - t0) * 1000.0
                outcomes.append(TestOutcome(spec.test_id, spec.tier, spec.uf_id, spec.title, "PASS", dur))
                if args.verbose:
                    print(f"  [PASS] {spec.test_id} ({dur:.0f}ms) - {spec.title}")
            except TestSkip as exc:
                dur = (time.perf_counter() - t0) * 1000.0
                outcomes.append(TestOutcome(spec.test_id, spec.tier, spec.uf_id, spec.title, "SKIP", dur, str(exc)))
                print(f"  [SKIP] {spec.test_id}: {exc}")
            except AssertionError as exc:
                dur = (time.perf_counter() - t0) * 1000.0
                live_ok = False
                msg = str(exc) or traceback.format_exc()
                outcomes.append(TestOutcome(spec.test_id, spec.tier, spec.uf_id, spec.title, "FAIL", dur, msg))
                print(f"  [FAIL] {spec.test_id} - {spec.title}: {msg}")
                if args.fail_fast:
                    break
            except Exception as exc:
                dur = (time.perf_counter() - t0) * 1000.0
                live_ok = False
                msg = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
                outcomes.append(TestOutcome(spec.test_id, spec.tier, spec.uf_id, spec.title, "ERROR", dur, msg))
                print(f"  [ERROR] {spec.test_id} - {spec.title}: {type(exc).__name__}: {exc}")
                if args.fail_fast:
                    break

    if not args.keep_tmp and WORK_ROOT.exists():
        try:
            WORK_ROOT.rmdir()
        except OSError:
            pass

    passed_cnt = sum(1 for o in outcomes if o.status == "PASS")
    failed_cnt = sum(1 for o in outcomes if o.status in ("FAIL", "ERROR"))
    skipped_cnt = sum(1 for o in outcomes if o.status == "SKIP")

    summary = {
        "mode": args.mode,
        "tier": args.tier,
        "live_executed": run_live_flag,
        "capabilities": caps.to_dict(),
        "selfcheck_ok": selfcheck_ok,
        "selfcheck_gates": gate_records,
        "live_summary": {
            "total": len(outcomes),
            "passed": passed_cnt,
            "failed": failed_cnt,
            "skipped": skipped_cnt,
        },
        "results": [o.to_dict() for o in outcomes],
    }

    if args.json_report:
        rp = Path(args.json_report)
        rp.parent.mkdir(parents=True, exist_ok=True)
        rp.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("\n=== E2E Summary ===")
    if run_selfcheck_flag:
        print(f"  Self-check: {'PASS (4/4)' if selfcheck_ok else 'FAIL'}")
    if run_live_flag:
        print(f"  Live suite: {passed_cnt}/{len(outcomes)} passed, {failed_cnt} failed, {skipped_cnt} skipped")
    else:
        print("  Live suite: not executed (selfcheck-only or binary absent in auto mode)")

    return 0 if (selfcheck_ok and live_ok) else 1


if __name__ == "__main__":
    sys.exit(main())
