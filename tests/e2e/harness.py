"""Opaque-box E2E test harness for exe2deb.

Handles:
- Binary discovery for ``exe2deb`` and Linux ``exe2deb-run`` (never invokes cargo)
- WSL2 Ubuntu 24.04 path translation (``wslpath -u``) and command execution
- Host / WSL2 / Docker environment capability probing
- Isolated per-test working directories under ``tests/e2e/.work/``
- Structured test registry & result types for Tiers 1-4
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import tomllib
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable


E2E_DIR = Path(__file__).resolve().parent
REPO_ROOT = E2E_DIR.parents[1]
WORK_ROOT = E2E_DIR / ".work"
WSL_DISTRO = "Ubuntu"


def _existing_cwd(path: Path) -> Path:
    cur = path
    while True:
        if cur.is_dir():
            return cur
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return WORK_ROOT if WORK_ROOT.is_dir() else REPO_ROOT


class BinaryNotFoundError(FileNotFoundError):
    """Raised when an explicitly requested or required binary is missing."""


@dataclass
class CmdResult:
    cmd: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_ms: float

    @property
    def combined(self) -> str:
        return f"{self.stdout}\n{self.stderr}".strip()


@dataclass
class EnvCapabilities:
    exe2deb_bin: Path | None = None
    exe2deb_run_bin: Path | None = None
    exe2deb_run_wsl_path: str | None = None
    wsl_available: bool = False
    wsl_tools: dict[str, bool] = field(default_factory=dict)
    docker_available: bool = False
    docker_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "exe2deb_bin": str(self.exe2deb_bin) if self.exe2deb_bin else None,
            "exe2deb_run_bin": str(self.exe2deb_run_bin) if self.exe2deb_run_bin else None,
            "exe2deb_run_wsl_path": self.exe2deb_run_wsl_path,
            "wsl_available": self.wsl_available,
            "wsl_tools": dict(self.wsl_tools),
            "docker_available": self.docker_available,
            "docker_error": self.docker_error,
        }


@dataclass
class TestSpec:
    test_id: str
    tier: int
    uf_id: str
    title: str
    fn: Callable[[E2EContext], None]


@dataclass
class TestOutcome:
    test_id: str
    tier: int
    uf_id: str
    title: str
    status: str  # "PASS", "FAIL", "SKIP", "ERROR"
    duration_ms: float
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "test_id": self.test_id,
            "tier": self.tier,
            "uf_id": self.uf_id,
            "title": self.title,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 2),
            "message": self.message,
        }


class TestSkip(Exception):
    """Explicitly skip a test only when capability-gated (never in live binary checks)."""


def is_elf_binary(path: Path) -> bool:
    """Return True if ``path`` starts with the Linux ELF magic header."""
    try:
        with path.open("rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def is_pe_binary(path: Path) -> bool:
    """Return True if ``path`` starts with the DOS/PE MZ magic header."""
    try:
        with path.open("rb") as fh:
            return fh.read(2) == b"MZ"
    except OSError:
        return False


def discover_exe2deb(explicit_bin: str | None = None) -> Path | None:
    """Resolve ``exe2deb`` CLI binary without ever invoking cargo.

    Precedence:
      1. ``explicit_bin`` (--bin): fail immediately if missing.
      2. ``EXE2DEB_BIN`` env var: fail immediately if set and missing.
      3. ``target/release/exe2deb(.exe)``
      4. ``target/debug/exe2deb(.exe)``
      5. ``PATH`` via ``shutil.which``
    """
    if explicit_bin is not None:
        p = Path(explicit_bin).expanduser().resolve()
        if not p.is_file():
            raise BinaryNotFoundError(f"Explicit --bin path does not exist: {p}")
        return p

    env_bin = os.environ.get("EXE2DEB_BIN")
    if env_bin:
        p = Path(env_bin).expanduser().resolve()
        if not p.is_file():
            raise BinaryNotFoundError(f"EXE2DEB_BIN path does not exist: {p}")
        return p

    names = ["exe2deb.exe", "exe2deb"] if os.name == "nt" else ["exe2deb"]
    for profile in ("release", "debug"):
        for name in names:
            cand = REPO_ROOT / "target" / profile / name
            if cand.is_file():
                return cand.resolve()

    for name in names:
        which_hit = shutil.which(name)
        if which_hit:
            return Path(which_hit).resolve()

    return None


def discover_exe2deb_run(explicit_run_bin: str | None = None) -> tuple[Path | None, str | None]:
    """Resolve Linux ELF ``exe2deb-run`` binary.

    Returns ``(windows_path_if_local, wsl_path)``. Checks ``\\x7fELF`` magic on local
    candidates so a Windows PE binary is never misdispatched into WSL2.
    """
    if explicit_run_bin is not None:
        p = Path(explicit_run_bin).expanduser().resolve()
        if not p.is_file() or not is_elf_binary(p):
            raise BinaryNotFoundError(
                f"Explicit --run-bin path missing or not a Linux ELF binary: {p}"
            )
        return p, to_wsl_path(p)

    env_run = os.environ.get("EXE2DEB_RUN_BIN")
    if env_run:
        p = Path(env_run).expanduser().resolve()
        if not p.is_file() or not is_elf_binary(p):
            raise BinaryNotFoundError(
                f"EXE2DEB_RUN_BIN path missing or not a Linux ELF binary: {p}"
            )
        return p, to_wsl_path(p)

    candidates = [
        REPO_ROOT / "target" / "x86_64-unknown-linux-musl" / "release" / "exe2deb-run",
        REPO_ROOT / "target" / "x86_64-unknown-linux-musl" / "debug" / "exe2deb-run",
        REPO_ROOT / "target" / "x86_64-unknown-linux-gnu" / "release" / "exe2deb-run",
        REPO_ROOT / "target" / "x86_64-unknown-linux-gnu" / "debug" / "exe2deb-run",
        REPO_ROOT / "target" / "release" / "exe2deb-run",
        REPO_ROOT / "target" / "debug" / "exe2deb-run",
    ]
    for cand in candidates:
        if cand.is_file() and is_elf_binary(cand):
            resolved = cand.resolve()
            try:
                return resolved, to_wsl_path(resolved)
            except RuntimeError:
                return resolved, None

    # Fallback: check if exe2deb-run is pre-installed inside WSL2 Ubuntu PATH.
    try:
        res = run_wsl(["which", "exe2deb-run"], timeout=10)
        if res.returncode == 0 and res.stdout.strip():
            return None, res.stdout.strip().splitlines()[0].strip()
    except Exception:
        pass

    return None, None


def run_cmd(
    cmd: list[str],
    timeout: int = 60,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> CmdResult:
    """Execute a host subprocess safely with explicit UTF-8 decoding."""
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    start = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=merged_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    elapsed = (time.perf_counter() - start) * 1000.0
    return CmdResult(
        cmd=list(cmd),
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        duration_ms=elapsed,
    )


def to_wsl_path(win_path: Path) -> str:
    """Convert a Windows path to a WSL2 Ubuntu POSIX path via ``wslpath -u``.

    Normalizes backslashes to forward slashes first so WSL never strips escapes.
    """
    norm = str(win_path.resolve()).replace("\\", "/")
    res = run_cmd(
        ["wsl", "-d", WSL_DISTRO, "--exec", "wslpath", "-u", norm],
        timeout=15,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"wslpath failed (rc={res.returncode}) for '{norm}': {res.stderr.strip()}"
        )
    return res.stdout.strip()


def run_wsl(
    cmd: list[str],
    timeout: int = 60,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> CmdResult:
    """Run a command inside WSL2 Ubuntu via ``wsl -d Ubuntu --exec``."""
    return run_cmd(
        ["wsl", "-d", WSL_DISTRO, "--exec", *cmd],
        timeout=timeout,
        cwd=cwd,
        env=env,
    )


def probe_env(
    explicit_bin: str | None = None,
    explicit_run_bin: str | None = None,
) -> EnvCapabilities:
    """Probe host binaries, WSL2 Ubuntu tooling, and Docker daemon readiness."""
    caps = EnvCapabilities()
    caps.exe2deb_bin = discover_exe2deb(explicit_bin)
    caps.exe2deb_run_bin, caps.exe2deb_run_wsl_path = discover_exe2deb_run(explicit_run_bin)

    wsl_exe = shutil.which("wsl")
    if wsl_exe:
        try:
            probe_cmd = (
                "import shutil, json; "
                "tools = ['dpkg-deb','dpkg','ar','tar','xz','gzip','7z','file',"
                "'desktop-file-validate','md5sum','sh','zstd','lintian','wine',"
                "'xvfb-run','innoextract','cabextract']; "
                "print(json.dumps({t: bool(shutil.which(t)) for t in tools}))"
            )
            res = run_wsl(["python3", "-c", probe_cmd], timeout=15)
            if res.returncode == 0:
                caps.wsl_available = True
                caps.wsl_tools = json.loads(res.stdout.strip())
        except Exception:
            caps.wsl_available = False

    docker_exe = shutil.which("docker")
    if docker_exe:
        try:
            dres = run_cmd([docker_exe, "info"], timeout=10)
            if dres.returncode == 0:
                caps.docker_available = True
            else:
                caps.docker_error = (dres.stderr or dres.stdout).strip() or f"rc={dres.returncode}"
        except Exception as exc:
            caps.docker_error = str(exc)
    else:
        caps.docker_error = "docker CLI not found on PATH"

    return caps


class WorkDirManager:
    """Creates and cleans up per-test directories under ``tests/e2e/.work/``."""

    def __init__(self, test_id: str, keep_tmp: bool = False) -> None:
        safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", test_id)
        WORK_ROOT.mkdir(parents=True, exist_ok=True)
        self.path = WORK_ROOT / f"{safe_id}_{os.getpid()}_{int(time.time() * 1000) % 100000}_{uuid.uuid4().hex[:8]}"
        self.keep_tmp = keep_tmp

    def __enter__(self) -> Path:
        if self.path.exists():
            shutil.rmtree(self.path, ignore_errors=True)
        self.path.mkdir(parents=True, exist_ok=True)
        return self.path

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if not self.keep_tmp and self.path.exists():
            shutil.rmtree(self.path, ignore_errors=True)


class E2EContext:
    """Shared execution context passed into every Tier 1-4 test function."""

    def __init__(
        self,
        caps: EnvCapabilities,
        keep_tmp: bool = False,
        require_docker: bool = False,
        verbose: bool = False,
    ) -> None:
        self.caps = caps
        self.keep_tmp = keep_tmp
        self.require_docker = require_docker
        self.verbose = verbose
        self._cached_run_wsl: str | None = caps.exe2deb_run_wsl_path

    def workdir(self, test_id: str) -> WorkDirManager:
        return WorkDirManager(test_id, keep_tmp=self.keep_tmp)

    def require_exe2deb(self) -> Path:
        if self.caps.exe2deb_bin is None or not self.caps.exe2deb_bin.is_file():
            raise BinaryNotFoundError("exe2deb binary is not available")
        return self.caps.exe2deb_bin

    def run_exe2deb(
        self,
        args: list[str],
        cwd: Path | None = None,
        timeout: int = 60,
        env: dict[str, str] | None = None,
    ) -> CmdResult:
        exe = self.require_exe2deb()
        cmd = [str(exe), *args]
        res = run_cmd(cmd, timeout=timeout, cwd=cwd, env=env)
        if self.verbose:
            print(f"    $ {' '.join(cmd)} -> rc={res.returncode} ({res.duration_ms:.0f}ms)")
        return res

    def inspect(
        self,
        input_path: Path,
        json_output: bool = True,
        extra_args: list[str] | None = None,
        timeout: int = 30,
    ) -> CmdResult:
        args = ["inspect", str(input_path)]
        if json_output:
            args.append("--json")
        if extra_args:
            args.extend(extra_args)
        return self.run_exe2deb(args, cwd=input_path.parent, timeout=timeout)

    def convert(
        self,
        input_path: Path,
        out_path: Path,
        extra_args: list[str] | None = None,
        timeout: int = 90,
    ) -> CmdResult:
        args = ["convert", str(input_path), "-o", str(out_path)]
        if extra_args:
            args.extend(extra_args)
        cwd = _existing_cwd(out_path.parent if out_path.suffix == ".deb" else out_path)
        return self.run_exe2deb(args, cwd=cwd, timeout=timeout)

    def build_core(
        self,
        out_path: Path,
        extra_args: list[str] | None = None,
        timeout: int = 90,
    ) -> CmdResult:
        args = ["build-core", "-o", str(out_path)]
        if self.caps.exe2deb_run_bin and (not extra_args or "--run-bin" not in extra_args):
            args.extend(["--run-bin", str(self.caps.exe2deb_run_bin)])
        if extra_args:
            args.extend(extra_args)
        cwd = _existing_cwd(out_path.parent if out_path.suffix == ".deb" else out_path)
        return self.run_exe2deb(args, cwd=cwd, timeout=timeout)

    def doctor(self, json_output: bool = True, timeout: int = 30) -> CmdResult:
        args = ["doctor"]
        if json_output:
            args.append("--json")
        return self.run_exe2deb(args, timeout=timeout)

    def locate_deb(self, out_dir_or_deb: Path) -> Path:
        """Locate the single produced ``.deb`` file from ``convert`` or ``build-core``."""
        if out_dir_or_deb.is_file() and out_dir_or_deb.suffix == ".deb":
            return out_dir_or_deb
        if out_dir_or_deb.is_dir():
            debs = sorted(out_dir_or_deb.glob("*.deb"))
            if len(debs) == 1:
                return debs[0]
            if len(debs) > 1:
                raise AssertionError(
                    f"Expected 1 .deb in {out_dir_or_deb}, found {len(debs)}: {[d.name for d in debs]}"
                )
        raise AssertionError(f"No .deb output produced at {out_dir_or_deb}")

    def extract_run_from_core_deb(self, core_deb: Path, work_dir: Path) -> str:
        """Extract ``exe2deb-run`` ELF from ``exe2deb-core.deb`` inside WSL2."""
        ext_dir = work_dir / "_core_extract"
        ext_dir.mkdir(parents=True, exist_ok=True)
        wsl_deb = to_wsl_path(core_deb)
        wsl_ext = to_wsl_path(ext_dir)
        res = run_wsl(["dpkg-deb", "--extract", wsl_deb, wsl_ext], timeout=30)
        if res.returncode != 0:
            raise AssertionError(f"Failed to extract {core_deb}: {res.stderr}")
        for rel in ("usr/bin/exe2deb-run", "usr/lib/exe2deb/exe2deb-run"):
            cand = ext_dir / rel
            if cand.is_file() and is_elf_binary(cand):
                wsl_cand = to_wsl_path(cand)
                self._cached_run_wsl = wsl_cand
                return wsl_cand
        # Search recursively for any ELF named exe2deb-run
        for hit in ext_dir.rglob("exe2deb-run"):
            if hit.is_file() and is_elf_binary(hit):
                wsl_cand = to_wsl_path(hit)
                self._cached_run_wsl = wsl_cand
                return wsl_cand
        raise AssertionError(f"exe2deb-run ELF not found inside {core_deb}")

    def ensure_exe2deb_run_wsl(self, work_dir: Path) -> str:
        """Obtain a WSL-executable ``exe2deb-run`` ELF path or build ``exe2deb-core.deb``."""
        if self._cached_run_wsl:
            return self._cached_run_wsl
        if self.caps.exe2deb_run_wsl_path:
            self._cached_run_wsl = self.caps.exe2deb_run_wsl_path
            return self._cached_run_wsl
        core_out = work_dir / "_auto_core"
        core_out.mkdir(parents=True, exist_ok=True)
        res = self.build_core(core_out)
        if res.returncode != 0:
            raise AssertionError(
                f"exe2deb-run ELF missing and 'exe2deb build-core' failed (rc={res.returncode}): {res.combined}"
            )
        core_deb = self.locate_deb(core_out)
        return self.extract_run_from_core_deb(core_deb, work_dir)

    def run_supervisor(
        self,
        args: list[str],
        work_dir: Path,
        run_wsl_path: str | None = None,
        timeout: int = 30,
    ) -> CmdResult:
        """Run ``exe2deb-run`` inside WSL2 Ubuntu."""
        bin_wsl = run_wsl_path or self.ensure_exe2deb_run_wsl(work_dir)
        res = run_wsl([bin_wsl, *args], timeout=timeout, cwd=work_dir)
        if self.verbose:
            print(f"    $ wsl {bin_wsl} {' '.join(args)} -> rc={res.returncode}")
        return res


def parse_json_output(res: CmdResult) -> dict[str, Any]:
    """Parse JSON from stdout (handling optional leading/trailing log lines)."""
    raw = res.stdout.strip()
    if not raw:
        raise AssertionError(f"Expected JSON output on stdout, got empty. stderr={res.stderr!r}")
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            return data
    except json.JSONDecodeError:
        pass
    start = raw.find("{")
    end = raw.rfind("}")
    if start != -1 and end > start:
        try:
            data = json.loads(raw[start : end + 1])
            if isinstance(data, dict):
                return data
        except json.JSONDecodeError as exc:
            raise AssertionError(f"Invalid JSON output: {exc}\nstdout={raw}") from exc
    raise AssertionError(f"Could not parse JSON object from stdout:\n{raw}")


def parse_toml_file(path: Path) -> dict[str, Any]:
    with path.open("rb") as fh:
        return tomllib.load(fh)


_SHARED_CTX: E2EContext | None = None


def get_shared_context() -> E2EContext:
    """Lazy context for direct ``python -m unittest`` discovery."""
    global _SHARED_CTX
    if _SHARED_CTX is None:
        caps = probe_env()
        _SHARED_CTX = E2EContext(caps=caps)
    return _SHARED_CTX
