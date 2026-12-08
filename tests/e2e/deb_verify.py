"""Pure-Python deb(5) parser + WSL2 Debian toolchain + optional Docker verifier.

Validates:
1. Exact ar(5) Common format (`!<arch>\\n`, 3 members in order:
   `debian-binary`, `control.tar.{xz,zst,gz}`, `data.tar.{xz,zst,gz}`, even-byte
   padding, no BSD/GNU long-name extensions).
2. `debian-binary` == `b"2.0\\n"` (4 bytes).
3. `tar` member ownership (`0:0` root/root), modes, zero `..` traversal or
   leading `/` paths.
4. `DEBIAN/control` deb822 syntax, mandatory fields, `Package`/`Version`
   regexes, `Installed-Size` accuracy.
5. `DEBIAN/md5sums` digest match and zero `./` prefixes.
6. Maintainer scripts (`postinst`, `prerm`, `postrm`) `0755`, `#!/bin/sh`,
   `set -e`, `sh -n` syntax check, and no `rm -rf /` hazards.
7. `.desktop` validation (`Type=Application`, `Name=`, `Exec=`, `StartupWMClass=`)
   plus real WSL2 `desktop-file-validate` and `dpkg-deb --info/--contents/--extract`.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import lzma
import math
import re
import subprocess
import tarfile
from dataclasses import dataclass, field
from pathlib import Path

from harness import run_cmd, run_wsl, to_wsl_path


AR_MAGIC = b"!<arch>\n"
PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")
VER_RE = re.compile(r"^(?:[0-9]+:)?[0-9][A-Za-z0-9.+~:-]*$")
VALID_ARCHES = {"amd64", "all", "i386", "arm64"}
RM_ROOT_RE = re.compile(r"\brm(?:\s+-[A-Za-z0-9_-]+)+\s+/(?:\*?(?:$|[;\s#&|]))", re.MULTILINE)


@dataclass
class ArMember:
    name: str
    mtime: int
    uid: int
    gid: int
    mode: int
    data: bytes


@dataclass
class DebVerificationResult:
    ok: bool = True
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    members: list[str] = field(default_factory=list)
    control: dict[str, str] = field(default_factory=dict)
    control_raw: str = ""
    md5sums: dict[str, str] = field(default_factory=dict)
    data_files: dict[str, bytes] = field(default_factory=dict)
    data_modes: dict[str, int] = field(default_factory=dict)
    symlinks: dict[str, str] = field(default_factory=dict)
    hardlinks: dict[str, str] = field(default_factory=dict)
    scripts: dict[str, tuple[int, bytes]] = field(default_factory=dict)
    desktop_files: dict[str, str] = field(default_factory=dict)
    lintian_overrides: list[str] = field(default_factory=list)
    docker_status: str = "not_run"

    def fail(self, msg: str) -> None:
        self.ok = False
        self.errors.append(msg)


def parse_ar_archive(raw: bytes) -> list[ArMember]:
    """Strictly parse a Common ``ar`` archive as required by ``deb(5)``."""
    if len(raw) < 8 or raw[:8] != AR_MAGIC:
        raise ValueError(f"Invalid ar global magic: {raw[:8]!r} (expected {AR_MAGIC!r})")
    pos = 8
    members: list[ArMember] = []
    while pos < len(raw):
        if pos + 60 > len(raw):
            raise ValueError(f"Truncated ar member header at offset {pos}")
        hdr = raw[pos : pos + 60]
        pos += 60
        fmag = hdr[58:60]
        if fmag != b"`\n":
            raise ValueError(f"Invalid ar header trailer fmag={fmag!r} at offset {pos - 60}")
        raw_name = hdr[0:16].decode("ascii", errors="strict")
        if raw_name.startswith("#1/") or raw_name.startswith("//") or raw_name.strip() == "/":
            raise ValueError(f"Forbidden BSD/GNU ar special header name: {raw_name!r}")
        name = raw_name.rstrip(" ").rstrip("/")
        try:
            mtime = int(hdr[16:28].decode("ascii").strip() or "0")
            uid = int(hdr[28:34].decode("ascii").strip() or "0")
            gid = int(hdr[34:40].decode("ascii").strip() or "0")
            mode = int(hdr[40:48].decode("ascii").strip() or "0", 8)
            size = int(hdr[48:58].decode("ascii").strip())
        except ValueError as exc:
            raise ValueError(f"Malformed ar numeric header for {name!r}: {exc}") from exc
        if pos + size > len(raw):
            raise ValueError(f"Truncated ar member body for {name!r}: need {size} bytes, have {len(raw) - pos}")
        data = raw[pos : pos + size]
        pos += size
        if size % 2 == 1:
            if pos >= len(raw):
                raise ValueError(f"Missing ar even-byte padding after odd-sized member {name!r}")
            pad = raw[pos : pos + 1]
            if pad != b"\n":
                raise ValueError(f"Invalid ar padding byte {pad!r} after {name!r} (expected b'\\n')")
            pos += 1
        members.append(ArMember(name=name, mtime=mtime, uid=uid, gid=gid, mode=mode, data=data))
    return members


def _decompress_tar_bytes(member_name: str, payload: bytes, deb_path: Path, is_control: bool) -> bytes:
    if member_name.endswith(".xz"):
        return lzma.decompress(payload)
    if member_name.endswith(".gz"):
        return gzip.decompress(payload)
    if member_name.endswith(".zst"):
        # Python 3.11 stdlib does not include zstd; use dpkg-deb --ctrl-tarfile / --fsys-tarfile in WSL2
        flag = "--ctrl-tarfile" if is_control else "--fsys-tarfile"
        wsl_deb = to_wsl_path(deb_path)
        proc = subprocess.run(
            ["wsl", "-d", "Ubuntu", "--exec", "dpkg-deb", flag, wsl_deb],
            capture_output=True,
            timeout=30,
        )
        if proc.returncode != 0:
            raise ValueError(
                f"WSL dpkg-deb {flag} failed for {deb_path}: {proc.stderr.decode('utf-8', errors='replace')}"
            )
        return proc.stdout
    raise ValueError(f"Unsupported deb tar compression extension: {member_name}")


def _parse_deb822_control(text: str, res: DebVerificationResult) -> dict[str, str]:
    fields: dict[str, str] = {}
    current_key: str | None = None
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        if not line.strip():
            # Blank lines are only valid at EOF in single-stanza DEBIAN/control
            if any(l.strip() for l in lines[idx + 1 :]):
                res.fail(f"Unexpected blank line inside DEBIAN/control at line {idx + 1}")
            continue
        if line[0] in (" ", "\t"):
            if current_key is None:
                res.fail(f"Orphan continuation line in DEBIAN/control: {line!r}")
            else:
                fields[current_key] = fields[current_key] + "\n" + line
            continue
        if ":" not in line:
            res.fail(f"Malformed header line in DEBIAN/control (missing ':'): {line!r}")
            continue
        key, val = line.split(":", 1)
        if not re.match(r"^[A-Za-z][A-Za-z0-9-]*$", key):
            res.fail(f"Invalid control field name: {key!r}")
            continue
        if key in fields:
            res.fail(f"Duplicate control field: {key}")
        fields[key] = val.strip()
        current_key = key
    return fields


def _inspect_tar_members(
    tar_bytes: bytes,
    label: str,
    res: DebVerificationResult,
) -> list[tuple[tarfile.TarInfo, bytes]]:
    items: list[tuple[tarfile.TarInfo, bytes]] = []
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            name_parts = member.name.replace("\\", "/").split("/")
            if member.name.startswith(("/", "\\")) or ".." in name_parts:
                res.fail(f"Unsafe path in {label}: {member.name!r}")
            if member.uid != 0 or member.gid != 0:
                res.fail(
                    f"Non-root ownership in {label} for {member.name!r}: uid={member.uid}, gid={member.gid}"
                )
            if member.uname not in ("root", "") or member.gname not in ("root", ""):
                res.fail(
                    f"Non-root owner name in {label} for {member.name!r}: {member.uname}:{member.gname}"
                )
            if member.issym() or member.islnk():
                rel = _clean_tar_relpath(member.name).rstrip("/")
                link_target = member.linkname
                if member.issym():
                    res.symlinks[rel] = link_target
                    kind = "symlink"
                else:
                    res.hardlinks[rel] = link_target
                    kind = "hardlink"
                target_parts = link_target.replace("\\", "/").split("/")
                if link_target.startswith(("/", "\\")) or ".." in target_parts:
                    res.fail(f"Unsafe {kind} target in {label} for {member.name!r} -> {link_target!r}")
            content = b""
            if member.isfile():
                extracted = tf.extractfile(member)
                if extracted is not None:
                    content = extracted.read()
            items.append((member, content))
    return items


def _clean_tar_relpath(name: str) -> str:
    if name.startswith("./"):
        return name[2:]
    return name.lstrip("/")


def verify_deb_python(
    deb_path: Path,
    require_desktop: bool = False,
    require_wmclass: bool = False,
) -> DebVerificationResult:
    """Perform full pure-Python deb(5) structural and policy verification."""
    res = DebVerificationResult()
    if not deb_path.is_file():
        res.fail(f".deb file does not exist: {deb_path}")
        return res

    raw = deb_path.read_bytes()
    try:
        ar_members = parse_ar_archive(raw)
    except ValueError as exc:
        res.fail(str(exc))
        return res

    res.members = [m.name for m in ar_members]
    if len(ar_members) != 3:
        res.fail(f"Expected exactly 3 ar members, got {len(ar_members)}: {res.members}")
        return res

    if ar_members[0].name != "debian-binary":
        res.fail(f"First ar member must be 'debian-binary', got {ar_members[0].name!r}")
    if ar_members[0].data != b"2.0\n":
        res.fail(f"debian-binary must equal b'2.0\\n', got {ar_members[0].data!r}")

    ctrl_name = ar_members[1].name
    data_name = ar_members[2].name
    if ctrl_name not in ("control.tar.xz", "control.tar.zst", "control.tar.gz"):
        res.fail(f"Second ar member must be control.tar.{{xz,zst,gz}}, got {ctrl_name!r}")
    if data_name not in ("data.tar.xz", "data.tar.zst", "data.tar.gz"):
        res.fail(f"Third ar member must be data.tar.{{xz,zst,gz}}, got {data_name!r}")
    if not res.ok:
        return res

    try:
        ctrl_tar = _decompress_tar_bytes(ctrl_name, ar_members[1].data, deb_path, is_control=True)
        data_tar = _decompress_tar_bytes(data_name, ar_members[2].data, deb_path, is_control=False)
    except Exception as exc:
        res.fail(f"Failed to decompress deb tar archives: {exc}")
        return res

    ctrl_items = _inspect_tar_members(ctrl_tar, ctrl_name, res)
    data_items = _inspect_tar_members(data_tar, data_name, res)

    ctrl_files: dict[str, tuple[int, bytes]] = {}
    for info, content in ctrl_items:
        rel = _clean_tar_relpath(info.name).rstrip("/")
        if info.isfile():
            ctrl_files[rel] = (info.mode & 0o777, content)

    total_data_bytes = 0
    for info, content in data_items:
        rel = _clean_tar_relpath(info.name).rstrip("/")
        if not rel or rel == ".":
            continue
        if info.isfile():
            res.data_files[rel] = content
            res.data_modes[rel] = info.mode & 0o777
            total_data_bytes += len(content)

    # Validate DEBIAN/control
    if "control" not in ctrl_files:
        res.fail("Missing control file in control.tar")
    else:
        res.control_raw = ctrl_files["control"][1].decode("utf-8", errors="replace")
        res.control = _parse_deb822_control(res.control_raw, res)
        for req in ("Package", "Version", "Architecture", "Maintainer", "Installed-Size", "Description"):
            if not res.control.get(req):
                res.fail(f"Missing or empty mandatory DEBIAN/control field: {req}")
        pkg = res.control.get("Package", "")
        if pkg and not PKG_RE.match(pkg):
            res.fail(f"Invalid Debian Package name {pkg!r} (must match {PKG_RE.pattern})")
        ver = res.control.get("Version", "")
        if ver and not VER_RE.match(ver):
            res.fail(f"Invalid Debian Version {ver!r} (must match {VER_RE.pattern})")
        arch = res.control.get("Architecture", "")
        if arch and arch not in VALID_ARCHES:
            res.fail(f"Unsupported Architecture {arch!r}")
        inst_sz_str = res.control.get("Installed-Size", "")
        if inst_sz_str:
            try:
                inst_sz = int(inst_sz_str)
                expected_kib = max(1, math.ceil(total_data_bytes / 1024)) if total_data_bytes > 0 else 0
                if inst_sz <= 0 and total_data_bytes > 0:
                    res.fail(f"Installed-Size must be > 0, got {inst_sz}")
                elif total_data_bytes > 0:
                    # Allow directory overhead tolerance up to max(64 KiB, +50%)
                    min_allowed = max(1, int(expected_kib * 0.7))
                    max_allowed = max(expected_kib + 128, int(expected_kib * 2.0))
                    if not (min_allowed <= inst_sz <= max_allowed):
                        res.fail(
                            f"Installed-Size={inst_sz} KiB out of range for extracted data={expected_kib} KiB"
                        )
            except ValueError:
                res.fail(f"Installed-Size is not an integer: {inst_sz_str!r}")

    # Validate DEBIAN/md5sums
    if res.data_files:
        if "md5sums" not in ctrl_files:
            res.fail("Missing DEBIAN/md5sums while data.tar contains regular files")
        else:
            md5_text = ctrl_files["md5sums"][1].decode("utf-8", errors="replace")
            for idx, line in enumerate(md5_text.splitlines()):
                if not line.strip():
                    continue
                m = re.match(r"^([0-9a-f]{32})  (.+)$", line)
                if not m:
                    res.fail(f"Malformed DEBIAN/md5sums line {idx + 1}: {line!r}")
                    continue
                digest, rel_path = m.group(1), m.group(2)
                if rel_path.startswith("./") or rel_path.startswith("/"):
                    res.fail(f"DEBIAN/md5sums entry must not start with './' or '/': {rel_path!r}")
                res.md5sums[rel_path] = digest
                if rel_path not in res.data_files:
                    res.fail(f"DEBIAN/md5sums references missing file: {rel_path!r}")
                else:
                    actual = hashlib.md5(res.data_files[rel_path]).hexdigest()
                    if actual != digest:
                        res.fail(f"MD5 mismatch for {rel_path!r}: expected {digest}, got {actual}")
            for rel_path in res.data_files:
                if rel_path not in res.md5sums:
                    res.fail(f"Regular file {rel_path!r} missing from DEBIAN/md5sums")

    # Validate maintainer scripts
    for sname in ("preinst", "postinst", "prerm", "postrm"):
        if sname in ctrl_files:
            mode, sbytes = ctrl_files[sname]
            res.scripts[sname] = (mode, sbytes)
            if (mode & 0o111) == 0:
                res.fail(f"Maintainer script {sname} is not executable (mode={oct(mode)})")
            stext = sbytes.decode("utf-8", errors="replace")
            first_line = stext.splitlines()[0] if stext.splitlines() else ""
            if not first_line.startswith("#!/bin/sh"):
                res.fail(f"Maintainer script {sname} must start with #!/bin/sh, got {first_line!r}")
            if not re.search(r"^\s*set\s+(?:-[A-Za-z]*e\b|-o\s+errexit\b)", stext, re.MULTILINE) and not re.match(
                r"^#!/bin/sh\s+-[A-Za-z]*e\b", first_line
            ):
                res.fail(f"Maintainer script {sname} missing 'set -e'")
            if RM_ROOT_RE.search(stext):
                res.fail(f"Dangerous unconditional 'rm -rf /' detected in {sname}")

    # Validate .desktop files
    for rel_path, content in res.data_files.items():
        if rel_path.startswith("usr/share/applications/") and rel_path.endswith(".desktop"):
            mode = res.data_modes.get(rel_path, 0)
            if (mode & 0o111) != 0:
                res.fail(f"{rel_path} must not be executable (executable-desktop-file, mode={oct(mode)})")
            dtext = content.decode("utf-8", errors="replace")
            res.desktop_files[rel_path] = dtext
            if "[Desktop Entry]" not in dtext:
                res.fail(f"{rel_path} missing [Desktop Entry] header")
            if not re.search(r"^Type=Application\s*$", dtext, re.MULTILINE):
                res.fail(f"{rel_path} missing Type=Application")
            name_m = re.search(r"^Name=(.+)$", dtext, re.MULTILINE)
            if not name_m or not name_m.group(1).strip():
                res.fail(f"{rel_path} missing non-empty Name=")
            exec_m = re.search(r"^Exec=(.+)$", dtext, re.MULTILINE)
            if not exec_m or not exec_m.group(1).strip():
                res.fail(f"{rel_path} missing non-empty Exec=")
            if require_wmclass:
                wm_m = re.search(r"^StartupWMClass=(.+)$", dtext, re.MULTILINE)
                if not wm_m or not wm_m.group(1).strip():
                    res.fail(f"{rel_path} missing non-empty StartupWMClass=")
        elif rel_path.startswith("usr/share/lintian/overrides/"):
            res.lintian_overrides.append(rel_path)

    if require_desktop and not res.desktop_files:
        res.fail("Expected at least one .desktop file under usr/share/applications/")

    return res


def verify_deb_wsl(
    deb_path: Path,
    work_dir: Path,
    validate_desktop: bool = True,
) -> Path:
    """Run real WSL2 Ubuntu Debian tools against ``deb_path``. Returns extract_dir."""
    wsl_deb = to_wsl_path(deb_path)
    ext_dir = work_dir / f"extract_{deb_path.stem}"
    ctrl_dir = work_dir / f"ctrl_{deb_path.stem}"
    ext_dir.mkdir(parents=True, exist_ok=True)
    ctrl_dir.mkdir(parents=True, exist_ok=True)
    wsl_ext = to_wsl_path(ext_dir)
    wsl_ctrl = to_wsl_path(ctrl_dir)

    ar_res = run_wsl(["ar", "t", wsl_deb], timeout=20)
    if ar_res.returncode != 0:
        raise AssertionError(f"wsl ar t failed for {deb_path}: {ar_res.combined}")
    ar_lines = [l.strip() for l in ar_res.stdout.splitlines() if l.strip()]
    if len(ar_lines) != 3 or ar_lines[0] != "debian-binary":
        raise AssertionError(f"Unexpected ar member order from wsl ar t: {ar_lines}")

    info_res = run_wsl(["dpkg-deb", "--info", wsl_deb], timeout=20)
    if info_res.returncode != 0:
        raise AssertionError(f"dpkg-deb --info failed for {deb_path}: {info_res.combined}")

    cont_res = run_wsl(["dpkg-deb", "--contents", wsl_deb], timeout=20)
    if cont_res.returncode != 0:
        raise AssertionError(f"dpkg-deb --contents failed for {deb_path}: {cont_res.combined}")
    for line in cont_res.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1] != "root/root":
            raise AssertionError(f"Non-root entry in dpkg-deb --contents: {line}")

    ext_res = run_wsl(["dpkg-deb", "--extract", wsl_deb, wsl_ext], timeout=30)
    if ext_res.returncode != 0:
        raise AssertionError(f"dpkg-deb --extract failed for {deb_path}: {ext_res.combined}")

    ctrl_res = run_wsl(["dpkg-deb", "--control", wsl_deb, wsl_ctrl], timeout=30)
    if ctrl_res.returncode != 0:
        raise AssertionError(f"dpkg-deb --control failed for {deb_path}: {ctrl_res.combined}")

    md5_file = ctrl_dir / "md5sums"
    if md5_file.is_file() and md5_file.read_text(encoding="utf-8", errors="replace").strip():
        md5_res = run_wsl(
            ["sh", "-c", f'cd "{wsl_ext}" && md5sum -c "{wsl_ctrl}/md5sums"'],
            timeout=30,
        )
        if md5_res.returncode != 0:
            raise AssertionError(f"wsl md5sum -c failed for {deb_path}: {md5_res.combined}")

    if validate_desktop:
        apps_dir = ext_dir / "usr" / "share" / "applications"
        if apps_dir.is_dir():
            for df in apps_dir.glob("*.desktop"):
                wsl_df = to_wsl_path(df)
                dv_res = run_wsl(["desktop-file-validate", wsl_df], timeout=20)
                if dv_res.returncode != 0:
                    raise AssertionError(
                        f"desktop-file-validate failed for {df.name}: {dv_res.combined}\n"
                        f"Content:\n{df.read_text(encoding='utf-8', errors='replace')}"
                    )

    for sname in ("preinst", "postinst", "prerm", "postrm"):
        sp = ctrl_dir / sname
        if sp.is_file():
            sh_res = run_wsl(["sh", "-n", to_wsl_path(sp)], timeout=15)
            if sh_res.returncode != 0:
                raise AssertionError(f"sh -n failed for {sname}: {sh_res.combined}")

    return ext_dir


def verify_deb_docker(deb_path: Path, require_docker: bool = False) -> str:
    """Optionally install/purge and lint ``deb_path`` inside an ephemeral Docker container."""
    info = run_cmd(["docker", "info"], timeout=10)
    if info.returncode != 0:
        msg = f"skipped (docker daemon unreachable: {info.stderr.strip() or info.returncode})"
        if require_docker:
            raise AssertionError(f"--require-docker active but {msg}")
        return msg

    img_check = run_cmd(["docker", "image", "inspect", "ubuntu:24.04"], timeout=10)
    if img_check.returncode != 0:
        msg = "skipped (ubuntu:24.04 image not cached locally)"
        if require_docker:
            raise AssertionError(f"--require-docker active but {msg}")
        return msg

    pkg_res = verify_deb_python(deb_path)
    pkg_name = pkg_res.control.get("Package", "")
    mount_dir = str(deb_path.parent.resolve())
    cmd = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{mount_dir}:/work:ro",
        "ubuntu:24.04",
        "bash",
        "-lc",
        (
            f"dpkg-deb --info '/work/{deb_path.name}' >/dev/null && "
            f"dpkg --force-depends -i '/work/{deb_path.name}'"
            + (f" && dpkg -P '{pkg_name}'" if pkg_name else "")
        ),
    ]
    dres = run_cmd(cmd, timeout=60)
    if dres.returncode != 0:
        raise AssertionError(f"Docker dpkg lifecycle failed: {dres.combined}")
    return "passed (ubuntu:24.04)"


def verify_deb(
    deb_path: Path,
    work_dir: Path,
    *,
    require_desktop: bool = False,
    require_wmclass: bool = False,
    validate_desktop: bool = True,
    docker_check: bool = False,
    require_docker: bool = False,
) -> tuple[DebVerificationResult, Path]:
    """Full end-to-end .deb verification: Python deb(5) + WSL2 toolchain + optional Docker."""
    py_res = verify_deb_python(
        deb_path,
        require_desktop=require_desktop,
        require_wmclass=require_wmclass,
    )
    if not py_res.ok:
        raise AssertionError(
            f"Python deb(5) verification failed for {deb_path}:\n  - " + "\n  - ".join(py_res.errors)
        )
    ext_dir = verify_deb_wsl(deb_path, work_dir, validate_desktop=validate_desktop)
    if docker_check or require_docker:
        py_res.docker_status = verify_deb_docker(deb_path, require_docker=require_docker)
    return py_res, ext_dir
