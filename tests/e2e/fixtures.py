"""Pure Python 3.11+ stdlib synthetic binary fixture generators for exe2deb E2E tests.

Generates deterministic, structurally valid PE32/PE32+, NE16, LE, DOS MZ, .NET 8
single-file apphost, .NET Framework, Electron ASAR, Launch4j JAR, PyInstaller MEI,
UPX PE, ZIP (including path-traversal), 7z (Copy codec), 7z SFX, Microsoft CAB,
OLE2 CFBF MSI, NSIS stub, Inno Setup stub, .sys kernel driver, MS-SHLLINK .lnk,
and edge-case/corrupt binaries on demand with zero external binary dependencies.
"""

from __future__ import annotations

import io
import json
import os
import struct
import uuid
import zipfile
import zlib
from pathlib import Path


def _align(val: int, boundary: int) -> int:
    rem = val % boundary
    return val if rem == 0 else val + (boundary - rem)


def _pad_bytes(data: bytes, boundary: int, pad_byte: bytes = b"\x00") -> bytes:
    rem = len(data) % boundary
    if rem == 0:
        return data
    return data + (pad_byte * (boundary - rem))


# ---------------------------------------------------------------------------
# PNG & BMP Icon Generators
# ---------------------------------------------------------------------------

def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def make_png_rgba(width: int = 256, height: int = 256, rgba: tuple[int, int, int, int] = (32, 128, 224, 255)) -> bytes:
    """Generate a valid RGBA PNG image in pure Python stdlib."""
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    row = b"\x00" + (bytes(rgba) * width)
    raw = row * height
    idat = zlib.compress(raw, level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def make_bmp_dib_32x32(bgra: tuple[int, int, int, int] = (224, 128, 32, 255)) -> bytes:
    """Generate a 32x32 32bpp DIB (BITMAPINFOHEADER with doubled height + XOR + AND mask)."""
    width, height = 32, 32
    bih = struct.pack(
        "<IiiHHIIiiII",
        40,            # biSize
        width,         # biWidth
        height * 2,    # biHeight (XOR + AND)
        1,             # biPlanes
        32,            # biBitCount
        0,             # biCompression (BI_RGB)
        width * height * 4,
        0,
        0,
        0,
        0,
    )
    xor_pixels = bytes(bgra) * (width * height)
    and_mask = b"\x00" * (height * 4)  # 32 bits per row = 4 bytes per row
    return bih + xor_pixels + and_mask


# ---------------------------------------------------------------------------
# Win32 Resource (.rsrc) & VS_VERSIONINFO Builders
# ---------------------------------------------------------------------------

def _ver_node(key: str, value: bytes, w_type: int, children: list[bytes] | None = None) -> bytes:
    """Build a Win32 VS_VERSIONINFO / StringTable / String / Var node."""
    key_bytes = (key + "\x00").encode("utf-16-le")
    w_value_len = (len(value) // 2) if w_type == 1 else len(value)
    body = bytearray()
    body.extend(b"\x00" * 6)
    body.extend(key_bytes)
    while len(body) % 4 != 0:
        body.append(0)
    if value:
        body.extend(value)
    if children:
        while len(body) % 4 != 0:
            body.append(0)
        for idx, child in enumerate(children):
            body.extend(child)
            if idx + 1 < len(children):
                while len(body) % 4 != 0:
                    body.append(0)
    w_len = len(body)
    struct.pack_into("<HHH", body, 0, w_len, w_value_len, w_type)
    return bytes(body)


def _parse_ver_quad(ver_str: str) -> tuple[int, int, int, int]:
    nums = [int(p) for p in "".join(c if c.isdigit() else "." for c in ver_str).split(".") if p.isdigit()]
    while len(nums) < 4:
        nums.append(0)
    return tuple(n & 0xFFFF for n in nums[:4])  # type: ignore[return-value]


def build_vs_versioninfo(info: dict[str, str]) -> bytes:
    """Build a UTF-16LE RT_VERSION (VS_VERSIONINFO) resource blob."""
    ver_str = info.get("FileVersion", "1.0.0.0")
    v0, v1, v2, v3 = _parse_ver_quad(ver_str)
    fixed = struct.pack(
        "<13I",
        0xFEEF04BD,  # dwSignature
        0x00010000,  # dwStrucVersion
        (v0 << 16) | v1,
        (v2 << 16) | v3,
        (v0 << 16) | v1,
        (v2 << 16) | v3,
        0x0000003F,  # dwFileFlagsMask
        0x00000000,  # dwFileFlags
        0x00040004,  # dwFileOS (VOS_NT_WINDOWS32)
        0x00000001,  # dwFileType (VFT_APP)
        0x00000000,  # dwFileSubtype
        0,
        0,
    )
    string_children: list[bytes] = []
    for k, v in info.items():
        val_u16 = (v + "\x00").encode("utf-16-le")
        string_children.append(_ver_node(k, val_u16, 1))
    lang_table = _ver_node("040904b0", b"", 1, string_children)
    sfi = _ver_node("StringFileInfo", b"", 1, [lang_table])
    trans = _ver_node("Translation", struct.pack("<HH", 0x0409, 0x04B0), 0)
    vfi = _ver_node("VarFileInfo", b"", 1, [trans])
    return _ver_node("VS_VERSION_INFO", fixed, 0, [sfi, vfi])


def build_manifest_xml(uac_level: str = "asInvoker") -> bytes:
    xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">\n'
        '  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">\n'
        '    <security>\n'
        '      <requestedPrivileges>\n'
        f'        <requestedExecutionLevel level="{uac_level}" uiAccess="false"/>\n'
        '      </requestedPrivileges>\n'
        '    </security>\n'
        '  </trustInfo>\n'
        '</assembly>\n'
    )
    return xml.encode("utf-8")


def _build_rsrc_section(
    rsrc_rva: int,
    entries: list[tuple[int, int, int, bytes]],
) -> bytes:
    """Build a sorted 3-level Win32 .rsrc section (Type -> ID -> Lang).

    ``entries`` is a list of ``(type_id, res_id, lang_id, data_bytes)``.
    """
    # Organize tree: type_id -> res_id -> lang_id -> data
    tree: dict[int, dict[int, dict[int, bytes]]] = {}
    for t_id, r_id, l_id, blob in entries:
        tree.setdefault(t_id, {}).setdefault(r_id, {})[l_id] = blob

    sorted_types = sorted(tree.keys())
    # Pass 1: calculate sizes of directory tables and data entries.
    # Root directory: 16 + 8 * len(sorted_types)
    offset = 16 + 8 * len(sorted_types)
    type_dir_offsets: dict[int, int] = {}
    id_dir_offsets: dict[tuple[int, int], int] = {}
    data_entry_offsets: dict[tuple[int, int, int], int] = {}

    for t_id in sorted_types:
        type_dir_offsets[t_id] = offset
        id_map = tree[t_id]
        offset += 16 + 8 * len(id_map)

    for t_id in sorted_types:
        for r_id in sorted(tree[t_id].keys()):
            id_dir_offsets[(t_id, r_id)] = offset
            lang_map = tree[t_id][r_id]
            offset += 16 + 8 * len(lang_map)

    for t_id in sorted_types:
        for r_id in sorted(tree[t_id].keys()):
            for l_id in sorted(tree[t_id][r_id].keys()):
                data_entry_offsets[(t_id, r_id, l_id)] = offset
                offset += 16

    offset = _align(offset, 4)
    blob_offsets: dict[tuple[int, int, int], int] = {}
    blobs = bytearray()
    for t_id in sorted_types:
        for r_id in sorted(tree[t_id].keys()):
            for l_id in sorted(tree[t_id][r_id].keys()):
                blob = tree[t_id][r_id][l_id]
                blob_offsets[(t_id, r_id, l_id)] = offset + len(blobs)
                blobs.extend(blob)
                while len(blobs) % 4 != 0:
                    blobs.append(0)

    out = bytearray(offset)
    # Root directory
    struct.pack_into("<IIHHHH", out, 0, 0, 0, 0, 0, 0, len(sorted_types))
    pos = 16
    for t_id in sorted_types:
        struct.pack_into("<II", out, pos, t_id, type_dir_offsets[t_id] | 0x80000000)
        pos += 8

    # Type-level ID directories
    for t_id in sorted_types:
        d_off = type_dir_offsets[t_id]
        r_ids = sorted(tree[t_id].keys())
        struct.pack_into("<IIHHHH", out, d_off, 0, 0, 0, 0, 0, len(r_ids))
        p = d_off + 16
        for r_id in r_ids:
            struct.pack_into("<II", out, p, r_id, id_dir_offsets[(t_id, r_id)] | 0x80000000)
            p += 8

    # ID-level Lang directories
    for t_id in sorted_types:
        for r_id in sorted(tree[t_id].keys()):
            d_off = id_dir_offsets[(t_id, r_id)]
            l_ids = sorted(tree[t_id][r_id].keys())
            struct.pack_into("<IIHHHH", out, d_off, 0, 0, 0, 0, 0, len(l_ids))
            p = d_off + 16
            for l_id in l_ids:
                struct.pack_into("<II", out, p, l_id, data_entry_offsets[(t_id, r_id, l_id)])
                p += 8

    # IMAGE_RESOURCE_DATA_ENTRY records
    for t_id in sorted_types:
        for r_id in sorted(tree[t_id].keys()):
            for l_id in sorted(tree[t_id][r_id].keys()):
                e_off = data_entry_offsets[(t_id, r_id, l_id)]
                blob = tree[t_id][r_id][l_id]
                struct.pack_into(
                    "<IIII",
                    out,
                    e_off,
                    rsrc_rva + blob_offsets[(t_id, r_id, l_id)],
                    len(blob),
                    0,
                    0,
                )

    out.extend(blobs)
    return bytes(out)


# ---------------------------------------------------------------------------
# PE32 / PE32+ Builder
# ---------------------------------------------------------------------------

def _build_imports_rdata(rdata_rva: int, is_64: bool, imports: dict[str, list[str]]) -> tuple[bytes, int, int, int, int]:
    """Build .rdata containing IDT, ILT, IAT, DLL names, and Hint/Name entries.

    Returns ``(rdata_bytes, idt_rva, idt_size, iat_rva, iat_size)``.
    """
    ptr_size = 8 if is_64 else 4
    dll_names = list(imports.keys())
    num_dlls = len(dll_names)
    idt_size = (num_dlls + 1) * 20

    total_thunks = sum(len(syms) + 1 for syms in imports.values())
    ilt_off = _align(idt_size, ptr_size)
    ilt_size = total_thunks * ptr_size
    iat_off = _align(ilt_off + ilt_size, ptr_size)
    iat_size = total_thunks * ptr_size

    strings_buf = bytearray()
    base_str_off = iat_off + iat_size

    dll_name_rvas: list[int] = []
    for dll in dll_names:
        dll_name_rvas.append(rdata_rva + base_str_off + len(strings_buf))
        strings_buf.extend(dll.encode("ascii") + b"\x00")
        if len(strings_buf) % 2 != 0:
            strings_buf.append(0)

    sym_rvas: list[list[int]] = []
    for dll in dll_names:
        rvas_for_dll: list[int] = []
        for sym in imports[dll]:
            if len(strings_buf) % 2 != 0:
                strings_buf.append(0)
            rvas_for_dll.append(rdata_rva + base_str_off + len(strings_buf))
            strings_buf.extend(b"\x00\x00")  # Hint = 0
            strings_buf.extend(sym.encode("ascii") + b"\x00")
        sym_rvas.append(rvas_for_dll)

    out = bytearray(base_str_off + len(strings_buf))
    thunk_cursor = 0
    for idx, _dll in enumerate(dll_names):
        dll_ilt_rva = rdata_rva + ilt_off + thunk_cursor * ptr_size
        dll_iat_rva = rdata_rva + iat_off + thunk_cursor * ptr_size
        struct.pack_into(
            "<IIIII",
            out,
            idx * 20,
            dll_ilt_rva,
            0,
            0,
            dll_name_rvas[idx],
            dll_iat_rva,
        )
        fmt = "<Q" if is_64 else "<I"
        for sym_rva in sym_rvas[idx]:
            struct.pack_into(fmt, out, ilt_off + thunk_cursor * ptr_size, sym_rva)
            struct.pack_into(fmt, out, iat_off + thunk_cursor * ptr_size, sym_rva)
            thunk_cursor += 1
        # Null terminator thunk
        struct.pack_into(fmt, out, ilt_off + thunk_cursor * ptr_size, 0)
        struct.pack_into(fmt, out, iat_off + thunk_cursor * ptr_size, 0)
        thunk_cursor += 1

    out[base_str_off:] = strings_buf
    return bytes(out), rdata_rva, idt_size, rdata_rva + iat_off, iat_size


def build_pe(
    *,
    is_64: bool = True,
    subsystem: int = 2,
    imports: dict[str, list[str]] | None = None,
    uac_level: str | None = "asInvoker",
    raw_manifest: bytes | None = None,
    version_info: dict[str, str] | None = None,
    include_icons: bool = True,
    icon_mode: str = "both",  # "bmp" | "png" | "both" | "corrupt_group"
    include_rsrc: bool = True,
    overlay: bytes = b"",
    upx: bool = False,
    fake_upx_outside: bool = False,
    dotnet_clr: bool = False,
    extra_sections: list[tuple[bytes, bytes, int]] | None = None,
) -> bytes:
    """Build a valid PE32 (0x010B) or PE32+ (0x020B) binary in pure Python."""
    if imports is None:
        imports = {
            "KERNEL32.dll": ["ExitProcess", "GetModuleHandleW"],
            "USER32.dll": ["MessageBoxW"] if subsystem == 2 else ["GetConsoleWindow"],
        }
    if version_info is None and include_rsrc:
        version_info = {
            "ProductName": "Synthetic Test App",
            "FileVersion": "1.2.3.4",
            "CompanyName": "Exe2Deb Test Suite",
            "FileDescription": "Synthetic PE Fixture",
        }

    file_align = 0x200
    sec_align = 0x1000
    size_of_headers = 0x400
    image_base = 0x140000000 if is_64 else 0x00400000

    # Prepare sections list: (name8, raw_data_unpadded, characteristics, kind)
    sections_spec: list[tuple[bytes, bytes, int, str]] = []
    text_code = b"\x48\x31\xC0\xC3" if is_64 else b"\x31\xC0\xC3"
    if upx:
        # Typical UPX layout: UPX0 (empty/zero raw or small), UPX1 (with UPX! signature)
        sections_spec.append((b"UPX0\x00\x00\x00\x00", b"\x00" * 16, 0xE0000080, "upx0"))
        sections_spec.append((b"UPX1\x00\x00\x00\x00", b"UPX!\x00\x00\x00\x00" + text_code, 0xE0000040, "upx1"))
    else:
        sections_spec.append((b".text\x00\x00\x00", text_code, 0x60000020, "text"))

    if imports:
        sections_spec.append((b".rdata\x00\x00", b"", 0x40000040, "rdata"))
    if include_rsrc:
        sections_spec.append((b".rsrc\x00\x00\x00", b"", 0x40000040, "rsrc"))
    if extra_sections:
        for s_name, s_data, s_char in extra_sections:
            sections_spec.append((s_name[:8].ljust(8, b"\x00"), s_data, s_char, "extra"))

    # Assign VirtualAddresses iteratively (need RVA before finalizing .rdata and .rsrc)
    next_va = sec_align
    rvas: list[int] = []
    final_blobs: list[bytes] = []
    import_dir_rva = 0
    import_dir_size = 0
    iat_dir_rva = 0
    iat_dir_size = 0
    rsrc_dir_rva = 0
    rsrc_dir_size = 0
    clr_dir_rva = 0
    clr_dir_size = 0

    for name8, raw_data, _chars, kind in sections_spec:
        va = next_va
        rvas.append(va)
        if kind == "text" and dotnet_clr:
            text_buf = bytearray(raw_data.ljust(0x20, b"\x00"))
            clr_dir_rva = va + len(text_buf)
            clr_dir_size = 72
            meta_rva = va + len(text_buf) + clr_dir_size
            ver_bytes = b"v4.0.30319\x00\x00"
            strings_stream = b"\x00mscorlib\x00System.Windows.Forms\x00"
            while len(strings_stream) % 4 != 0:
                strings_stream += b"\x00"
            bsjb_hdr = (
                struct.pack("<4sHHII", b"BSJB", 1, 1, 0, len(ver_bytes))
                + ver_bytes
                + struct.pack("<HH", 0, 1)
            )
            stream_hdr = (
                struct.pack("<II", len(bsjb_hdr) + 20, len(strings_stream))
                + b"#Strings\x00\x00\x00\x00"
            )
            clr_meta = bsjb_hdr + stream_hdr + strings_stream
            cor20 = bytearray(72)
            struct.pack_into(
                "<IHHIIII",
                cor20,
                0,
                72,
                2,
                5,
                meta_rva,
                len(clr_meta),
                1,
                0x06000001,
            )
            text_buf.extend(cor20)
            text_buf.extend(clr_meta)
            blob = bytes(text_buf)
        elif kind == "rdata":
            blob, import_dir_rva, import_dir_size, iat_dir_rva, iat_dir_size = _build_imports_rdata(
                va, is_64, imports
            )
        elif kind == "rsrc":
            rsrc_entries: list[tuple[int, int, int, bytes]] = []
            if include_icons:
                if icon_mode == "bmp":
                    bmp = make_bmp_dib_32x32()
                    rsrc_entries.append((3, 1, 0x0409, bmp))
                    grp = struct.pack("<HHH", 0, 1, 1) + struct.pack(
                        "<BBBBHHIH", 32, 32, 0, 0, 1, 32, len(bmp), 1
                    )
                    rsrc_entries.append((14, 1, 0x0409, grp))
                elif icon_mode == "png":
                    png = make_png_rgba(256, 256)
                    rsrc_entries.append((3, 1, 0x0409, png))
                    grp = struct.pack("<HHH", 0, 1, 1) + struct.pack(
                        "<BBBBHHIH", 0, 0, 0, 0, 1, 32, len(png), 1
                    )
                    rsrc_entries.append((14, 1, 0x0409, grp))
                elif icon_mode == "corrupt_group":
                    rsrc_entries.append((14, 1, 0x0409, b"\x00\x00\x01\x00\xFF\x00\xDE\xAD"))
                else:  # "both"
                    bmp = make_bmp_dib_32x32()
                    png = make_png_rgba(256, 256)
                    rsrc_entries.append((3, 1, 0x0409, bmp))
                    rsrc_entries.append((3, 2, 0x0409, png))
                    grp = (
                        struct.pack("<HHH", 0, 1, 2)
                        + struct.pack("<BBBBHHIH", 32, 32, 0, 0, 1, 32, len(bmp), 1)
                        + struct.pack("<BBBBHHIH", 0, 0, 0, 0, 1, 32, len(png), 2)
                    )
                    rsrc_entries.append((14, 1, 0x0409, grp))
            if version_info:
                rsrc_entries.append((16, 1, 0x0409, build_vs_versioninfo(version_info)))
            if raw_manifest is not None:
                rsrc_entries.append((24, 1, 0x0409, raw_manifest))
            elif uac_level is not None:
                rsrc_entries.append((24, 1, 0x0409, build_manifest_xml(uac_level)))

            if not rsrc_entries:
                # Minimal placeholder resource if include_rsrc=True with no items
                rsrc_entries.append((10, 1, 0x0409, b"RCDATA"))
            blob = _build_rsrc_section(va, rsrc_entries)
            rsrc_dir_rva = va
            rsrc_dir_size = len(blob)
        else:
            blob = raw_data
        final_blobs.append(blob)
        vsize = max(1, len(blob))
        next_va += _align(vsize, sec_align)

    size_of_image = next_va

    # Compute raw offsets
    raw_ptrs: list[int] = []
    cur_raw = size_of_headers
    padded_blobs: list[bytes] = []
    for blob in final_blobs:
        raw_ptrs.append(cur_raw)
        padded = _pad_bytes(blob if blob else b"\x00", file_align)
        padded_blobs.append(padded)
        cur_raw += len(padded)

    # DOS Header + Stub (0x80 bytes)
    dos_hdr = bytearray(0x80)
    dos_hdr[0:2] = b"MZ"
    struct.pack_into("<H", dos_hdr, 2, 0x90)
    struct.pack_into("<H", dos_hdr, 4, 3)
    struct.pack_into("<H", dos_hdr, 8, 4)
    struct.pack_into("<I", dos_hdr, 0x3C, 0x80)  # e_lfanew
    dos_hdr[0x40:0x47] = b"\xB4\x4C\xCD\x21\x90\x90\x00"

    # COFF Header
    machine = 0x8664 if is_64 else 0x014C
    opt_size = 0x00F0 if is_64 else 0x00E0
    coff_chars = 0x0022 if is_64 else 0x0102
    coff_hdr = struct.pack(
        "<4sHHIIIHH",
        b"PE\x00\x00",
        machine,
        len(sections_spec),
        0x65000000,
        0,
        0,
        opt_size,
        coff_chars,
    )

    dll_chars = 0x8160 if subsystem != 1 else 0x0000
    text_vsize = max(1, len(final_blobs[0]))
    if is_64:
        opt_fixed = struct.pack(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            0x020B,          # Magic PE32+
            14, 0,           # Linker
            len(padded_blobs[0]),
            sum(len(b) for b in padded_blobs[1:]),
            0,
            rvas[0],         # AddressOfEntryPoint
            rvas[0],         # BaseOfCode
            image_base,
            sec_align,
            file_align,
            6, 0,            # OS version
            1, 0,            # Image version
            6, 0,            # Subsystem version
            0,
            size_of_image,
            size_of_headers,
            0,
            subsystem,
            dll_chars,
            0x100000, 0x1000,
            0x100000, 0x1000,
            0,
            16,
        )
    else:
        opt_fixed = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B,          # Magic PE32
            14, 0,
            len(padded_blobs[0]),
            sum(len(b) for b in padded_blobs[1:]),
            0,
            rvas[0],         # AddressOfEntryPoint
            rvas[0],         # BaseOfCode
            rvas[1] if len(rvas) > 1 else rvas[0],  # BaseOfData
            image_base,
            sec_align,
            file_align,
            6, 0,
            1, 0,
            6, 0,
            0,
            size_of_image,
            size_of_headers,
            0,
            subsystem,
            dll_chars,
            0x100000, 0x1000,
            0x100000, 0x1000,
            0,
            16,
        )

    data_dirs = bytearray(16 * 8)
    if import_dir_rva:
        struct.pack_into("<II", data_dirs, 1 * 8, import_dir_rva, import_dir_size)
    if rsrc_dir_rva:
        struct.pack_into("<II", data_dirs, 2 * 8, rsrc_dir_rva, rsrc_dir_size)
    if iat_dir_rva:
        struct.pack_into("<II", data_dirs, 12 * 8, iat_dir_rva, iat_dir_size)
    if clr_dir_rva:
        struct.pack_into("<II", data_dirs, 14 * 8, clr_dir_rva, clr_dir_size)

    sec_headers = bytearray()
    for idx, (name8, _raw, chars, _kind) in enumerate(sections_spec):
        vsize = max(1, len(final_blobs[idx]))
        sec_headers.extend(
            struct.pack(
                "<8sIIIIIIHHI",
                name8,
                vsize,
                rvas[idx],
                len(padded_blobs[idx]),
                raw_ptrs[idx],
                0,
                0,
                0,
                0,
                chars,
            )
        )

    hdr_block = bytes(dos_hdr) + coff_hdr + opt_fixed + bytes(data_dirs) + bytes(sec_headers)
    if len(hdr_block) > size_of_headers:
        raise ValueError(f"PE header block ({len(hdr_block)}) exceeds SizeOfHeaders ({size_of_headers})")
    hdr_block = hdr_block.ljust(size_of_headers, b"\x00")

    pe_bytes = bytearray(hdr_block)
    for pb in padded_blobs:
        pe_bytes.extend(pb)
    if fake_upx_outside:
        pe_bytes.extend(b"\x00" * 64 + b"UPX!" + b"\x00" * 64)
    if overlay:
        pe_bytes.extend(overlay)
    return bytes(pe_bytes)


# ---------------------------------------------------------------------------
# Legacy Executables: DOS MZ, Win16 NE, Win386 LE
# ---------------------------------------------------------------------------

def make_dos_mz() -> bytes:
    """Pure DOS MZ executable with e_lfanew=0."""
    buf = bytearray(128)
    buf[0:2] = b"MZ"
    struct.pack_into("<HHHH", buf, 2, 0x80, 1, 0, 4)  # cblp, cp, crlc, cparhdr
    struct.pack_into("<I", buf, 0x3C, 0)  # e_lfanew = 0
    buf[64:71] = b"\xB4\x4C\xCD\x21\x90\x90\x00"
    return bytes(buf)


def make_ne16() -> bytes:
    """16-bit Windows NE executable (e_lfanew=0x80, NE signature, exetyp=2)."""
    buf = bytearray(256)
    buf[0:2] = b"MZ"
    struct.pack_into("<HHHH", buf, 2, 0x00, 1, 0, 4)
    struct.pack_into("<H", buf, 0x18, 0x40)  # e_lfarlc >= 0x40 for NE/LE/PE header
    struct.pack_into("<I", buf, 0x3C, 0x80)
    ne_off = 0x80
    buf[ne_off : ne_off + 2] = b"NE"
    buf[ne_off + 2] = 5   # linker major
    buf[ne_off + 3] = 10  # linker minor
    struct.pack_into("<H", buf, ne_off + 0x0C, 0x0302)  # flags
    struct.pack_into("<I", buf, ne_off + 0x14, 0x00010000)  # CS:IP != 0 (EXE, not icon library)
    struct.pack_into("<H", buf, ne_off + 0x1C, 1)  # cseg
    struct.pack_into("<H", buf, ne_off + 0x22, 0x40)  # segtab
    buf[ne_off + 0x36] = 2  # exetyp = Windows
    struct.pack_into("<H", buf, ne_off + 0x3E, 0x030A)  # expver = Windows 3.10
    return bytes(buf)


def make_le() -> bytes:
    """Windows 386 LE / VxD executable."""
    buf = bytearray(384)
    buf[0:2] = b"MZ"
    struct.pack_into("<HHHH", buf, 2, 0x00, 1, 0, 4)
    struct.pack_into("<H", buf, 0x18, 0x40)  # e_lfarlc >= 0x40
    struct.pack_into("<I", buf, 0x3C, 0x80)
    le_off = 0x80
    buf[le_off : le_off + 4] = b"LE\x00\x00"
    struct.pack_into("<II", buf, le_off + 0x08, 2, 4)  # cpu=386, os=4 (VxD)
    struct.pack_into("<I", buf, le_off + 0x10, 0x00028000)  # module flags
    struct.pack_into("<II", buf, le_off + 0x18, 0x1000, 0x200)  # page size, last page
    return bytes(buf)


# ---------------------------------------------------------------------------
# .NET, Electron ASAR, Launch4j, PyInstaller, UPX
# ---------------------------------------------------------------------------

DOTNET_BUNDLE_SIG = bytes.fromhex(
    "8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae"
)


def _write_7bit_str(buf: bytearray, s: str) -> None:
    raw = s.encode("utf-8")
    n = len(raw)
    while n >= 0x80:
        buf.append((n & 0x7F) | 0x80)
        n >>= 7
    buf.append(n)
    buf.extend(raw)


def make_dotnet_singlefile(app_name: str = "DotNetApp", tfm: str = "net8.0") -> bytes:
    """Build a .NET 6/8+ single-file apphost PE32+ with v6 BundleHeader & 40B SHA marker."""
    apphost_pe = build_pe(
        is_64=True,
        subsystem=2,
        imports={"KERNEL32.dll": ["GetModuleHandleW", "ExitProcess"]},
        version_info={
            "ProductName": app_name,
            "FileVersion": "8.0.1.0",
            "CompanyName": "DotNet Publisher",
        },
    )
    base_len = len(apphost_pe)

    dll_bytes = b"MZ" + b"\x00" * 62 + b"DOTNET_IL_PAYLOAD"
    rc_json = json.dumps(
        {
            "runtimeOptions": {
                "tfm": tfm,
                "framework": {"name": "Microsoft.NETCore.App", "version": "8.0.0"},
            }
        }
    ).encode("utf-8")

    files = [
        (f"{app_name}.dll", 1, dll_bytes),  # Type 1 = Assembly
        (f"{app_name}.runtimeconfig.json", 3, rc_json),  # Type 3 = RuntimeConfigJson
    ]

    payload = bytearray()
    offsets: list[tuple[int, int, int, str]] = []
    for rel_path, ftype, data in files:
        off = base_len + len(payload)
        payload.extend(data)
        offsets.append((off, len(data), ftype, rel_path))

    bundle_header_offset = base_len + len(payload)
    header = bytearray()
    header.extend(struct.pack("<III", 6, 1, len(offsets)))  # Major=6, Minor=1, FileCount
    _write_7bit_str(header, f"{app_name}-bundle-id")
    header.extend(struct.pack("<QQQQQ", 0, 0, 0, 0, 0))  # deps, rc, flags (v2/v6 fields)
    for off, sz, ftype, rel_path in offsets:
        header.extend(struct.pack("<QQQ", off, sz, 0))  # Offset, Size, CompressedSize=0
        header.append(ftype)
        _write_7bit_str(header, rel_path)

    marker = struct.pack("<Q", bundle_header_offset) + DOTNET_BUNDLE_SIG
    assert len(marker) == 40
    return apphost_pe + bytes(payload) + bytes(header) + marker


def make_dotnet_framework(app_name: str = "LegacyWinForms", mixed_native: bool = False) -> bytes:
    """Build a .NET Framework PE importing mscoree.dll (_CorExeMain) with valid CLR header."""
    imports: dict[str, list[str]] = {
        "mscoree.dll": ["_CorExeMain"],
    }
    if mixed_native:
        imports["KERNEL32.dll"] = ["ExitProcess"]
        imports["VCRUNTIME140.dll"] = ["memcpy"]
        imports["USER32.dll"] = ["MessageBoxW"]
    return build_pe(
        is_64=False,
        subsystem=2,
        imports=imports,
        dotnet_clr=True,
        version_info={"ProductName": app_name, "FileVersion": "4.8.0.0"},
    )


def build_asar_bytes(files: dict[str, bytes]) -> bytes:
    """Build a Chromium Electron ASAR archive using the official Pickle framing."""
    tree: dict[str, dict] = {"files": {}}
    data_chunks = bytearray()
    for rel_path, content in files.items():
        parts = [p for p in rel_path.replace("\\", "/").split("/") if p]
        node = tree["files"]
        for d in parts[:-1]:
            if d not in node:
                node[d] = {"files": {}}
            node = node[d]["files"]
        node[parts[-1]] = {
            "size": len(content),
            "offset": str(len(data_chunks)),
        }
        data_chunks.extend(content)

    json_bytes = json.dumps(tree, separators=(",", ":")).encode("utf-8")
    aligned_json = _pad_bytes(json_bytes, 4, b"\x00")
    header_pickle_len = 8 + len(aligned_json)
    header_payload_len = 4 + len(aligned_json)

    prefix = struct.pack(
        "<IIII",
        4,                   # Pickle 1 payload size
        header_pickle_len,   # Total size of Pickle 2 (data_offset = 8 + header_pickle_len)
        header_payload_len,  # Pickle 2 payload size
        len(json_bytes),     # JSON byte length
    )
    return prefix + aligned_json + bytes(data_chunks)


def make_electron_app(
    out_dir: Path,
    app_name: str = "ElectronApp",
    is_64: bool = True,
    corrupt_asar: bool = False,
    empty_asar: bool = False,
    mixed_case: bool = False,
) -> tuple[Path, Path]:
    """Create an Electron application directory with ``<app_name>.exe`` and ``resources/app.asar``."""
    out_dir.mkdir(parents=True, exist_ok=True)
    res_dir = out_dir / "resources"
    res_dir.mkdir(parents=True, exist_ok=True)

    exe_path = out_dir / f"{app_name}.exe"
    exe_bytes = build_pe(
        is_64=is_64,
        subsystem=2,
        imports={
            "KERNEL32.dll": ["GetModuleHandleW", "ExitProcess"],
            "USER32.dll": ["MessageBoxW"],
            "SHELL32.dll": ["ShellExecuteW"],
        },
        version_info={
            "ProductName": app_name,
            "FileVersion": "2.4.0.0",
            "CompanyName": "Electron Test Publisher",
        },
        icon_mode="png",
    )
    exe_path.write_bytes(exe_bytes)

    asar_path = res_dir / "app.asar"
    if empty_asar:
        asar_path.write_bytes(b"")
    elif corrupt_asar:
        # Huge pickle size claiming 2 GiB to test OOM/panic safety
        asar_path.write_bytes(struct.pack("<IIII", 4, 0x7FFFFFF0, 0x7FFFFFEC, 0x7FFFFFE0) + b"{broken")
    else:
        pkg_json = json.dumps(
            {
                "name": app_name.lower().replace(" ", "-"),
                "version": "2.4.0",
                "main": "Resources/App.js" if mixed_case else "main.js",
            },
            indent=2,
        ).encode("utf-8")
        main_key = "Resources/App.js" if mixed_case else "main.js"
        main_js = b"const { app } = require('electron');\napp.whenReady().then(() => {});\n"
        asar_path.write_bytes(
            build_asar_bytes({"package.json": pkg_json, main_key: main_js})
        )
    return exe_path, asar_path


def make_jar_bytes(main_class: str = "com.example.Main") -> bytes:
    """Create a minimal valid JAR (ZIP) with META-INF/MANIFEST.MF and a Java .class magic."""
    buf = io.BytesIO()
    class_path = main_class.replace(".", "/") + ".class"
    manifest = f"Manifest-Version: 1.0\r\nMain-Class: {main_class}\r\n".encode("utf-8")
    # Minimal JVM class header magic (0xCAFEBABE, Java 17 version 61.0)
    class_bytes = b"\xCA\xFE\xBA\xBE\x00\x00\x00\x3D\x00\x01\x00\x00"
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("META-INF/MANIFEST.MF", manifest)
        zf.writestr(class_path, class_bytes)
    return buf.getvalue()


def make_launch4j_jar(
    app_name: str = "JavaApp",
    is_64: bool = False,
    corrupt_jar: bool = False,
    zip_without_manifest: bool = False,
) -> bytes:
    """Build a Launch4j-style PE with an embedded JAR overlay."""
    if corrupt_jar:
        overlay = b"PK\x03\x04\x14\x00\x00\x00\x08\x00CORRUPT_GARBAGE_NO_EOCD"
    elif zip_without_manifest:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("data/readme.txt", "Not a JAR")
        overlay = buf.getvalue()
    else:
        overlay = make_jar_bytes()

    return build_pe(
        is_64=is_64,
        subsystem=2,
        imports={"KERNEL32.dll": ["GetModuleHandleW", "ExitProcess"], "USER32.dll": ["MessageBoxW"]},
        version_info={"ProductName": app_name, "FileVersion": "1.5.0.0", "CompanyName": "Java App Org"},
        icon_mode="bmp",
        overlay=overlay,
    )


def make_pyinstaller_exe(app_name: str = "PyApp", is_64: bool = True) -> bytes:
    """Build a PE with a PyInstaller zlib PYZ stub + 88-byte big-endian MEI cookie."""
    pyz_magic = b"PYZ\x00" + zlib.compress(b"print('hello')\n")
    toc = b"\x00\x00\x00\x12\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x05\x00s" + b"app\x00"
    pkg_body = pyz_magic + toc
    toc_offset = len(pyz_magic)
    toc_len = len(toc)
    cookie_len = 88
    pkg_len = len(pkg_body) + cookie_len
    cookie = struct.pack(
        ">8sIIII64s",
        b"MEI\x0c\x0b\x0a\x0b\x0e",
        pkg_len,
        toc_offset,
        toc_len,
        311,
        b"python311.dll",
    )
    assert len(cookie) == 88
    return build_pe(
        is_64=is_64,
        subsystem=3,
        imports={"KERNEL32.dll": ["LoadLibraryW", "ExitProcess"]},
        version_info={"ProductName": app_name, "FileVersion": "3.1.1.0"},
        overlay=pkg_body + cookie,
    )


def make_python_bundle(out_dir: Path, app_name: str = "PurePyTool") -> Path:
    """Create a pure Python directory bundle (python311.dll + main.py + launcher.exe)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "main.py").write_text(
        "#!/usr/bin/env python3\nimport sys\nprint('Pure Python app:', sys.argv[1:])\n",
        encoding="utf-8",
    )
    (out_dir / "requirements.txt").write_text("", encoding="utf-8")
    (out_dir / "python311.dll").write_bytes(b"MZ" + b"\x00" * 126)
    launcher = out_dir / f"{app_name}.exe"
    launcher.write_bytes(make_pyinstaller_exe(app_name=app_name))
    return launcher


def make_upx_pe(fake_outside: bool = False) -> bytes:
    if fake_outside:
        return build_pe(is_64=True, upx=False, fake_upx_outside=True)
    return build_pe(is_64=True, upx=True)


# ---------------------------------------------------------------------------
# Archive & Installer Generators: ZIP, 7z, 7z SFX, CAB, MSI CFBF, NSIS, Inno
# ---------------------------------------------------------------------------

def make_zip_app(
    app_name: str = "ZipPortable",
    traversal: bool = False,
    symlink_traversal: bool = False,
    multi_exe: bool = False,
    empty: bool = False,
    extra_files: dict[str, bytes] | None = None,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if not empty:
            if multi_exe:
                zf.writestr("unins000.exe", build_pe(is_64=False, version_info={"ProductName": "Uninstaller", "FileVersion": "1.0.0.0"}))
                zf.writestr(f"{app_name}.exe", build_pe(is_64=True, version_info={"ProductName": app_name, "FileVersion": "2.0.0.0"}))
            else:
                zf.writestr(f"{app_name}.exe", build_pe(is_64=True, version_info={"ProductName": app_name, "FileVersion": "1.0.0.0"}))
            zf.writestr("readme.txt", f"{app_name} portable package\n".encode("utf-8"))
        if traversal:
            zf.writestr("../../etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n")
            zf.writestr("sub/../../../tmp/evil.txt", b"pwned\n")
        if symlink_traversal:
            zi = zipfile.ZipInfo("escape_link")
            zi.create_system = 3  # Unix
            zi.external_attr = (0o120777 << 16)
            zf.writestr(zi, b"../../etc/shadow")
        if extra_files:
            for k, v in extra_files.items():
                zf.writestr(k, v)
    return buf.getvalue()


def _sz_uint64(val: int) -> bytes:
    """Encode an integer using 7z variable-length NUMBER encoding."""
    if val < 0x80:
        return bytes([val])
    for extra in range(1, 9):
        limit = 1 << (7 * extra + (8 - extra - 1)) if extra < 8 else (1 << 64)
        if val < limit:
            first = ((0xFF << (8 - extra)) & 0xFF) | (val >> (8 * extra))
            rest = (val & ((1 << (8 * extra)) - 1)).to_bytes(extra, "little")
            return bytes([first]) + rest
    return b"\xFF" + val.to_bytes(8, "little")


def make_7z(files: dict[str, bytes]) -> bytes:
    """Build a valid multi-file 7z archive (v0.4, Copy codec 0x00) verified with ``7z t``."""
    names = list(files.keys())
    payload = bytearray()
    sizes: list[int] = []
    crcs: list[int] = []
    for name in names:
        data = files[name]
        payload.extend(data)
        sizes.append(len(data))
        crcs.append(zlib.crc32(data) & 0xFFFFFFFF)

    total_size = len(payload)

    # Build NextHeader (kHeader = 0x01)
    nh = bytearray()
    nh.append(0x01)  # kHeader

    # kMainStreamsInfo (0x04)
    nh.append(0x04)
    # kPackInfo (0x06)
    nh.append(0x06)
    nh.extend(_sz_uint64(0))  # PackPos = 0
    nh.extend(_sz_uint64(1))  # NumPackStreams = 1
    nh.append(0x09)           # kSize
    nh.extend(_sz_uint64(total_size))
    nh.append(0x00)           # kEnd (PackInfo)

    # kUnpackInfo (0x07)
    nh.append(0x07)
    nh.append(0x0B)           # kFolder
    nh.extend(_sz_uint64(1))  # NumFolders = 1
    nh.append(0x00)           # External = 0
    nh.extend(_sz_uint64(1))  # NumCoders = 1
    # Coder: CodecIdSize=1 (0x01), Copy codec ID = 0x00
    nh.append(0x01)
    nh.append(0x00)
    nh.append(0x0C)           # kCodersUnpackSize
    nh.extend(_sz_uint64(total_size))
    nh.append(0x00)           # kEnd (UnpackInfo)

    # kSubStreamsInfo (0x08)
    if len(names) > 1:
        nh.append(0x08)
        nh.append(0x0D)       # kNumUnpackStream
        nh.extend(_sz_uint64(len(names)))
        nh.append(0x09)       # kSize (n - 1 sizes)
        for sz in sizes[:-1]:
            nh.extend(_sz_uint64(sz))
        nh.append(0x0A)       # kCRC
        nh.append(0x01)       # AllAreDefined = 1
        for crc in crcs:
            nh.extend(struct.pack("<I", crc))
        nh.append(0x00)       # kEnd (SubStreamsInfo)
    else:
        nh.append(0x08)
        nh.append(0x0A)       # kCRC
        nh.append(0x01)
        nh.extend(struct.pack("<I", crcs[0]))
        nh.append(0x00)

    nh.append(0x00)           # kEnd (MainStreamsInfo)

    # kFilesInfo (0x05)
    nh.append(0x05)
    nh.extend(_sz_uint64(len(names)))
    # kName (0x11)
    names_blob = bytearray([0x00])  # External = 0
    for name in names:
        names_blob.extend((name + "\x00").encode("utf-16-le"))
    nh.append(0x11)
    nh.extend(_sz_uint64(len(names_blob)))
    nh.extend(names_blob)
    nh.append(0x00)           # kEnd (FilesInfo)

    nh.append(0x00)           # kEnd (Header)

    next_header = bytes(nh)
    next_header_crc = zlib.crc32(next_header) & 0xFFFFFFFF
    start_hdr_body = struct.pack("<QQI", total_size, len(next_header), next_header_crc)
    start_hdr_crc = zlib.crc32(start_hdr_body) & 0xFFFFFFFF
    sig_hdr = b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", start_hdr_crc) + start_hdr_body
    return sig_hdr + bytes(payload) + next_header


def make_7z_sfx(files: dict[str, bytes]) -> bytes:
    """Build a PE32+ executable with an appended valid 7z archive overlay."""
    pe = build_pe(
        is_64=True,
        subsystem=2,
        version_info={"ProductName": "7zSfxApp", "FileVersion": "1.0.0.0"},
    )
    return pe + make_7z(files)


def make_cab(files: dict[str, bytes]) -> bytes:
    """Build a Microsoft Cabinet (MSCF v1.3, NONE compression) archive verified with ``7z t``."""
    names = list(files.keys())
    payload = bytearray()
    file_entries = bytearray()
    uoff = 0
    for name in names:
        data = files[name]
        name_b = name.replace("/", "\\").encode("ascii") + b"\x00"
        file_entries.extend(
            struct.pack(
                "<IIHHHH",
                len(data),
                uoff,
                0,       # iFolder
                0x5421,  # date
                0x2000,  # time
                0x0020,  # attribs (_A_ARCH)
            )
        )
        file_entries.extend(name_b)
        payload.extend(data)
        uoff += len(data)

    # CFHEADER = 36 bytes, CFFOLDER = 8 bytes
    coff_files = 36 + 8
    cfdata_offset = coff_files + len(file_entries)

    # Single CFDATA chunk (header 8 bytes + payload)
    cfdata_hdr = struct.pack("<IHH", 0, len(payload), len(payload))
    cb_cabinet = cfdata_offset + len(cfdata_hdr) + len(payload)

    cfheader = struct.pack(
        "<4sIIIIIBBHHHHH",
        b"MSCF",
        0,              # reserved1
        cb_cabinet,
        0,              # reserved2
        coff_files,
        0,              # reserved3
        3,              # versionMinor
        1,              # versionMajor
        1,              # cFolders
        len(names),     # cFiles
        0,              # flags
        0,              # setID
        0,              # iCabinet
    )
    cffolder = struct.pack("<IHH", cfdata_offset, 1, 0)  # typeCompress=0 (NONE)
    return cfheader + cffolder + bytes(file_entries) + cfdata_hdr + bytes(payload)


def _msi_encode_6bit(name: str, is_table: bool = True) -> bytes:
    """Encode an MSI table/stream name using MSI 6-bit Unicode compression."""
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
    out = bytearray()
    if is_table:
        out.extend(struct.pack("<H", 0x4840))  # MSI table prefix
    vals = [alphabet.index(ch) for ch in name]
    i = 0
    while i < len(vals):
        if i + 1 < len(vals):
            code = 0x3800 + vals[i] + vals[i + 1] * 64
            out.extend(struct.pack("<H", code))
            i += 2
        else:
            code = 0x4800 + vals[i]
            out.extend(struct.pack("<H", code))
            i += 1
    out.extend(b"\x00\x00")
    return bytes(out)


def make_msi_cfbf(product_name: str = "Synthetic MSI App", full_tables: bool = True) -> bytes:
    """Build an OLE2 CFBF v3 MSI package with CLSID {000C1084-...} and MSI streams."""
    # Directory entries: Root Entry + optional MSI streams (stored in regular sectors >= 4096B)
    streams: list[tuple[bytes, bytes]] = []
    if full_tables:
        # Build minimal MSI string pool + Property/Directory/File/Media/Shortcut tables
        strings = [
            "Property", "Value", "ProductName", product_name,
            "ProductVersion", "1.4.2", "Manufacturer", "Exe2Deb Test Corp",
            "ProductCode", "{11111111-2222-3333-4444-555555555555}",
            "UpgradeCode", "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
            "TARGETDIR", "SourceDir", "INSTALLDIR", "AppDir",
            "Directory", "Directory_", "Directory_Parent", "DefaultDir",
            "File", "Component_", "FileName", "FileSize", "Version", "Language", "Attributes", "Sequence",
            "AppExe", "CompMain", "app.exe",
            "Media", "DiskId", "LastSequence", "DiskPrompt", "Cabinet", "VolumeLabel", "Source", "#Data1.cab",
            "Shortcut", "Name", "Target", "Arguments", "Description", "Hotkey", "Icon_", "IconIndex", "ShowCmd", "WkDir",
            "MainShortcut", "ProgramMenuFolder", "Launch App", "[TARGETDIR]",
            "_Tables", "Name", "_Columns", "Table", "Number", "Type",
        ]
        # Deduplicate while preserving index (1-based)
        pool_list: list[str] = []
        idx_map: dict[str, int] = {}
        for s in strings:
            if s not in idx_map:
                idx_map[s] = len(pool_list) + 1
                pool_list.append(s)

        str_data = bytearray()
        str_pool = bytearray(struct.pack("<HH", 0, 0))  # codepage=0 (UTF-8/ASCII), flags=0
        for s in pool_list:
            b = s.encode("utf-8")
            str_pool.extend(struct.pack("<HH", len(b), 1))
            str_data.extend(b)

        def u16_col(val: int) -> bytes:
            return struct.pack("<H", val)

        def msi_i16(val: int) -> bytes:
            return struct.pack("<H", (val & 0xFFFF) ^ 0x8000)

        def msi_i32(val: int) -> bytes:
            return struct.pack("<I", (val & 0xFFFFFFFF) ^ 0x80000000)

        # _Tables table: 1 column (Name: str)
        tables_rows = b"".join(u16_col(idx_map[t]) for t in ["Property", "Directory", "File", "Media", "Shortcut"])

        # Property rows: 2 columns (Property, Value)
        prop_pairs = [
            ("ProductName", product_name),
            ("ProductVersion", "1.4.2"),
            ("Manufacturer", "Exe2Deb Test Corp"),
            ("ProductCode", "{11111111-2222-3333-4444-555555555555}"),
            ("UpgradeCode", "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"),
        ]
        # Columnar format in MSI tables: col0 for all rows, then col1 for all rows
        prop_bytes = b"".join(u16_col(idx_map[k]) for k, _ in prop_pairs) + b"".join(
            u16_col(idx_map[v]) for _, v in prop_pairs
        )

        # Directory rows: 3 string columns (Directory, Directory_Parent, DefaultDir)
        dir_rows = [
            ("TARGETDIR", "", "SourceDir"),
            ("INSTALLDIR", "TARGETDIR", "AppDir"),
        ]
        dir_bytes = (
            b"".join(u16_col(idx_map[d]) for d, _, _ in dir_rows)
            + b"".join(u16_col(idx_map[p] if p else 0) for _, p, _ in dir_rows)
            + b"".join(u16_col(idx_map[dd]) for _, _, dd in dir_rows)
        )

        # Embedded PE payload inside Data1.cab (shared size with File table)
        app_exe_bytes = build_pe(
            is_64=True,
            version_info={"ProductName": product_name, "FileVersion": "1.4.2.0"},
        )

        # File rows: (File, Component_, FileName, FileSize, Sequence)
        file_bytes = (
            u16_col(idx_map["AppExe"])
            + u16_col(idx_map["CompMain"])
            + u16_col(idx_map["app.exe"])
            + msi_i32(len(app_exe_bytes))
            + msi_i16(1)
        )

        # Media rows: (DiskId, LastSequence, Cabinet)
        media_bytes = (
            msi_i16(1)
            + msi_i16(1)
            + u16_col(idx_map["#Data1.cab"])
        )

        # Shortcut rows: (Shortcut, Directory_, Name, Component_, Target)
        shortcut_bytes = (
            u16_col(idx_map["MainShortcut"])
            + u16_col(idx_map["ProgramMenuFolder"])
            + u16_col(idx_map["Launch App"])
            + u16_col(idx_map["CompMain"])
            + u16_col(idx_map["[TARGETDIR]"])
        )

        # _Columns rows: (Table, Number, Name, Type) -> 4 u16 columns
        col_defs: list[tuple[str, int, str, int]] = [
            ("Property", 1, "Property", 0x3F00 | 72),
            ("Property", 2, "Value", 0x3B00 | 0),
            ("Directory", 1, "Directory", 0x3F00 | 72),
            ("Directory", 2, "Directory_Parent", 0x3B00 | 72),
            ("Directory", 3, "DefaultDir", 0x3B00 | 255),
            ("File", 1, "File", 0x3F00 | 72),
            ("File", 2, "Component_", 0x3B00 | 72),
            ("File", 3, "FileName", 0x3B00 | 255),
            ("File", 4, "FileSize", 0x1504),
            ("File", 5, "Sequence", 0x1502),
            ("Media", 1, "DiskId", 0x1702),
            ("Media", 2, "LastSequence", 0x1502),
            ("Media", 3, "Cabinet", 0x3B00 | 255),
            ("Shortcut", 1, "Shortcut", 0x3F00 | 72),
            ("Shortcut", 2, "Directory_", 0x3B00 | 72),
            ("Shortcut", 3, "Name", 0x3B00 | 128),
            ("Shortcut", 4, "Component_", 0x3B00 | 72),
            ("Shortcut", 5, "Target", 0x3B00 | 72),
        ]
        cols_bytes = (
            b"".join(u16_col(idx_map[t]) for t, _, _, _ in col_defs)
            + b"".join(u16_col(0x8000 | n) for _, n, _, _ in col_defs)
            + b"".join(u16_col(idx_map[cn]) for _, _, cn, _ in col_defs)
            + b"".join(u16_col(0x8000 | ct) for _, _, _, ct in col_defs)
        )

        # Store MSI table streams (< 4096 B) in MiniStream and Data1.cab (>= 4096 B) in regular FAT sectors
        raw_streams = [
            (_msi_encode_6bit("_StringPool"), bytes(str_pool)),
            (_msi_encode_6bit("_StringData"), bytes(str_data)),
            (_msi_encode_6bit("_Tables"), tables_rows),
            (_msi_encode_6bit("_Columns"), cols_bytes),
            (_msi_encode_6bit("Property"), prop_bytes),
            (_msi_encode_6bit("Directory"), dir_bytes),
            (_msi_encode_6bit("File"), file_bytes),
            (_msi_encode_6bit("Media"), media_bytes),
            (_msi_encode_6bit("Shortcut"), shortcut_bytes),
        ]
        # Also include a real CAB stream inside the MSI for File extraction tests
        cab_data = make_cab({"app.exe": app_exe_bytes})
        cab_name = "Data1.cab\x00".encode("utf-16-le")
        raw_streams.append((cab_name, cab_data))
        for s_name, s_data in raw_streams:
            streams.append((s_name, s_data))

    def _cfb_name_key(name_u16: bytes) -> tuple[int, str]:
        raw_u16 = name_u16[:-2] if name_u16.endswith(b"\x00\x00") else name_u16
        text = raw_u16.decode("utf-16-le", errors="surrogatepass")
        return (len(text), text.upper())

    # Sort streams per MS-CFB §2.6.4 directory ordering so both tree walks and BST lookups succeed
    streams.sort(key=lambda item: _cfb_name_key(item[0]))

    sector_size = 512
    mini_sector_size = 64
    mini_cutoff = 4096
    ENDOFCHAIN = 0xFFFFFFFE
    FREESECT = 0xFFFFFFFF
    FATSECT = 0xFFFFFFFD

    # Layout sectors:
    # Sector 0..dir_sectors-1: Directory (4 entries per 512-byte sector)
    dir_entries_count = 1 + len(streams)
    dir_sectors = (dir_entries_count + 3) // 4
    dir_start_sec = 0

    fat_entries: list[int] = []
    # Link directory sectors
    for i in range(dir_sectors):
        fat_entries.append((i + 1) if (i + 1 < dir_sectors) else ENDOFCHAIN)

    # MS-CFB §2.6.3: streams < 4096 bytes go into MiniStream (64-byte MiniSectors + MiniFAT);
    # streams >= 4096 bytes go into regular 512-byte FAT sectors.
    stream_start_secs: list[int] = []
    stream_sizes: list[int] = []
    stream_sectors_data = bytearray()
    ministream_data = bytearray()
    minifat_entries: list[int] = []

    for _name, raw_data in streams:
        stream_sizes.append(len(raw_data))
        if len(raw_data) == 0:
            stream_start_secs.append(ENDOFCHAIN)
        elif len(raw_data) < mini_cutoff:
            n_minisecs = (len(raw_data) + mini_sector_size - 1) // mini_sector_size
            mini_start = len(minifat_entries)
            stream_start_secs.append(mini_start)
            for j in range(n_minisecs):
                minifat_entries.append((mini_start + j + 1) if (j + 1 < n_minisecs) else ENDOFCHAIN)
            ministream_data.extend(raw_data.ljust(n_minisecs * mini_sector_size, b"\x00"))
        else:
            padded_len = _align(len(raw_data), sector_size)
            n_secs = padded_len // sector_size
            start_sec = len(fat_entries)
            stream_start_secs.append(start_sec)
            for j in range(n_secs):
                fat_entries.append((start_sec + j + 1) if (j + 1 < n_secs) else ENDOFCHAIN)
            stream_sectors_data.extend(raw_data.ljust(padded_len, b"\x00"))

    # Store MiniStream in regular FAT sectors referenced by Root Entry
    if ministream_data:
        root_size = len(ministream_data)
        ministream_padded_len = _align(root_size, sector_size)
        n_ms_secs = ministream_padded_len // sector_size
        root_start_sec = len(fat_entries)
        for j in range(n_ms_secs):
            fat_entries.append((root_start_sec + j + 1) if (j + 1 < n_ms_secs) else ENDOFCHAIN)
        stream_sectors_data.extend(ministream_data.ljust(ministream_padded_len, b"\x00"))
    else:
        root_start_sec = ENDOFCHAIN
        root_size = 0

    # Store MiniFAT in regular FAT sectors referenced by CFBF header
    num_fat_entries_per_sec = 128
    if minifat_entries:
        n_mini_fat_secs = (len(minifat_entries) + num_fat_entries_per_sec - 1) // num_fat_entries_per_sec
        mini_fat_start_sec = len(fat_entries)
        for j in range(n_mini_fat_secs):
            fat_entries.append((mini_fat_start_sec + j + 1) if (j + 1 < n_mini_fat_secs) else ENDOFCHAIN)
        minifat_bytes = bytearray()
        for val in minifat_entries:
            minifat_bytes.extend(struct.pack("<I", val))
        while len(minifat_bytes) < n_mini_fat_secs * sector_size:
            minifat_bytes.extend(struct.pack("<I", FREESECT))
        stream_sectors_data.extend(minifat_bytes)
    else:
        mini_fat_start_sec = ENDOFCHAIN
        n_mini_fat_secs = 0

    # Add FAT sector(s)
    n_fat_secs = 1
    while True:
        needed = (len(fat_entries) + n_fat_secs + num_fat_entries_per_sec - 1) // num_fat_entries_per_sec
        if needed <= n_fat_secs:
            break
        n_fat_secs = needed
    fat_start_sec = len(fat_entries)
    for _ in range(n_fat_secs):
        fat_entries.append(FATSECT)

    fat_sector_bytes = bytearray()
    for val in fat_entries:
        fat_sector_bytes.extend(struct.pack("<I", val))
    while len(fat_sector_bytes) < n_fat_secs * sector_size:
        fat_sector_bytes.extend(struct.pack("<I", FREESECT))

    # Build Directory entries (128 bytes each)
    def make_dir_entry(
        name_u16: bytes,
        obj_type: int,
        left_sib: int,
        right_sib: int,
        child: int,
        clsid_bytes: bytes,
        start_sec: int,
        size: int,
        color: int = 1,
    ) -> bytes:
        ent = bytearray(128)
        n_len = min(64, len(name_u16))
        ent[0:n_len] = name_u16[:n_len]
        struct.pack_into("<H", ent, 64, n_len)
        ent[66] = obj_type
        ent[67] = color
        struct.pack_into("<III", ent, 68, left_sib, right_sib, child)
        ent[80:96] = clsid_bytes
        struct.pack_into("<IQ", ent, 116, start_sec, size)
        return bytes(ent)

    # Build balanced Red-Black BST over sorted child stream indices 0..len(streams)-1
    left_children = [FREESECT] * len(streams)
    right_children = [FREESECT] * len(streams)
    node_colors = [1] * len(streams)

    def _min_nil_depth(lo: int, hi: int, depth: int) -> int:
        if lo > hi:
            return depth
        mid = (lo + hi) // 2
        return min(_min_nil_depth(lo, mid - 1, depth + 1), _min_nil_depth(mid + 1, hi, depth + 1))

    def _build_rb_bst(lo: int, hi: int, depth: int, min_nil: int) -> int:
        if lo > hi:
            return FREESECT
        mid = (lo + hi) // 2
        left_did = _build_rb_bst(lo, mid - 1, depth + 1, min_nil)
        right_did = _build_rb_bst(mid + 1, hi, depth + 1, min_nil)
        left_children[mid] = left_did
        right_children[mid] = right_did
        node_colors[mid] = 0 if depth >= min_nil else 1
        return mid + 1  # Directory ID (1-based)

    if streams:
        min_nil = _min_nil_depth(0, len(streams) - 1, 0)
        first_child = _build_rb_bst(0, len(streams) - 1, 0, min_nil)
    else:
        first_child = FREESECT

    msi_clsid = uuid.UUID("000C1084-0000-0000-C000-000000000046").bytes_le
    zero_clsid = b"\x00" * 16
    dir_bytes = bytearray()
    root_name = "Root Entry\x00".encode("utf-16-le")
    dir_bytes.extend(
        make_dir_entry(root_name, 5, FREESECT, FREESECT, first_child, msi_clsid, root_start_sec, root_size, color=1)
    )
    for idx, (s_name, _raw_data) in enumerate(streams):
        dir_bytes.extend(
            make_dir_entry(
                s_name,
                2,  # Stream
                left_children[idx],
                right_children[idx],
                FREESECT,
                zero_clsid,
                stream_start_secs[idx],
                stream_sizes[idx],
                color=node_colors[idx],
            )
        )
    while len(dir_bytes) < dir_sectors * sector_size:
        dir_bytes.extend(b"\x00" * 128)

    # CFBF v3 Header (512 bytes)
    hdr = bytearray(512)
    hdr[0:8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"
    struct.pack_into("<HHHHHH", hdr, 24, 0x003E, 0x0003, 0xFFFE, 9, 6, 0)
    struct.pack_into(
        "<IIIIII",
        hdr,
        44,
        n_fat_secs,
        dir_start_sec,
        0,
        mini_cutoff,
        mini_fat_start_sec,
        n_mini_fat_secs,
    )
    struct.pack_into("<II", hdr, 68, ENDOFCHAIN, 0)
    for i in range(109):
        val = (fat_start_sec + i) if i < n_fat_secs else FREESECT
        struct.pack_into("<I", hdr, 76 + i * 4, val)

    return bytes(hdr) + bytes(dir_bytes) + bytes(stream_sectors_data) + bytes(fat_sector_bytes)


def make_nsis_stub(app_name: str = "NsisSetup") -> bytes:
    """PE32 installer stub with 512-byte aligned NSIS firstheader signature."""
    pe = build_pe(
        is_64=False,
        subsystem=2,
        version_info={"ProductName": app_name, "FileVersion": "3.0.9.0"},
    )
    # Pad PE to 512-byte boundary, then append NSIS firstheader
    pad_len = _align(len(pe), 512) - len(pe)
    payload = b"\x00" * 64
    first_header = struct.pack(
        "<II16sII",
        0,                  # flags
        0xDEADBEEF,         # NSIS magic
        b"NullsoftInst\x00\x00\x00\x00",
        32,                 # length of headers
        32 + len(payload),  # length of all following data
    )
    return pe + (b"\x00" * pad_len) + first_header + payload


def make_inno_stub(app_name: str = "InnoSetupApp") -> bytes:
    """PE32 installer stub with Inno Setup 6.2.0 signature overlay."""
    pe = build_pe(
        is_64=False,
        subsystem=2,
        version_info={"ProductName": app_name, "FileVersion": "6.2.0.0"},
    )
    overlay = b"Inno Setup Setup Data (6.2.0)\x00" + b"\x00" * 128
    return pe + overlay


# ---------------------------------------------------------------------------
# Kernel Drivers, Anti-Cheat & MS-SHLLINK (.lnk)
# ---------------------------------------------------------------------------

def make_sys_driver() -> bytes:
    """Build a Ring-0 Windows kernel driver PE32+ (Subsystem=1, ntoskrnl.exe)."""
    return build_pe(
        is_64=True,
        subsystem=1,  # IMAGE_SUBSYSTEM_NATIVE
        imports={"ntoskrnl.exe": ["ExAllocatePoolWithTag", "IoCreateDevice", "KeInitializeSpinLock"]},
        uac_level=None,
        version_info={"ProductName": "KernelDriver", "FileVersion": "1.0.0.0"},
    )


def make_anticheat_pe() -> bytes:
    """Build a PE32+ importing kernel anti-cheat / driver dependencies."""
    return build_pe(
        is_64=True,
        subsystem=2,
        imports={
            "KERNEL32.dll": ["CreateServiceW", "StartServiceW"],
            "EasyAntiCheat_x64.dll": ["EAC_Init"],
            "ntoskrnl.exe": ["IoCreateDevice"],
        },
        version_info={"ProductName": "AntiCheatGame", "FileVersion": "1.0.0.0"},
    )


def make_lnk(
    target_path: str = r"C:\Program Files\App\bin\GameLauncher.exe",
    relative_path: str = r"bin\GameLauncher.exe",
    working_dir: str = r"bin",
    arguments: str = "-windowed --nosplash",
    description: str = "Launch Game",
    icon_location: str = r"bin\GameLauncher.exe",
) -> bytes:
    """Build a valid MS-SHLLINK (.lnk) binary verified by Linux ``file``."""
    # Flags: HasLinkInfo(0x02) | HasName(0x04) | HasRelativePath(0x08) | HasWorkingDir(0x10)
    #        | HasArguments(0x20) | HasIconLocation(0x40) | IsUnicode(0x80)
    link_flags = 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x40 | 0x80
    clsid = uuid.UUID("00021401-0000-0000-C000-000000000046").bytes_le
    header = bytearray(76)
    struct.pack_into("<I", header, 0, 76)
    header[4:20] = clsid
    struct.pack_into("<I", header, 20, link_flags)
    struct.pack_into("<I", header, 24, 0x20)  # FileAttributes = ARCHIVE
    struct.pack_into("<I", header, 60, 1)     # ShowCommand = SW_SHOWNORMAL

    # Minimal LinkInfo structure
    local_base_path = target_path.encode("ascii", errors="replace") + b"\x00"
    vol_id_size = 16 + 1
    vol_id = struct.pack("<IIII", vol_id_size, 3, 0x12345678, 16) + b"\x00"
    link_info_hdr_size = 28
    vol_id_off = link_info_hdr_size
    local_base_off = vol_id_off + len(vol_id)
    common_net_off = 0
    common_path_off = local_base_off + len(local_base_path)
    common_path = b"\x00"
    link_info_size = common_path_off + len(common_path)
    link_info = (
        struct.pack(
            "<IIIIIII",
            link_info_size,
            link_info_hdr_size,
            1,  # VolumeIDAndLocalBasePath
            vol_id_off,
            local_base_off,
            common_net_off,
            common_path_off,
        )
        + vol_id
        + local_base_path
        + common_path
    )

    def string_data(text: str) -> bytes:
        return struct.pack("<H", len(text)) + text.encode("utf-16-le")

    sdata = (
        string_data(description)
        + string_data(relative_path)
        + string_data(working_dir)
        + string_data(arguments)
        + string_data(icon_location)
    )
    return bytes(header) + link_info + sdata


# ---------------------------------------------------------------------------
# Edge-case / Corrupt Fixtures
# ---------------------------------------------------------------------------

def make_empty_file() -> bytes:
    return b""


def make_truncated_pe() -> bytes:
    full = build_pe(is_64=True)
    return full[:0x98]  # Cut inside IMAGE_OPTIONAL_HEADER


def make_garbage_file() -> bytes:
    return b"\xDE\xAD\xBE\xEF\xCA\xFE\xBA\xBE" * 32


def make_corrupt_7z() -> bytes:
    return b"7z\xbc\xaf\x27\x1c\x00\x04\x00\x00\x00\x00" + b"\xFF" * 20


def make_corrupt_cab() -> bytes:
    return b"MSCF\x00\x00\x00\x00\x40\x00\x00\x00\x00\x00\x00\x00\x2C\x00\x00\x00" + b"\xFF" * 8
