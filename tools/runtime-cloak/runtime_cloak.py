"""Standalone, name-independent Windows embedded runtime & native DLL cloaking tool.

Zero third-party dependencies (Python 3.11+ standard library only) and zero hardcoded
project or framework names. Drop this directory into any Windows x64 project that ships
an embedded Python runtime and/or third-party native DLLs.

Capabilities:
1. Auto-discovers embedded Python executables, versioned VM DLL (`python3XX.dll`),
   stable-ABI forwarder (`python3.dll`), stdlib zip (`python3XX.zip`), and `._pth`.
2. Auto-discovers all non-system `.dll` files in the native library directory, assigns
   deterministic length-safe neutral names (with optional export-symbol role mapping),
   and patches PE Import, Delay-Load Import, Export Name, Export Forwarder tables, plus
   exact NUL-terminated `.rdata` dynamic-load library stems across all binaries.
3. Strips invalidated Authenticode security directories and recalculates PE checksums.
4. Structurally synthesizes a minimal Windows x64 PE32+ export-forwarder facade DLL
   (`engine.dll`) from the primary native library and its non-conflicting companion
   C-API libraries so upstream dynamic FFI loaders work without modification.
5. Rewrites quoted DLL filename literals and wheel-local `bin` fallbacks inside staged
   `site-packages/**/*.py`, generates a neutral extensionless worker entry script, and
   optionally audits live loaded modules via Win32 `EnumProcessModules`.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
from typing import Mapping
import warnings


DEFAULT_CONFIG_PATH = Path(__file__).resolve().with_name("cloak.example.json")

_PE_SUFFIXES = frozenset({".exe", ".dll", ".pyd"})
_SYSTEM_DLL_PREFIXES = ("api-ms-win-", "ext-ms-win-")


@dataclass(frozen=True)
class PEInfo:
    pe_off: int
    opt_off: int
    dd_off: int
    num_dd: int
    checksum_off: int
    sections: tuple[tuple[bytes, int, int, int, int], ...]
    magic: int


@dataclass(frozen=True)
class CloakConfig:
    schema_version: int
    target_runtime: str
    target_native: str
    target_nested_bin: str
    source_executable: str
    target_executable: str
    remove_executables: tuple[str, ...]
    entry_script: str
    stdlib_archive: str
    env_root_var: str
    env_native_var: str
    agent_args: tuple[str, ...]
    versioned_runtime_dll: str
    abi_runtime_dll: str
    module_prefix: str
    facade_name: str
    symbol_roles: dict[str, str]
    exclude_dlls: frozenset[str]
    forbid_original_stems: bool
    extra_forbidden_tokens: tuple[str, ...]
    scrub_version_info: bool = True
    exe_description: str = "Worker"
    dll_description: str = "Module"
    product_name: str = "Helper"
    company_name: str = ""
    copyright_text: str = ""


@dataclass(frozen=True)
class CloakReport:
    runtime_dir: Path
    native_dir: Path
    worker_exe: Path
    entry_script: Path
    facade_dll: Path | None
    runtime_dll_map: dict[str, str]
    native_dll_map: dict[str, str]
    dynamic_stem_map: dict[str, str]
    runtime_pe_patches: int
    native_pe_patches: int
    native_rdata_patches: int
    version_info_patches: int
    python_loader_patches: int
    facade_sources: tuple[str, ...]
    facade_exports: int


def _require_str(mapping: Mapping[str, object], key: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"runtime-cloak config missing non-empty string field {key!r}")
    return value


def _require_str_dict(mapping: Mapping[str, object], key: str) -> dict[str, str]:
    value = mapping.get(key)
    if not isinstance(value, dict):
        raise ValueError(f"runtime-cloak config field {key!r} must be a JSON object")
    out: dict[str, str] = {}
    for k, v in value.items():
        if not isinstance(k, str) or not isinstance(v, str) or not k or not v:
            raise ValueError(f"runtime-cloak config field {key!r} must map non-empty strings")
        out[k] = v
    return out


def _require_str_tuple(mapping: Mapping[str, object], key: str) -> tuple[str, ...]:
    value = mapping.get(key)
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ValueError(f"runtime-cloak config field {key!r} must be a list of non-empty strings")
    return tuple(value)


def _require_section(mapping: Mapping[str, object], key: str) -> Mapping[str, object]:
    value = mapping.get(key)
    if not isinstance(value, dict):
        raise ValueError(f"runtime-cloak config missing object section {key!r}")
    return value


def load_config(config_path: Path = DEFAULT_CONFIG_PATH) -> CloakConfig:
    raw = json.loads(config_path.read_text(encoding="utf-8-sig"))
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid runtime-cloak config root in {config_path}")
    if raw.get("schema_version") != 1:
        raise ValueError(f"Unsupported runtime-cloak schema_version: {raw.get('schema_version')!r}")

    dirs = _require_section(raw, "directories")
    worker = _require_section(raw, "worker")
    rt_dlls = _require_section(raw, "runtime_dlls")
    native = _require_section(raw, "native")
    audit = _require_section(raw, "audit")

    forbid_orig = audit.get("forbid_original_stems", True)
    if not isinstance(forbid_orig, bool):
        raise ValueError("audit.forbid_original_stems must be a boolean")

    meta_raw = raw.get("metadata")
    meta = meta_raw if isinstance(meta_raw, dict) else {}
    scrub_ver = meta.get("scrub_version_info", True)
    if not isinstance(scrub_ver, bool):
        raise ValueError("metadata.scrub_version_info must be a boolean")

    def _opt_str(mapping: Mapping[str, object], key: str, default: str) -> str:
        val = mapping.get(key, default)
        if not isinstance(val, str):
            raise ValueError(f"runtime-cloak config field metadata.{key} must be a string")
        return val

    return CloakConfig(
        schema_version=1,
        target_runtime=_require_str(dirs, "target_runtime"),
        target_native=_require_str(dirs, "target_native"),
        target_nested_bin=_require_str(dirs, "target_nested_bin"),
        source_executable=_require_str(worker, "source_executable"),
        target_executable=_require_str(worker, "target_executable"),
        remove_executables=_require_str_tuple(worker, "remove_executables"),
        entry_script=_require_str(worker, "entry_script"),
        stdlib_archive=_require_str(worker, "stdlib_archive"),
        env_root_var=_require_str(worker, "env_root_var"),
        env_native_var=_require_str(worker, "env_native_var"),
        agent_args=_require_str_tuple(worker, "agent_args"),
        versioned_runtime_dll=_require_str(rt_dlls, "versioned_target"),
        abi_runtime_dll=_require_str(rt_dlls, "abi_target"),
        module_prefix=_require_str(native, "module_prefix"),
        facade_name=_require_str(native, "facade_name"),
        symbol_roles=_require_str_dict(native, "symbol_roles"),
        exclude_dlls=frozenset(name.lower() for name in _require_str_tuple(native, "exclude_dlls")),
        forbid_original_stems=forbid_orig,
        extra_forbidden_tokens=_require_str_tuple(audit, "extra_forbidden_tokens"),
        scrub_version_info=scrub_ver,
        exe_description=_opt_str(meta, "exe_description", "Worker"),
        dll_description=_opt_str(meta, "dll_description", "Module"),
        product_name=_opt_str(meta, "product_name", "Helper"),
        company_name=_opt_str(meta, "company_name", ""),
        copyright_text=_opt_str(meta, "copyright", ""),
    )


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def _rva_to_offset(sections: tuple[tuple[bytes, int, int, int, int], ...], rva: int) -> int | None:
    for _, va, vsize, raw_ptr, raw_size in sections:
        span = max(vsize, raw_size)
        if va <= rva < va + span:
            offset = raw_ptr + (rva - va)
            if offset < raw_ptr + raw_size:
                return offset
    return None


def parse_pe(data: bytes | bytearray) -> PEInfo:
    if len(data) < 0x40 or data[0:2] != b"MZ":
        raise ValueError("Not a valid MZ/PE binary")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\0\0":
        raise ValueError("Missing PE signature")
    coff_off = pe_off + 4
    _, num_sec, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, coff_off)
    opt_off = coff_off + 20
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x20B:
        dd_off = opt_off + 112
        num_rva_off = opt_off + 108
    elif magic == 0x10B:
        dd_off = opt_off + 96
        num_rva_off = opt_off + 92
    else:
        raise ValueError(f"Unsupported PE optional header magic: {magic:#x}")
    checksum_off = opt_off + 64
    num_dd = struct.unpack_from("<I", data, num_rva_off)[0]
    sec_off = opt_off + opt_size
    sections: list[tuple[bytes, int, int, int, int]] = []
    for i in range(num_sec):
        entry = sec_off + i * 40
        sec_name = bytes(data[entry : entry + 8]).rstrip(b"\0")
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, entry + 8)
        sections.append((sec_name, va, vsize, raw_ptr, raw_size))
    return PEInfo(
        pe_off=pe_off,
        opt_off=opt_off,
        dd_off=dd_off,
        num_dd=num_dd,
        checksum_off=checksum_off,
        sections=tuple(sections),
        magic=magic,
    )


def _read_cstr(data: bytes | bytearray, offset: int) -> bytes:
    end = data.find(b"\0", offset)
    if end < 0:
        raise ValueError(f"Unterminated ASCII string in PE binary at offset {offset:#x}")
    return bytes(data[offset:end])


def _iter_version_resource_spans(data: bytes | bytearray, info: PEInfo) -> list[tuple[int, int]]:
    """Locate all RT_VERSION (type 16) resource data spans `(file_offset, size)` in a PE."""
    if info.num_dd <= 2:
        return []
    rsrc_rva, rsrc_size = struct.unpack_from("<II", data, info.dd_off + 2 * 8)
    if not rsrc_rva or not rsrc_size:
        return []
    rsrc_base = _rva_to_offset(info.sections, rsrc_rva)
    if rsrc_base is None:
        return []

    spans: list[tuple[int, int]] = []

    def _read_dir_entries(dir_off: int) -> list[tuple[int, int]]:
        if dir_off + 16 > len(data):
            return []
        num_named, num_id = struct.unpack_from("<HH", data, dir_off + 12)
        entries: list[tuple[int, int]] = []
        cursor = dir_off + 16
        for _ in range(num_named + num_id):
            if cursor + 8 > len(data):
                break
            name_or_id, off_to_data = struct.unpack_from("<II", data, cursor)
            entries.append((name_or_id, off_to_data))
            cursor += 8
        return entries

    for type_id, type_off in _read_dir_entries(rsrc_base):
        if type_id != 16 or not (type_off & 0x80000000):
            continue
        name_dir = rsrc_base + (type_off & 0x7FFFFFFF)
        for _, name_off in _read_dir_entries(name_dir):
            if not (name_off & 0x80000000):
                continue
            lang_dir = rsrc_base + (name_off & 0x7FFFFFFF)
            for _, lang_off in _read_dir_entries(lang_dir):
                if lang_off & 0x80000000:
                    continue
                entry_off = rsrc_base + lang_off
                if entry_off + 16 > len(data):
                    continue
                data_rva, size = struct.unpack_from("<II", data, entry_off)
                data_off = _rva_to_offset(info.sections, data_rva)
                if data_off is not None and data_off + size <= len(data):
                    spans.append((data_off, size))
    return spans


def _walk_vs_string_entries(
    data: bytes | bytearray,
    span_start: int,
    span_size: int,
) -> list[tuple[str, int, int, int]]:
    """Return `(key, node_off, val_off, w_val_len)` for every String entry under StringFileInfo."""
    results: list[tuple[str, int, int, int]] = []
    span_end = span_start + span_size

    def _read_utf16_cstr(pos: int, limit: int) -> tuple[str, int] | None:
        cursor = pos
        while cursor + 2 <= limit:
            if data[cursor] == 0 and data[cursor + 1] == 0:
                return bytes(data[pos:cursor]).decode("utf-16le", "replace"), cursor + 2
            cursor += 2
        return None

    def _visit(node_off: int, limit: int, in_string_table: bool) -> int:
        if node_off + 6 > limit:
            return limit
        w_len, w_val_len, w_type = struct.unpack_from("<HHH", data, node_off)
        if w_len < 6:
            return limit
        node_end = min(node_off + w_len, limit)
        key_parsed = _read_utf16_cstr(node_off + 6, node_end)
        if key_parsed is None:
            return node_end
        key, after_key = key_parsed
        val_off = node_off + _align(after_key - node_off, 4)

        if in_string_table:
            if w_type == 1 and val_off <= node_end:
                results.append((key, node_off, val_off, w_val_len))
            return node_end

        if w_type == 1:
            val_bytes = w_val_len * 2
        else:
            val_bytes = w_val_len
        child_off = node_off + _align((val_off - node_off) + val_bytes, 4)
        next_in_table = key == "StringFileInfo"
        while child_off + 6 <= node_end:
            if next_in_table:
                # Children of StringFileInfo are StringTable nodes (e.g. "040904b0")
                st_len = struct.unpack_from("<H", data, child_off)[0]
                if st_len < 6:
                    break
                st_end = min(child_off + st_len, node_end)
                st_key_parsed = _read_utf16_cstr(child_off + 6, st_end)
                if st_key_parsed is not None:
                    _, st_after_key = st_key_parsed
                    str_off = child_off + _align(st_after_key - child_off, 4)
                    while str_off + 6 <= st_end:
                        str_end = _visit(str_off, st_end, True)
                        next_str = child_off + _align(str_end - child_off, 4)
                        if next_str <= str_off:
                            break
                        str_off = next_str
                next_child = node_off + _align(st_end - node_off, 4)
            else:
                child_end = _visit(child_off, node_end, False)
                next_child = node_off + _align(child_end - node_off, 4)
            if next_child <= child_off:
                break
            child_off = next_child
        return node_end

    _visit(span_start, span_end, False)
    return results


def read_pe_fixed_version(path: Path) -> tuple[int, int, int, int] | None:
    """Read numeric VS_FIXEDFILEINFO file version `(major, minor, build, rev)` from RT_VERSION."""
    raw = path.read_bytes()
    info = parse_pe(raw)
    for span_start, span_size in _iter_version_resource_spans(raw, info):
        span_end = span_start + span_size
        sig_pos = raw.find(b"\xbd\x04\xef\xfe", span_start, span_end)
        if sig_pos >= 0 and sig_pos + 16 <= span_end:
            ms, ls = struct.unpack_from("<II", raw, sig_pos + 8)
            return ((ms >> 16) & 0xFFFF, ms & 0xFFFF, (ls >> 16) & 0xFFFF, ls & 0xFFFF)
    return None


def read_pe_version_info(path: Path) -> dict[str, str]:
    """Read StringFileInfo key/value strings from a PE binary's RT_VERSION resource."""
    raw = path.read_bytes()
    info = parse_pe(raw)
    out: dict[str, str] = {}
    for span_start, span_size in _iter_version_resource_spans(raw, info):
        for key, _, val_off, w_val_len in _walk_vs_string_entries(raw, span_start, span_size):
            if w_val_len <= 0:
                out[key] = ""
            else:
                val_end = min(val_off + w_val_len * 2, span_start + span_size)
                out[key] = raw[val_off:val_end].decode("utf-16le", "replace").rstrip("\0")
    return out


def scrub_pe_version_info(
    path: Path,
    field_overrides: Mapping[str, str],
    *,
    forbidden_tokens: tuple[str, ...] = (),
) -> int:
    """Overwrite PE StringFileInfo fields in-place without changing PE layout or section sizes."""
    if not field_overrides and not forbidden_tokens:
        return 0
    raw = bytearray(path.read_bytes())
    info = parse_pe(raw)
    patches = 0
    lower_tokens = tuple(tok.lower() for tok in forbidden_tokens if tok)
    for span_start, span_size in _iter_version_resource_spans(raw, info):
        span_end = span_start + span_size
        # Also neutralize VS_FIXEDFILEINFO numeric versions (signature 0xFEEF04BD) to 1.0.0.0
        sig_pos = raw.find(b"\xbd\x04\xef\xfe", span_start, span_end)
        if sig_pos >= 0 and sig_pos + 24 <= span_end:
            # dwFileVersionMS (+8), dwFileVersionLS (+12), dwProductVersionMS (+16), dwProductVersionLS (+20)
            target_fixed = struct.pack("<IIII", 0x00010000, 0, 0x00010000, 0)
            if bytes(raw[sig_pos + 8 : sig_pos + 24]) != target_fixed:
                raw[sig_pos + 8 : sig_pos + 24] = target_fixed
                patches += 1
        for key, node_off, val_off, w_val_len in _walk_vs_string_entries(raw, span_start, span_size):
            if w_val_len <= 0:
                continue
            slot_bytes = w_val_len * 2
            if val_off + slot_bytes > span_end:
                continue
            if key in field_overrides:
                replacement = field_overrides[key]
            elif lower_tokens:
                cur_val = raw[val_off : val_off + slot_bytes].decode("utf-16le", "replace").rstrip("\0").lower()
                if any(tok in cur_val for tok in lower_tokens):
                    replacement = ""
                else:
                    continue
            else:
                continue
            max_chars = max(0, w_val_len - 1)
            encoded = (replacement[:max_chars] + "\0").encode("utf-16le")
            new_slot = encoded + b"\0" * (slot_bytes - len(encoded))
            if bytes(raw[val_off : val_off + slot_bytes]) != new_slot or (len(encoded) // 2) != w_val_len:
                raw[val_off : val_off + slot_bytes] = new_slot
                struct.pack_into("<H", raw, node_off + 2, len(encoded) // 2)
                patches += 1
    if patches > 0:
        _strip_authenticode(raw, info)
        _recalc_pe_checksum(raw, info.checksum_off)
        path.write_bytes(raw)
    return patches


def _recalc_pe_checksum(data: bytearray, checksum_off: int) -> int:
    struct.pack_into("<I", data, checksum_off, 0)
    checksum = 0
    length = len(data)
    even_len = length & ~1
    for i in range(0, even_len, 2):
        word = data[i] | (data[i + 1] << 8)
        checksum += word
        checksum = (checksum & 0xFFFF) + (checksum >> 16)
    if length & 1:
        checksum += data[-1]
        checksum = (checksum & 0xFFFF) + (checksum >> 16)
    checksum = (checksum & 0xFFFF) + (checksum >> 16)
    checksum += length
    struct.pack_into("<I", data, checksum_off, checksum)
    return checksum


def _strip_authenticode(data: bytearray, info: PEInfo) -> bool:
    if info.num_dd <= 4:
        return False
    sec_dd_off = info.dd_off + 4 * 8
    cert_off, cert_size = struct.unpack_from("<II", data, sec_dd_off)
    if cert_off == 0 and cert_size == 0:
        return False
    struct.pack_into("<II", data, sec_dd_off, 0, 0)
    if cert_off + cert_size == len(data):
        del data[cert_off:]
    return True


def read_pe_imports(path: Path) -> set[str]:
    """Return lowercased DLL filenames imported (standard + delay-load) by a PE file."""
    raw = path.read_bytes()
    info = parse_pe(raw)
    secs = info.sections
    dd_off = info.dd_off
    num_dd = info.num_dd
    imported: set[str] = set()

    if num_dd > 1:
        imp_rva, imp_size = struct.unpack_from("<II", raw, dd_off + 1 * 8)
        if imp_rva and imp_size:
            imp_off = _rva_to_offset(secs, imp_rva)
            if imp_off is not None:
                while imp_off + 20 <= len(raw):
                    orig_ft, ts, fwd, name_rva, ft = struct.unpack_from("<IIIII", raw, imp_off)
                    if orig_ft == 0 and ts == 0 and fwd == 0 and name_rva == 0 and ft == 0:
                        break
                    name_off = _rva_to_offset(secs, name_rva)
                    if name_off is not None:
                        imported.add(_read_cstr(raw, name_off).decode("ascii", "replace").lower())
                    imp_off += 20

    if num_dd > 13:
        d_rva, d_size = struct.unpack_from("<II", raw, dd_off + 13 * 8)
        if d_rva and d_size:
            d_off = _rva_to_offset(secs, d_rva)
            if d_off is not None:
                while d_off + 32 <= len(raw):
                    attrs, name_rva = struct.unpack_from("<II", raw, d_off)
                    if attrs == 0 and name_rva == 0:
                        break
                    if attrs & 1:
                        name_off = _rva_to_offset(secs, name_rva)
                        if name_off is not None:
                            imported.add(_read_cstr(raw, name_off).decode("ascii", "replace").lower())
                    d_off += 32

    return imported


def read_pe_exports(path: Path) -> list[str]:
    """Read all named exported symbols from a PE DLL."""
    raw = path.read_bytes()
    info = parse_pe(raw)
    if info.num_dd == 0:
        return []
    exp_rva, exp_size = struct.unpack_from("<II", raw, info.dd_off)
    if not exp_rva or not exp_size:
        return []
    exp_off = _rva_to_offset(info.sections, exp_rva)
    if exp_off is None:
        return []
    num_names = struct.unpack_from("<I", raw, exp_off + 24)[0]
    names_rva = struct.unpack_from("<I", raw, exp_off + 32)[0]
    names_off = _rva_to_offset(info.sections, names_rva)
    if names_off is None:
        return []
    exports: list[str] = []
    for i in range(num_names):
        sym_rva = struct.unpack_from("<I", raw, names_off + i * 4)[0]
        sym_off = _rva_to_offset(info.sections, sym_rva)
        if sym_off is not None:
            exports.append(_read_cstr(raw, sym_off).decode("ascii"))
    return exports


def patch_pe_dll_names(path: Path, rename_map: Mapping[str, str]) -> int:
    """Patch PE import, delay-load import, export DLL name, and export forwarder strings."""
    raw = bytearray(path.read_bytes())
    info = parse_pe(raw)
    secs = info.sections
    dd_off = info.dd_off
    num_dd = info.num_dd

    full_map: dict[bytes, bytes] = {}
    stem_map: dict[bytes, bytes] = {}
    for old_name, new_name in rename_map.items():
        old_b = old_name.lower().encode("ascii")
        new_b = new_name.encode("ascii")
        if len(new_b) > len(old_b):
            raise ValueError(f"Replacement DLL name {new_name!r} longer than {old_name!r}")
        full_map[old_b] = new_b
        if old_name.lower().endswith(".dll") and new_name.lower().endswith(".dll"):
            old_stem = old_b[:-4]
            new_stem = new_b[:-4]
            if len(new_stem) <= len(old_stem):
                stem_map[old_stem] = new_stem

    patches = 0

    def patch_cstr_dll(offset: int) -> None:
        nonlocal patches
        current = _read_cstr(raw, offset)
        replacement = full_map.get(current.lower())
        if replacement is not None:
            raw[offset : offset + len(current)] = replacement + b"\0" * (len(current) - len(replacement))
            patches += 1

    if num_dd > 1:
        imp_rva, imp_size = struct.unpack_from("<II", raw, dd_off + 1 * 8)
        if imp_rva and imp_size:
            imp_off = _rva_to_offset(secs, imp_rva)
            if imp_off is not None:
                while imp_off + 20 <= len(raw):
                    orig_ft, ts, fwd, name_rva, ft = struct.unpack_from("<IIIII", raw, imp_off)
                    if orig_ft == 0 and ts == 0 and fwd == 0 and name_rva == 0 and ft == 0:
                        break
                    name_off = _rva_to_offset(secs, name_rva)
                    if name_off is not None:
                        patch_cstr_dll(name_off)
                    imp_off += 20

    if num_dd > 13:
        d_rva, d_size = struct.unpack_from("<II", raw, dd_off + 13 * 8)
        if d_rva and d_size:
            d_off = _rva_to_offset(secs, d_rva)
            if d_off is not None:
                while d_off + 32 <= len(raw):
                    attrs, name_rva = struct.unpack_from("<II", raw, d_off)
                    if attrs == 0 and name_rva == 0:
                        break
                    if attrs & 1:
                        name_off = _rva_to_offset(secs, name_rva)
                        if name_off is not None:
                            patch_cstr_dll(name_off)
                    d_off += 32

    if num_dd > 0:
        exp_rva, exp_size = struct.unpack_from("<II", raw, dd_off)
        if exp_rva and exp_size:
            exp_off = _rva_to_offset(secs, exp_rva)
            if exp_off is not None:
                name_rva = struct.unpack_from("<I", raw, exp_off + 12)[0]
                num_funcs = struct.unpack_from("<I", raw, exp_off + 20)[0]
                addr_funcs_rva = struct.unpack_from("<I", raw, exp_off + 28)[0]
                name_off = _rva_to_offset(secs, name_rva)
                if name_off is not None:
                    patch_cstr_dll(name_off)
                funcs_off = _rva_to_offset(secs, addr_funcs_rva)
                if funcs_off is not None:
                    for i in range(num_funcs):
                        fn_rva = struct.unpack_from("<I", raw, funcs_off + i * 4)[0]
                        if exp_rva <= fn_rva < exp_rva + exp_size:
                            fwd_off = _rva_to_offset(secs, fn_rva)
                            if fwd_off is not None:
                                fwd_bytes = _read_cstr(raw, fwd_off)
                                dot = fwd_bytes.find(b".")
                                if dot > 0:
                                    new_stem = stem_map.get(fwd_bytes[:dot].lower())
                                    if new_stem is not None:
                                        new_fwd = new_stem + fwd_bytes[dot:]
                                        if len(new_fwd) <= len(fwd_bytes):
                                            raw[fwd_off : fwd_off + len(fwd_bytes)] = (
                                                new_fwd + b"\0" * (len(fwd_bytes) - len(new_fwd))
                                            )
                                            patches += 1

    if patches > 0:
        _strip_authenticode(raw, info)
        _recalc_pe_checksum(raw, info.checksum_off)
        path.write_bytes(raw)
    return patches


def _iter_exact_cstr_positions(chunk: bytes | bytearray, needle: bytes) -> list[int]:
    """Find all start offsets in `chunk` where `needle` is a standalone NUL-terminated ASCII string."""
    positions: list[int] = []
    nlen = len(needle)
    clen = len(chunk)
    start = 0
    while True:
        idx = chunk.find(needle, start)
        if idx < 0:
            break
        end = idx + nlen
        before_ok = idx == 0 or chunk[idx - 1] == 0
        after_ok = end == clen or chunk[end] == 0
        if before_ok and after_ok:
            positions.append(idx)
        start = idx + 1
    return positions


def _find_rdata_dynamic_stems(dll_paths: list[Path], candidate_stems: set[str]) -> set[str]:
    """Detect which library stems appear as exact NUL-terminated strings in another DLL's `.rdata`."""
    discovered: set[str] = set()
    for path in dll_paths:
        own_stem = path.stem
        raw = path.read_bytes()
        info = parse_pe(raw)
        for sec_name, _, _, raw_ptr, raw_size in info.sections:
            if sec_name != b".rdata":
                continue
            chunk = raw[raw_ptr : raw_ptr + raw_size]
            for stem in candidate_stems:
                if stem == own_stem:
                    continue
                if _iter_exact_cstr_positions(chunk, stem.encode("ascii")):
                    discovered.add(stem)
    return discovered


def patch_rdata_strings(path: Path, replacements: Mapping[str, str]) -> int:
    """Replace exact NUL-terminated ASCII strings in `.rdata` in-place (NUL-padded if shorter)."""
    if not replacements:
        return 0
    raw = bytearray(path.read_bytes())
    info = parse_pe(raw)
    patches = 0
    for sec_name, _, _, raw_ptr, raw_size in info.sections:
        if sec_name != b".rdata":
            continue
        chunk = raw[raw_ptr : raw_ptr + raw_size]
        changed = False
        for old_str, new_str in replacements.items():
            old_b = old_str.encode("ascii")
            new_b = new_str.encode("ascii")
            pad = len(old_b) - len(new_b)
            if pad < 0:
                raise ValueError(f"Replacement string {new_str!r} longer than {old_str!r}")
            padded = new_b + b"\0" * pad
            for idx in _iter_exact_cstr_positions(chunk, old_b):
                chunk[idx : idx + len(old_b)] = padded
                patches += 1
                changed = True
        if changed:
            raw[raw_ptr : raw_ptr + raw_size] = chunk
    if patches > 0:
        _strip_authenticode(raw, info)
        _recalc_pe_checksum(raw, info.checksum_off)
        path.write_bytes(raw)
    return patches


def patch_rdata_dynamic_stems(path: Path, stem_map: Mapping[str, str]) -> int:
    """Replace exact NUL-terminated ASCII dynamic-load library stems in `.rdata` only."""
    return patch_rdata_strings(path, stem_map)


def build_forwarder_dll_x64(dll_name: str, forwards: list[tuple[str, str]]) -> bytes:
    """Synthesize a minimal Windows x64 PE32+ DLL that export-forwards every symbol."""
    dedup: dict[str, str] = {}
    for symbol, target in forwards:
        dedup.setdefault(symbol, target)
    items = sorted(dedup.items(), key=lambda kv: kv[0].encode("ascii"))
    count = len(items)
    if count == 0:
        raise ValueError("Cannot build an export-forwarder DLL with zero symbols")

    file_align = 0x200
    sec_align = 0x1000
    text_rva = 0x1000
    # Minimal DllMain: mov eax, 1; ret
    text_code = b"\xB8\x01\x00\x00\x00\xC3"
    text_vsize = len(text_code)
    text_raw_size = _align(text_vsize, file_align)
    rdata_rva = _align(text_rva + max(text_vsize, sec_align), sec_align)

    exp_dir_size = 40
    eat_off = exp_dir_size
    npt_off = eat_off + 4 * count
    ord_off = npt_off + 4 * count
    str_off = ord_off + 2 * count

    rdata = bytearray(str_off)
    dll_name_rva = rdata_rva + len(rdata)
    rdata.extend(dll_name.encode("ascii") + b"\0")

    name_rvas: list[int] = []
    for sym, _ in items:
        name_rvas.append(rdata_rva + len(rdata))
        rdata.extend(sym.encode("ascii") + b"\0")

    fwd_rvas: list[int] = []
    for _, target in items:
        fwd_rvas.append(rdata_rva + len(rdata))
        rdata.extend(target.encode("ascii") + b"\0")

    export_total_size = len(rdata)
    struct.pack_into(
        "<IIHHIIIIIII",
        rdata,
        0,
        0,
        0,
        0,
        0,
        dll_name_rva,
        1,
        count,
        count,
        rdata_rva + eat_off,
        rdata_rva + npt_off,
        rdata_rva + ord_off,
    )
    for i in range(count):
        struct.pack_into("<I", rdata, eat_off + i * 4, fwd_rvas[i])
        struct.pack_into("<I", rdata, npt_off + i * 4, name_rvas[i])
        struct.pack_into("<H", rdata, ord_off + i * 2, i)

    rdata_vsize = len(rdata)
    rdata_raw_size = _align(rdata_vsize, file_align)
    # Minimal valid base-relocation block (PageRVA=0, BlockSize=8) so ASLR can relocate safely
    reloc_rva = _align(rdata_rva + max(rdata_vsize, sec_align), sec_align)
    reloc_data = struct.pack("<II", 0, 8)
    reloc_vsize = len(reloc_data)
    reloc_raw_size = _align(reloc_vsize, file_align)

    headers_size = file_align
    text_raw_ptr = headers_size
    rdata_raw_ptr = text_raw_ptr + text_raw_size
    reloc_raw_ptr = rdata_raw_ptr + rdata_raw_size
    image_size = _align(reloc_rva + reloc_vsize, sec_align)

    buf = bytearray(reloc_raw_ptr + reloc_raw_size)
    buf[0:2] = b"MZ"
    pe_off = 0x40
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\0\0"
    coff_off = pe_off + 4
    struct.pack_into("<HHIIIHH", buf, coff_off, 0x8664, 3, 0, 0, 0, 0xF0, 0x2022)

    opt_off = coff_off + 20
    struct.pack_into(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        buf,
        opt_off,
        0x020B,
        14,
        0,
        text_raw_size,
        rdata_raw_size + reloc_raw_size,
        0,
        text_rva,
        text_rva,
        0x180000000,
        sec_align,
        file_align,
        6,
        0,
        0,
        0,
        6,
        0,
        0,
        image_size,
        headers_size,
        0,
        3,
        0x0160,
        0x100000,
        0x1000,
        0x100000,
        0x1000,
        0,
        16,
    )
    # DataDirectory[0] = Export Table, DataDirectory[5] = Base Relocation Table
    struct.pack_into("<II", buf, opt_off + 112, rdata_rva, export_total_size)
    struct.pack_into("<II", buf, opt_off + 112 + 5 * 8, reloc_rva, reloc_vsize)

    sec_off = opt_off + 0xF0
    struct.pack_into(
        "<8sIIIIIIHHI",
        buf,
        sec_off,
        b".text\0\0\0",
        text_vsize,
        text_rva,
        text_raw_size,
        text_raw_ptr,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    struct.pack_into(
        "<8sIIIIIIHHI",
        buf,
        sec_off + 40,
        b".rdata\0\0",
        rdata_vsize,
        rdata_rva,
        rdata_raw_size,
        rdata_raw_ptr,
        0,
        0,
        0,
        0,
        0x40000040,
    )
    struct.pack_into(
        "<8sIIIIIIHHI",
        buf,
        sec_off + 80,
        b".reloc\0\0",
        reloc_vsize,
        reloc_rva,
        reloc_raw_size,
        reloc_raw_ptr,
        0,
        0,
        0,
        0,
        0x42000040,
    )
    buf[text_raw_ptr : text_raw_ptr + text_vsize] = text_code
    buf[rdata_raw_ptr : rdata_raw_ptr + rdata_vsize] = rdata
    buf[reloc_raw_ptr : reloc_raw_ptr + reloc_vsize] = reloc_data
    _recalc_pe_checksum(buf, opt_off + 64)
    return bytes(buf)


def _is_excluded_dll(name: str, excluded: frozenset[str]) -> bool:
    lower = name.lower()
    if lower in excluded:
        return True
    return any(lower.startswith(prefix) for prefix in _SYSTEM_DLL_PREFIXES)


def _allocate_neutral_dll_name(orig_name: str, prefix: str, index: int, used: set[str]) -> str:
    max_len = len(orig_name.encode("ascii"))
    candidates = [
        f"{prefix}{index:02d}.dll",
        f"m{index:02d}.dll",
        f"m{index:x}.dll",
    ]
    for candidate in candidates:
        if len(candidate.encode("ascii")) <= max_len and candidate.lower() not in used:
            used.add(candidate.lower())
            return candidate
    raise ValueError(f"Cannot allocate neutral DLL name shorter than {orig_name!r} (index={index})")


def _c_api_exports(symbols: list[str]) -> set[str]:
    """Filter out MSVC C++ mangled symbols (which begin with `?`)."""
    return {sym for sym in symbols if sym and not sym.startswith("?")}


def _dominant_symbol_prefix(symbols: set[str]) -> str | None:
    """Detect the dominant 3-character ASCII prefix among C-API exports, if consistent."""
    counts: dict[str, int] = {}
    for sym in symbols:
        if len(sym) >= 3 and sym[:3].isalpha():
            key = sym[:3]
            counts[key] = counts.get(key, 0) + 1
    if not counts:
        return None
    best_prefix, best_count = max(counts.items(), key=lambda kv: kv[1])
    if best_count * 2 >= len(symbols):
        return best_prefix
    return None


def _select_facade_sources(
    dll_paths: list[Path],
    imports_by_name: Mapping[str, set[str]],
    exports_by_name: Mapping[str, list[str]],
    dynamic_plugin_stems: set[str],
) -> list[str]:
    """Structurally select primary + non-conflicting companion C-API DLLs for the facade.

    Works purely from PE import/export topology without hardcoding any library names:
    1. Primary DLL: non-plugin DLL importing the most sibling DLLs (tie-break: most C-API exports).
    2. Direct dependents: non-plugin DLLs that import the primary DLL and have 0 export overlap.
    3. Sibling C-API companions: non-plugin DLLs sharing the primary's dominant C-API prefix
       with 0 export overlap (excludes alternate server DLLs whose exports overlap the primary).
    """
    local_lower = {p.name.lower() for p in dll_paths}
    candidates = [
        p.name
        for p in dll_paths
        if p.stem not in dynamic_plugin_stems and _c_api_exports(exports_by_name.get(p.name, []))
    ]
    if not candidates:
        return []

    def primary_score(name: str) -> tuple[int, int, str]:
        local_deps = len(imports_by_name.get(name, set()) & local_lower)
        c_exports = len(_c_api_exports(exports_by_name.get(name, [])))
        return (local_deps, c_exports, name)

    primary = max(candidates, key=primary_score)
    primary_c_exports = _c_api_exports(exports_by_name.get(primary, []))
    dominant_prefix = _dominant_symbol_prefix(primary_c_exports)

    selected: list[str] = [primary]
    covered: set[str] = set(exports_by_name.get(primary, []))

    # 1. Direct dependents of the primary DLL with zero export collision
    for name in sorted(candidates):
        if name == primary:
            continue
        exps = set(exports_by_name.get(name, []))
        if primary.lower() in imports_by_name.get(name, set()) and not (exps & covered):
            selected.append(name)
            covered.update(exps)

    # 2. Disjoint sibling C-API companion DLLs sharing the same dominant API prefix
    if dominant_prefix:
        for name in sorted(candidates):
            if name in selected:
                continue
            c_exps = _c_api_exports(exports_by_name.get(name, []))
            if not c_exps:
                continue
            exps = set(exports_by_name.get(name, []))
            if exps & covered:
                continue
            if _dominant_symbol_prefix(c_exps) == dominant_prefix:
                selected.append(name)
                covered.update(exps)

    return selected


def _render_worker_entry(
    config: CloakConfig,
    worker_modes: Mapping[str, str],
) -> str:
    mode_items = ",\n    ".join(f"{k!r}: {v!r}" for k, v in sorted(worker_modes.items()))
    return f'''"""Neutral worker entrypoint generated by runtime-cloak."""
from __future__ import annotations

import importlib
import io
import os
from pathlib import Path
import runpy
import sys


_MODES: dict[str, str] = {{
    {mode_items}
}}


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)


def _resolve_root() -> Path:
    configured = os.environ.get({config.env_root_var!r})
    if configured:
        return Path(configured).resolve()
    exe_root = Path(sys.executable).resolve().parents[1]
    if (exe_root / "interface.json").is_file():
        return exe_root
    return Path.cwd().resolve()


def _resolve_native_dir(root: Path) -> Path | None:
    configured = os.environ.get({config.env_native_var!r})
    if configured:
        candidate = Path(configured)
        if candidate.is_dir():
            return candidate
    candidate = root / {config.target_native!r}
    return candidate if candidate.is_dir() else None


def main() -> int:
    _configure_stdio()
    args = sys.argv[1:]
    if not args:
        return 2
    mode = args[0]
    rest = args[1:]

    if mode == "--probe":
        sys.stdout.write("OK\\n")
        sys.stdout.flush()
        return 0

    root = _resolve_root()
    native_dir = _resolve_native_dir(root)
    if native_dir is not None and os.name == "nt" and hasattr(os, "add_dll_directory"):
        os.add_dll_directory(str(native_dir))

    target = _MODES.get(mode)
    if target is None:
        sys.stderr.write(f"Unknown worker mode: {{mode}}\\n")
        return 2

    sys.argv = [sys.argv[0], *rest]
    if ":" in target:
        mod_name, func_name = target.split(":", 1)
        module = importlib.import_module(mod_name)
        result = getattr(module, func_name)()
        return result if isinstance(result, int) and not isinstance(result, bool) else 0
    else:
        runpy.run_module(target, run_name="__main__")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _patch_python_dll_loaders(
    site_packages: Path,
    native_dll_map: Mapping[str, str],
    config: CloakConfig,
) -> int:
    """Generically rewrite quoted DLL filenames and wheel-bin fallbacks in site-packages."""
    if not site_packages.is_dir() or not native_dll_map:
        return 0

    patched_files = 0
    bin_fallback_re = re.compile(r'Path\(\s*Path\(__file__\)(?:\.parent)+\s*,\s*["\']bin["\']\s*\)')
    native_fallback_expr = (
        f'(__import__("pathlib").Path(__import__("os").environ[{config.env_native_var!r}]) '
        f'if __import__("os").environ.get({config.env_native_var!r}) '
        f'else __import__("pathlib").Path(__import__("sys").executable).resolve().parents[1] / {config.target_native!r})'
    )

    for py_file in sorted(site_packages.rglob("*.py")):
        if py_file.is_symlink() or "__pycache__" in py_file.parts:
            continue
        try:
            text = py_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue

        updated = text
        for old_dll, new_dll in native_dll_map.items():
            if old_dll in updated:
                updated = updated.replace(f'"{old_dll}"', f'"{new_dll}"')
                updated = updated.replace(f"'{old_dll}'", f"'{new_dll}'")

        if bin_fallback_re.search(updated):
            updated = bin_fallback_re.sub(native_fallback_expr, updated)

        if updated != text:
            py_file.write_text(updated, encoding="utf-8")
            patched_files += 1
    return patched_files


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _refresh_native_integrity(native_dir: Path) -> None:
    integrity_path = native_dir / "integrity.json"
    if not integrity_path.is_file():
        return
    data = json.loads(integrity_path.read_text(encoding="utf-8"))
    for key in list(data.keys()):
        if key.endswith("_version") and key not in ("schema_version", "core_version"):
            data["core_version"] = data.pop(key)
    files = {
        path.relative_to(native_dir).as_posix(): {"size": path.stat().st_size, "sha256": _sha256(path)}
        for path in sorted(native_dir.rglob("*.dll"))
        if path.is_file() and not path.is_symlink()
    }
    data["files"] = files
    integrity_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _patch_staged_interface(root: Path, config: CloakConfig) -> None:
    interface_path = root / "interface.json"
    if not interface_path.is_file():
        return
    data = json.loads(interface_path.read_text(encoding="utf-8-sig"))
    agent = data.get("agent")
    if isinstance(agent, dict):
        agent["child_exec"] = f"./{config.target_runtime}/{config.target_executable}"
        agent["child_args"] = list(config.agent_args)
    interface_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _discover_runtime_dlls(runtime_dir: Path, config: CloakConfig) -> dict[str, str]:
    """Auto-discover `python3XX.dll` and `python3.dll` in an embedded Python directory."""
    mapping: dict[str, str] = {}
    for entry in sorted(runtime_dir.iterdir()):
        if not entry.is_file() or entry.is_symlink():
            continue
        lower = entry.name.lower()
        if lower == "python3.dll":
            mapping[entry.name] = config.abi_runtime_dll
        elif re.fullmatch(r"python3\d+\.dll", lower):
            mapping[entry.name] = config.versioned_runtime_dll
    for old_name, new_name in mapping.items():
        if len(new_name.encode("ascii")) > len(old_name.encode("ascii")):
            raise ValueError(
                f"Configured runtime DLL name {new_name!r} exceeds original {old_name!r}"
            )
    return mapping


def _version_info_overrides(path: Path, cfg: CloakConfig) -> dict[str, str]:
    suffix = path.suffix.lower()
    is_exe = suffix == ".exe"
    lower_name = path.name.lower()
    blank_names = (
        suffix == ".pyd"
        or "site-packages" in path.parts
        or any(tok.lower() in lower_name for tok in cfg.extra_forbidden_tokens)
    )
    return {
        "FileDescription": cfg.exe_description if is_exe else cfg.dll_description,
        "ProductName": cfg.product_name,
        "CompanyName": cfg.company_name,
        "LegalCopyright": cfg.copyright_text,
        "LegalTrademarks": "",
        "Comments": "",
        "FileVersion": "1.0.0",
        "ProductVersion": "1.0.0",
        "OriginalFilename": "" if blank_names else path.name,
        "InternalName": "" if blank_names else path.stem,
    }


def apply_cloak(
    root: Path,
    config: CloakConfig | None = None,
    *,
    source_python: str = "python",
    source_native: str = "native",
    source_nested_bin: str | None = None,
    worker_modes: Mapping[str, str] | None = None,
    rdata_replacements: Mapping[str, str] | None = None,
) -> CloakReport:
    """Apply generic runtime and native DLL name cloaking in-place on a Windows x64 directory."""
    cfg = config or load_config()
    root = root.resolve()

    src_runtime = root / source_python
    dst_runtime = root / cfg.target_runtime
    if src_runtime.is_dir() and src_runtime != dst_runtime:
        if dst_runtime.exists():
            shutil.rmtree(dst_runtime)
        src_runtime.rename(dst_runtime)

    src_native = root / source_native
    dst_native = root / cfg.target_native
    if src_native.is_dir() and src_native != dst_native:
        if dst_native.exists():
            shutil.rmtree(dst_native)
        src_native.rename(dst_native)

    # 1. Cloak embedded Python runtime directory
    runtime_dll_map: dict[str, str] = {}
    runtime_pe_patches = 0
    version_info_patches = 0
    if dst_runtime.is_dir():
        for removable in cfg.remove_executables:
            (dst_runtime / removable).unlink(missing_ok=True)

        src_exe = dst_runtime / cfg.source_executable
        dst_exe = dst_runtime / cfg.target_executable
        if src_exe.is_file() and src_exe != dst_exe:
            src_exe.rename(dst_exe)
        elif not dst_exe.is_file():
            warnings.warn(
                f"Expected worker executable {src_exe} (or {dst_exe}) not found under {dst_runtime}",
                RuntimeWarning,
                stacklevel=2,
            )

        zip_files = sorted(dst_runtime.glob("python3*.zip"))
        pth_files = sorted(dst_runtime.glob("python3*._pth"))
        if zip_files:
            zip_files[0].rename(dst_runtime / cfg.stdlib_archive)

        runtime_dll_map = _discover_runtime_dlls(dst_runtime, cfg)
        for old_dll, new_dll in runtime_dll_map.items():
            (dst_runtime / old_dll).rename(dst_runtime / new_dll)

        if pth_files and any(v == cfg.versioned_runtime_dll for v in runtime_dll_map.values()):
            pth_content = f"{cfg.stdlib_archive}\n.\nLib/site-packages\nimport site\n"
            for old_pth in pth_files:
                old_pth.unlink(missing_ok=True)
            (dst_runtime / f"{Path(cfg.versioned_runtime_dll).stem}._pth").write_text(
                pth_content, encoding="utf-8"
            )

        if runtime_dll_map:
            for binary in sorted(dst_runtime.rglob("*")):
                if binary.is_file() and not binary.is_symlink() and binary.suffix.lower() in _PE_SUFFIXES:
                    runtime_pe_patches += patch_pe_dll_names(binary, runtime_dll_map)

        if cfg.scrub_version_info:
            for candidate in sorted(dst_runtime.rglob("*")):
                if (
                    candidate.is_file()
                    and not candidate.is_symlink()
                    and candidate.suffix.lower() in _PE_SUFFIXES
                    and not _is_excluded_dll(candidate.name, cfg.exclude_dlls)
                ):
                    try:
                        version_info_patches += scrub_pe_version_info(
                            candidate,
                            _version_info_overrides(candidate, cfg),
                            forbidden_tokens=cfg.extra_forbidden_tokens,
                        )
                    except ValueError:
                        continue

        entry_path = dst_runtime / cfg.entry_script
        entry_path.write_text(_render_worker_entry(cfg, worker_modes or {}), encoding="utf-8")
    else:
        dst_exe = dst_runtime / cfg.target_executable
        entry_path = dst_runtime / cfg.entry_script

    # 2. Auto-discover and cloak third-party native DLLs
    native_dll_map: dict[str, str] = {}
    dynamic_stem_map: dict[str, str] = {}
    native_pe_patches = 0
    native_rdata_patches = 0
    facade_path: Path | None = None
    facade_sources: tuple[str, ...] = ()
    facade_exports = 0

    if dst_native.is_dir():
        if source_nested_bin:
            old_bin = dst_native / source_nested_bin
            new_bin = dst_native / cfg.target_nested_bin
            if old_bin.is_dir() and old_bin != new_bin:
                if new_bin.exists():
                    shutil.rmtree(new_bin)
                old_bin.rename(new_bin)

        all_dlls = [
            p
            for p in sorted(dst_native.glob("*.dll"))
            if p.is_file()
            and not p.is_symlink()
            and p.name.lower() != cfg.facade_name.lower()
            and not _is_excluded_dll(p.name, cfg.exclude_dlls)
        ]

        imports_by_name: dict[str, set[str]] = {}
        exports_by_name: dict[str, list[str]] = {}
        for dll_path in all_dlls:
            imports_by_name[dll_path.name] = read_pe_imports(dll_path)
            exports_by_name[dll_path.name] = read_pe_exports(dll_path)

        all_stems = {p.stem for p in all_dlls}
        dynamic_stems = _find_rdata_dynamic_stems(all_dlls, all_stems)
        selected_facade_orig = _select_facade_sources(
            all_dlls, imports_by_name, exports_by_name, dynamic_stems
        )

        used_names: set[str] = {cfg.facade_name.lower(), *cfg.exclude_dlls}
        # First assign export-symbol role names (e.g. OrtGetApiBase -> infer_rt.dll)
        for dll_path in all_dlls:
            exported_set = set(exports_by_name[dll_path.name])
            for symbol, role_name in cfg.symbol_roles.items():
                if symbol in exported_set:
                    if len(role_name.encode("ascii")) > len(dll_path.name.encode("ascii")):
                        raise ValueError(
                            f"Role DLL name {role_name!r} exceeds original {dll_path.name!r}"
                        )
                    if role_name.lower() in used_names:
                        raise ValueError(f"Duplicate role DLL name: {role_name!r}")
                    native_dll_map[dll_path.name] = role_name
                    used_names.add(role_name.lower())
                    break

        # Assign deterministic neutral module names to all remaining discovered DLLs
        seq = 1
        for dll_path in all_dlls:
            if dll_path.name in native_dll_map:
                continue
            native_dll_map[dll_path.name] = _allocate_neutral_dll_name(
                dll_path.name, cfg.module_prefix, seq, used_names
            )
            seq += 1

        for orig_stem in sorted(dynamic_stems):
            orig_dll = f"{orig_stem}.dll"
            if orig_dll in native_dll_map:
                dynamic_stem_map[orig_stem] = Path(native_dll_map[orig_dll]).stem

        # Perform two-phase rename via unique temporary names to prevent case/name collisions
        pid = os.getpid()
        temp_paths: list[tuple[Path, Path]] = []
        for old_name, new_name in native_dll_map.items():
            src = dst_native / old_name
            tmp_dst = dst_native / f".cloak_tmp_{pid}_{new_name}"
            tmp_dst.unlink(missing_ok=True)
            src.rename(tmp_dst)
            temp_paths.append((tmp_dst, dst_native / new_name))
        for tmp_dst, final_dst in temp_paths:
            tmp_dst.rename(final_dst)

        combined_rdata = dict(dynamic_stem_map)
        if rdata_replacements:
            combined_rdata.update(rdata_replacements)

        for binary in sorted(dst_native.glob("*.dll")):
            if binary.is_file() and not binary.is_symlink():
                native_pe_patches += patch_pe_dll_names(binary, native_dll_map)
                native_rdata_patches += patch_rdata_strings(binary, combined_rdata)

        if cfg.scrub_version_info:
            for candidate in sorted(dst_native.rglob("*")):
                if (
                    candidate.is_file()
                    and not candidate.is_symlink()
                    and candidate.suffix.lower() in _PE_SUFFIXES
                    and not _is_excluded_dll(candidate.name, cfg.exclude_dlls)
                ):
                    try:
                        version_info_patches += scrub_pe_version_info(
                            candidate,
                            _version_info_overrides(candidate, cfg),
                            forbidden_tokens=cfg.extra_forbidden_tokens,
                        )
                    except ValueError:
                        continue

        # Synthesize PE64 export-forwarder facade DLL
        if selected_facade_orig:
            renamed_sources = tuple(native_dll_map[name] for name in selected_facade_orig)
            forwards: list[tuple[str, str]] = []
            for renamed_name in renamed_sources:
                src_path = dst_native / renamed_name
                stem = src_path.stem
                for symbol in read_pe_exports(src_path):
                    forwards.append((symbol, f"{stem}.{symbol}"))
            if forwards:
                facade_path = dst_native / cfg.facade_name
                facade_path.write_bytes(build_forwarder_dll_x64(cfg.facade_name, forwards))
                facade_sources = renamed_sources
                facade_exports = len({sym for sym, _ in forwards})

        _refresh_native_integrity(dst_native)

    python_loader_patches = _patch_python_dll_loaders(
        dst_runtime / "Lib" / "site-packages", native_dll_map, cfg
    )
    _patch_staged_interface(root, cfg)

    return CloakReport(
        runtime_dir=dst_runtime,
        native_dir=dst_native,
        worker_exe=dst_exe,
        entry_script=entry_path,
        facade_dll=facade_path,
        runtime_dll_map=runtime_dll_map,
        native_dll_map=native_dll_map,
        dynamic_stem_map=dynamic_stem_map,
        runtime_pe_patches=runtime_pe_patches,
        native_pe_patches=native_pe_patches,
        native_rdata_patches=native_rdata_patches,
        version_info_patches=version_info_patches,
        python_loader_patches=python_loader_patches,
        facade_sources=facade_sources,
        facade_exports=facade_exports,
    )


def verify_cloaked_runtime(
    root: Path,
    config: CloakConfig | None = None,
    *,
    original_stems: tuple[str, ...] = (),
    required_exports: tuple[str, ...] = (),
    extra_imports: tuple[str, ...] = (),
    scrub_env_vars: tuple[str, ...] = (),
    forbidden_rdata_strings: tuple[str, ...] = (),
) -> None:
    """Spawn the cloaked worker, verify facade/module exports, VersionInfo, and zero name leaks."""
    cfg = config or load_config()
    root = root.resolve()
    worker_exe = root / cfg.target_runtime / cfg.target_executable
    entry_script = root / cfg.target_runtime / cfg.entry_script
    native_dir = root / cfg.target_native
    facade_dll = native_dir / cfg.facade_name

    clean_env = os.environ.copy()
    for key in scrub_env_vars:
        clean_env.pop(key, None)

    probe = subprocess.run(
        [str(worker_exe), "-X", "utf8", str(entry_script), "--probe"],
        cwd=root,
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if probe.returncode != 0 or probe.stdout.strip() != "OK":
        raise RuntimeError(
            f"Cloaked worker probe failed (rc={probe.returncode}): stdout={probe.stdout!r} stderr={probe.stderr!r}"
        )

    all_facade_exports: list[str] = []
    if facade_dll.is_file():
        all_facade_exports = read_pe_exports(facade_dll)
        missing_req = [sym for sym in required_exports if sym not in all_facade_exports]
        if missing_req:
            raise RuntimeError(f"Facade DLL {facade_dll.name} missing required exports: {missing_req}")

    forbidden_tokens: list[str] = [tok.lower() for tok in cfg.extra_forbidden_tokens]
    if cfg.forbid_original_stems:
        forbidden_tokens.extend(stem.lower() for stem in original_stems if len(stem) >= 3)
    forbidden_tuple = tuple(dict.fromkeys(forbidden_tokens))

    # Audit PE VS_VERSION_INFO strings on all non-excluded executables, DLLs, and PYDs
    if cfg.scrub_version_info and forbidden_tuple:
        pe_targets: list[Path] = []
        for scan_dir in (root / cfg.target_runtime, native_dir):
            if scan_dir.is_dir():
                for binary in sorted(scan_dir.rglob("*")):
                    if (
                        binary.is_file()
                        and not binary.is_symlink()
                        and binary.suffix.lower() in _PE_SUFFIXES
                        and not _is_excluded_dll(binary.name, cfg.exclude_dlls)
                    ):
                        pe_targets.append(binary)
        for binary in pe_targets:
            try:
                ver_info = read_pe_version_info(binary)
            except ValueError:
                continue
            for field_name, field_val in ver_info.items():
                lower_val = field_val.lower()
                hits = [tok for tok in forbidden_tuple if tok in lower_val]
                if hits:
                    raise RuntimeError(
                        f"PE VersionInfo leak in {binary.name} ({field_name}={field_val!r}): {hits}"
                    )

    if forbidden_rdata_strings and native_dir.is_dir():
        needles = [s.encode("ascii") for s in forbidden_rdata_strings]
        for dll in sorted(native_dir.glob("*.dll")):
            if not dll.is_file() or dll.is_symlink() or _is_excluded_dll(dll.name, cfg.exclude_dlls):
                continue
            raw_dll = dll.read_bytes()
            pe_info = parse_pe(raw_dll)
            for sec_name, _, _, raw_ptr, raw_size in pe_info.sections:
                if sec_name != b".rdata":
                    continue
                chunk = raw_dll[raw_ptr : raw_ptr + raw_size]
                for needle in needles:
                    if _iter_exact_cstr_positions(chunk, needle):
                        raise RuntimeError(
                            f"Residual forbidden .rdata string {needle.decode('ascii')!r} in {dll.name}"
                        )

    audit_code = f"""
import ctypes, os, pathlib, sys
from ctypes import wintypes

assert sys.flags.utf8_mode == 1, f"Expected utf8_mode=1, got {{sys.flags.utf8_mode}}"

native_dir = pathlib.Path({str(native_dir)!r})
facade_dll = pathlib.Path({str(facade_dll)!r})
facade_symbols = {all_facade_exports!r}
forbidden = {forbidden_tuple!r}

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.SetDllDirectoryW.argtypes = [wintypes.LPCWSTR]
k32.SetDllDirectoryW.restype = wintypes.BOOL
k32.LoadLibraryExW.argtypes = [wintypes.LPCWSTR, wintypes.HANDLE, wintypes.DWORD]
k32.LoadLibraryExW.restype = wintypes.HMODULE
k32.GetProcAddress.argtypes = [wintypes.HMODULE, ctypes.c_char_p]
k32.GetProcAddress.restype = ctypes.c_void_p
k32.GetCurrentProcess.restype = wintypes.HANDLE

if facade_dll.is_file():
    assert k32.SetDllDirectoryW(str(native_dir))
    h = k32.LoadLibraryExW(str(facade_dll), None, 0x8)
    assert h, f"Failed to load facade DLL: {{ctypes.get_last_error()}}"
    for sym in facade_symbols:
        assert k32.GetProcAddress(h, sym.encode("ascii")), f"Missing forwarded symbol {{sym!r}}"

psapi = ctypes.WinDLL("psapi")
psapi.EnumProcessModules.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(wintypes.HMODULE), wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
]
psapi.EnumProcessModules.restype = wintypes.BOOL
psapi.GetModuleFileNameExW.argtypes = [wintypes.HANDLE, wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD]
psapi.GetModuleFileNameExW.restype = wintypes.DWORD

mods = (wintypes.HMODULE * 512)()
needed = wintypes.DWORD()
assert psapi.EnumProcessModules(k32.GetCurrentProcess(), mods, ctypes.sizeof(mods), ctypes.byref(needed))
count = needed.value // ctypes.sizeof(wintypes.HMODULE)
buf = ctypes.create_unicode_buffer(1024)
names = []
for i in range(count):
    if psapi.GetModuleFileNameExW(k32.GetCurrentProcess(), mods[i], buf, 1024):
        names.append(os.path.basename(buf.value))

leaks = [m for m in names if any(tok in m.lower() for tok in forbidden)]
assert not leaks, f"Detected uncloaked runtime/framework modules: {{leaks}}"
print(f"Cloak audit passed: {{len(names)}} loaded modules, {{len(facade_symbols)}} facade symbols, 0 forbidden leaks.")
"""
    audit = subprocess.run(
        [str(worker_exe), "-X", "utf8", "-B", "-c", audit_code],
        cwd=root,
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if audit.returncode != 0:
        raise RuntimeError(
            f"Cloaked runtime module audit failed (rc={audit.returncode}):\n"
            f"stdout:\n{audit.stdout}\nstderr:\n{audit.stderr}"
        )

    for module_name in extra_imports:
        imp_env = os.environ.copy()
        for key in scrub_env_vars:
            imp_env.pop(key, None)
        imp_env[cfg.env_native_var] = str(native_dir)
        imp_code = f"""
import ctypes, importlib, os
from ctypes import wintypes
importlib.import_module({module_name!r})
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.GetCurrentProcess.restype = wintypes.HANDLE
psapi = ctypes.WinDLL("psapi")
psapi.EnumProcessModules.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(wintypes.HMODULE), wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
]
psapi.EnumProcessModules.restype = wintypes.BOOL
psapi.GetModuleFileNameExW.argtypes = [wintypes.HANDLE, wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD]
psapi.GetModuleFileNameExW.restype = wintypes.DWORD
mods = (wintypes.HMODULE * 512)()
needed = wintypes.DWORD()
assert psapi.EnumProcessModules(k32.GetCurrentProcess(), mods, ctypes.sizeof(mods), ctypes.byref(needed))
count = needed.value // ctypes.sizeof(wintypes.HMODULE)
buf = ctypes.create_unicode_buffer(1024)
names = [os.path.basename(buf.value) for i in range(count) if psapi.GetModuleFileNameExW(k32.GetCurrentProcess(), mods[i], buf, 1024)]
leaks = [m for m in names if any(tok in m.lower() for tok in {forbidden_tuple!r})]
assert not leaks, f"Import {module_name!r} leaked modules: {{leaks}}"
"""
        imp_run = subprocess.run(
            [str(worker_exe), "-X", "utf8", "-B", "-c", imp_code],
            cwd=root,
            env=imp_env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if imp_run.returncode != 0:
            raise RuntimeError(
                f"Cloaked import audit for {module_name!r} failed (rc={imp_run.returncode}):\n"
                f"stdout:\n{imp_run.stdout}\nstderr:\n{imp_run.stderr}"
            )


def _parse_mode_args(mode_specs: list[str]) -> dict[str, str]:
    modes: dict[str, str] = {}
    for spec in mode_specs:
        if "=" not in spec:
            raise ValueError(f"Invalid --mode entry {spec!r}; expected FLAG=MODULE[:FUNC]")
        flag, target = spec.split("=", 1)
        modes[flag.strip()] = target.strip()
    return modes


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Name-independent Windows embedded runtime & native DLL cloaking tool"
    )
    parser.add_argument("--root", type=Path, required=True, help="Staged Windows release directory")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH, help="Path to cloak JSON config")
    parser.add_argument("--source-python", default="python", help="Original embedded Python directory name")
    parser.add_argument("--source-native", default="native", help="Original native DLL directory name")
    parser.add_argument("--source-nested-bin", default=None, help="Optional nested binary subdirectory to rename")
    parser.add_argument(
        "--mode",
        action="append",
        default=[],
        help="Worker dispatch rule in FLAG=MODULE[:FUNC] format (repeatable)",
    )
    parser.add_argument(
        "--rdata-replace",
        action="append",
        default=[],
        help="In-place NUL-terminated .rdata string replacement in OLD=NEW format (repeatable)",
    )
    parser.add_argument(
        "--require-export",
        action="append",
        default=[],
        help="Symbol that must exist in the synthesized facade DLL during --verify (repeatable)",
    )
    parser.add_argument(
        "--audit-import",
        action="append",
        default=[],
        help="Python module to import in a clean subprocess during --verify (repeatable)",
    )
    parser.add_argument("--verify", action="store_true", help="Run live module-leak audit after cloaking")
    parser.add_argument("--verify-only", action="store_true", help="Only run live module-leak audit")
    args = parser.parse_args()

    cfg = load_config(args.config)
    original_stems: tuple[str, ...] = ()
    if not args.verify_only:
        report = apply_cloak(
            args.root,
            cfg,
            source_python=args.source_python,
            source_native=args.source_native,
            source_nested_bin=args.source_nested_bin,
            worker_modes=_parse_mode_args(args.mode),
            rdata_replacements=_parse_mode_args(args.rdata_replace) if args.rdata_replace else None,
        )
        original_stems = tuple(
            Path(name).stem for name in (*report.runtime_dll_map.keys(), *report.native_dll_map.keys())
        )
        print(
            f"Runtime cloaked: worker={report.worker_exe.name}, "
            f"runtime_dlls={len(report.runtime_dll_map)}, "
            f"native_dlls={len(report.native_dll_map)}, "
            f"runtime_pe_patches={report.runtime_pe_patches}, "
            f"native_pe_patches={report.native_pe_patches}, "
            f"rdata_patches={report.native_rdata_patches}, "
            f"version_info_patches={report.version_info_patches}, "
            f"facade_exports={report.facade_exports}"
        )
    if args.verify or args.verify_only:
        verify_cloaked_runtime(
            args.root,
            cfg,
            original_stems=original_stems,
            required_exports=tuple(args.require_export),
            extra_imports=tuple(args.audit_import),
        )


if __name__ == "__main__":
    main()
