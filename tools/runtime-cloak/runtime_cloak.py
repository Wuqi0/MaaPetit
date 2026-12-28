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
    end = data.index(b"\0", offset)
    return bytes(data[offset:end])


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
                if (b"\0" + stem.encode("ascii") + b"\0") in chunk:
                    discovered.add(stem)
    return discovered


def patch_rdata_dynamic_stems(path: Path, stem_map: Mapping[str, str]) -> int:
    """Replace exact NUL-terminated ASCII dynamic-load library stems in `.rdata` only."""
    if not stem_map:
        return 0
    raw = bytearray(path.read_bytes())
    info = parse_pe(raw)
    patches = 0
    for sec_name, _, _, raw_ptr, raw_size in info.sections:
        if sec_name != b".rdata":
            continue
        chunk = raw[raw_ptr : raw_ptr + raw_size]
        changed = False
        for old_stem, new_stem in stem_map.items():
            old_b = b"\0" + old_stem.encode("ascii") + b"\0"
            pad = len(old_stem) - len(new_stem)
            if pad < 0:
                raise ValueError(f"Dynamic stem {new_stem!r} longer than {old_stem!r}")
            new_b = b"\0" + new_stem.encode("ascii") + b"\0" * (pad + 1)
            start = 0
            while True:
                idx = chunk.find(old_b, start)
                if idx < 0:
                    break
                chunk[idx : idx + len(old_b)] = new_b
                patches += 1
                changed = True
                start = idx + len(old_b)
        if changed:
            raw[raw_ptr : raw_ptr + raw_size] = chunk
    if patches > 0:
        _strip_authenticode(raw, info)
        _recalc_pe_checksum(raw, info.checksum_off)
        path.write_bytes(raw)
    return patches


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
    headers_size = file_align
    text_raw_ptr = headers_size
    rdata_raw_ptr = text_raw_ptr + text_raw_size
    image_size = _align(rdata_rva + rdata_vsize, sec_align)

    buf = bytearray(rdata_raw_ptr + rdata_raw_size)
    buf[0:2] = b"MZ"
    pe_off = 0x40
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\0\0"
    coff_off = pe_off + 4
    struct.pack_into("<HHIIIHH", buf, coff_off, 0x8664, 2, 0, 0, 0, 0xF0, 0x2022)

    opt_off = coff_off + 20
    struct.pack_into(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        buf,
        opt_off,
        0x020B,
        14,
        0,
        text_raw_size,
        rdata_raw_size,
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
    struct.pack_into("<II", buf, opt_off + 112, rdata_rva, export_total_size)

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
    buf[text_raw_ptr : text_raw_ptr + text_vsize] = text_code
    buf[rdata_raw_ptr : rdata_raw_ptr + rdata_vsize] = rdata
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
        getattr(module, func_name)()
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
    bin_fallback_re = re.compile(r'Path\(\s*Path\(__file__\)\.parent\s*,\s*["\']bin["\']\s*\)')
    native_fallback_expr = (
        f'(Path(os.environ[{config.env_native_var!r}]) '
        f'if os.environ.get({config.env_native_var!r}) '
        f'else Path(__import__("sys").executable).resolve().parents[1] / {config.target_native!r})'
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
    files = {
        path.name: {"size": path.stat().st_size, "sha256": _sha256(path)}
        for path in sorted(native_dir.iterdir())
        if path.is_file() and not path.is_symlink() and path.name.lower().endswith(".dll")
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


def apply_cloak(
    root: Path,
    config: CloakConfig | None = None,
    *,
    source_python: str = "python",
    source_native: str = "native",
    source_nested_bin: str | None = None,
    worker_modes: Mapping[str, str] | None = None,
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
    if dst_runtime.is_dir():
        for removable in cfg.remove_executables:
            (dst_runtime / removable).unlink(missing_ok=True)

        src_exe = dst_runtime / cfg.source_executable
        dst_exe = dst_runtime / cfg.target_executable
        if src_exe.is_file() and src_exe != dst_exe:
            src_exe.rename(dst_exe)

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

        # Perform two-phase rename via temporary names to prevent case/name collisions
        temp_paths: list[tuple[Path, Path]] = []
        for old_name, new_name in native_dll_map.items():
            src = dst_native / old_name
            tmp_dst = dst_native / f".cloak_tmp_{new_name}"
            src.rename(tmp_dst)
            temp_paths.append((tmp_dst, dst_native / new_name))
        for tmp_dst, final_dst in temp_paths:
            tmp_dst.rename(final_dst)

        for binary in sorted(dst_native.glob("*.dll")):
            if binary.is_file() and not binary.is_symlink():
                native_pe_patches += patch_pe_dll_names(binary, native_dll_map)
                native_rdata_patches += patch_rdata_dynamic_stems(binary, dynamic_stem_map)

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
        python_loader_patches=python_loader_patches,
        facade_sources=facade_sources,
        facade_exports=facade_exports,
    )


def verify_cloaked_runtime(
    root: Path,
    config: CloakConfig | None = None,
    *,
    original_stems: tuple[str, ...] = (),
) -> None:
    """Spawn the cloaked worker, verify facade/module exports, and assert zero name leaks."""
    cfg = config or load_config()
    root = root.resolve()
    worker_exe = root / cfg.target_runtime / cfg.target_executable
    entry_script = root / cfg.target_runtime / cfg.entry_script
    native_dir = root / cfg.target_native
    facade_dll = native_dir / cfg.facade_name

    probe = subprocess.run(
        [str(worker_exe), str(entry_script), "--probe"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if probe.returncode != 0 or probe.stdout.strip() != "OK":
        raise RuntimeError(
            f"Cloaked worker probe failed (rc={probe.returncode}): stdout={probe.stdout!r} stderr={probe.stderr!r}"
        )

    sample_symbols: list[str] = []
    if facade_dll.is_file():
        exports = read_pe_exports(facade_dll)
        if exports:
            # Sample first, middle, and last symbols across the facade
            sample_symbols = list(dict.fromkeys([exports[0], exports[len(exports) // 2], exports[-1]]))

    forbidden_tokens: list[str] = [tok.lower() for tok in cfg.extra_forbidden_tokens]
    if cfg.forbid_original_stems:
        forbidden_tokens.extend(stem.lower() for stem in original_stems if len(stem) >= 3)
    forbidden_tuple = tuple(dict.fromkeys(forbidden_tokens))

    audit_code = f"""
import ctypes, os, pathlib
from ctypes import wintypes

native_dir = pathlib.Path({str(native_dir)!r})
facade_dll = pathlib.Path({str(facade_dll)!r})
sample_symbols = {sample_symbols!r}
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
    for sym in sample_symbols:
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
print(f"Cloak audit passed: {{len(names)}} loaded modules, 0 forbidden leaks.")
"""
    audit = subprocess.run(
        [str(worker_exe), "-B", "-c", audit_code],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if audit.returncode != 0:
        raise RuntimeError(
            f"Cloaked runtime module audit failed (rc={audit.returncode}):\n"
            f"stdout:\n{audit.stdout}\nstderr:\n{audit.stderr}"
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
            f"facade_exports={report.facade_exports}"
        )
    if args.verify or args.verify_only:
        verify_cloaked_runtime(args.root, cfg, original_stems=original_stems)


if __name__ == "__main__":
    main()
