"""Reusable, declarative Windows runtime and native DLL name-cloaking engine.

Stdlib-only by design (Python 3.11+) so it can be dropped into any Windows project
bundling an embedded Python runtime and/or third-party native DLLs (such as
MaaFramework, ONNX Runtime, OpenCV, FastDeploy, etc.) without extra dependencies.

What it transforms in a staged Windows x64 release directory:
1. Renames embedded runtime and native library directories (`python/` -> `runtime/`,
   `maafw/` -> `native/`, `MaaAgentBinary/` -> `native/bin/`).
2. Renames the embedded Python executable (`python.exe` -> `dh-worker.exe`), removes
   unused GUI stubs (`pythonw.exe`), renames `python3XX.zip` -> `dh_stdlib.dat` and
   `python3XX._pth` -> `<renamed_py_dll_stem>._pth`, and writes a neutral
   extensionless entry dispatcher (`runtime/worker.entry`).
3. Renames embedded Python DLLs (`python312.dll`, `python3.dll`) and third-party
   native DLLs (`MaaFramework.dll`, `MaaToolkit.dll`, `MaaAgentClient.dll`,
   `MaaAgentServer.dll`, `MaaUtils.dll`, `Maa*ControlUnit.dll`, `onnxruntime_maa.dll`,
   `opencv_world4_maa.dll`, `fastdeploy_ppocr_maa.dll`, `ViGEmClient.dll`) while
   patching PE Import, Delay-Load Import, Export Name, Export Forwarder tables,
   and exact NUL-terminated `.rdata` dynamic-load stems, stripping invalidated
   Authenticode tables, and recalculating PE checksums.
4. Synthesizes a minimal Windows x64 PE32+ export-forwarder facade DLL
   (`native/dh_engine.dll`) forwarding symbols from core + toolkit + agent-client
   DLLs so upstream dynamic FFI loaders (e.g. `maa-framework-sys`) work unmodified.
5. Patches the staged Python binding loader (`maa/__init__.py` & `maa/library.py`),
   `interface.json`, and `native/integrity.json`.
6. Optionally audits loaded Windows module names via `EnumProcessModules` to prove
   zero runtime/framework keywords leak into process or module names.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
from typing import Mapping


DEFAULT_CONFIG_PATH = Path(__file__).resolve().with_name("runtime-cloak.json")

_PE_SUFFIXES = frozenset({".exe", ".dll", ".pyd"})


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
    prefix: str
    source_python: str
    target_runtime: str
    source_native: str
    target_native: str
    source_agent_binary: str
    target_agent_binary: str
    source_executable: str
    target_executable: str
    remove_executables: tuple[str, ...]
    entry_script: str
    stdlib_archive: str
    agent_args: tuple[str, ...]
    python_dlls: dict[str, str]
    native_dlls: dict[str, str]
    dynamic_load_stems: dict[str, str]
    facade_name: str
    facade_sources: tuple[str, ...]
    audit_forbidden_tokens: tuple[str, ...]


@dataclass(frozen=True)
class CloakReport:
    runtime_dir: Path
    native_dir: Path
    worker_exe: Path
    entry_script: Path
    facade_dll: Path | None
    runtime_pe_patches: int
    native_pe_patches: int
    native_rdata_patches: int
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
    schema_version = raw.get("schema_version")
    if schema_version != 1:
        raise ValueError(f"Unsupported runtime-cloak schema_version: {schema_version!r}")

    dirs = _require_section(raw, "directories")
    worker = _require_section(raw, "worker")
    facade = _require_section(raw, "facade_dll")

    python_dlls = _require_str_dict(raw, "python_dlls")
    native_dlls = _require_str_dict(raw, "native_dlls")
    dynamic_load_stems = _require_str_dict(raw, "dynamic_load_stems")

    for group_name, mapping in (
        ("python_dlls", python_dlls),
        ("native_dlls", native_dlls),
        ("dynamic_load_stems", dynamic_load_stems),
    ):
        for old_name, new_name in mapping.items():
            old_b = old_name.encode("ascii")
            new_b = new_name.encode("ascii")
            if len(new_b) > len(old_b):
                raise ValueError(
                    f"runtime-cloak {group_name}: replacement {new_name!r} ({len(new_b)} B) "
                    f"exceeds original {old_name!r} ({len(old_b)} B)"
                )

    return CloakConfig(
        schema_version=1,
        prefix=_require_str(raw, "prefix"),
        source_python=_require_str(dirs, "source_python"),
        target_runtime=_require_str(dirs, "target_runtime"),
        source_native=_require_str(dirs, "source_native"),
        target_native=_require_str(dirs, "target_native"),
        source_agent_binary=_require_str(dirs, "source_agent_binary"),
        target_agent_binary=_require_str(dirs, "target_agent_binary"),
        source_executable=_require_str(worker, "source_executable"),
        target_executable=_require_str(worker, "target_executable"),
        remove_executables=_require_str_tuple(worker, "remove_executables"),
        entry_script=_require_str(worker, "entry_script"),
        stdlib_archive=_require_str(worker, "stdlib_archive"),
        agent_args=_require_str_tuple(worker, "agent_args"),
        python_dlls=python_dlls,
        native_dlls=native_dlls,
        dynamic_load_stems=dynamic_load_stems,
        facade_name=_require_str(facade, "name"),
        facade_sources=_require_str_tuple(facade, "sources"),
        audit_forbidden_tokens=_require_str_tuple(raw, "audit_forbidden_tokens"),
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

    # 1. Standard Import Directory (index 1)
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

    # 2. Delay-Load Import Directory (index 13)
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

    # 3. Export Directory (index 0): DLL name + forwarder strings (`OldStem.Symbol`)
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


def build_forwarder_dll_x64(dll_name: str, forwards: list[tuple[str, str]]) -> bytes:
    """Synthesize a minimal Windows x64 PE32+ DLL that export-forwards every symbol.

    `forwards` is an ordered list of `(export_name, "target_stem.export_name")`.
    Duplicate export names keep the first entry; the output Name Pointer Table is
    sorted in ASCII order as required by Windows `GetProcAddress` binary search.
    """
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


def _render_worker_entry(target_native: str) -> str:
    return f'''"""Neutral worker entrypoint generated by build/runtime_cloak.py."""
from __future__ import annotations

import io
import os
from pathlib import Path
import runpy
import sys


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)


def _resolve_root() -> Path:
    configured = os.environ.get("DH_APP_ROOT") or os.environ.get("MAAPETIT_ROOT")
    if configured:
        return Path(configured).resolve()
    exe_root = Path(sys.executable).resolve().parents[1]
    if (exe_root / "interface.json").is_file():
        return exe_root
    return Path.cwd().resolve()


def _resolve_native_dir(root: Path) -> Path | None:
    for raw in (os.environ.get("DH_NATIVE_DIR"), os.environ.get("MAAFW_BINARY_PATH")):
        if raw:
            candidate = Path(raw)
            if candidate.is_dir():
                return candidate
    for name in ({target_native!r}, "maafw"):
        candidate = root / name
        if candidate.is_dir():
            return candidate
    return None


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

    if mode == "--agent":
        from maapetit.agent.main import main as agent_main

        sys.argv = [sys.argv[0], *rest]
        agent_main()
        return 0
    if mode == "--start-game":
        sys.argv = [sys.argv[0], *rest]
        runpy.run_module("maapetit.agent.start_game", run_name="__main__")
        return 0
    if mode == "--story-auction":
        sys.argv = [sys.argv[0], *rest]
        runpy.run_module("maapetit.agent.story_auction", run_name="__main__")
        return 0
    if mode == "--task-video":
        sys.argv = [sys.argv[0], *rest]
        runpy.run_module("maapetit.agent.task_video", run_name="__main__")
        return 0

    sys.stderr.write(f"Unknown worker mode: {{mode}}\\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _patch_maa_python_binding(site_packages: Path, config: CloakConfig) -> None:
    maa_pkg = site_packages / "maa"
    if not maa_pkg.is_dir():
        return

    init_py = maa_pkg / "__init__.py"
    if init_py.is_file():
        init_py.write_text(
            f"""import os
from pathlib import Path
import sys

from .library import Library

_env_path = os.environ.get("DH_NATIVE_DIR") or os.environ.get("MAAFW_BINARY_PATH")
if _env_path:
    _path = Path(_env_path)
else:
    _candidates = (
        Path(sys.executable).resolve().parents[1] / {config.target_native!r},
        Path.cwd() / {config.target_native!r},
        Path(__file__).parent / "bin",
    )
    _path = next((item for item in _candidates if item.is_dir()), _candidates[-1])

Library.open(_path, agent_server=False)
""",
            encoding="utf-8",
        )

    library_py = maa_pkg / "library.py"
    if library_py.is_file():
        text = library_py.read_text(encoding="utf-8")
        for orig in ("MaaFramework.dll", "MaaToolkit.dll", "MaaAgentClient.dll", "MaaAgentServer.dll"):
            replacement = config.native_dlls.get(orig)
            if replacement:
                text = text.replace(f'"{orig}"', f'"{replacement}"')
        library_py.write_text(text, encoding="utf-8")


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


def apply_cloak(root: Path, config: CloakConfig | None = None) -> CloakReport:
    """Apply runtime and native DLL name cloaking in-place to a staged Windows x64 directory."""
    cfg = config or load_config()
    root = root.resolve()

    src_runtime = root / cfg.source_python
    dst_runtime = root / cfg.target_runtime
    if src_runtime.is_dir() and src_runtime != dst_runtime:
        if dst_runtime.exists():
            shutil.rmtree(dst_runtime)
        src_runtime.rename(dst_runtime)

    src_native = root / cfg.source_native
    dst_native = root / cfg.target_native
    if src_native.is_dir() and src_native != dst_native:
        if dst_native.exists():
            shutil.rmtree(dst_native)
        src_native.rename(dst_native)

    # 1. Cloak embedded Python runtime directory
    runtime_pe_patches = 0
    if dst_runtime.is_dir():
        for removable in cfg.remove_executables:
            (dst_runtime / removable).unlink(missing_ok=True)

        src_exe = dst_runtime / cfg.source_executable
        dst_exe = dst_runtime / cfg.target_executable
        if src_exe.is_file() and src_exe != dst_exe:
            src_exe.rename(dst_exe)

        # Rename stdlib zip archive (python3XX.zip -> dh_stdlib.dat) and ._pth
        zip_files = sorted(dst_runtime.glob("python3*.zip"))
        pth_files = sorted(dst_runtime.glob("python3*._pth"))
        if zip_files:
            zip_files[0].rename(dst_runtime / cfg.stdlib_archive)

        # Determine renamed main Python DLL stem for `._pth`
        renamed_py_dll_stem: str | None = None
        for old_dll, new_dll in cfg.python_dlls.items():
            candidate = dst_runtime / old_dll
            if candidate.is_file():
                candidate.rename(dst_runtime / new_dll)
            if old_dll.lower().startswith("python3") and old_dll.lower() != "python3.dll":
                renamed_py_dll_stem = Path(new_dll).stem

        if pth_files and renamed_py_dll_stem:
            pth_content = f"{cfg.stdlib_archive}\n.\nLib/site-packages\nimport site\n"
            for old_pth in pth_files:
                old_pth.unlink(missing_ok=True)
            (dst_runtime / f"{renamed_py_dll_stem}._pth").write_text(pth_content, encoding="utf-8")

        # Patch PE import/delay-import/export/forwarder tables for all binaries in runtime/
        for binary in sorted(dst_runtime.rglob("*")):
            if binary.is_file() and not binary.is_symlink() and binary.suffix.lower() in _PE_SUFFIXES:
                runtime_pe_patches += patch_pe_dll_names(binary, cfg.python_dlls)

        # Write neutral extensionless worker entrypoint
        entry_path = dst_runtime / cfg.entry_script
        entry_path.write_text(_render_worker_entry(cfg.target_native), encoding="utf-8")

        # Patch staged Python MaaFramework loader to use cloaked native dir & DLL names
        _patch_maa_python_binding(dst_runtime / "Lib" / "site-packages", cfg)
    else:
        dst_exe = dst_runtime / cfg.target_executable
        entry_path = dst_runtime / cfg.entry_script

    # 2. Cloak third-party native DLL directory
    native_pe_patches = 0
    native_rdata_patches = 0
    facade_path: Path | None = None
    facade_exports = 0
    if dst_native.is_dir():
        old_agent_bin = dst_native / cfg.source_agent_binary
        new_agent_bin = dst_native / cfg.target_agent_binary
        if old_agent_bin.is_dir() and old_agent_bin != new_agent_bin:
            if new_agent_bin.exists():
                shutil.rmtree(new_agent_bin)
            old_agent_bin.rename(new_agent_bin)

        for old_dll, new_dll in cfg.native_dlls.items():
            candidate = dst_native / old_dll
            if candidate.is_file():
                candidate.rename(dst_native / new_dll)

        for binary in sorted(dst_native.glob("*.dll")):
            if binary.is_file() and not binary.is_symlink():
                native_pe_patches += patch_pe_dll_names(binary, cfg.native_dlls)
                native_rdata_patches += patch_rdata_dynamic_stems(binary, cfg.dynamic_load_stems)

        # Build export-forwarder facade DLL for upstream Rust dynamic loaders
        forwards: list[tuple[str, str]] = []
        for source_dll_name in cfg.facade_sources:
            source_path = dst_native / source_dll_name
            if not source_path.is_file():
                continue
            stem = source_path.stem
            for symbol in read_pe_exports(source_path):
                forwards.append((symbol, f"{stem}.{symbol}"))
        if forwards:
            facade_path = dst_native / cfg.facade_name
            facade_path.write_bytes(build_forwarder_dll_x64(cfg.facade_name, forwards))
            facade_exports = len({sym for sym, _ in forwards})

        _refresh_native_integrity(dst_native)

    _patch_staged_interface(root, cfg)

    return CloakReport(
        runtime_dir=dst_runtime,
        native_dir=dst_native,
        worker_exe=dst_exe,
        entry_script=entry_path,
        facade_dll=facade_path,
        runtime_pe_patches=runtime_pe_patches,
        native_pe_patches=native_pe_patches,
        native_rdata_patches=native_rdata_patches,
        facade_exports=facade_exports,
    )


def verify_cloaked_runtime(root: Path, config: CloakConfig | None = None) -> None:
    """Spawn the cloaked Windows worker and assert zero forbidden module-name leaks."""
    cfg = config or load_config()
    root = root.resolve()
    worker_exe = root / cfg.target_runtime / cfg.target_executable
    entry_script = root / cfg.target_runtime / cfg.entry_script
    native_dir = root / cfg.target_native
    facade_dll = native_dir / cfg.facade_name

    # 1. Verify neutral `--probe` entrypoint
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

    # 2. Verify facade DLL, Win32 control unit, AgentServer DLL, and zero module-name leaks
    server_dll = native_dir / cfg.native_dlls["MaaAgentServer.dll"]
    audit_code = f"""
import ctypes, os, pathlib
from ctypes import wintypes

native_dir = pathlib.Path({str(native_dir)!r})
facade_dll = pathlib.Path({str(facade_dll)!r})
server_dll = pathlib.Path({str(server_dll)!r})
forbidden = {cfg.audit_forbidden_tokens!r}

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.SetDllDirectoryW.argtypes = [wintypes.LPCWSTR]
k32.SetDllDirectoryW.restype = wintypes.BOOL
k32.LoadLibraryExW.argtypes = [wintypes.LPCWSTR, wintypes.HANDLE, wintypes.DWORD]
k32.LoadLibraryExW.restype = wintypes.HMODULE
k32.GetProcAddress.argtypes = [wintypes.HMODULE, ctypes.c_char_p]
k32.GetProcAddress.restype = ctypes.c_void_p
k32.GetCurrentProcess.restype = wintypes.HANDLE

assert k32.SetDllDirectoryW(str(native_dir))
h = k32.LoadLibraryExW(str(facade_dll), None, 0x8)
assert h, f"Failed to load facade DLL: {{ctypes.get_last_error()}}"

for sym in (b"MaaVersion", b"MaaToolkitDesktopWindowFindAll", b"MaaAgentClientCreateV2"):
    assert k32.GetProcAddress(h, sym), f"Missing forwarded symbol {{sym!r}}"

if server_dll.is_file():
    hs = k32.LoadLibraryExW(str(server_dll), None, 0x8)
    assert hs, f"Failed to load server DLL: {{ctypes.get_last_error()}}"
    assert k32.GetProcAddress(hs, b"MaaAgentServerStartUp"), "Missing MaaAgentServerStartUp"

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


def main() -> None:
    parser = argparse.ArgumentParser(description="Apply or verify Windows runtime & DLL name cloaking")
    parser.add_argument("--root", type=Path, required=True, help="Staged Windows release directory")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH, help="Path to runtime-cloak.json")
    parser.add_argument("--verify", action="store_true", help="Run live module-leak audit after cloaking")
    parser.add_argument("--verify-only", action="store_true", help="Only run live module-leak audit")
    args = parser.parse_args()

    cfg = load_config(args.config)
    if not args.verify_only:
        report = apply_cloak(args.root, cfg)
        print(
            f"Runtime cloaked: worker={report.worker_exe.name}, "
            f"runtime_pe_patches={report.runtime_pe_patches}, "
            f"native_pe_patches={report.native_pe_patches}, "
            f"rdata_patches={report.native_rdata_patches}, "
            f"facade_exports={report.facade_exports}"
        )
    if args.verify or args.verify_only:
        verify_cloaked_runtime(args.root, cfg)


if __name__ == "__main__":
    main()
