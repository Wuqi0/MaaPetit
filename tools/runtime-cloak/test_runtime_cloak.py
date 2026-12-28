from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

TOOL_DIR = Path(__file__).resolve().parent
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import runtime_cloak  # noqa: E402


class StandaloneRuntimeCloakTests(unittest.TestCase):
    def test_example_config_is_valid_and_name_independent(self) -> None:
        cfg = runtime_cloak.load_config()
        self.assertEqual(cfg.schema_version, 1)
        self.assertEqual(cfg.target_runtime, "runtime")
        self.assertEqual(cfg.target_native, "native")
        self.assertEqual(cfg.target_executable, "worker.exe")
        self.assertEqual(cfg.facade_name, "engine.dll")
        self.assertEqual(cfg.versioned_runtime_dll, "rt_core.dll")
        self.assertEqual(cfg.abi_runtime_dll, "rt_abi.dll")
        self.assertTrue(cfg.forbid_original_stems)

    def test_build_forwarder_dll_x64_sorted_and_deduplicated(self) -> None:
        raw = runtime_cloak.build_forwarder_dll_x64(
            "engine.dll",
            [
                ("ZetaCall", "mod_01.ZetaCall"),
                ("AlphaCall", "mod_02.AlphaCall"),
                ("AlphaCall", "mod_03.AlphaCall"),
            ],
        )
        info = runtime_cloak.parse_pe(raw)
        self.assertEqual(info.magic, 0x20B)
        sec_names = [sec[0] for sec in info.sections]
        self.assertEqual(sec_names, [b".text", b".rdata", b".reloc"])
        with tempfile.TemporaryDirectory() as tmp:
            dll = Path(tmp) / "engine.dll"
            dll.write_bytes(raw)
            self.assertEqual(runtime_cloak.read_pe_exports(dll), ["AlphaCall", "ZetaCall"])

    def test_patch_python_dll_loaders_rewrites_nested_parent_bin_fallback(self) -> None:
        cfg = runtime_cloak.load_config()
        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "site-packages"
            sub = sp / "demo_pkg" / "sub"
            sub.mkdir(parents=True)
            target = sub / "__init__.py"
            target.write_text(
                'from pathlib import Path\n'
                'p1 = Path(Path(__file__).parent, "bin")\n'
                'p2 = Path(Path(__file__).parent.parent, "bin")\n'
                'name = "ExampleCore.dll"\n',
                encoding="utf-8",
            )
            patched = runtime_cloak._patch_python_dll_loaders(
                sp, {"ExampleCore.dll": "mod_01.dll"}, cfg
            )
            self.assertEqual(patched, 1)
            rewritten = target.read_text(encoding="utf-8")
            self.assertNotIn('"bin"', rewritten)
            self.assertIn('"mod_01.dll"', rewritten)
            self.assertIn('__import__("os").environ', rewritten)
            self.assertEqual(rewritten.count(cfg.env_native_var), 4)

    def test_iter_exact_cstr_positions_matches_offset_zero_and_rejects_substrings(self) -> None:
        chunk = b"alpha.log\x00prefix_alpha.log\x00alpha.log_suffix\x00alpha.log"
        positions = runtime_cloak._iter_exact_cstr_positions(chunk, b"alpha.log")
        self.assertEqual(positions, [0, len(chunk) - len(b"alpha.log")])

    def test_structural_facade_selection_excludes_overlapping_and_plugins(self) -> None:
        paths = [
            Path("CoreLib.dll"),
            Path("ToolLib.dll"),
            Path("ClientLib.dll"),
            Path("ServerLib.dll"),
            Path("PluginLib.dll"),
            Path("InferLib.dll"),
        ]
        imports = {
            "CoreLib.dll": {"utils.dll", "inferlib.dll", "img.dll"},
            "ToolLib.dll": {"corelib.dll", "utils.dll"},
            "ClientLib.dll": {"utils.dll"},
            "ServerLib.dll": {"utils.dll"},
            "PluginLib.dll": {"utils.dll"},
            "InferLib.dll": set(),
        }
        exports = {
            "CoreLib.dll": ["ApiVersion", "ApiTaskCreate", "ApiRun"],
            "ToolLib.dll": ["ApiToolFind", "ApiToolOpen"],
            "ClientLib.dll": ["ApiClientConnect", "ApiClientClose"],
            "ServerLib.dll": ["ApiVersion", "ApiTaskCreate", "ApiRun", "ApiServerStart"],
            "PluginLib.dll": ["ApiPluginCreate", "ApiPluginDestroy"],
            "InferLib.dll": ["OrtGetApiBase"],
        }
        selected = runtime_cloak._select_facade_sources(
            paths, imports, exports, dynamic_plugin_stems={"PluginLib"}
        )
        self.assertEqual(selected, ["CoreLib.dll", "ToolLib.dll", "ClientLib.dll"])

    @unittest.skipUnless(os.name == "nt", "Live PE execution test requires Windows")
    def test_live_python_runtime_cloaking_and_probe(self) -> None:
        src_py = Path(sys.executable).parent
        if not (src_py / "python312.dll").is_file() or not (src_py / "python3.dll").is_file():
            self.skipTest("Bundled Python 3.12 DLLs not present alongside sys.executable")

        with tempfile.TemporaryDirectory(prefix="standalone_cloak_") as tmp:
            stage = Path(tmp)
            py_dir = stage / "python"
            py_dir.mkdir()
            for fname in (
                "python.exe",
                "pythonw.exe",
                "python312.dll",
                "python3.dll",
                "vcruntime140.dll",
                "vcruntime140_1.dll",
            ):
                src = src_py / fname
                if src.is_file():
                    shutil.copy2(src, py_dir / fname)
            if (src_py / "DLLs").is_dir():
                shutil.copytree(src_py / "DLLs", py_dir / "DLLs")
            # Also stage a nested site-packages DLL whose filename contains a forbidden token
            sp_pkg = py_dir / "Lib" / "site-packages" / "demo_pkg"
            sp_pkg.mkdir(parents=True)
            shutil.copy2(src_py / "python312.dll", sp_pkg / "python_vendor_helper.dll")
            (py_dir / "python312._pth").write_text(
                "python312.zip\n.\nLib/site-packages\nimport site\n", encoding="utf-8"
            )
            (py_dir / "python312.zip").write_bytes(b"PK\x05\x06" + b"\x00" * 18)

            report = runtime_cloak.apply_cloak(
                stage,
                source_python="python",
                source_native="libs",
                worker_modes={"--demo": "demo_pkg.app:run"},
            )
            self.assertTrue(report.worker_exe.is_file())
            self.assertEqual(report.worker_exe.name, "worker.exe")
            self.assertFalse((stage / "python").exists())
            self.assertFalse((stage / "runtime" / "pythonw.exe").exists())
            self.assertTrue((stage / "runtime" / "rt_core.dll").is_file())
            self.assertTrue((stage / "runtime" / "rt_abi.dll").is_file())
            self.assertTrue((stage / "runtime" / "stdlib.dat").is_file())
            self.assertGreater(report.runtime_pe_patches, 0)
            self.assertGreater(report.version_info_patches, 0)

            ver_exe = runtime_cloak.read_pe_version_info(report.worker_exe)
            ver_core = runtime_cloak.read_pe_version_info(stage / "runtime" / "rt_core.dll")
            for info_map in (ver_exe, ver_core):
                joined = " ".join(info_map.values()).lower()
                self.assertNotIn("python", joined, f"VersionInfo still leaked python: {info_map}")
            self.assertEqual(ver_exe.get("OriginalFilename"), "worker.exe")
            self.assertEqual(ver_core.get("OriginalFilename"), "rt_core.dll")
            self.assertEqual(runtime_cloak.read_pe_fixed_version(report.worker_exe), (1, 0, 0, 0))
            self.assertEqual(
                runtime_cloak.read_pe_fixed_version(stage / "runtime" / "rt_core.dll"),
                (1, 0, 0, 0),
            )
            for pyd in sorted((stage / "runtime" / "DLLs").glob("*.pyd")):
                ver_pyd = runtime_cloak.read_pe_version_info(pyd)
                joined_pyd = " ".join(ver_pyd.values()).lower()
                self.assertNotIn("python", joined_pyd, f"PYD VersionInfo leaked python in {pyd.name}: {ver_pyd}")
                fixed_pyd = runtime_cloak.read_pe_fixed_version(pyd)
                if fixed_pyd is not None:
                    self.assertEqual(fixed_pyd, (1, 0, 0, 0))
            ver_sp_dll = runtime_cloak.read_pe_version_info(
                stage / "runtime" / "Lib" / "site-packages" / "demo_pkg" / "python_vendor_helper.dll"
            )
            self.assertNotIn("python", " ".join(ver_sp_dll.values()).lower())
            self.assertEqual(ver_sp_dll.get("OriginalFilename"), "")
            self.assertEqual(ver_sp_dll.get("InternalName"), "")

            (stage / "runtime" / "rt_core._pth").write_text(
                f"stdlib.dat\n.\nDLLs\n{src_py / 'Lib'}\n",
                encoding="utf-8",
            )
            probe = subprocess.run(
                [str(report.worker_exe), "-X", "utf8", str(report.entry_script), "--probe"],
                cwd=stage,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(probe.returncode, 0, probe.stderr)
            self.assertEqual(probe.stdout.strip(), "OK")

            utf8_check = subprocess.run(
                [str(report.worker_exe), "-X", "utf8", "-c", "import sys; print(sys.flags.utf8_mode)"],
                cwd=stage,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(utf8_check.returncode, 0, utf8_check.stderr)
            self.assertEqual(utf8_check.stdout.strip(), "1")


if __name__ == "__main__":
    unittest.main()
