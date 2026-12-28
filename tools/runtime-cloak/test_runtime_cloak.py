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
        with tempfile.TemporaryDirectory() as tmp:
            dll = Path(tmp) / "engine.dll"
            dll.write_bytes(raw)
            self.assertEqual(runtime_cloak.read_pe_exports(dll), ["AlphaCall", "ZetaCall"])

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

            (stage / "runtime" / "rt_core._pth").write_text(
                f"stdlib.dat\n.\nDLLs\n{src_py / 'Lib'}\n",
                encoding="utf-8",
            )
            probe = subprocess.run(
                [str(report.worker_exe), str(report.entry_script), "--probe"],
                cwd=stage,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(probe.returncode, 0, probe.stderr)
            self.assertEqual(probe.stdout.strip(), "OK")


if __name__ == "__main__":
    unittest.main()
