from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

BUILD_DIR = Path(__file__).resolve().parent.parent / "build"
if str(BUILD_DIR) not in sys.path:
    sys.path.insert(0, str(BUILD_DIR))

import integrity_manifest as gim  # noqa: E402
import runtime_cloak  # noqa: E402


class RuntimeCloakTests(unittest.TestCase):
    def test_default_config_valid_and_length_safe(self) -> None:
        cfg = runtime_cloak.load_config()
        self.assertEqual(cfg.schema_version, 1)
        self.assertEqual(cfg.target_runtime, "runtime")
        self.assertEqual(cfg.target_native, "native")
        self.assertEqual(cfg.target_executable, "dh-worker.exe")
        self.assertEqual(cfg.facade_name, "dh_engine.dll")

        for group in (cfg.python_dlls, cfg.native_dlls, cfg.dynamic_load_stems):
            for old_name, new_name in group.items():
                self.assertLessEqual(
                    len(new_name.encode("ascii")),
                    len(old_name.encode("ascii")),
                    f"{new_name} is longer than {old_name}",
                )
                for token in cfg.audit_forbidden_tokens:
                    self.assertNotIn(
                        token,
                        new_name.lower(),
                        f"Cloaked name {new_name!r} still contains forbidden token {token!r}",
                    )

    def test_build_forwarder_dll_x64_is_valid_pe_and_sorted(self) -> None:
        raw = runtime_cloak.build_forwarder_dll_x64(
            "dh_engine.dll",
            [
                ("ZetaFunc", "dh_core_0001.ZetaFunc"),
                ("AlphaFunc", "dh_tk_0002.AlphaFunc"),
                ("AlphaFunc", "dh_ipc_cli_003.AlphaFunc"),
            ],
        )
        info = runtime_cloak.parse_pe(raw)
        self.assertEqual(info.magic, 0x20B)
        with tempfile.TemporaryDirectory() as tmp:
            dll = Path(tmp) / "dh_engine.dll"
            dll.write_bytes(raw)
            self.assertEqual(runtime_cloak.read_pe_exports(dll), ["AlphaFunc", "ZetaFunc"])

    def test_integrity_manifest_supports_cloaked_windows_layout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, content in {
                "interface.json": b'{"version":"1.0.0"}\n',
                "runtime-manifest.json": b"{}\n",
                "tasks/main.json": b"{}\n",
                "options/Runtime.json": b"{}\n",
                "resource/pipeline/core.json": b"{}\n",
                "native/integrity.json": b"{}\n",
                "native/dh_engine.dll": b"MZ",
                "runtime/dh-worker.exe": b"MZ",
                "runtime/dh_rt_001.dll": b"MZ",
                "runtime/dh_rt_001._pth": b"dh_stdlib.dat\n.\nLib/site-packages\nimport site\n",
                "runtime/dh_stdlib.dat": b"PK\x05\x06",
                "runtime/worker.entry": b"print('ok')\n",
                "runtime/Lib/site-packages/maapetit/agent.py": b"pass\n",
                "DeskHelper.exe": b"MZ",
            }.items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(content)

            manifest = gim.build_manifest(
                root,
                platform="windows-x86_64",
                version="1.0.0",
                client_version="2.7.1",
                commit="abc1234",
            )
            self.assertIn("native/integrity.json", manifest["tier1"])
            self.assertIn("runtime/worker.entry", manifest["tier1"])
            self.assertIn("runtime/dh_rt_001._pth", manifest["tier1"])
            self.assertIn("runtime/Lib/site-packages/maapetit/agent.py", manifest["tier1"])
            self.assertIn("native/dh_engine.dll", manifest["tier2"])
            self.assertIn("runtime/dh-worker.exe", manifest["tier2"])
            watched = {w["dir"]: w for w in manifest["watched_dirs"]}
            self.assertIn("runtime", watched)
            self.assertIn("runtime/Lib/site-packages", watched)
            self.assertIn("runtime/Lib/site-packages/maapetit", watched)

    @unittest.skipUnless(os.name == "nt", "Live PE execution test requires Windows")
    def test_apply_cloak_live_python_runtime_zero_leaks(self) -> None:
        src_py = Path(sys.executable).parent
        if not (src_py / "python312.dll").is_file() or not (src_py / "python3.dll").is_file():
            self.skipTest("Bundled Python 3.12 DLLs not present alongside sys.executable")

        with tempfile.TemporaryDirectory(prefix="cloak_unit_") as tmp:
            stage = Path(tmp)
            py_dir = stage / "python"
            py_dir.mkdir()
            for fname in ("python.exe", "pythonw.exe", "python312.dll", "python3.dll", "vcruntime140.dll", "vcruntime140_1.dll"):
                src = src_py / fname
                if src.is_file():
                    shutil.copy2(src, py_dir / fname)
            if (src_py / "DLLs").is_dir():
                shutil.copytree(src_py / "DLLs", py_dir / "DLLs")
            (py_dir / "python312._pth").write_text("python312.zip\n.\nLib/site-packages\nimport site\n", encoding="utf-8")
            (py_dir / "python312.zip").write_bytes(b"PK\x05\x06" + b"\x00" * 18)
            (stage / "interface.json").write_text(
                json.dumps({"version": "1.0.0", "agent": {"child_exec": "./python/python.exe", "child_args": ["-u", "-m", "maapetit.agent"]}}),
                encoding="utf-8",
            )

            report = runtime_cloak.apply_cloak(stage)
            self.assertTrue(report.worker_exe.is_file())
            self.assertTrue(report.entry_script.is_file())
            self.assertFalse((stage / "python").exists())
            self.assertFalse((stage / "runtime" / "pythonw.exe").exists())
            self.assertFalse((stage / "runtime" / "python312.dll").exists())
            self.assertTrue((stage / "runtime" / "dh_rt_001.dll").is_file())
            self.assertTrue((stage / "runtime" / "dh_stdlib.dat").is_file())
            self.assertGreater(report.runtime_pe_patches, 0)

            staged_iface = json.loads((stage / "interface.json").read_text(encoding="utf-8"))
            self.assertEqual(staged_iface["agent"]["child_exec"], "./runtime/dh-worker.exe")
            self.assertEqual(staged_iface["agent"]["child_args"], ["./runtime/worker.entry", "--agent"])

            # Point ._pth to host Lib so stdlib imports work in this minimal unit fixture.
            (stage / "runtime" / "dh_rt_001._pth").write_text(
                f"dh_stdlib.dat\n.\nDLLs\n{src_py / 'Lib'}\n",
                encoding="utf-8",
            )
            import subprocess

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
