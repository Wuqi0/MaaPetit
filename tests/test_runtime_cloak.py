from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
for extra in (REPO_ROOT / "build", REPO_ROOT / "tools" / "runtime-cloak"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import integrity_manifest as gim  # noqa: E402
import runtime_cloak  # noqa: E402


class RepoRuntimeCloakIntegrationTests(unittest.TestCase):
    def test_repo_cloak_config_contains_zero_framework_or_brand_leaks(self) -> None:
        config_path = REPO_ROOT / "build" / "runtime-cloak.json"
        raw_lower = config_path.read_text(encoding="utf-8").lower()
        for forbidden in ("maa", "petit", "deskhelper"):
            self.assertNotIn(forbidden, raw_lower)

        cfg = runtime_cloak.load_config(config_path)
        self.assertEqual(cfg.target_runtime, "runtime")
        self.assertEqual(cfg.target_native, "native")
        self.assertEqual(cfg.target_executable, "worker.exe")
        self.assertEqual(cfg.facade_name, "engine.dll")

    def test_standalone_tool_directory_contains_zero_project_or_vendor_references(self) -> None:
        tool_dir = REPO_ROOT / "tools" / "runtime-cloak"
        for path in sorted(tool_dir.rglob("*")):
            if path.is_file() and path.suffix in {".py", ".json", ".md", ".toml"}:
                content = path.read_text(encoding="utf-8").lower()
                for forbidden in ("maa", "petit", "deskhelper", "onnx", "opencv", "vigem"):
                    self.assertNotIn(
                        forbidden, content, f"Unexpected {forbidden!r} reference in {path.name}"
                    )

    def test_integrity_manifest_supports_neutral_cloaked_windows_layout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, content in {
                "interface.json": b'{"version":"1.0.0"}\n',
                "runtime-manifest.json": b"{}\n",
                "tasks/main.json": b"{}\n",
                "options/Runtime.json": b"{}\n",
                "resource/pipeline/core.json": b"{}\n",
                "native/integrity.json": b"{}\n",
                "native/engine.dll": b"MZ",
                "native/infer_rt.dll": b"MZ",
                "native/mod_01.dll": b"MZ",
                "runtime/worker.exe": b"MZ",
                "runtime/rt_core.dll": b"MZ",
                "runtime/rt_core._pth": b"stdlib.dat\n.\nLib/site-packages\nimport site\n",
                "runtime/stdlib.dat": b"PK\x05\x06",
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
            self.assertIn("runtime/rt_core._pth", manifest["tier1"])
            self.assertIn("native/engine.dll", manifest["tier2"])
            self.assertIn("runtime/worker.exe", manifest["tier2"])

    @unittest.skipUnless(os.name == "nt", "Live PE execution test requires Windows")
    def test_repo_config_cloaks_runtime_and_rewrites_interface(self) -> None:
        src_py = Path(sys.executable).parent
        if not (src_py / "python312.dll").is_file() or not (src_py / "python3.dll").is_file():
            self.skipTest("Bundled Python 3.12 DLLs not present alongside sys.executable")

        cfg = runtime_cloak.load_config(REPO_ROOT / "build" / "runtime-cloak.json")
        with tempfile.TemporaryDirectory(prefix="cloak_repo_int_") as tmp:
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
            (stage / "interface.json").write_text(
                json.dumps({"version": "1.0.0", "agent": {"child_exec": "./python/python.exe", "child_args": ["-u", "-m", "demo"]}}),
                encoding="utf-8",
            )

            report = runtime_cloak.apply_cloak(
                stage,
                cfg,
                source_python="python",
                source_native="maafw",
                worker_modes={"--agent": "demo.main:main"},
            )
            self.assertEqual(report.worker_exe.name, "worker.exe")
            self.assertTrue((stage / "runtime" / "rt_core.dll").is_file())
            self.assertTrue((stage / "runtime" / "rt_abi.dll").is_file())
            self.assertTrue((stage / "runtime" / "stdlib.dat").is_file())

            staged_iface = json.loads((stage / "interface.json").read_text(encoding="utf-8"))
            self.assertEqual(staged_iface["agent"]["child_exec"], "./runtime/worker.exe")
            self.assertEqual(
                staged_iface["agent"]["child_args"],
                ["-X", "utf8", "./runtime/worker.entry", "--agent"],
            )

            ver_exe = runtime_cloak.read_pe_version_info(report.worker_exe)
            self.assertNotIn("python", " ".join(ver_exe.values()).lower())
            self.assertEqual(ver_exe.get("FileVersion"), "1.0.0")
            self.assertEqual(ver_exe.get("ProductVersion"), "1.0.0")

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

    def test_start_game_prefers_bundled_native_over_stale_maafw_env(self) -> None:
        src_dir = str(REPO_ROOT / "src")
        if src_dir not in sys.path:
            sys.path.insert(0, src_dir)
        from maapetit.agent import start_game

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            native_dir = root / "native"
            stale_dir = root / "stale_maafw"
            native_dir.mkdir()
            stale_dir.mkdir()

            orig_root = start_game.ROOT
            orig_app_native = os.environ.pop("APP_NATIVE_DIR", None)
            orig_maafw = os.environ.get("MAAFW_BINARY_PATH")
            try:
                start_game.ROOT = root
                os.environ["MAAFW_BINARY_PATH"] = str(stale_dir)
                resolved = start_game._configure_maafw_dir()
                self.assertEqual(resolved, native_dir)
                self.assertEqual(os.environ.get("APP_NATIVE_DIR"), str(native_dir))
                self.assertNotIn("MAAFW_BINARY_PATH", os.environ)
            finally:
                start_game.ROOT = orig_root
                os.environ.pop("APP_NATIVE_DIR", None)
                if orig_app_native is not None:
                    os.environ["APP_NATIVE_DIR"] = orig_app_native
                if orig_maafw is not None:
                    os.environ["MAAFW_BINARY_PATH"] = orig_maafw
                else:
                    os.environ.pop("MAAFW_BINARY_PATH", None)

    def test_worker_entry_propagates_integer_exit_code(self) -> None:
        cloak_dir = str(REPO_ROOT / "tools" / "runtime-cloak")
        if cloak_dir not in sys.path:
            sys.path.insert(0, cloak_dir)
        import runtime_cloak

        cfg = runtime_cloak.load_config(REPO_ROOT / "build" / "runtime-cloak.json")
        entry_source = runtime_cloak._render_worker_entry(
            cfg,
            {"--benchmark": "fake_bench:main"},
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            entry_path = root / "worker.entry"
            entry_path.write_text(entry_source, encoding="utf-8")
            (root / "fake_bench.py").write_text(
                "import sys\ndef main():\n    arg = sys.argv[1] if len(sys.argv) > 1 else '0'\n    return None if arg == 'none' else int(arg)\n",
                encoding="utf-8",
            )
            env = {**os.environ, "PYTHONPATH": str(root)}
            for arg, expected in [("0", 0), ("1", 1), ("2", 2), ("none", 0)]:
                res = subprocess.run(
                    [sys.executable, str(entry_path), "--benchmark", arg],
                    cwd=root,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(res.returncode, expected, f"arg={arg} stderr={res.stderr}")


if __name__ == "__main__":
    unittest.main()
