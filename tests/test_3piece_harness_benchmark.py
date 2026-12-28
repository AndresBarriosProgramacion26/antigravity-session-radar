#!/usr/bin/env python3
"""
檔案用途：驗證三件套合成基準腳本之分類準確率、安全閘門保護、Hook 協定與 CLI 輸出。
所在層：單元測試；主要關聯：scripts/benchmark_3piece_harness.py。
"""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

SCRIPT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import benchmark_3piece_harness as bench  # noqa: E402


class ThreePieceHarnessBenchmarkTests(unittest.TestCase):
    def test_synthetic_benchmark_passes_all_invariants(self) -> None:
        report = bench.run_benchmark(
            bench.HarnessWorkloadConfig(chains=10, generations_per_chain=4, iterations=2)
        )
        self.assertTrue(report["ok"], report)
        self.assertTrue(report["synthetic"])
        self.assertEqual(report["workload"]["total_conversations"], 46)
        self.assertNotIn("layer1_compaction_guard", report)
        self.assertFalse(report["layer1_agent_verification_skills"]["executed_here"])
        adapter = report["optional_compaction_guard_adapter"]
        self.assertTrue(adapter["five_section_contract_valid"])
        self.assertEqual(adapter["relays_written"], 30)
        l2 = report["layer2_session_radar"]
        self.assertEqual(l2["state_classification_accuracy"], 1.0)
        self.assertEqual(l2["state_mismatches"], {})
        self.assertEqual(l2["superseded_leaks"], [])
        self.assertEqual(l2["reactivated_parents_preserved"], 1)
        self.assertTrue(l2["protected_gates_excluded"])
        self.assertEqual(l2["stop_hook_protojson"], {"decision": "stop"})
        self.assertEqual(l2["session_start_hook_protojson"], {})
        self.assertLess(l2["scan_latency_p95_ms"], 1000.0)
        l3 = report["layer3_reviewlatch"]
        self.assertEqual(l3["passed"], l3["total"])

    def test_cli_json_and_markdown_modes(self) -> None:
        script = os.path.join(SCRIPT_DIR, "benchmark_3piece_harness.py")
        json_proc = subprocess.run(
            [sys.executable, "-B", script, "--chains", "4", "--generations", "3", "--iterations", "1", "--json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        parsed = json.loads(json_proc.stdout)
        self.assertTrue(parsed["ok"])
        md_proc = subprocess.run(
            [sys.executable, "-B", script, "--chains", "4", "--generations", "3", "--iterations", "1"],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        self.assertIn("Synthetic 3-Piece Harness Benchmark", md_proc.stdout)
        self.assertIn("PASS", md_proc.stdout)

    def test_relative_sibling_dirs_resolved_before_cwd_change(self) -> None:
        rel_cg = os.path.join("checkouts", "compaction-guard")
        rel_rl = os.path.join("checkouts", "reviewlatch")
        abs_cg = os.path.abspath(rel_cg)
        abs_rl = os.path.abspath(rel_rl)
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            if "anchor.py" in cmd[2]:
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"ok": True, "revision": "rev-1"}), stderr="")
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"schemaVersion": 1, "relayMode": "idle", "idleReason": "clean"}),
                stderr="",
            )

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(bench.subprocess, "run", side_effect=fake_run):
            result = bench._run_live_sibling_checks(tmp, rel_cg, rel_rl)

        self.assertTrue(result["enabled"])
        self.assertTrue(result["compaction_guard"]["ok"])
        self.assertTrue(result["reviewlatch"]["ok"])
        self.assertEqual(calls[0][0][2], os.path.join(abs_cg, "scripts", "anchor.py"))
        rl_cmd, rl_kwargs = calls[1]
        # 驗證切換 cwd 前已先轉成絕對路徑，避免 reviewlatch 參數被重複前綴。
        self.assertEqual(rl_kwargs["cwd"], abs_rl)
        self.assertEqual(rl_cmd[2], os.path.join(abs_rl, "src", "cli.ts"))
        self.assertEqual(rl_cmd[rl_cmd.index("--snapshot") + 1], os.path.join(abs_rl, "examples", "ready.json"))
        self.assertEqual(rl_cmd[rl_cmd.index("--config") + 1], os.path.join(abs_rl, "examples", "reviewlatch.json"))

    def test_failed_sibling_check_propagates_to_overall_ok_and_exit_code(self) -> None:
        cases = [
            {"enabled": True, "compaction_guard": {"ok": False, "revision": None, "latency_ms": 1.0}},
            {"enabled": True, "reviewlatch": {"ok": False, "relayMode": None, "idleReason": None, "latency_ms": 1.0}},
            {
                "enabled": True,
                "compaction_guard": {"ok": True, "revision": "rev-1", "latency_ms": 1.0},
                "reviewlatch": {"ok": False, "relayMode": None, "idleReason": None, "latency_ms": 1.0},
            },
            {"enabled": True},
        ]
        cfg = bench.HarnessWorkloadConfig(chains=2, generations_per_chain=2, iterations=1)
        for sib in cases:
            with self.subTest(sib=sib), mock.patch.object(bench, "_run_live_sibling_checks", return_value=sib):
                report = bench.run_benchmark(cfg)
                self.assertFalse(report["ok"], report)

        passing = {
            "enabled": True,
            "compaction_guard": {"ok": True, "revision": "rev-1", "latency_ms": 1.0},
            "reviewlatch": {"ok": True, "relayMode": "idle", "idleReason": "clean", "latency_ms": 1.0},
        }
        with mock.patch.object(bench, "_run_live_sibling_checks", return_value=passing):
            self.assertTrue(bench.run_benchmark(cfg)["ok"])

        buf = io.StringIO()
        with mock.patch.object(bench, "_run_live_sibling_checks", return_value=cases[1]), redirect_stdout(buf):
            exit_code = bench.main(
                ["--chains", "2", "--generations", "2", "--iterations", "1", "--reviewlatch-dir", "rel/rl", "--json"]
            )
        self.assertEqual(exit_code, 1)
        self.assertFalse(json.loads(buf.getvalue())["ok"])

    def test_reviewlatch_error_payload_with_schema_version_fails(self) -> None:
        def fake_run(cmd, **kwargs):
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"schemaVersion": 1, "error": "invalid"}),
                stderr="",
            )

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(bench.subprocess, "run", side_effect=fake_run):
            result = bench._run_live_sibling_checks(tmp, None, "checkouts/reviewlatch")

        self.assertTrue(result["enabled"])
        self.assertFalse(result["reviewlatch"]["ok"])


if __name__ == "__main__":
    unittest.main()
