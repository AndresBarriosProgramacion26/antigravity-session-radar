#!/usr/bin/env python3
"""
檔案用途：驗證三件套合成基準腳本之分類準確率、安全閘門保護、Hook 協定與 CLI 輸出。
所在層：單元測試；主要關聯：scripts/benchmark_3piece_harness.py。
"""

import json
import os
import subprocess
import sys
import unittest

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


if __name__ == "__main__":
    unittest.main()
