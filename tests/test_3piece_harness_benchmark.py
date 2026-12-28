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

    def test_hook_fast_path_rejects_empty_invalid_and_non_object_stdout(self) -> None:
        cases = [
            ("", ValueError),
            ("   \n", ValueError),
            ("{not-json", json.JSONDecodeError),
            ("[]", ValueError),
        ]
        for stdout, expected_exc in cases:
            proc = subprocess.CompletedProcess(["python3"], 0, stdout=stdout, stderr="")
            with self.subTest(stdout=stdout), mock.patch.object(bench.subprocess, "run", return_value=proc):
                with self.assertRaises(expected_exc):
                    bench._run_hook_fast_path("dummy_hook.py", "/tmp/anchors", "cid-1", "SessionStart")

    def test_live_sibling_checks_record_errors_and_continue_cleanly(self) -> None:
        cases = [
            ("os_error", OSError("bun not found")),
            ("called_process_error", subprocess.CalledProcessError(1, ["cmd"], stderr="boom detail")),
            ("timeout", subprocess.TimeoutExpired(["cmd"], 15)),
            ("bad_json", subprocess.CompletedProcess(["cmd"], 0, stdout="{invalid", stderr="")),
            ("non_object_json", subprocess.CompletedProcess(["cmd"], 0, stdout="[]", stderr="")),
        ]
        for label, outcome in cases:
            def fake_run(cmd, _outcome=outcome, **kwargs):
                if "anchor.py" in cmd[2]:
                    if isinstance(_outcome, BaseException):
                        raise _outcome
                    return _outcome
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps({"schemaVersion": 1, "relayMode": "idle", "idleReason": "clean"}),
                    stderr="",
                )

            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp, mock.patch.object(
                bench.subprocess, "run", side_effect=fake_run
            ):
                result = bench._run_live_sibling_checks(tmp, "rel/cg", "rel/rl")
                self.assertTrue(result["enabled"])
                self.assertFalse(result["compaction_guard"]["ok"])
                self.assertIn("error", result["compaction_guard"])
                # 確認單一 sibling 例外不會中斷另一個 sibling 的驗證結果。
                self.assertTrue(result["reviewlatch"]["ok"])

        buf = io.StringIO()
        with mock.patch.object(
            bench.subprocess,
            "run",
            side_effect=lambda cmd, **kw: (
                (_ for _ in ()).throw(OSError("missing bun"))
                if "cli.ts" in cmd[2]
                else subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"decision": "stop"} if "Stop" in kw.get("input", "") else {}), stderr="")
            ),
        ), redirect_stdout(buf):
            exit_code = bench.main(
                ["--chains", "2", "--generations", "2", "--iterations", "1", "--reviewlatch-dir", "rel/rl", "--json"]
            )
        self.assertEqual(exit_code, 1)
        report = json.loads(buf.getvalue())
        self.assertFalse(report["ok"])
        self.assertFalse(report["sibling_integration"]["reviewlatch"]["ok"])
        self.assertIn("missing bun", report["sibling_integration"]["reviewlatch"]["error"])

    def test_benchmark_isolates_extra_gate_regex_env(self) -> None:
        key = "AGY_SESSION_RADAR_EXTRA_GATE_REGEX"
        # 預設值設為全匹配正則，若未隔離會讓所有合成會話被誤判為 BLOCKED_GATE。
        with mock.patch.dict(os.environ, {key: ".*"}, clear=False):
            report = bench.run_benchmark(
                bench.HarnessWorkloadConfig(chains=2, generations_per_chain=2, iterations=1)
            )
            self.assertEqual(os.environ.get(key), ".*")
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["layer2_session_radar"]["state_classification_accuracy"], 1.0)

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(key, None)
            bench.run_benchmark(
                bench.HarnessWorkloadConfig(chains=2, generations_per_chain=2, iterations=1)
            )
            self.assertNotIn(key, os.environ)

    def test_classification_accuracy_is_fractional_and_handles_empty_expected(self) -> None:
        cfg = bench.HarnessWorkloadConfig(chains=2, generations_per_chain=2, iterations=1)
        orig_audit = bench.rp.audit_sessions
        orig_build = bench._build_synthetic_workload
        captured_expected = {}

        def capture_expected(*args, **kwargs):
            result = orig_build(*args, **kwargs)
            captured_expected.clear()
            captured_expected.update(result[4])
            return result

        def flip_one_expected(*args, **kwargs):
            items, extra = orig_audit(*args, **kwargs)
            flipped = []
            changed = False
            for item in items:
                # 須鎖定 expected_states 內的葉節點，避免翻到未列入評分的已重新啟用父節點。
                if not changed and item.cid in captured_expected and item.category == "DONE":
                    item = mock.Mock(cid=item.cid, category="WAITING_USER")
                    changed = True
                flipped.append(item)
            self.assertTrue(changed, "expected at least one DONE session in expected_states")
            return flipped, extra

        with mock.patch.object(bench, "_build_synthetic_workload", side_effect=capture_expected), mock.patch.object(
            bench.rp, "audit_sessions", side_effect=flip_one_expected
        ), mock.patch.object(bench.rp, "select_targets", return_value=[]):
            report = bench.run_benchmark(cfg)
        l2 = report["layer2_session_radar"]
        self.assertFalse(report["ok"])
        self.assertEqual(len(l2["state_mismatches"]), 1)
        # 驗證單筆錯判時回報 matched/total 分數，而非直接歸零。
        expected_total = len(captured_expected)
        self.assertGreater(l2["state_classification_accuracy"], 0.0)
        self.assertLess(l2["state_classification_accuracy"], 1.0)
        self.assertAlmostEqual(l2["state_classification_accuracy"], (expected_total - 1) / expected_total)

        def empty_expected(*args, **kwargs):
            brain, cfg_root, anchors, convs, _exp, sup, react = orig_build(*args, **kwargs)
            return brain, cfg_root, anchors, convs, {}, sup, react

        with mock.patch.object(bench, "_build_synthetic_workload", side_effect=empty_expected):
            empty_report = bench.run_benchmark(cfg)
        self.assertEqual(empty_report["layer2_session_radar"]["state_classification_accuracy"], 0.0)


if __name__ == "__main__":
    unittest.main()
