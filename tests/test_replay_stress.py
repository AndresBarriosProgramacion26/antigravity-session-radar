#!/usr/bin/env python3
"""
檔案用途：針對 Replay / Relay 狀態機與 transcript 掃描器進行高壓邊界測試。
涵蓋毀損與截斷 JSONL、亂序與未來偏差時間戳、孤兒鎖檔與未清理交易檔、
10-20 跳多代交接鏈、純循環防全滅、父對話封存邊界、畸形 metadata 與 180 筆合成對話突波。
所有 ID、標題、路徑與內容皆為虛構合成資料。
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import random
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

SCRIPT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
sys.path.insert(0, SCRIPT_DIR)

import resume_paused as rp  # noqa: E402

HOOK_PY = os.path.join(SCRIPT_DIR, "auto_archive_hook.py")


def _transcript_path(brain_root: str, cid: str) -> str:
    log_dir = os.path.join(brain_root, cid, ".system_generated", "logs")
    os.makedirs(log_dir, exist_ok=True)
    return os.path.join(log_dir, "transcript.jsonl")


def _write_transcript(brain_root: str, cid: str, events: list) -> None:
    with open(_transcript_path(brain_root, cid), "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")


def _write_raw_transcript(brain_root: str, cid: str, raw_bytes: bytes) -> None:
    with open(_transcript_path(brain_root, cid), "wb") as f:
        f.write(raw_bytes)


def _write_json(path: str, payload: object, *, allow_nan: bool = False) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, allow_nan=allow_nan)


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ReplayStateMachineStressTests(unittest.TestCase):
    def test_corrupted_truncated_and_nondict_jsonl_transcripts(self) -> None:
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc).timestamp()
        iso_ok = _iso(now - 600)
        deep_json = ("[" * 2500) + ("]" * 2500)

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)

            # 1. 混合有效事件、截斷行、非 dict JSON、無效 UTF-8、NUL 位元組與超深巢狀 JSON
            raw_mixed = b"\n".join(
                [
                    b"\xef\xbb\xbf" + json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_ok, "content": "start"}).encode("utf-8"),
                    b'{"type": "PLANNER_RESPONSE", "status": "DO',
                    b"[]",
                    b"null",
                    b'"just-a-string"',
                    b"42",
                    b"true",
                    deep_json.encode("utf-8"),
                    b"\xff\xfe\x00not-utf8",
                    b'{"type": 123, "status": ["bad"], "content": {"k": "v"}}',
                    json.dumps(
                        {
                            "type": "USER_INPUT",
                            "source": "USER_EXPLICIT",
                            "created_at": iso_ok,
                            "content": "<USER_REQUEST>  real\n  request  </USER_REQUEST>",
                        }
                    ).encode("utf-8"),
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "model": "synth-model-v1",
                            "content": "### Done\n- All checks green.",
                        }
                    ).encode("utf-8"),
                    b'{"type": "GENERIC", "cont',
                ]
            ) + b"\n"
            _write_raw_transcript(brain, "synth-mixed", raw_mixed)

            # 2. 全部皆為毀損行 -> 不崩潰且歸類為可自動續跑狀態
            _write_raw_transcript(
                brain,
                "synth-all-corrupt",
                b'{"type": "USER_INPUT"\n[truncated\n\xff\xfe\x00\nnull\n123\n',
            )

            # 3. 有效 BLOCKED_GATE 後接截斷尾行 -> 不可因雜訊尾行失去安全閘門保護
            _write_raw_transcript(
                brain,
                "synth-gated-tail-noise",
                b"\n".join(
                    [
                        json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_ok, "content": "ship"}).encode("utf-8"),
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "status": "DONE",
                                "content": "Pending owner approval before merging main.",
                            }
                        ).encode("utf-8"),
                        b'{"type": "GENERIC", "partial',
                    ]
                )
                + b"\n",
            )

            # 4. 空白與純換行 transcript -> 不崩潰
            _write_raw_transcript(brain, "synth-blank", b"\n   \n\t\n")

            convs = [
                {"id": "synth-mixed", "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_ok}},
                {"id": "synth-all-corrupt", "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_ok}},
                {"id": "synth-gated-tail-noise", "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_ok}},
                {"id": "synth-blank", "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_ok}},
            ]
            items, _ = rp.audit_sessions(
                caller_cid="synth-caller",
                brain_root=brain,
                config_root=os.path.join(tmp, "no-cfg"),
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            by_id = {it.cid: it for it in items}
            self.assertEqual(by_id["synth-mixed"].category, "DONE")
            self.assertEqual(by_id["synth-mixed"].last_user_text, "real request")
            self.assertEqual(by_id["synth-mixed"].model, "synth-model-v1")
            self.assertIn(by_id["synth-all-corrupt"].category, rp.AUTO_RESUMABLE_STATES)
            self.assertEqual(by_id["synth-gated-tail-noise"].category, "BLOCKED_GATE")
            self.assertEqual(by_id["synth-blank"].category, "PAUSED_UNSTARTED")

            # 5. auto_archive_hook 遇到畸形/非 dict/超深巢狀 JSON 與錯誤來源仍嚴格輸出 protojson
            skey = rp.session_key_for_cid("synth-hook-src")
            _write_json(os.path.join(anc, ".relays", f"relay-{skey}.json"), ["not-a-dict"])
            env = dict(os.environ, COMPACTION_GUARD_ANCHOR_ROOT=anc)
            for bad_input in ("[]", "null", "123", "{truncated", deep_json):
                proc = subprocess.run(
                    [sys.executable, HOOK_PY],
                    input=bad_input,
                    text=True,
                    capture_output=True,
                    env=env,
                    check=True,
                )
                self.assertEqual(json.loads(proc.stdout), {})

            for event_name, expected in (("Stop", {"decision": "stop"}), ("SessionStart", {})):
                proc = subprocess.run(
                    [sys.executable, HOOK_PY],
                    input=json.dumps({"hookEventName": event_name, "conversationId": "synth-hook-src"}),
                    text=True,
                    capture_output=True,
                    env=env,
                    check=True,
                )
                self.assertEqual(json.loads(proc.stdout), expected)

            # 寫入超深巢狀 relay/binding 檔確認 hook 不崩潰
            with open(os.path.join(anc, ".relays", f"relay-{skey}.json"), "w", encoding="utf-8") as f:
                f.write(deep_json)
            _write_json(os.path.join(anc, ".bindings", f"binding-{skey}.json"), ["bad-binding"])
            stop_proc = subprocess.run(
                [sys.executable, HOOK_PY],
                input=json.dumps({"hookEventName": "Stop", "conversationId": "synth-hook-src"}),
                text=True,
                capture_output=True,
                env=env,
                check=True,
            )
            self.assertEqual(json.loads(stop_proc.stdout), {"decision": "stop"})
            start_proc = subprocess.run(
                [sys.executable, HOOK_PY],
                input=json.dumps({"hookEventName": "SessionStart", "conversationId": "synth-hook-src"}),
                text=True,
                capture_output=True,
                env=env,
                check=True,
            )
            self.assertEqual(json.loads(start_proc.stdout), {})

    def test_out_of_order_and_future_skewed_timestamps(self) -> None:
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc).timestamp()
        t_parent_old = now - 3600
        t_relay = now - 3000
        t_parent_react = now - 600
        t_future = datetime(2099, 1, 1, 0, 0, 0, tzinfo=timezone.utc).timestamp()

        # parse_iso_epoch 邊界與非字串輸入
        self.assertGreater(rp.parse_iso_epoch("2026-12-28T10:00:00z"), 0.0)
        self.assertGreater(rp.parse_iso_epoch("2026-12-28T10:00:00.123456+08:00"), 0.0)
        self.assertEqual(rp.parse_iso_epoch("2026-13-45T99:99:99Z"), 0.0)
        self.assertEqual(rp.parse_iso_epoch("2026-12-28T10:00:00+99:00"), 0.0)
        for non_str in (None, 123, [], {}, True):
            self.assertEqual(rp.parse_iso_epoch(non_str), 0.0)
        self.assertLess(rp.parse_iso_epoch("1969-12-31T23:59:59Z"), 0.0)
        self.assertIsInstance(rp.parse_iso_epoch("0001-01-01T00:00:00Z"), float)
        self.assertIsInstance(rp.parse_iso_epoch("9999-12-31T23:59:59Z"), float)

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)

            # 1. 亂序 USER_INPUT：較晚寫入的舊時間戳與缺失時間戳不得覆蓋最新請求
            _write_transcript(
                brain,
                "synth-ooo",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(now - 100), "content": "newest"},
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(now - 5000), "content": "stale-late-write"},
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "bad-ts", "content": "broken-ts"},
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "1969-12-31T23:59:59Z", "content": "pre-epoch"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "### Done\n- ok"},
                ],
            )
            ts_ooo = rp.inspect_transcript(brain, "synth-ooo")
            self.assertAlmostEqual(ts_ooo.last_user_epoch, now - 100, places=0)
            self.assertEqual(ts_ooo.last_user_text, "newest")

            # 2. 子對話時鐘嚴重偏未來：不得壓制後來在正常時間重啟的父對話
            _write_json(
                os.path.join(anc, ".relays", "r_skew_child.json"),
                {"source_cid": "p-skew-child", "spawned_cid": "c-skew-child", "created_at": t_relay},
            )
            _write_transcript(
                brain,
                "p-skew-child",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(t_parent_react), "content": "back"}],
            )
            _write_transcript(
                brain,
                "c-skew-child",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(t_future), "content": "skewed"}],
            )

            # 3. relay.created_at 嚴重偏未來：audit、find_superseded 與 worker 皆必須 fail-closed
            _write_json(
                os.path.join(anc, ".relays", "r_skew_rel.json"),
                {"source_cid": "p-skew-rel", "spawned_cid": "c-normal", "created_at": t_future},
            )
            skey_sr = rp.session_key_for_cid("p-skew-rel")
            _write_json(
                os.path.join(anc, ".relays", f"relay-{skey_sr}.json"),
                {"source_cid": "p-skew-rel", "spawned_cid": "c-normal", "created_at": t_future},
            )
            _write_transcript(
                brain,
                "p-skew-rel",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(t_parent_old), "content": "orig"}],
            )
            _write_transcript(
                brain,
                "c-normal",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(t_relay), "content": "normal"}],
            )

            # 4. 未來偏差的 lineage 兄弟節點不得消滅正常兄弟（含無 transcript 的節點）
            convs = [
                {"id": "synth-ooo", "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(now - 100)}},
                {"id": "p-skew-child", "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(t_parent_react)}},
                {"id": "c-skew-child", "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(t_future)}},
                {"id": "p-skew-rel", "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(t_parent_old)}},
                {"id": "c-normal", "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(t_relay)}},
                {
                    "id": "lin-real-no-ts",
                    "metadata": {"createTime": _iso(t_parent_old), "tags": ["lineage:lin-skew"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(t_parent_old)},
                },
                {
                    "id": "lin-future-tip",
                    "metadata": {"createTime": _iso(t_future), "tags": ["lineage:lin-skew"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(t_future)},
                },
            ]

            sup = rp.find_superseded_conversations(
                caller_cid="synth-caller",
                brain_root=brain,
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            self.assertEqual(sup, [])

            for weird_age in (float("nan"), float("inf"), float("-inf"), -1.0, 0.0):
                items, stats = rp.audit_sessions(
                    caller_cid="synth-caller",
                    brain_root=brain,
                    config_root=os.path.join(tmp, "no-cfg"),
                    anchor_root=anc,
                    conversations=convs,
                    now_epoch=now,
                    max_age_hours=weird_age,
                )
                ids = {it.cid for it in items}
                self.assertEqual(stats["age_skipped"], 0)
                self.assertIn("p-skew-child", ids)
                self.assertIn("p-skew-rel", ids)
                self.assertIn("lin-real-no-ts", ids)
                self.assertIn("lin-future-tip", ids)

            res_future = rp.archive_after_stop_worker(
                "p-skew-rel",
                "c-normal",
                brain_root=brain,
                anchor_root=anc,
                now_epoch=now,
            )
            self.assertEqual(res_future, {"ok": False, "reason": "FUTURE_SUPERSESSION_TIMESTAMP"})

    def test_default_clock_future_skew_protection_without_override(self) -> None:
        # 刻意不傳入 now_epoch 亦不覆寫 time.time，直接驗證正式路徑（CLI / Hook）對未來時間戳的防護
        t_parent_old = datetime(2026, 12, 26, 10, 0, 0, tzinfo=timezone.utc).timestamp()
        t_relay = datetime(2026, 12, 26, 10, 10, 0, tzinfo=timezone.utc).timestamp()
        t_parent_react = datetime(2026, 12, 26, 10, 30, 0, tzinfo=timezone.utc).timestamp()
        t_future = datetime(2099, 1, 1, 0, 0, 0, tzinfo=timezone.utc).timestamp()

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)

            # 1. relay.created_at 在 2099 年
            skey_rel = rp.session_key_for_cid("p-future-rel")
            _write_json(
                os.path.join(anc, ".relays", f"relay-{skey_rel}.json"),
                {"source_cid": "p-future-rel", "spawned_cid": "c-ok", "created_at": t_future},
            )
            _write_transcript(
                brain,
                "p-future-rel",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(t_parent_old), "content": "orig"}],
            )

            # 2. 正常 relay，但子對話 transcript 在 2099 年且父對話已在正常時間重啟
            skey_child = rp.session_key_for_cid("p-future-child")
            _write_json(
                os.path.join(anc, ".relays", f"relay-{skey_child}.json"),
                {"source_cid": "p-future-child", "spawned_cid": "c-future", "created_at": t_relay},
            )
            _write_transcript(
                brain,
                "p-future-child",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(t_parent_react), "content": "back"}],
            )
            _write_transcript(
                brain,
                "c-future",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(t_future), "content": "skewed"}],
            )

            convs = [
                {"id": "p-future-rel", "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(t_parent_old)}},
                {"id": "c-ok", "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(t_relay)}},
                {"id": "p-future-child", "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(t_parent_react)}},
                {"id": "c-future", "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(t_future)}},
                {
                    "id": "lin-normal",
                    "metadata": {"createTime": _iso(t_parent_old), "tags": ["lineage:lin-default-clock"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(t_parent_old)},
                },
                {
                    "id": "lin-future-tip",
                    "metadata": {"createTime": _iso(t_future), "tags": ["lineage:lin-default-clock"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(t_future)},
                },
            ]

            update_calls: list[dict] = []

            def fake_rpc(method: str, payload: dict, **kwargs):
                cid_arg = payload.get("conversationId")
                if method == "UpdateConversation":
                    update_calls.append(payload)
                    return {"conversation": {"id": cid_arg, "annotations": {"archived": True}}}
                if method == "GetConversation":
                    if cid_arg in ("c-ok", "c-future"):
                        return {"conversation": {"id": cid_arg, "annotations": {"archived": False}}}
                    return {
                        "conversation": {
                            "id": cid_arg,
                            "annotations": {"archived": False},
                            "state": {"runState": "RUN_STATE_IDLE"},
                        }
                    }
                raise AssertionError(f"unexpected RPC {method}")

            with mock.patch.object(rp, "call_conversation_rpc", side_effect=fake_rpc):
                self.assertEqual(
                    rp.find_superseded_conversations(
                        caller_cid="self",
                        brain_root=brain,
                        anchor_root=anc,
                        conversations=convs,
                    ),
                    [],
                )
                self.assertEqual(
                    rp.archive_superseded_sessions(
                        caller_cid="self",
                        brain_root=brain,
                        anchor_root=anc,
                        conversations=convs,
                    ),
                    [],
                )
                self.assertEqual(
                    rp.archive_after_stop_worker(
                        "p-future-rel",
                        "c-ok",
                        brain_root=brain,
                        anchor_root=anc,
                    ),
                    {"ok": False, "reason": "FUTURE_SUPERSESSION_TIMESTAMP"},
                )
                self.assertEqual(
                    rp.archive_after_stop_worker(
                        "p-future-child",
                        "c-future",
                        brain_root=brain,
                        anchor_root=anc,
                    ),
                    {"ok": False, "reason": "REACTIVATED_BY_USER"},
                )

                # 明確傳入非有限值或 bool 時必須 fail-closed，不得解除上限
                for bad_now in (float("nan"), float("inf"), float("-inf"), True):
                    self.assertEqual(
                        rp.find_superseded_conversations(
                            caller_cid="self",
                            brain_root=brain,
                            anchor_root=anc,
                            conversations=convs,
                            now_epoch=bad_now,  # type: ignore[arg-type]
                        ),
                        [],
                    )
                    self.assertEqual(
                        rp.archive_after_stop_worker(
                            "p-future-rel",
                            "c-ok",
                            brain_root=brain,
                            anchor_root=anc,
                            now_epoch=bad_now,  # type: ignore[arg-type]
                        ),
                        {"ok": False, "reason": "INVALID_NOW_EPOCH"},
                    )

            self.assertEqual(update_calls, [])

    def test_malformed_state_and_annotations_fail_closed_without_archival(self) -> None:
        t_parent_old = datetime(2026, 12, 26, 10, 0, 0, tzinfo=timezone.utc).timestamp()
        t_relay = datetime(2026, 12, 26, 10, 10, 0, tzinfo=timezone.utc).timestamp()

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)

            skey = rp.session_key_for_cid("p-mal")
            _write_json(
                os.path.join(anc, ".relays", f"relay-{skey}.json"),
                {"source_cid": "p-mal", "spawned_cid": "c-ok", "created_at": t_relay},
            )
            skey_bad_child = rp.session_key_for_cid("p-bad-child")
            _write_json(
                os.path.join(anc, ".relays", f"relay-{skey_bad_child}.json"),
                {"source_cid": "p-bad-child", "spawned_cid": "c-bad-ann", "created_at": t_relay},
            )

            # 1. archive_after_stop_worker：畸形 state、runState、annotations（父與子）皆禁止觸發 UpdateConversation
            bad_states = ("corrupt-state", ["RUN_STATE_RUNNING"], [], 123, False, True)
            bad_run_states = ([], False, True, 0, {})
            bad_annotations = ("bad-ann", ["archived"], [], 123, False, True)

            def run_worker_case(child_conv: dict, src_conv: dict) -> tuple[dict, list[dict]]:
                updates: list[dict] = []

                def fake_rpc(method: str, payload: dict, **kwargs):
                    cid_arg = payload.get("conversationId")
                    if method == "UpdateConversation":
                        updates.append(payload)
                        return {"conversation": {"id": cid_arg, "annotations": {"archived": True}}}
                    if method == "GetConversation":
                        return {"conversation": child_conv if cid_arg == "c-ok" else src_conv}
                    raise AssertionError(f"unexpected RPC {method}")

                with mock.patch.object(rp, "call_conversation_rpc", side_effect=fake_rpc):
                    res = rp.archive_after_stop_worker("p-mal", "c-ok", brain_root=brain, anchor_root=anc)
                return res, updates

            ok_child = {"id": "c-ok", "annotations": {"archived": False}}
            for bad_state in bad_states:
                res, updates = run_worker_case(ok_child, {"id": "p-mal", "annotations": {"archived": False}, "state": bad_state})
                self.assertEqual(res, {"ok": False, "reason": "INVALID_SOURCE_STATE"})
                self.assertEqual(updates, [])

            for bad_rs in bad_run_states:
                res, updates = run_worker_case(
                    ok_child,
                    {"id": "p-mal", "annotations": {"archived": False}, "state": {"runState": bad_rs}},
                )
                self.assertEqual(res, {"ok": False, "reason": "INVALID_SOURCE_STATE"})
                self.assertEqual(updates, [])

            for bad_ann in bad_annotations:
                res_src, updates_src = run_worker_case(
                    ok_child,
                    {"id": "p-mal", "annotations": bad_ann, "state": {"runState": "RUN_STATE_IDLE"}},
                )
                self.assertEqual(res_src, {"ok": False, "reason": "INVALID_SOURCE_ANNOTATIONS"})
                self.assertEqual(updates_src, [])

                res_child, updates_child = run_worker_case(
                    {"id": "c-ok", "annotations": bad_ann},
                    {"id": "p-mal", "annotations": {"archived": False}, "state": {"runState": "RUN_STATE_IDLE"}},
                )
                self.assertEqual(res_child, {"ok": False, "reason": "INVALID_CHILD_ANNOTATIONS"})
                self.assertEqual(updates_child, [])

            # 省略欄位或 None / 空字串 runState 仍維持原本預設為 IDLE 的相容行為
            for valid_src in (
                {"id": "p-mal"},
                {"id": "p-mal", "state": None},
                {"id": "p-mal", "state": {}},
                {"id": "p-mal", "state": {"runState": None}},
                {"id": "p-mal", "state": {"runState": ""}},
            ):
                res_ok, updates_ok = run_worker_case(ok_child, valid_src)
                self.assertEqual(res_ok, {"ok": True, "cid": "p-mal", "archived": True, "dry_run": False})
                self.assertEqual(len(updates_ok), 1)

            # 2. find_superseded_conversations / archive_superseded_sessions：畸形父狀態、子 annotations 與 lineage tip 皆 fail-closed
            bad_parent_convs = [
                {"id": "p-mal", "annotations": {"archived": False}, "state": bad_state}
                for bad_state in bad_states
            ] + [
                {"id": "p-mal", "annotations": {"archived": False}, "state": {"runState": bad_rs}}
                for bad_rs in bad_run_states
            ] + [
                {"id": "p-mal", "annotations": bad_ann, "state": {"runState": "RUN_STATE_IDLE"}}
                for bad_ann in bad_annotations
            ]
            for bad_parent in bad_parent_convs:
                convs = [bad_parent, {"id": "c-ok", "state": {"runState": "RUN_STATE_IDLE"}}]
                self.assertEqual(
                    rp.find_superseded_conversations(
                        caller_cid="self",
                        brain_root=brain,
                        anchor_root=anc,
                        conversations=convs,
                    ),
                    [],
                )

            # 子對話 annotations 畸形時不得被列入 active_cids 去壓制／封存父對話
            convs_bad_child = [
                {"id": "p-bad-child", "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(t_parent_old)}},
                {"id": "c-bad-ann", "annotations": "bad-ann", "state": {"runState": "RUN_STATE_IDLE"}},
            ]
            # lineage 較高序號節點 annotations 畸形時不得當選 tip 而導致正常成員被封存
            convs_bad_tip = [
                {
                    "id": "lin-good-member",
                    "metadata": {"createTime": _iso(t_parent_old), "tags": ["lineage:lin-bad-ann"]},
                    "annotations": {"title": "Task · 續 #1"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(t_parent_old)},
                },
                {
                    "id": "lin-bad-tip",
                    "metadata": {"createTime": _iso(t_relay), "tags": ["lineage:lin-bad-ann"]},
                    "annotations": "bad-ann",
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(t_relay)},
                },
            ]
            with mock.patch.object(rp, "call_conversation_rpc", side_effect=AssertionError("must not call RPC")):
                self.assertEqual(
                    rp.archive_superseded_sessions(
                        caller_cid="self",
                        brain_root=brain,
                        anchor_root=anc,
                        conversations=convs_bad_child + convs_bad_tip,
                    ),
                    [],
                )

    def test_stale_lock_files_and_orphaned_operations_journals(self) -> None:
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc).timestamp()
        iso_recent = _iso(now - 300)

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            for sub in (".relays", ".bindings", ".operations", ".locks"):
                os.makedirs(os.path.join(anc, sub), exist_ok=True)

            # 放置過期鎖檔、死 PID 鎖檔、壞 symlink 與同名目錄干擾 glob
            stale_ts = now - 86400 * 30
            for lock_path in (
                os.path.join(anc, ".locks", "relay.lock"),
                os.path.join(anc, ".relays", "stale.json.lock"),
                os.path.join(anc, ".bindings", "orphan.lock"),
                os.path.join(anc, ".operations", "cid-dead.json.lock"),
            ):
                with open(lock_path, "w", encoding="utf-8") as f:
                    f.write("pid=999999\n")
                os.utime(lock_path, (stale_ts, stale_ts))

            os.makedirs(os.path.join(anc, ".relays", "dir-named.json"), exist_ok=True)
            broken_link = os.path.join(anc, ".relays", "broken.json")
            os.symlink(os.path.join(tmp, "does-not-exist.json"), broken_link)

            # 1. 已寫出有效 relay 後當機殘留的孤兒 op 檔 -> 不可把重啟後的父對話永久卡在 PAUSED_PENDING_RELAY
            _write_json(
                os.path.join(anc, ".relays", "r_done_op.json"),
                {
                    "source_cid": "synth-orphan-op",
                    "spawned_cid": "synth-archived-child",
                    "operation_id": "op-completed",
                    "created_at": now - 900,
                },
            )
            _write_json(
                os.path.join(anc, ".operations", "cid-aaa111.json"),
                {
                    "source_cid": "synth-orphan-op",
                    "operation_id": "op-completed",
                    "phase": "writing",
                    "created_at": now - 950,
                },
            )
            _write_transcript(
                brain,
                "synth-orphan-op",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": "check"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "### Done\n- Finished cleanly."},
                ],
            )

            # 2. 真正未完成的交易（無對應 relay）-> 仍須分類為 PAUSED_PENDING_RELAY；多檔併存時取最新 phase
            _write_json(
                os.path.join(anc, ".operations", "cid-zzz-old.json"),
                {"source_cid": "synth-real-pending", "operation_id": "op-live", "phase": "writing", "created_at": now - 600},
            )
            _write_json(
                os.path.join(anc, ".operations", "cid-aaa-new.json"),
                {"source_cid": "synth-real-pending", "operation_id": "op-live", "phase": "dispatching", "updated_at": now - 100},
            )
            _write_transcript(
                brain,
                "synth-real-pending",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": "handoff"}],
            )

            convs = [
                {"id": "synth-orphan-op", "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent}},
                {
                    "id": "synth-archived-child",
                    "annotations": {"archived": True},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent},
                },
                {"id": "synth-real-pending", "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent}},
            ]
            items, _ = rp.audit_sessions(
                caller_cid="synth-caller",
                brain_root=brain,
                config_root=os.path.join(tmp, "no-cfg"),
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            by_id = {it.cid: it for it in items}
            self.assertEqual(by_id["synth-orphan-op"].category, "DONE")
            self.assertEqual(by_id["synth-real-pending"].category, "PAUSED_PENDING_RELAY")
            self.assertIn("dispatching", by_id["synth-real-pending"].reason)

    def test_multi_generation_chains_cycles_and_lineage_edge_cases(self) -> None:
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc).timestamp()
        base = now - 7200

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            convs = []

            # A. 20 跳混合 relay + resumed-from 接力鏈：只有最末葉節點保留
            for i in range(20):
                cid = f"chain20-hop-{i:02d}"
                ts = base + i * 60
                tags = []
                if i > 0 and i % 2 == 0:
                    tags.append(f"resumed-from:chain20-hop-{i - 1:02d}")
                if i > 0 and i % 2 == 1:
                    _write_json(
                        os.path.join(anc, ".relays", f"r_c20_{i:02d}.json"),
                        {"source_cid": f"chain20-hop-{i - 1:02d}", "spawned_cid": cid, "created_at": ts},
                    )
                _write_transcript(
                    brain,
                    cid,
                    [
                        {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts), "content": f"hop {i}"},
                        {"type": "PLANNER_RESPONSE", "status": "DONE", "content": f"### Done\n- hop {i}"},
                    ],
                )
                convs.append(
                    {
                        "id": cid,
                        "metadata": {"createTime": _iso(ts), "tags": tags},
                        "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)},
                    }
                )

            # B. 15 跳含已封存中繼節點 (hop 07) 與已封存最末節點 (hop 14) -> hop 13 必須存活
            for i in range(15):
                cid = f"chain15-hop-{i:02d}"
                ts = base + i * 60
                is_arch = i in (7, 14)
                tags = ["lineage:lin-c15"]
                if i > 0:
                    tags.append(f"resumed-from:chain15-hop-{i - 1:02d}")
                    _write_json(
                        os.path.join(anc, ".relays", f"r_c15_{i:02d}.json"),
                        {"source_cid": f"chain15-hop-{i - 1:02d}", "spawned_cid": cid, "lineage_id": "lin-c15", "seq": i, "created_at": ts},
                    )
                _write_transcript(
                    brain,
                    cid,
                    [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts), "content": f"h15 {i}"}],
                )
                convs.append(
                    {
                        "id": cid,
                        "metadata": {"createTime": _iso(ts), "tags": tags},
                        "annotations": {"archived": is_arch},
                        "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)},
                    }
                )

            # C. 12 跳鏈中段重新啟用 (hop 04) 且另有 RUNNING 分岔 (hop 06)
            for i in range(12):
                cid = f"chain12-hop-{i:02d}"
                ts = base + i * 60
                user_ts = now - 60 if i == 4 else ts
                rs = "RUN_STATE_RUNNING" if i == 6 else "RUN_STATE_IDLE"
                tags = ["lineage:lin-c12"] + ([f"resumed-from:chain12-hop-{i - 1:02d}"] if i > 0 else [])
                _write_transcript(
                    brain,
                    cid,
                    [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(user_ts), "content": f"h12 {i}"}],
                )
                convs.append(
                    {
                        "id": cid,
                        "metadata": {"createTime": _iso(ts), "tags": tags},
                        "state": {"runState": rs, "updateTime": _iso(user_ts)},
                    }
                )

            # D. 純循環 (A <-> B, 3-node X->Y->Z->X) 必須 fail-closed 全數保留；
            #    含外部活躍出口的循環 (P <-> Q -> exit) 淘汰 P/Q 保留 exit；
            #    lasso (entry -> L1 <-> L2) 淘汰 entry 保留 L1/L2；
            #    含已封存出口的循環 (S1 <-> S2 -> S_arch) fail-closed 保留 S1/S2
            cycle_edges = [
                ("cyc2-a", "cyc2-b"), ("cyc2-b", "cyc2-a"),
                ("cyc3-x", "cyc3-y"), ("cyc3-y", "cyc3-z"), ("cyc3-z", "cyc3-x"),
                ("cycexit-p", "cycexit-q"), ("cycexit-q", "cycexit-p"), ("cycexit-q", "cycexit-leaf"),
                ("lasso-entry", "lasso-l1"), ("lasso-l1", "lasso-l2"), ("lasso-l2", "lasso-l1"),
                ("cycarch-1", "cycarch-2"), ("cycarch-2", "cycarch-1"), ("cycarch-2", "cycarch-dead"),
            ]
            for idx, (s, d) in enumerate(cycle_edges):
                _write_json(
                    os.path.join(anc, ".relays", f"r_cyc_{idx:02d}.json"),
                    {"source_cid": s, "spawned_cid": d, "created_at": base + idx * 10},
                )
            for cid in (
                "cyc2-a", "cyc2-b",
                "cyc3-x", "cyc3-y", "cyc3-z",
                "cycexit-p", "cycexit-q", "cycexit-leaf",
                "lasso-entry", "lasso-l1", "lasso-l2",
                "cycarch-1", "cycarch-2",
            ):
                convs.append({"id": cid, "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(base)}})
            convs.append(
                {
                    "id": "cycarch-dead",
                    "annotations": {"archived": True},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(base)},
                }
            )

            # E. 繼承同一 lineage 標籤且序號更高的 subagent 不得壓制主對話
            convs.extend(
                [
                    {
                        "id": "main-with-sub",
                        "metadata": {"createTime": _iso(base), "tags": ["lineage:lin-sub"]},
                        "annotations": {"title": "Main · 續 #1"},
                        "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(base)},
                    },
                    {
                        "id": "sub-child-higher-seq",
                        "metadata": {
                            "createTime": _iso(base + 300),
                            "parentConversationId": "main-with-sub",
                            "tags": ["lineage:lin-sub"],
                        },
                        "annotations": {"title": "Sub · 續 #9"},
                        "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(base + 300)},
                    },
                ]
            )

            # F. 自指 relay 不得覆蓋真實的 incoming_by_spawned
            _write_json(
                os.path.join(anc, ".relays", "r_real_in.json"),
                {"source_cid": "real-parent", "spawned_cid": "real-child", "created_at": base},
            )
            _write_json(
                os.path.join(anc, ".relays", "r_self_override.json"),
                {"source_cid": "real-child", "spawned_cid": "real-child", "created_at": base + 500},
            )
            store = rp.load_anchor_store(anc)
            self.assertEqual(store.incoming_by_spawned["real-child"]["source_cid"], "real-parent")

            items, _ = rp.audit_sessions(
                caller_cid="synth-caller",
                brain_root=brain,
                config_root=os.path.join(tmp, "no-cfg"),
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            item_ids = {it.cid for it in items}
            self.assertEqual({cid for cid in item_ids if cid.startswith("chain20-")}, {"chain20-hop-19"})
            self.assertEqual({cid for cid in item_ids if cid.startswith("chain15-")}, {"chain15-hop-13"})
            self.assertEqual(
                {cid for cid in item_ids if cid.startswith("chain12-")},
                {"chain12-hop-04", "chain12-hop-06", "chain12-hop-11"},
            )
            self.assertTrue({"cyc2-a", "cyc2-b", "cyc3-x", "cyc3-y", "cyc3-z"}.issubset(item_ids))
            self.assertEqual({cid for cid in item_ids if cid.startswith("cycexit-")}, {"cycexit-leaf"})
            self.assertEqual({cid for cid in item_ids if cid.startswith("lasso-")}, {"lasso-l1", "lasso-l2"})
            self.assertTrue({"cycarch-1", "cycarch-2"}.issubset(item_ids))
            self.assertIn("main-with-sub", item_ids)

            sup = rp.find_superseded_conversations(
                caller_cid="synth-caller",
                brain_root=brain,
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            sup_ids = {x["cid"] for x in sup}
            self.assertNotIn("chain15-hop-13", sup_ids)
            self.assertNotIn("chain12-hop-04", sup_ids)
            self.assertNotIn("chain12-hop-06", sup_ids)
            self.assertNotIn("main-with-sub", sup_ids)
            self.assertFalse(sup_ids & {"cyc2-a", "cyc2-b", "cyc3-x", "cyc3-y", "cyc3-z", "cycarch-1", "cycarch-2", "lasso-l1", "lasso-l2"})
            self.assertIn("lasso-entry", sup_ids)
            self.assertIn("cycexit-p", sup_ids)
            self.assertIn("cycexit-q", sup_ids)
            self.assertIn("chain15-hop-12", sup_ids)
            self.assertIn("chain20-hop-18", sup_ids)

    def test_archive_after_stop_worker_and_binding_fallback_edges(self) -> None:
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc).timestamp()
        t_rel = now - 600

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            os.makedirs(os.path.join(anc, ".bindings"), exist_ok=True)

            # relay 缺失但 binding 完整吻合 -> 可安全封存
            ckey = rp.session_key_for_cid("child-bnd")
            _write_json(
                os.path.join(anc, ".bindings", f"binding-{ckey}.json"),
                {"parent_cid": "parent-bnd", "spawned_cid": "child-bnd", "created_at": t_rel},
            )
            # 寬限邊界：+10.0s 仍視為同一交接波段，+10.1s 視為使用者重啟
            _write_transcript(
                brain,
                "parent-bnd",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(t_rel + 10.0), "content": "edge"}],
            )

            # binding 的 parent_cid 不符 -> fail-closed
            ckey_bad = rp.session_key_for_cid("child-mismatch")
            _write_json(
                os.path.join(anc, ".bindings", f"binding-{ckey_bad}.json"),
                {"parent_cid": "other-parent", "spawned_cid": "child-mismatch", "created_at": t_rel},
            )

            # running / already_archived / non-dict RPC response 邊界
            for p_cid, c_cid in (("p-run", "c-ok"), ("p-already", "c-ok"), ("p-nondict", "c-nondict")):
                sk = rp.session_key_for_cid(p_cid)
                _write_json(
                    os.path.join(anc, ".relays", f"relay-{sk}.json"),
                    {"source_cid": p_cid, "spawned_cid": c_cid, "created_at": t_rel},
                )

            def fake_rpc(method: str, payload: dict, **kwargs):
                cid_arg = payload.get("conversationId")
                if method == "GetConversation":
                    if cid_arg == "c-nondict":
                        return ["corrupt-rpc-response"]
                    if cid_arg in ("child-bnd", "c-ok"):
                        return {"conversation": {"id": cid_arg, "annotations": {"archived": False}}}
                    if cid_arg == "parent-bnd":
                        return {"conversation": {"id": cid_arg, "annotations": {"archived": False}, "state": {"runState": "RUN_STATE_IDLE"}}}
                    if cid_arg == "p-run":
                        return {"conversation": {"id": cid_arg, "annotations": {"archived": False}, "state": {"runState": "RUN_STATE_RUNNING"}}}
                    if cid_arg == "p-already":
                        return {"conversation": {"id": cid_arg, "annotations": {"archived": True}, "state": {"runState": "RUN_STATE_IDLE"}}}
                if method == "UpdateConversation":
                    return {"conversation": {"id": cid_arg, "annotations": {"archived": True}}}
                return {}

            with mock.patch.object(rp, "call_conversation_rpc", side_effect=fake_rpc):
                res_ok = rp.archive_after_stop_worker("parent-bnd", "child-bnd", brain_root=brain, anchor_root=anc, now_epoch=now)
                self.assertEqual(res_ok, {"ok": True, "cid": "parent-bnd", "archived": True, "dry_run": False})

                # 超過 +10s 寬限視為重新啟用
                _write_transcript(
                    brain,
                    "parent-bnd",
                    [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": datetime.fromtimestamp(t_rel + 11.0, tz=timezone.utc).isoformat().replace("+00:00", "Z"), "content": "react"}],
                )
                self.assertEqual(
                    rp.archive_after_stop_worker("parent-bnd", "child-bnd", brain_root=brain, anchor_root=anc, now_epoch=now),
                    {"ok": False, "reason": "REACTIVATED_BY_USER"},
                )

                self.assertEqual(
                    rp.archive_after_stop_worker("parent-x", "child-mismatch", brain_root=brain, anchor_root=anc, now_epoch=now),
                    {"ok": False, "reason": "MISSING_SUPERSESSION_TIMESTAMP"},
                )
                self.assertEqual(
                    rp.archive_after_stop_worker("p-nondict", "c-nondict", brain_root=brain, anchor_root=anc, now_epoch=now),
                    {"ok": False, "reason": "CHILD_NOT_FOUND"},
                )
                self.assertEqual(
                    rp.archive_after_stop_worker("p-already", "c-ok", brain_root=brain, anchor_root=anc, now_epoch=now),
                    {"ok": True, "cid": "p-already", "already_archived": True},
                )
                self.assertEqual(
                    rp.archive_after_stop_worker("p-run", "c-ok", brain_root=brain, anchor_root=anc, max_wait_sec=0.5, now_epoch=now),
                    {"ok": False, "reason": "SOURCE_STILL_RUNNING"},
                )

    def test_missing_and_malformed_metadata_never_crash(self) -> None:
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc).timestamp()
        iso_ok = _iso(now - 300)

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            cfg = os.path.join(tmp, "config")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(cfg, "projects"), exist_ok=True)
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)

            # 畸形 project JSON
            _write_json(os.path.join(cfg, "projects", "bad1.json"), ["list"])
            _write_json(os.path.join(cfg, "projects", "bad2.json"), {"id": "p-bad", "projectResources": "str"})
            _write_json(os.path.join(cfg, "projects", "bad3.json"), {"id": "p-bad3", "projectResources": {"resources": "not-list"}})
            _write_json(os.path.join(cfg, "projects", "bad4.json"), {"id": "p-bad4", "projectResources": {"resources": [{"gitFolder": "bad"}]}})

            # 畸形 relay seq 與超長標題序號
            _write_json(os.path.join(anc, ".relays", "r_badseq.json"), {"source_cid": "ps1", "spawned_cid": "cs1", "seq": "abc", "lineage_id": "lin-m", "created_at": now - 600})
            _write_json(os.path.join(anc, ".relays", "r_boolseq.json"), {"source_cid": "ps2", "spawned_cid": "cs2", "seq": True, "lineage_id": "lin-m", "created_at": now - 500})
            self.assertEqual(rp.read_anchor_section5(["not-a-dict"]), "")

            huge_seq_title = "Line\nTitle | Pipe · 續 #" + ("9" * 5000)
            convs = [
                None,
                ["not-a-dict"],
                "bad-conv",
                {"id": ""},
                {"id": "   "},
                {"id": "cs1", "metadata": "bad-meta", "annotations": "bad-ann", "state": "bad-state"},
                {
                    "id": "cs2",
                    "metadata": {"tags": "resumed-from:not-a-list", "createTime": 12345},
                    "annotations": {"title": huge_seq_title, "tags": [None, 42, "lineage:lin-m"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_ok},
                },
                {
                    "id": "cs3",
                    "metadata": {"tags": 123, "projectId": "p-bad4"},
                    "annotations": {"title": "Multi\nLine | Session"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_ok},
                },
            ]
            items, _ = rp.audit_sessions(
                caller_cid="synth-caller",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=convs,  # type: ignore[arg-type]
                now_epoch=now,
            )
            self.assertTrue(any(it.cid == "cs3" for it in items))
            report = rp.format_markdown_report(items, {"listed": len(convs), "superseded_skipped": 0}, 1.2)
            for row in report.splitlines():
                if row.startswith("| `"):
                    self.assertNotIn("\n", row)
            self.assertIn("Multi Line \\| Session", report)

            # list_recent_conversations 與 archive_conversation 遇到非 dict RPC 回應不崩潰
            with mock.patch.object(rp, "call_conversation_rpc", return_value=["bad"]):
                self.assertEqual(rp.list_recent_conversations(10), [])
                res_arch = rp.archive_conversation("synth-x")
                self.assertTrue(res_arch["ok"])

    def test_high_volume_synthetic_burst_determinism_and_latency(self) -> None:
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc).timestamp()
        base = now - 36000

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            cfg = os.path.join(tmp, "config")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(cfg, "projects"), exist_ok=True)
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            os.makedirs(os.path.join(anc, ".bindings"), exist_ok=True)
            os.makedirs(os.path.join(anc, ".operations"), exist_ok=True)
            os.makedirs(os.path.join(anc, ".locks"), exist_ok=True)

            for p_idx in range(1, 7):
                ws = os.path.join(tmp, f"ws-synth-{p_idx}")
                os.makedirs(ws, exist_ok=True)
                _write_json(
                    os.path.join(cfg, "projects", f"p{p_idx}.json"),
                    {
                        "id": f"synth-proj-{p_idx}",
                        "name": f"synth-app-{p_idx}",
                        "projectResources": {"resources": [{"folderUri": f"file://{ws}"}]},
                    },
                )

            convs = []
            expected_categories = {}
            expected_superseded = set()

            # 6 條 15 跳交接鏈 = 90 筆（84 淘汰 + 6 葉節點 DONE）
            for c_idx in range(6):
                proj = f"synth-proj-{(c_idx % 6) + 1}"
                for hop in range(15):
                    cid = f"burst-c{c_idx:02d}-h{hop:02d}"
                    ts = base + c_idx * 1000 + hop * 30
                    tags = [f"lineage:burst-lin-{c_idx}"]
                    if hop > 0:
                        tags.append(f"resumed-from:burst-c{c_idx:02d}-h{hop - 1:02d}")
                        _write_json(
                            os.path.join(anc, ".relays", f"r_{cid}.json"),
                            {
                                "source_cid": f"burst-c{c_idx:02d}-h{hop - 1:02d}",
                                "spawned_cid": cid,
                                "lineage_id": f"burst-lin-{c_idx}",
                                "seq": hop,
                                "created_at": ts,
                            },
                        )
                    _write_transcript(
                        brain,
                        cid,
                        [
                            {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts), "content": f"task {c_idx}-{hop}"},
                            {"type": "PLANNER_RESPONSE", "status": "DONE", "content": f"### Done\n- finished {cid}"},
                        ],
                    )
                    convs.append(
                        {
                            "id": cid,
                            "metadata": {"projectId": proj, "createTime": _iso(ts), "tags": tags},
                            "annotations": {"title": f"Burst Chain {c_idx} · 續 #{hop}"},
                            "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)},
                        }
                    )
                    if hop < 14:
                        expected_superseded.add(cid)
                    else:
                        expected_categories[cid] = "DONE"

            # 另加 90 筆涵蓋全狀態與異常資料的活躍對話（總計 180 筆合成對話）
            for i in range(15):
                ts = now - 1800 + i * 20
                proj = f"synth-proj-{(i % 6) + 1}"

                # PAUSED_UNSTARTED
                cid_u = f"burst-unstarted-{i:02d}"
                convs.append({"id": cid_u, "metadata": {"projectId": proj, "createTime": _iso(ts)}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)}})
                expected_categories[cid_u] = "PAUSED_UNSTARTED"

                # PAUSED_INTERRUPTED（尾行含毀損雜訊）
                cid_i = f"burst-interrupted-{i:02d}"
                _write_raw_transcript(
                    brain,
                    cid_i,
                    (
                        json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts), "content": "work"})
                        + "\n"
                        + json.dumps({"type": "PLANNER_RESPONSE", "status": "DONE", "content": ""})
                        + "\n"
                        + json.dumps({"type": "GENERIC", "status": "DONE", "content": "partial output"})
                        + '\n{"broken":\n'
                    ).encode("utf-8"),
                )
                convs.append({"id": cid_i, "metadata": {"projectId": proj, "createTime": _iso(ts)}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)}})
                expected_categories[cid_i] = "PAUSED_INTERRUPTED"

                # PAUSED_PENDING_RELAY + stale lock
                cid_p = f"burst-pending-{i:02d}"
                _write_json(
                    os.path.join(anc, ".operations", f"cid-pend-{i:02d}.json"),
                    {"source_cid": cid_p, "operation_id": f"op-pend-{i:02d}", "phase": "prepared", "created_at": ts},
                )
                with open(os.path.join(anc, ".locks", f"pend-{i:02d}.lock"), "w", encoding="utf-8") as f:
                    f.write("dead\n")
                _write_transcript(brain, cid_p, [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts), "content": "relay"}])
                convs.append({"id": cid_p, "metadata": {"projectId": proj, "createTime": _iso(ts)}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)}})
                expected_categories[cid_p] = "PAUSED_PENDING_RELAY"

                # WAITING_USER
                cid_w = f"burst-waiting-{i:02d}"
                _write_transcript(
                    brain,
                    cid_w,
                    [
                        {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts), "content": "ask"},
                        {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "- Option A: SQLite\n- Option B: JSON\nWhich option?"},
                    ],
                )
                convs.append({"id": cid_w, "metadata": {"projectId": proj, "createTime": _iso(ts)}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)}})
                expected_categories[cid_w] = "WAITING_USER"

                # BLOCKED_GATE
                cid_g = f"burst-gate-{i:02d}"
                _write_transcript(
                    brain,
                    cid_g,
                    [
                        {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts), "content": "merge"},
                        {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "Pending owner approval before release."},
                    ],
                )
                convs.append({"id": cid_g, "metadata": {"projectId": proj, "createTime": _iso(ts)}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)}})
                expected_categories[cid_g] = "BLOCKED_GATE"

                # RUNNING
                cid_r = f"burst-running-{i:02d}"
                _write_transcript(brain, cid_r, [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts), "content": "run"}])
                convs.append({"id": cid_r, "metadata": {"projectId": proj, "createTime": _iso(ts)}, "state": {"runState": "RUN_STATE_RUNNING", "updateTime": _iso(ts)}})
                expected_categories[cid_r] = "RUNNING"

            self.assertEqual(len(convs), 180)

            t0 = time.perf_counter()
            items1, stats1 = rp.audit_sessions(
                caller_cid="synth-burst-caller",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

            shuffled = list(convs)
            random.Random(20261228).shuffle(shuffled)
            items2, stats2 = rp.audit_sessions(
                caller_cid="synth-burst-caller",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=shuffled,
                now_epoch=now,
            )

            self.assertLess(elapsed_ms, 5000.0, f"180-session burst took {elapsed_ms:.1f} ms")
            self.assertEqual(stats1["listed"], 180)
            self.assertEqual(stats1["superseded_skipped"], 84)
            self.assertEqual(stats1, stats2)

            got1 = {it.cid: it.category for it in items1}
            got2 = {it.cid: it.category for it in items2}
            self.assertEqual(got1, expected_categories)
            self.assertEqual(got2, expected_categories)

            sup = rp.find_superseded_conversations(
                caller_cid="synth-burst-caller",
                brain_root=brain,
                anchor_root=anc,
                conversations=shuffled,
                now_epoch=now,
            )
            self.assertEqual({x["cid"] for x in sup}, expected_superseded)

            targets = rp.select_targets(items1, cid_filters=[], include_waiting=False)
            self.assertEqual(len(targets), 45)
            self.assertTrue(all(t.category in rp.AUTO_RESUMABLE_STATES for t in targets))

            report = rp.format_markdown_report(items1, stats1, elapsed_ms, include_done=False)
            self.assertIn("listed=180, superseded=84, leaves=96", report)
            self.assertIn("Auto-Resumable (`PAUSED_*`)**: 45", report)
            self.assertIn("Waiting/Gate**: 30", report)


if __name__ == "__main__":
    unittest.main()
