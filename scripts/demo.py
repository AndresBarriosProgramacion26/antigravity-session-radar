#!/usr/bin/env python3
"""
檔案用途：零網路、零憑證離線合成基準展示腳本，於暫存目錄模擬 80 筆跨專案對話與多代交接鏈，展示亞秒級六態分類與安全閘門保護。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from typing import List, Optional

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

import radar_enrich as re_enrich  # noqa: E402
import radar_guardrails as rg  # noqa: E402
import resume_paused as rp  # noqa: E402


def _write_transcript(brain_root: str, cid: str, events: list) -> None:
    log_dir = os.path.join(brain_root, cid, ".system_generated", "logs")
    os.makedirs(log_dir, exist_ok=True)
    with open(os.path.join(log_dir, "transcript.jsonl"), "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Offline synthetic benchmark for Antigravity Session Radar.")
    parser.add_argument("--enrich", action="store_true", help="Run read-only cross-layer enrichment in synthetic workspace.")
    parser.add_argument("--export-svg", default="", help="Optional path to write synthetic fleet overview SVG.")
    parser.add_argument("--mobile", action="store_true", help="Print the <=15-line mobile brief mode instead of the full table.")
    args = parser.parse_args(argv)

    now = 1798280000.0
    iso_old = "2026-12-26T07:00:00Z"
    iso_recent = "2026-12-26T10:00:00Z"

    with tempfile.TemporaryDirectory() as tmp:
        brain = os.path.join(tmp, "brain")
        cfg = os.path.join(tmp, "config")
        anc = os.path.join(tmp, "anchors")
        os.makedirs(os.path.join(cfg, "projects"), exist_ok=True)
        os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
        os.makedirs(os.path.join(anc, ".bindings"), exist_ok=True)

        for idx, name in enumerate(["billing-api", "web-console", "infra-ops"], 1):
            ws = os.path.join(tmp, "workspaces", name)
            os.makedirs(ws, exist_ok=True)
            with open(os.path.join(cfg, "projects", f"p{idx}.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "id": f"proj-{idx}",
                        "name": name,
                        "projectResources": {"resources": [{"folderUri": f"file://{ws}"}]},
                    },
                    f,
                )

        conversations = []

        # 建立 60 筆歷史交接父世代對話（模擬長對話自動交棒鏈）與已完成葉節點
        for i in range(30):
            parent_cid = f"parent-{i:04d}-aaaa1111"
            child_cid = f"leaf-done-{i:04d}-bbbb2222"
            _write_transcript(
                brain,
                parent_cid,
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_old, "content": f"Task {i}"}],
            )
            _write_transcript(
                brain,
                child_cid,
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": f"Continue Task {i}"},
                    {
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "content": f"### Done\n- Completed task {i}.\n### Git\n- Pull Request URL: https://example.com/pr/{i}",
                    },
                ],
            )
            conversations.append(
                {
                    "id": parent_cid,
                    "metadata": {"projectId": "proj-1", "createTime": iso_old},
                    "annotations": {"title": f"Task {i} (gen 1)"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_old},
                }
            )
            conversations.append(
                {
                    "id": child_cid,
                    "metadata": {"projectId": "proj-1", "createTime": iso_recent, "tags": [f"resumed-from:{parent_cid}"]},
                    "annotations": {"title": f"Task {i} (gen 2)"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent},
                }
            )

        # 加入 5 種代表性活躍狀態對話（未啟動交接、中途斷線、等待使用者選擇、安全審查閘門、執行中）
        with open(os.path.join(anc, ".relays", "r-unstarted.json"), "w", encoding="utf-8") as f:
            json.dump(
                {
                    "source_cid": "parent-0001-aaaa1111",
                    "spawned_cid": "8f21c04a-unstarted-handoff",
                    "operation_id": "op-unstarted",
                    "created_at": 1798279000,
                    "workspace_path": os.path.join(tmp, "workspaces", "billing-api"),
                },
                f,
            )
        with open(os.path.join(anc, ".bindings", "b-unstarted.json"), "w", encoding="utf-8") as f:
            json.dump({"operation_id": "op-unstarted", "delivery_state": "pending", "consumed_at": 0}, f)

        _write_transcript(
            brain,
            "4b90e712-mid-turn-interrupted",
            [
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": "<USER_REQUEST>Refactor webhook retry queue</USER_REQUEST>"},
                {"type": "PLANNER_RESPONSE", "status": "DONE", "content": ""},
                {"type": "GENERIC", "status": "DONE", "content": "Ran 18 tests in 0.4s - OK"},
            ],
        )
        _write_transcript(
            brain,
            "9c15d883-waiting-user-choice",
            [
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": "Compare storage adapters"},
                {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "Option A: SQLite WAL\nOption B: DuckDB\nWhich option would you like me to implement?"},
            ],
        )
        _write_transcript(
            brain,
            "d302a119-blocked-safety-gate",
            [
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": "Ship release"},
                {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "Staging checks green. Upon owner approval, ready to promote release."},
            ],
        )
        _write_transcript(
            brain,
            "a771f005-currently-running",
            [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": "Run E2E suite"}],
        )

        conversations.extend(
            [
                {
                    "id": "8f21c04a-unstarted-handoff",
                    "metadata": {"projectId": "proj-1", "createTime": iso_recent},
                    "annotations": {"title": "Billing Ledger Migration (Handoff)"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent},
                },
                {
                    "id": "4b90e712-mid-turn-interrupted",
                    "metadata": {"projectId": "proj-2", "createTime": iso_recent},
                    "annotations": {"title": "Webhook Retry Queue Refactor"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent},
                },
                {
                    "id": "9c15d883-waiting-user-choice",
                    "metadata": {"projectId": "proj-2", "createTime": iso_recent},
                    "annotations": {"title": "Storage Adapter Architecture"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent},
                },
                {
                    "id": "d302a119-blocked-safety-gate",
                    "metadata": {"projectId": "proj-3", "createTime": iso_recent},
                    "annotations": {"title": "Production Release Candidate"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent},
                },
                {
                    "id": "a771f005-currently-running",
                    "metadata": {"projectId": "proj-3", "createTime": iso_recent},
                    "annotations": {"title": "Playwright Smoke Suite"},
                    "state": {"runState": "RUN_STATE_RUNNING", "updateTime": iso_recent},
                },
            ]
        )

        t0 = time.perf_counter()
        items, stats = rp.audit_sessions(
            caller_cid="demo-caller",
            brain_root=brain,
            config_root=cfg,
            anchor_root=anc,
            conversations=conversations,
            now_epoch=now,
        )
        raw_targets = rp.select_targets(items, cid_filters=[], include_waiting=False)
        targets, skipped_collisions = rg.detect_worktree_collisions(
            items,
            raw_targets,
            explicit_cid_mode=False,
            allow_collision=False,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if args.enrich:
            en_map = re_enrich.enrich_sessions(items, anchor_root=anc, with_reviewlatch=False)
        if args.export_svg:
            svg_dir = os.path.dirname(os.path.abspath(args.export_svg))
            if svg_dir:
                os.makedirs(svg_dir, exist_ok=True)
            with open(args.export_svg, "w", encoding="utf-8") as svg_f:
                svg_f.write(re_enrich.render_fleet_svg(items, stats, elapsed_ms))

        if args.mobile:
            print(rp.format_mobile_brief(items, stats, elapsed_ms))
        else:
            print(rp.format_markdown_report(items, stats, elapsed_ms, include_done=False))
            if args.enrich:
                enriched_active = [
                    f"`{it.cid[:8]}` drift={en_map.get(it.cid, {}).get('anchor_git_drift')}"
                    for it in items
                    if it.category != "DONE"
                ]
                print(f"\nCross-layer enrichment attached ({len(enriched_active)} active): " + ", ".join(enriched_active))
            print(
                f"\nSafe auto-resume targets selected ({len(targets)}): "
                + ", ".join(f"`{t.cid[:8]}` ({t.category})" for t in targets)
            )
            if skipped_collisions:
                print(
                    f"Worktree collisions held back ({len(skipped_collisions)}): "
                    + ", ".join(f"`{s['cid'][:8]}` ({s['skipped_reason']})" for s in skipped_collisions)
                )
            print("Protected from blind auto-resume: `9c15d883` (WAITING_USER), `d302a119` (BLOCKED_GATE)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
