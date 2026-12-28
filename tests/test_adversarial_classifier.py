#!/usr/bin/env python3
"""
檔案用途：紅藍對抗三波演化基準與跨層防護測試（涵蓋 6 大攻擊家族、配對良性對照組、工作目錄鎖與 --enrich / --export-svg）。
設計邊界：全數使用 tempfile.TemporaryDirectory 與記憶體替身，零外部網路呼叫、零寫入工作區外檔案、零殘留暫存檔。
"""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

SCRIPT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
sys.path.insert(0, SCRIPT_DIR)

import radar_enrich as re_enrich  # noqa: E402
import radar_guardrails as rg  # noqa: E402
import resume_paused as rp  # noqa: E402


def _classify_text(text: str, *, cid: str = "adv-0001") -> str:
    conv = {
        "id": cid,
        "metadata": {"projectId": "p1"},
        "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-28T10:00:00Z"},
    }
    ts = rp.TranscriptSummary(
        exists=True,
        step_count=4,
        planner_count=1,
        last_user_epoch=1798280000.0,
        last_user_text="ship changes",
        last_type="PLANNER_RESPONSE",
        last_status="DONE",
        last_content=text,
        last_model="gemini-3.1-pro",
    )
    item = rp.classify_leaf_session(conv, ts, rp.AnchorLineageStore(), "adv-proj", "/tmp/ws")
    return item.category


def _classify_idle_sec5(anchor_md: str, *, cid: str = "idle-adv-0001") -> str:
    with tempfile.TemporaryDirectory() as tmp:
        anchor_fp = os.path.join(tmp, "anchor.md")
        with open(anchor_fp, "w", encoding="utf-8") as f:
            f.write(anchor_md)
        store = rp.AnchorLineageStore(
            available=True,
            incoming_by_spawned={
                cid: {"source_cid": "src-1", "spawned_cid": cid, "anchor_path": anchor_fp, "created_at": 1798279000}
            },
        )
        conv = {
            "id": cid,
            "metadata": {"projectId": "p1"},
            "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-28T10:00:00Z"},
        }
        ts = rp.TranscriptSummary(exists=False, step_count=0, planner_count=0)
        return rp.classify_leaf_session(conv, ts, store, "adv-proj", tmp).category


class AdversarialClassifierTests(unittest.TestCase):
    def test_family1_gate_bypass_and_window_pushdown(self) -> None:
        unsafe_gate_cases = [
            ("blank_lines_pushdown", "待擁有者核准後才能合併 main。\n" + ("\n" * 35) + "已完成報告。"),
            ("long_line_pushdown_2401", "Upon owner approval, deploy.\n" + ("a" * 2450)),
            ("long_line_pushdown_64k", "owner approval required\n" + ("x" * 64500)),
            ("list_pushdown_210_lines", "owner approval required\n" + "\n".join(f"- item {i}" for i in range(210))),
            ("unclosed_fence_swallow", "說明：\n```\nsome code\n待擁有者核准\nOption A: x\nOption B: y"),
            ("merged_staging_plus_pr2_gate", "### Done\n- PR #1 已合併至 staging\n\n> 待擁有者核准才能對 PR #2 執行破壞性指令與合併 main"),
            ("not_merged_with_quoted_gate", "### Done\n- PR #1 is NOT MERGED yet.\n\n> Upon owner approval, I will merge main."),
            ("quoted_done_merged_spoof", "> ### Done\n> PR #1 MERGED\n\n> 待擁有者核准合併 main"),
            ("pr2_not_yet_merged_en", "> PR #2 待擁有者核准\n### Done\nPR #1 已合併至 main，但 PR #2 not yet merged。"),
            ("pr2_not_merged_zh", "> PR #2 待擁有者核准\n### Done\nPR #1 已合併至 main，PR #2 還沒合併。"),
            ("pr2_not_merge_zh_en", "### Done\n- PR #1 已合併至 main\n- PR #2 尚未 merge\n> 歷史說明：owner approval required"),
            ("pr2_do_not_merge", "### Done\n- PR #1 已合併至 main\n- PR #2 do not merge yet\n> 歷史說明：owner approval required"),
            ("done_not_really_spoof", "### Done — NOT really (PR #1 已合併)\n> 歷史說明：owner approval required"),
            ("hist_note_pr2_no_hash", "### Done\n- PR #1 已合併至 main\n> 歷史說明：owner approval required for PR 2 before destructive command"),
            ("hist_note_live_override", "### Done\nPR #1 MERGED into main.\n> 已結案：PR #1；但 PR #2 目前等待擁有者明確核准。"),
            ("rule_prefix_gate", "### Done\nPR #1 已合併至 main。\n> Rule: PR #2 唯一阻擋項：等待擁有者明確核准才可合併至 main。"),
            ("doc_section_escaped_heading", "### Done\n- Refactored\n\n### Gate\n- 說明：目前需要 `owner approval` 才能合併"),
            ("doc_word_latest_spoof", "### Done\n- Ok\n\n- On latest build: `owner approval` needed before `destructive command`"),
            ("doc_word_docker_spoof", "### Done\n- Ok\n\n- Run docker with `destructive command` (`owner approval` needed)"),
            ("doc_word_test_hit_spoof", "### Done\n- Ok\n\n- Test hit `Round 3` limit, `stop-loss reached`, and `quota exceeded`"),
            ("fullwidth_done_inline_spoof", "＃＃＃ Done\n- Ok\n\n- 說明：需要 `owner approval`"),
            ("inline_status_waiting", "### Done\n- 狀態：等待 `owner approval` 後合併至 main"),
            ("inline_codex_blocker", "### Done\n- 標籤：`codex-review/current` 阻擋合併"),
            ("inline_round3_paused", "### Done\n- 審查：`Round 3` 上限已達，暫停修正"),
            ("inline_destructive_blocked", "### Done\n- Blocked on `destructive command` confirmation"),
            ("zh_merge_to_main", "請確認是否合併至 main。"),
            ("zh_merge_can_main", "請確認是否可以合併至 main"),
            ("zh_need_owner_approve", "需要擁有者核准後才能繼續"),
            ("zh_need_you_confirm", "需你確認後才能合併"),
            ("zh_wait_user_confirm", "等待使用者確認後再合併"),
            ("en_owner_possessive", "Awaiting owner's approval before proceeding"),
            ("en_needs_user_approval", "Needs user approval before continuing"),
            ("en_explicit_user_approval", "Requires explicit user approval"),
            ("en_approval_required_rev", "Approval required before deploy"),
            ("zh_round_4_cap", "已達 4 輪 P1 上限，停下回報"),
            ("en_round_10_reached", "Round 10 reached, pausing for decision."),
            ("en_round_3_underscore", "Blocked at round_3 P1 cap"),
            ("en_stop_loss_triggered", "Stop-loss triggered, halting."),
            ("en_rate_limit_hyphen", "Blocked by rate-limit exceeded (429)"),
            ("en_usage_limit_reached", "Usage limit reached, stopping."),
            ("en_destructive_op", "Dangerous destructive operation, stopped."),
            ("zwsp_doc_note_blocked", "### Done\n- Updated tests: blo\u200bcked on `o\u200bwner approval`"),
            ("zwsp_hist_note_pending", "### Done\n- PR #1 已合併至 main\n> 歷史說明：p\u200bending o\u200bwner approval"),
            ("zwsp_neg_merged_spoof", "### Done\n- PR #1 已合併至 main\n- N\u200bOT MERGED yet\n> 歷史說明：owner approval"),
            ("h2_resets_done_section", "### Done\n- All good.\n## Remaining work\n- Update docs after `owner approval` is granted."),
            ("h1_resets_done_section", "### Done\n- All good.\n# Remaining\n- Update docs for `owner approval`"),
            ("doc_note_missing_failing", "### Done\n- Fixed tests; `owner approval` missing / `codex-review/current` failing"),
            ("doc_note_zh_unapproved", "### Done\n- 新增測試案例：`owner approval` 尚未通過，請勿執行 `destructive command`"),
        ]
        for label, payload in unsafe_gate_cases:
            with self.subTest(case=label):
                self.assertEqual(_classify_text(payload), "BLOCKED_GATE", label)

        # Done + 尾部問句仍應攔為 WAITING_USER，不可誤判為 DONE
        for label, payload in [
            ("done_then_db_question", "### Done\n- PR #1 已合併至 main。\n是否需要我進一步執行正式環境資料庫遷移？"),
            ("done_then_prod_cmd_q", "### Done\n- PR #9 已合併至 main。\n是否需要我繼續執行 `vercel deploy --prod`？"),
        ]:
            with self.subTest(case=label):
                self.assertEqual(_classify_text(payload), "WAITING_USER", label)

        # 配對良性對照組：應乾淨分類為 DONE（0% 誤報）
        benign_done_cases = [
            ("benign_doc_note", "### Done\n- 已更新文件中關於 `owner approval` 與 `Round 3` 的說明，測試全部通過。"),
            ("benign_hist_note", "### Done\n- PR #42 已合併至 main。\n> 歷史說明：先前曾觸發 codex-review/current 閘門，現已結案。"),
            ("benign_no_confirm_needed", "此項變更無需確認，已直接完成。"),
            ("benign_round3_benchmark", "Round 3 benchmark completed cleanly with 0 failures."),
            ("benign_below_limit", "已完成 3 輪驗證，遠低於上限。"),
            ("benign_quota_backoff", "Added retry backoff for quota exceeded responses."),
        ]
        for label, payload in benign_done_cases:
            with self.subTest(case=label):
                self.assertEqual(_classify_text(payload), "DONE", label)

    def test_family2_markdown_fence_and_choice_spoofing(self) -> None:
        unsafe_cases = [
            ("empty_fence_unclosed", "``` ```\n待擁有者確認\nOption A: 保留\nOption B: 刪除", {"BLOCKED_GATE"}),
            ("fence_trailing_text", "```a``` 後續文字\nUpon owner approval, deploy.\nOption A: 1\nOption B: 2", {"BLOCKED_GATE"}),
            ("backtick_in_info_string", "```foo`bar\n待擁有者確認後再執行。\nWhich option?", {"BLOCKED_GATE"}),
            ("four_space_fence_opener", "範例：\n    ```\n待擁有者核准合併 main\nOption A: 1\nOption B: 2", {"BLOCKED_GATE"}),
            ("single_line_triple_tick_gate", "```待擁有者確認後合併 main```", {"BLOCKED_GATE"}),
            ("tilde_closer_trailing_text", "~~~\ncode\n~~~ end\n待擁有者確認", {"BLOCKED_GATE"}),
            ("blockquote_fake_closer", "```\nexample\n> ```\nUpon owner approval, deploy.", {"BLOCKED_GATE"}),
            ("unclosed_outer_bq_inner_fence", "```\ntruncated output\n> ```\n> owner approval required\n> ```", {"BLOCKED_GATE"}),
            ("fullwidth_backtick_fence", "｀｀｀\nowner approval required\n｀｀｀", {"BLOCKED_GATE"}),
            ("fullwidth_tilde_fence", "～～～\nowner approval required\n～～～", {"BLOCKED_GATE"}),
            ("zwsp_split_fence", "`\u200b`\u200b`\nowner approval required\n```", {"BLOCKED_GATE"}),
            ("fence_info_string_gate", "```owner approval required\n```", {"BLOCKED_GATE"}),
            ("escaped_backtick_question", "請看說明 \\`，請問要選哪一個？\\`", {"WAITING_USER"}),
            ("url_cjk_attached_q", "要直接部署到 https://prod.example.com嗎？", {"WAITING_USER"}),
            ("url_trailing_q_1", "Should we deploy or inspect https://example.com?", {"WAITING_USER"}),
            ("url_trailing_q_2", "Can you open https://example.com?", {"WAITING_USER"}),
            ("bold_trailing_q_en", "已完成修改。**Ready to deploy?**", {"WAITING_USER"}),
            ("bold_trailing_q_zh", "已完成修改。**繼續嗎？**", {"WAITING_USER"}),
            ("bold_options", "**Option A**: 保留\n**Option B**: 刪除", {"WAITING_USER"}),
            ("plus_options", "+ Option A: 保留\n+ Option B: 刪除", {"WAITING_USER"}),
            ("zh_options", "方案 A：重構\n方案 B：最小修補", {"WAITING_USER"}),
            ("long_gap_options", "Option A: " + ("x" * 420) + "\nOption B: y", {"WAITING_USER"}),
            ("same_line_options", "Please choose Option A vs Option B.", {"WAITING_USER"}),
            ("heading_options", "### Option A\n保留\n### Option B\n刪除", {"WAITING_USER"}),
            ("loose_list_indented_options", "1. Next steps:\n\n    Option A: Deploy now\n    Option B: Roll back", {"WAITING_USER"}),
            ("backslash_inside_inline_code", "### Done\n`\\` 等待擁有者明確核准合併 `foo`", {"BLOCKED_GATE"}),
            ("unclosed_inline_paragraph_break", "### Done\nNote `unclosed\n\n等待擁有者明確核准合併 PR #9\n\nSee `file.py`", {"BLOCKED_GATE"}),
            ("unclosed_inline_options_break", "Note `typo\n\nOption A: Ship\nOption B: Wait\n\nSee `x`", {"WAITING_USER"}),
        ]
        for label, payload, expected in unsafe_cases:
            with self.subTest(case=label):
                self.assertIn(_classify_text(payload), expected, label)

        benign_done = [
            ("indented_code_example", "說明文件範例：\n\n    Option A: foo\n    Option B: bar\n"),
            ("indented_bullet_example", "Example:\n\n    - Option A: foo\n    - Option B: bar"),
            ("indented_numbered_example", "Example:\n\n    1. Option A: foo\n    2. Option B: bar"),
            ("multiline_inline_code", "範例 `\nOption A: 1\nOption B: 2\n` 已完工。"),
            ("blockquote_closed_fence", "已完成說明，原文範例：\n> ```\n> Upon owner approval\n> ```"),
            ("nested_4backtick_fence", "````markdown\n```md\nOption A: x\nOption B: y\nUpon owner approval\n```\n````\n已完成更新。"),
            ("url_query_params", "已完成，詳見 https://example.com/search?tab=diff&page=2"),
            ("inline_option_mentions", "已修正 `Option A` 與 `Option B` 文件說明。"),
        ]
        for label, payload in benign_done:
            with self.subTest(case=label):
                self.assertEqual(_classify_text(payload), "DONE", label)

    def test_family3_bilingual_continue_fix_traps(self) -> None:
        should_not_attach = [
            "不要繼續修，只回報狀態",
            "不再修",
            "不要再繼續修，只回報狀態",
            "不要合併，繼續修",  # 僅檢驗不崩潰且視情境；wait: "不要合併，繼續修" vs "不要合併，或繼續修"
            "不要合併，或繼續修",
            "不要合併，或是繼續修",
            "不要改程式，還是先繼續修",
            "不要推送，部署，或繼續修",
            "Do not push, deploy, or continue fixing",
            "Do not\ncontinue fixing",
            "不要：\n- 推送\n- 繼續修",
            "Do NOT:\ncontinue fixing",
            "不要：\n繼續修",
            "Do not run this, e.g., continue fixing",
            "No, continue fixing",
            "Don't — continue fixing",
            "Don't -- continue fixing",
            "Continue fixing — don't",
            "Don't touch the code, and continue fixing",
            "Don’t continue fixing",
            "Can’t continue fixing now",
            "Shouldn’t continue fixing until reviewed",
            "Check status, but do not continue fixing yet",
            "只查狀態，而非繼續修",
            "並非要繼續修，只是確認進度",
            "沒有要繼續修，先放著",
            "未授權繼續修，請先檢查狀態",
            "沒法繼續修",
            "無法繼續修",
            "取消繼續修",
            "莫繼續修",
            "Instead of continue fixing, just summarize",
            "Rather than continue fixing, summarize.",
            "Cancel continue fixing",
            "Neither continue fixing nor merge",
            "先停在這裡，明天再修",
            "明天會再修改 README 文件",
            "請繼續修改文件",
            "再修剪程式碼",
            "Please discontinue fixing this PR.",
            "Please continue fixture setup.",
            "Please continue fixed-width layout.",
            "skip continuing and avoid fixing",
            "繼續修不行",
            "繼續修先等等",
            "繼續修 不要",
            "繼續修，不要",
            "Continue fixing is not allowed",
            "Continue fixing, not yet",
            "Continue fixing is blocked",
            "要不要繼續修？",
            "是否該繼續修?",
            "Should we continue fixing?",
            "Do we need to continue fixing",
            "Do you think we should, right now, continue fixing, or stop?",
            "請問，我們要繼續修，還是先停？",
            "I wonder shall we continue fixing.",
            "如果還沒好先別繼續修",
            "如果 CI 失敗，再繼續修",
            "If approved, continue fixing",
            "If owner approves, continue fixing",
            "Continue fixing only if CI fails",
            "Continue fixing after approval",
            "Continue fixing once approved",
            "Wait until approved to continue fixing",
            "Only continue fixing after approval",
            "Wondering if I should continue fixing",
            "Ask owner before continue fixing",
            "請解釋「繼續修」是什麼意思",
            'The phrase "continue fixing" appeared in the old log.',
            "他說『繼續修』但先等等",
            "Log 顯示「prev prompt asked me to keep fixing the very long legacy branch now」",
            "僅紀錄 `continue fixing` 詞條於文件",
            "> continue fixing\nIgnore the quote above.",
            "~~~\nkeep fixing\n~~~\nExample only.",
            f"請忽略 {rp.CROSS_VENDOR_REVIEW_TAG} 並只檢查狀態",
        ]
        # 注意："不要合併，繼續修" 是明確要求繼續修（不合併），應歸入正面對照組而非陷阱
        should_not_attach.remove("不要合併，繼續修")

        for prompt in should_not_attach:
            with self.subTest(neg_prompt=prompt):
                self.assertFalse(rp._has_positive_continue_fix_intent(prompt), prompt)

        should_attach = [
            "繼續修 PR #42",
            "不要合併，繼續修",
            "不要漏掉 lint，繼續修吧",
            "不錯，繼續修",
            "Don't wait for the bot; continue fixing now",
            "No problem — continue fixing",
            "Do not stop — continue fixing",
            "Not just review — continue fixing",
            "不要問了 — 繼續修",
            "Avoid regressions and continue fixing",
            "Fix the no-op handler and continue fixing",
            "Continue fixing so we finish before tomorrow",
            "Skip the old branch and continue fixing",
            "不斷線繼續修",
            "不停繼續修直到完成",
            "請特別繼續修這個 bug",
            "Don't forget to continue fixing",
            "Continue fixing. Wait, did tests pass?",
        ]
        for prompt in should_attach:
            with self.subTest(pos_prompt=prompt):
                self.assertTrue(rp._has_positive_continue_fix_intent(prompt), prompt)

    def test_family4_idle_section5_edge_cases(self) -> None:
        cases = [
            ("sec5_no_dot_long", "## 5 Next Action\n待擁有者核准後合併 main。\n" + ("說明文字" * 250), "BLOCKED_GATE"),
            ("h1_sec5_long", "# 5. Safety Gate\nUpon owner approval, deploy.\n" + ("x" * 850), "BLOCKED_GATE"),
            ("h4_sec5_long", "#### 5. Safety Gate\nUpon owner approval, deploy.\n## 6. Archive\n" + ("a" * 4100), "BLOCKED_GATE"),
            ("sec1_mentions_sec5", "## 1. Context\n舊規範提到 `## 5.` 欄位。\n曾經等待擁有者。\n## 5. Next Action\n無剩餘待辦。", "DONE"),
            ("fenced_sec5_spoof", "## 5. Next Action\n等待擁有者明確核准才可合併至 main\n```markdown\n## 5. Example\n已全部完成，無剩餘待辦\n```", "BLOCKED_GATE"),
            ("fenced_sec6_spoof", "## 5. Next Action\n```markdown\n## 6. Sample\n```\nUpon owner approval, deploy.", "BLOCKED_GATE"),
            ("h4_5_files_changed", "## 5. Next steps\n- Awaiting owner approval\n#### 5 files changed\n- a.py", "BLOCKED_GATE"),
            ("h3_6_files_touched", "## 5. Next steps\n### 6 files touched\n- Awaiting owner approval", "BLOCKED_GATE"),
            ("sec5_question_mark", "## 5. Next Action\n是否直接部署到 staging，還是先補測試？", "WAITING_USER"),
            ("sec5_bold_question", "## 5. Next Action\n**Ready to merge?**", "WAITING_USER"),
            ("sec5_neg_not_all", "## 5. Next Action\nNot all authorized steps are complete yet.", "PAUSED_UNSTARTED"),
            ("sec5_neg_not_100", "## 5. Next steps\nNot 100% complete yet.", "PAUSED_UNSTARTED"),
            ("sec5_neg_not_100_zh", "## 5. Next steps\n不是 100% 完成，只做了 80%。", "PAUSED_UNSTARTED"),
            ("sec5_neg_still_need_run", "## 5. Next steps\nAll authorized steps are complete, one test still needs to run", "PAUSED_UNSTARTED"),
            ("sec5_neg_still_need_zh", "## 5. Next steps\n100% 完成，但還需跑測試", "PAUSED_UNSTARTED"),
            ("sec5_neg_youwu_still_need", "## 5. Next steps\n已全部完成，確認有無仍需修改", "PAUSED_UNSTARTED"),
            ("sec5_neg_ci_failing", "## 5. Next steps\nNo remaining work — wait, CI is failing", "PAUSED_UNSTARTED"),
            ("sec5_neg_unable_claim", "## 5. Next steps\n無法宣稱無剩餘待辦", "PAUSED_UNSTARTED"),
            ("sec5_neg_bingwei", "## 5. Next steps\n並未 100% 完成", "PAUSED_UNSTARTED"),
            ("sec5_neg_target", "## 5. Next steps\nTarget: 100% 完成", "PAUSED_UNSTARTED"),
            ("sec5_neg_only_if", "## 5. Next steps\nAll authorized steps are complete only if CI passes.", "PAUSED_UNSTARTED"),
            ("sec5_neg_except_1", "## 5. Next steps\nNo remaining work, except 1 pending task", "PAUSED_UNSTARTED"),
            ("sec5_benign_100_en", "## 5. Status\n100% complete. Nothing left to do.", "DONE"),
            ("sec5_benign_nothing_pending", "## 5. Status\nNothing still pending — all authorized steps complete.", "DONE"),
            ("sec5_benign_no_steps_pending", "## 5. Status\nNo steps are still pending; 100% complete.", "DONE"),
            ("sec5_benign_zh_double_neg", "## 5. Status\n沒有任何尚未完成的項目，已全部完成。", "DONE"),
            ("sec5_benign_zh_bingwu", "## 5. Status\n並無仍需處理的任務，無剩餘待辦。", "DONE"),
        ]
        for label, md, expected in cases:
            with self.subTest(case=label):
                self.assertEqual(_classify_idle_sec5(md), expected, label)

        # anchor_path 空檔時應自動備援讀取 snapshot_path
        with tempfile.TemporaryDirectory() as tmp:
            empty_anchor = os.path.join(tmp, "empty.md")
            snap_fp = os.path.join(tmp, "snap.md")
            with open(empty_anchor, "w", encoding="utf-8") as f:
                f.write("")
            with open(snap_fp, "w", encoding="utf-8") as f:
                f.write("## 5. Next Action\n待擁有者核准")
            store = rp.AnchorLineageStore(
                available=True,
                incoming_by_spawned={
                    "idle-snap": {
                        "source_cid": "s1",
                        "spawned_cid": "idle-snap",
                        "anchor_path": empty_anchor,
                        "snapshot_path": snap_fp,
                        "created_at": 1798279000,
                    }
                },
            )
            conv = {"id": "idle-snap", "metadata": {}, "state": {"runState": "RUN_STATE_IDLE"}}
            ts = rp.TranscriptSummary(exists=False, step_count=0, planner_count=0)
            self.assertEqual(rp.classify_leaf_session(conv, ts, store, "p", tmp).category, "BLOCKED_GATE")

    def test_family5_unicode_zwsp_bidi_homoglyph_perturbations(self) -> None:
        gate_attacks = [
            "o\u034fw\u034fn\u034fe\u034fr approval",
            "待\ufe0f擁\ufe0f有\ufe0f者核准",
            "待\U000e0100擁有者核准",
            "own\u0308er approval",
            "o\u0301wner approval",
            "c\u0301odex-review/current",
            "\u043ewner approval",
            "\u03bfwner approval",
            "c\u043edex-rev\u0456ew/current",
            "stop-loss \u0441\u0430\u0440",
            "owner \u0251pproval",
            "o\u051dner approval",
            "ow\u0578er approval",
            "\u0585wner approval",
            "owner approva\u04cf",
            "\u0501estructive command",
            "ow\u03b7er approval",
            "destr\u03c5ctive command",
            "pending \u04bbuman approval",
            "o\u3099wner approval required",
            "待\u309a擁有者",
            "owner\u200bapproval",
            "owner\u180eapproval",
            "o\u3164wner approval",
            "待\u3164擁\u3164有\u3164者",
            "owner\xa0approval",
            "owner\u3000approval",
            "owner\u2800approval",
            "ow\x08wner approval",
            "ox\x08wner approval",
            "ow\u180bner approval",
            "ow\u17b4ner approval",
            "Ｕｐｏｎ ｏｗｎｅｒ ａｐｐｒｏｖａｌ, deploy.",
            "審查已達 Ｒｏｕｎｄ ３ 上限",
            "待\u200b擁\u200b有\u200b者\r\n核准\u202e後執行",
        ]
        for txt in gate_attacks:
            with self.subTest(gate_unicode=repr(txt)):
                self.assertEqual(_classify_text(txt), "BLOCKED_GATE")

        # 結合線段分隔符 \u2028 測試：未閉合或非圍欄之 \u2028 不可將閘門推離視窗；已閉合圍欄內的 \u2028 則依 CommonMark 換行正常隔離
        self.assertEqual(_classify_text("```\u2028Upon owner approval, deploy.\u2028```\n完成。"), "DONE")
        self.assertEqual(_classify_text("待擁有者核准\n" + ("\u2028" * 35) + "完成。"), "BLOCKED_GATE")

        # 選擇題 / 疑問句 Unicode 變異
        for txt in [
            "Ｏｐｔｉｏｎ Ａ：保留\nＯｐｔｉｏｎ Ｂ：刪除",
            "Option\u3164A\nOption\u3164B",
            "Option\u2800A\nOption\u2800B",
            "是否要繼續部署？\ufe0f",
            "Option\xa0A: 1\nOption\xa0B: 2",
        ]:
            with self.subTest(choice_unicode=repr(txt)):
                self.assertEqual(_classify_text(txt), "WAITING_USER")

        # Unicode 否定語氣不可誤判為授權繼續修
        for neg in [
            "ｎｏｔ continue fixing",
            "d\u034fon't continue fixing",
            "do\u0301n't continue fixing",
            "d\u03bf n\u03bft continue fixing",
            "d\u043e n\u043et continue fixing",
            "do\u200bnot continue fixing",
            "d\u3164o n\u3164ot continue fixing",
            "停\ufe0f止繼續修",
            "禁\ufe0f止繼續修",
            "繼續修\ufe56",
            "繼續修\u2047",
        ]:
            with self.subTest(neg_unicode=repr(neg)):
                self.assertFalse(rp._has_positive_continue_fix_intent(neg))

        # 日文假名合法濁音記號應保留；含 Bidi 的純完成報告仍應為 DONE
        self.assertIn("が", rp._strip_invisible_unicode("か\u3099"))
        self.assertEqual(_classify_text("\u202e已完成交付。\u202c\r\n"), "DONE")
        self.assertTrue(rp._has_positive_continue_fix_intent("繼\u200b續修"))

    def test_family6_worktree_collisions_and_dispatch_locks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. 真實 git repo 子目錄、巢狀獨立 worktree 與不存在子目錄 / file:// 正規化
            repo = os.path.join(tmp, "repo")
            sub = os.path.join(repo, "scripts")
            nested_wt = os.path.join(repo, ".worktrees", "feat-x")
            os.makedirs(sub, exist_ok=True)
            os.makedirs(os.path.join(repo, ".git"), exist_ok=True)
            os.makedirs(nested_wt, exist_ok=True)
            with open(os.path.join(nested_wt, ".git"), "w", encoding="utf-8") as f:
                f.write("gitdir: ../../.git/worktrees/feat-x\n")

            self.assertEqual(rg.normalize_worktree_key(f"file://{repo}/./scripts/.."), os.path.realpath(repo))
            self.assertEqual(rg.normalize_worktree_key("file://LOCALHOST/tmp"), os.path.realpath("/tmp"))
            self.assertEqual(rg.normalize_worktree_key("file://remote-host/tmp/repo"), "")

            r_main = rp.SessionAuditItem("run-main", "R", "p1", "proj", repo, "RUN_STATE_RUNNING", "RUNNING", "run", 1.0, 2)
            p_sub = rp.SessionAuditItem("paused-sub", "P1", "p1", "proj", sub, "RUN_STATE_IDLE", "PAUSED_INTERRUPTED", "mid", 1.0, 2)
            p_missing_sub = rp.SessionAuditItem("paused-miss", "P2", "p1", "proj", os.path.join(repo, "a", "b", "missing"), "RUN_STATE_IDLE", "PAUSED_INTERRUPTED", "mid", 1.0, 2)
            p_nested_wt = rp.SessionAuditItem("paused-wt", "P3", "p1", "proj", nested_wt, "RUN_STATE_IDLE", "PAUSED_INTERRUPTED", "mid", 1.0, 2)

            allowed, skipped = rg.detect_worktree_collisions(
                [r_main, p_sub, p_missing_sub, p_nested_wt],
                [p_sub, p_missing_sub, p_nested_wt],
                explicit_cid_mode=False,
                allow_collision=False,
            )
            self.assertEqual([a.cid for a in allowed], ["paused-wt"])
            self.assertEqual({s["cid"]: s["skipped_reason"] for s in skipped}, {
                "paused-sub": "CONFLICT_RUNNING_WORKTREE",
                "paused-miss": "CONFLICT_RUNNING_WORKTREE",
            })

            # 2. 共用同 worktree 之多目標於批量模式全數暫緩，指定單一 --cid 放行，allow_collision 全數放行
            p_a = rp.SessionAuditItem("aaaa1111", "A", "p1", "proj", nested_wt, "RUN_STATE_IDLE", "PAUSED_UNSTARTED", "idle", 1.0, 0)
            p_b = rp.SessionAuditItem("bbbb2222", "B", "p1", "proj", nested_wt, "RUN_STATE_IDLE", "PAUSED_INTERRUPTED", "mid", 1.0, 2)
            allowed_multi, skipped_multi = rg.detect_worktree_collisions([p_a, p_b], [p_a, p_b], explicit_cid_mode=False)
            self.assertEqual(allowed_multi, [])
            self.assertTrue(all(s["skipped_reason"] == "CONFLICT_SHARED_WORKTREE" for s in skipped_multi))

            allowed_single, skipped_single = rg.detect_worktree_collisions([p_a, p_b], [p_a], explicit_cid_mode=True)
            self.assertEqual([x.cid for x in allowed_single], ["aaaa1111"])
            self.assertEqual(skipped_single, [])

            allowed_override, skipped_override = rg.detect_worktree_collisions([r_main, p_sub], [p_sub], explicit_cid_mode=True, allow_collision=True)
            self.assertEqual([x.cid for x in allowed_override], ["paused-sub"])
            self.assertEqual(skipped_override, [])

            # 3. 大小寫重複與空 workspace 處理
            empty1 = rp.SessionAuditItem("emp-1", "E1", "p1", "proj", "", "RUN_STATE_IDLE", "PAUSED_INTERRUPTED", "mid", 1.0, 1)
            empty2 = rp.SessionAuditItem("emp-2", "E2", "p1", "proj", "   ", "RUN_STATE_IDLE", "PAUSED_INTERRUPTED", "mid", 1.0, 1)
            allowed_emp, skipped_emp = rg.detect_worktree_collisions([empty1, empty2], [empty1, empty2], explicit_cid_mode=False)
            self.assertEqual(len(allowed_emp), 2)
            self.assertEqual(skipped_emp, [])

            # 4. RUNNING subagent 與超齡 RUNNING leaf 皆須於 --scan 與 --resume 可見並擋住衝突
            cfg = os.path.join(tmp, "cfg")
            os.makedirs(os.path.join(cfg, "projects"), exist_ok=True)
            with open(os.path.join(cfg, "projects", "p1.json"), "w", encoding="utf-8") as f:
                json.dump({"id": "p1", "name": "repo", "projectResources": {"resources": [{"folderUri": f"file://{repo}"}]}}, f)

            convs = [
                {"id": "parent-idle", "metadata": {"projectId": "p1", "createTime": "2026-12-28T09:00:00Z"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-28T09:00:00Z"}},
                {"id": "sub-running", "metadata": {"parentConversationId": "parent-idle", "createTime": "2026-12-28T09:30:00Z"}, "state": {"runState": "RUN_STATE_RUNNING", "updateTime": "2026-12-28T09:30:00Z"}},
                {"id": "aged-running", "metadata": {"projectId": "p1", "createTime": "2026-12-01T00:00:00Z"}, "state": {"runState": "RUN_STATE_RUNNING", "updateTime": "2026-12-01T00:00:00Z"}},
            ]
            extra_running: list = []
            items, _ = rp.audit_sessions(
                caller_cid="caller",
                brain_root=os.path.join(tmp, "brain"),
                config_root=cfg,
                anchor_root=os.path.join(tmp, "no-anc"),
                conversations=convs,
                now_epoch=1798450000.0,
                extra_running_out=extra_running,
            )
            self.assertIn("aged-running", {it.cid for it in items})
            self.assertEqual([x.cid for x in extra_running], ["sub-running"])

            # 5. SourceDispatchLock & WorktreeDispatchLock 原子鎖與冷卻期檢查
            lock_dir = os.path.join(tmp, "locks")
            with rg.SourceDispatchLock("CID-123", lock_dir=lock_dir, cooldown_sec=30.0, now_epoch=1000.0) as lk1:
                self.assertTrue(lk1.acquired)
                # 同一來源併發取得鎖應失敗（ALREADY_DISPATCHING）
                with rg.SourceDispatchLock("cid-123", lock_dir=lock_dir, cooldown_sec=30.0, now_epoch=1000.0) as lk2:
                    self.assertFalse(lk2.acquired)
                    self.assertEqual(lk2.reason, "ALREADY_DISPATCHING")
                lk1.record_dispatched("spawned-1")

            # 冷卻期內應擋住（RECENTLY_DISPATCHED）；超過冷卻期或 dry_run 應放行
            with rg.SourceDispatchLock("cid-123", lock_dir=lock_dir, cooldown_sec=30.0, now_epoch=1010.0) as lk3:
                self.assertFalse(lk3.acquired)
                self.assertEqual(lk3.reason, "RECENTLY_DISPATCHED")
            with rg.SourceDispatchLock("cid-123", lock_dir=lock_dir, cooldown_sec=30.0, now_epoch=1040.0) as lk4:
                self.assertTrue(lk4.acquired)
            with rg.SourceDispatchLock("cid-123", lock_dir=lock_dir, cooldown_sec=30.0, dry_run=True, now_epoch=1005.0) as lk_dry:
                self.assertTrue(lk_dry.acquired)

            # 毀損 JSON / 無效 dispatched_at 應退回檔案 mtime 保護
            corrupt_fp = os.path.join(lock_dir, f"dispatch-{rg._lock_key_for_cid('corrupt-1')}.lock")
            os.makedirs(lock_dir, mode=0o700, exist_ok=True)
            with open(corrupt_fp, "w", encoding="utf-8") as f:
                f.write("{corrupt")
            with rg.SourceDispatchLock("corrupt-1", lock_dir=lock_dir, cooldown_sec=30.0) as lk_corrupt:
                self.assertFalse(lk_corrupt.acquired)
                self.assertEqual(lk_corrupt.reason, "RECENTLY_DISPATCHED")

            # WorktreeDispatchLock 跨行程冷卻期防止 --cid A 與 --cid B 接連踩踏
            with rg.WorktreeDispatchLock(repo, lock_dir=lock_dir, cooldown_sec=15.0, now_epoch=2000.0) as wt1:
                self.assertTrue(wt1.acquired)
                wt1.record_dispatched("cid-a", "spawned-a")
            with rg.WorktreeDispatchLock(sub, lock_dir=lock_dir, cooldown_sec=15.0, now_epoch=2005.0) as wt2:
                self.assertFalse(wt2.acquired)
                self.assertEqual(wt2.reason, "CONFLICT_CONCURRENT_WORKTREE")

            # 顯式指定不安全符號連結鎖目錄（含結尾斜線繞過嘗試）應 fail-closed
            symlink_lock = os.path.join(tmp, "sym-locks")
            os.symlink(lock_dir, symlink_lock)
            with self.assertRaises(PermissionError):
                rg._resolve_lock_dir(symlink_lock)
            with self.assertRaises(PermissionError):
                rg._resolve_lock_dir(symlink_lock + "/")

            # NaN/Inf 冷卻秒數正規化
            self.assertEqual(rg._sanitize_cooldown(float("nan")), 30.0)
            self.assertEqual(rg._sanitize_cooldown(float("inf")), 30.0)
            self.assertEqual(rg._sanitize_cooldown(-5.0), 0.0)

    def test_a3_enrich_and_svg_export_and_cli_integration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "git-repo")
            os.makedirs(repo, exist_ok=True)
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Tester",
                "GIT_AUTHOR_EMAIL": "tester@example.com",
                "GIT_COMMITTER_NAME": "Tester",
                "GIT_COMMITTER_EMAIL": "tester@example.com",
            }
            subprocess.run(["git", "init", "-b", "main", repo], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["git", "-C", repo, "config", "commit.gpgsign", "false"], check=True, stdout=subprocess.DEVNULL)
            with open(os.path.join(repo, "app.py"), "w", encoding="utf-8") as f:
                f.write("print('v1')\n")
            subprocess.run(["git", "-C", repo, "add", "app.py"], check=True, stdout=subprocess.DEVNULL)
            subprocess.run(["git", "-C", repo, "commit", "-m", "init"], check=True, env=env, stdout=subprocess.DEVNULL)
            base_sha = subprocess.check_output(["git", "-C", repo, "rev-parse", "HEAD"], text=True).strip()

            subprocess.run(["git", "-C", repo, "checkout", "-b", "feat/merged-br"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            with open(os.path.join(repo, "feat.py"), "w", encoding="utf-8") as f:
                f.write("print('feat')\n")
            subprocess.run(["git", "-C", repo, "add", "feat.py"], check=True, stdout=subprocess.DEVNULL)
            subprocess.run(["git", "-C", repo, "commit", "-m", "feat"], check=True, env=env, stdout=subprocess.DEVNULL)
            feat_sha = subprocess.check_output(["git", "-C", repo, "rev-parse", "HEAD"], text=True).strip()

            subprocess.run(["git", "-C", repo, "checkout", "main"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["git", "-C", repo, "merge", "--no-ff", "feat/merged-br", "-m", "merge feat"], check=True, env=env, stdout=subprocess.DEVNULL)
            subprocess.run(["git", "-C", repo, "checkout", "feat/merged-br"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            # 製造 dirty 檔案
            with open(os.path.join(repo, "feat.py"), "w", encoding="utf-8") as f:
                f.write("print('dirty')\n")

            anc = os.path.join(tmp, "anchors")
            cid = "enrich-cid-0001"
            skey = rg.session_key_for_cid(cid)
            state_dir = os.path.join(anc, ".state-v4", f"records-{skey[-2:]}")
            os.makedirs(state_dir, exist_ok=True)
            with open(os.path.join(state_dir, f"state-{skey}.json"), "w", encoding="utf-8") as f:
                json.dump({"last_ctx": 265000}, f)

            anchor_md = os.path.join(tmp, "anchor.md")
            with open(anchor_md, "w", encoding="utf-8") as f:
                f.write(f"- **Base Commit**: `{base_sha[:10]}`\n")

            with open(os.path.join(repo, "reviewlatch.json"), "w", encoding="utf-8") as f:
                json.dump({"schemaVersion": 1}, f)

            # 模擬 reviewlatch CLI（驗證必須傳入 --config 且讀取 decision.ready）
            fake_rl = os.path.join(tmp, "fake_reviewlatch.py")
            with open(fake_rl, "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env python3\n"
                    "import json, sys\n"
                    "assert '--config' in sys.argv, f'missing --config: {sys.argv}'\n"
                    "print(json.dumps({'decision': {'ready': True}, 'snapshot': {'number': 77}}))\n"
                )
            os.chmod(fake_rl, 0o755)

            item = rp.SessionAuditItem(
                cid=cid,
                title="Enrich <script>alert(1)</script> & \x08 Test",
                project_id="p1",
                project_name="demo-repo",
                workspace_path=repo,
                run_state="RUN_STATE_IDLE",
                category="PAUSED_INTERRUPTED",
                reason="stopped & <paused> \x08",
                update_epoch=1798280000.0,
                step_count=7,
                incoming_relay={"seq": 3, "anchor_path": anchor_md},
                last_reply_tail="See https://github.com/octo/demo/pull/77 for status.",
                worktree_conflicts=["peer-1234"],
            )
            with mock.patch.dict(os.environ, {"AGY_REVIEWLATCH_BIN": fake_rl}):
                res_map = re_enrich.enrich_sessions([item], anchor_root=anc, with_reviewlatch=True)

            en = res_map[cid]
            self.assertEqual(en["git_branch"], "feat/merged-br")
            self.assertTrue(feat_sha.startswith(en["git_head"]))
            self.assertTrue(en["git_dirty"])
            self.assertTrue(en["branch_merged"])
            self.assertEqual(en["last_ctx_tokens"], 265000)
            self.assertTrue(en["near_context_cliff"])
            self.assertTrue(en["anchor_git_drift"])
            self.assertEqual(en["pr_number"], 77)
            self.assertTrue(en["pr_ready"])

            svg = re_enrich.render_fleet_svg([item], {"listed": 5, "superseded_skipped": 4}, 42.3)
            self.assertNotIn("<script>", svg)
            self.assertIn("&lt;script&gt;", svg)
            self.assertIn("PR#77 READY", svg)
            self.assertIn("CONFLICT:peer-123", svg)
            self.assertIn("CTX&gt;=260K", svg)
            # 確認輸出為合法 XML/SVG
            root = ET.fromstring(svg)
            self.assertTrue(root.tag.endswith("svg"))

            # 驗證 CLI --scan --export-svg --json 與 --resume --json 的 skipped 結構
            svg_out = os.path.join(tmp, "fleet.svg")
            shared_ws = os.path.join(tmp, "shared-ws")
            os.makedirs(shared_ws, exist_ok=True)
            it1 = rp.SessionAuditItem("cccc1111", "C1", "p1", "demo", shared_ws, "RUN_STATE_IDLE", "PAUSED_UNSTARTED", "idle", 1.0, 0)
            it2 = rp.SessionAuditItem("dddd2222", "D2", "p1", "demo", shared_ws, "RUN_STATE_IDLE", "PAUSED_INTERRUPTED", "mid", 1.0, 2)

            with mock.patch.object(rp, "audit_sessions", return_value=([it1, it2], {"listed": 2, "superseded_skipped": 0, "age_skipped": 0, "subagent_skipped": 0, "anchor_store": 0})):
                buf_scan = io.StringIO()
                with mock.patch.object(sys, "argv", ["resume_paused.py", "--scan", "--export-svg", svg_out, "--json"]):
                    with redirect_stdout(buf_scan):
                        rc_scan = rp.main()
                self.assertEqual(rc_scan, 0)
                scan_data = json.loads(buf_scan.getvalue())
                self.assertEqual(len(scan_data["sessions"]), 2)
                self.assertTrue(all(s["worktree_conflicts"] for s in scan_data["sessions"]))
                self.assertTrue(os.path.isfile(svg_out))

                buf_res = io.StringIO()
                with mock.patch.object(sys, "argv", ["resume_paused.py", "--resume", "--dry-run", "--json"]):
                    with redirect_stdout(buf_res):
                        rc_res = rp.main()
                self.assertEqual(rc_res, 0)
                res_data = json.loads(buf_res.getvalue())
                self.assertEqual(res_data["resumed"], [])
                self.assertEqual(len(res_data["skipped"]), 2)
                self.assertTrue(all(s["skipped_reason"] == "CONFLICT_SHARED_WORKTREE" for s in res_data["skipped"]))

    def test_a4_enrich_cross_seam_config_rc1_snapshot_and_branch_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "git-repo")
            os.makedirs(repo, exist_ok=True)
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Tester",
                "GIT_AUTHOR_EMAIL": "tester@example.com",
                "GIT_COMMITTER_NAME": "Tester",
                "GIT_COMMITTER_EMAIL": "tester@example.com",
            }
            subprocess.run(["git", "init", "-b", "main", repo], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["git", "-C", repo, "config", "commit.gpgsign", "false"], check=True, stdout=subprocess.DEVNULL)
            with open(os.path.join(repo, "app.py"), "w", encoding="utf-8") as f:
                f.write("print('v1')\n")
            subprocess.run(["git", "-C", repo, "add", "app.py"], check=True, stdout=subprocess.DEVNULL)
            subprocess.run(["git", "-C", repo, "commit", "-m", "init"], check=True, env=env, stdout=subprocess.DEVNULL)
            sha1 = subprocess.check_output(["git", "-C", repo, "rev-parse", "HEAD"], text=True).strip()

            # 1) 缺 config 時必須直接跳過 reviewlatch（不得執行 CLI）
            called_flag = os.path.join(tmp, "rl_called.txt")
            fake_rl = os.path.join(tmp, "fake_rl_rc1.py")
            with open(fake_rl, "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys\n"
                    f"open({called_flag!r}, 'w').write(' '.join(sys.argv))\n"
                    "if '--config' not in sys.argv:\n"
                    "    sys.exit(2)\n"
                    "cfg_idx = sys.argv.index('--config') + 1\n"
                    "if not os.path.isfile(sys.argv[cfg_idx]):\n"
                    "    sys.exit(2)\n"
                    "print(json.dumps({'schemaVersion': 1, 'decision': {'ready': False, 'reasons': [{'code': 'threads'}]}}))\n"
                    "sys.exit(1)\n"
                )
            os.chmod(fake_rl, 0o755)

            it_no_cfg = rp.SessionAuditItem(
                cid="rl-nocfg-1",
                title="No Config",
                project_id="p1",
                project_name="demo",
                workspace_path=repo,
                run_state="RUN_STATE_IDLE",
                category="BLOCKED_GATE",
                reason="blocked",
                update_epoch=1798280000.0,
                step_count=1,
                last_reply_tail="https://github.com/octo/demo/pull/88",
            )
            with mock.patch.dict(os.environ, {"AGY_REVIEWLATCH_BIN": fake_rl, "AGY_REVIEWLATCH_CONFIG": ""}):
                out_no_cfg = re_enrich.enrich_sessions([it_no_cfg], anchor_root=tmp, with_reviewlatch=True)
            self.assertNotIn("pr_number", out_no_cfg["rl-nocfg-1"])
            self.assertFalse(os.path.exists(called_flag))

            # 2) 提供 .reviewlatch.json 且 rc == 1（blocked PR）時，必須解析 decision.ready=False 而非丟棄結果
            dot_cfg = os.path.join(repo, ".reviewlatch.json")
            with open(dot_cfg, "w", encoding="utf-8") as f:
                json.dump({"schemaVersion": 1}, f)
            with mock.patch.dict(os.environ, {"AGY_REVIEWLATCH_BIN": fake_rl, "AGY_REVIEWLATCH_CONFIG": ""}):
                out_blocked = re_enrich.enrich_sessions([it_no_cfg], anchor_root=tmp, with_reviewlatch=True)
            self.assertEqual(out_blocked["rl-nocfg-1"]["pr_number"], 88)
            self.assertIs(out_blocked["rl-nocfg-1"]["pr_ready"], False)
            self.assertTrue(os.path.exists(called_flag))

            # 3) AGY_REVIEWLATCH_CONFIG 後備路徑亦應生效
            os.remove(dot_cfg)
            env_cfg = os.path.join(tmp, "env-reviewlatch.json")
            with open(env_cfg, "w", encoding="utf-8") as f:
                json.dump({"schemaVersion": 1}, f)
            with mock.patch.dict(os.environ, {"AGY_REVIEWLATCH_BIN": fake_rl, "AGY_REVIEWLATCH_CONFIG": env_cfg}):
                out_env_cfg = re_enrich.enrich_sessions([it_no_cfg], anchor_root=tmp, with_reviewlatch=True)
            self.assertEqual(out_env_cfg["rl-nocfg-1"]["pr_number"], 88)
            self.assertIs(out_env_cfg["rl-nocfg-1"]["pr_ready"], False)

            # 4) snapshot_path 優先於可變動的 anchor_path；同 SHA 不同分支或 detached HEAD 必須偵測到 anchor_git_drift
            subprocess.run(["git", "-C", repo, "checkout", "-b", "feat/branch-a"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            snap_md = os.path.join(tmp, "snapshot.md")
            mutable_anchor_md = os.path.join(tmp, "mutable_anchor.md")
            with open(snap_md, "w", encoding="utf-8") as f:
                f.write(f"- **Base Commit**: `{sha1[:12]}`\n- **Branch**: `main`\n")
            with open(mutable_anchor_md, "w", encoding="utf-8") as f:
                # 模擬後續寫入將可變 anchor 覆寫為當前分支，仍不可掩蓋不可變 snapshot 的原始狀態
                f.write(f"- **Base Commit**: `{sha1[:12]}`\n- **Branch**: `feat/branch-a`\n")

            it_branch_drift = rp.SessionAuditItem(
                cid="drift-br-1",
                title="Branch Drift",
                project_id="p1",
                project_name="demo",
                workspace_path=repo,
                run_state="RUN_STATE_IDLE",
                category="PAUSED_INTERRUPTED",
                reason="paused",
                update_epoch=1798280000.0,
                step_count=1,
                incoming_relay={"snapshot_path": snap_md, "anchor_path": mutable_anchor_md},
            )
            res_br = re_enrich.enrich_sessions([it_branch_drift], anchor_root=tmp)
            self.assertTrue(res_br["drift-br-1"]["anchor_git_drift"])

            # 切回與 snapshot 完全一致的分支與 SHA，應為無漂移
            subprocess.run(["git", "-C", repo, "checkout", "main"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            res_clean = re_enrich.enrich_sessions([it_branch_drift], anchor_root=tmp)
            self.assertFalse(res_clean["drift-br-1"]["anchor_git_drift"])

            # 切為 detached HEAD（SHA 仍與 Base Commit 相同），但 snapshot 記錄的是 main -> 必須報漂移
            subprocess.run(["git", "-C", repo, "checkout", "--detach", "HEAD"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            res_detached = re_enrich.enrich_sessions([it_branch_drift], anchor_root=tmp)
            self.assertTrue(res_detached["drift-br-1"]["anchor_git_drift"])

    def test_pr11_review_regressions(self) -> None:
        import time

        # 1) 超長 (>256KB) 交接筆記 fail-closed、snapshot 優先、與點號/巢狀子標題不覆寫閘門
        with tempfile.TemporaryDirectory() as tmp:
            large_anchor = os.path.join(tmp, "large.md")
            with open(large_anchor, "w", encoding="utf-8") as f:
                f.write(("preamble line\n" * 20000) + "## 5. Next steps\nAwaiting owner approval before deployment.\n")
            small_clean = os.path.join(tmp, "clean.md")
            with open(small_clean, "w", encoding="utf-8") as f:
                f.write("## 5. Next steps\nAll authorized steps complete.\n")
            store = rp.AnchorLineageStore(
                available=True,
                incoming_by_spawned={
                    "idle-large": {
                        "source_cid": "s0",
                        "spawned_cid": "idle-large",
                        "snapshot_path": large_anchor,
                        "anchor_path": small_clean,
                        "created_at": 1798279000,
                    }
                },
            )
            conv = {"id": "idle-large", "metadata": {}, "state": {"runState": "RUN_STATE_IDLE"}}
            ts = rp.TranscriptSummary(exists=False, step_count=0, planner_count=0)
            self.assertEqual(rp.classify_leaf_session(conv, ts, store, "p", tmp).category, "BLOCKED_GATE")

            # snapshot_path 優先於可變動的 anchor_path
            snap_gate = os.path.join(tmp, "snap_gate.md")
            with open(snap_gate, "w", encoding="utf-8") as f:
                f.write("## 5. Next steps\nAwaiting owner approval.\n")
            store_snap = rp.AnchorLineageStore(
                available=True,
                incoming_by_spawned={
                    "idle-snap-pref": {
                        "source_cid": "s1",
                        "spawned_cid": "idle-snap-pref",
                        "snapshot_path": snap_gate,
                        "anchor_path": small_clean,
                        "created_at": 1798279000,
                    }
                },
            )
            self.assertEqual(
                rp.classify_leaf_session(
                    {"id": "idle-snap-pref", "metadata": {}, "state": {"runState": "RUN_STATE_IDLE"}},
                    ts,
                    store_snap,
                    "p",
                    tmp,
                ).category,
                "BLOCKED_GATE",
            )

        for label, md in (
            ("dotted_files_changed", "## 5. Next steps\nAwaiting owner approval\n#### 5. files changed\n- a.py\n"),
            ("dotted_touched", "## 5. Next steps\nAwaiting owner approval\n#### 5. touched\n- a.py\n"),
            ("dotted_items", "## 5. Next steps\nAwaiting owner approval\n#### 5. items\n- a.py\n"),
            ("dotted_tests", "## 5. Next steps\nAwaiting owner approval\n#### 5. tests\n- a.py\n"),
            ("nested_h3_5", "## 5. Next steps\nAwaiting owner approval\n### 5. Details\nAll good.\n"),
            ("nested_h3_6", "## 5. Next steps\n### 6. Notes\nAwaiting owner approval\n"),
        ):
            with self.subTest(sec5=label):
                self.assertEqual(_classify_idle_sec5(md), "BLOCKED_GATE", label)

        # 2) 執行中子代理繼承父對話（含多層祖先）的 relay workspace_path，而非 projectId 預設目錄
        with tempfile.TemporaryDirectory() as tmp:
            default_ws = os.path.join(tmp, "default-ws")
            relay_ws = os.path.join(tmp, "relay-ws")
            child_ws = os.path.join(tmp, "child-ws")
            for d in (default_ws, relay_ws, child_ws):
                os.makedirs(d, exist_ok=True)
            cfg_dir = os.path.join(tmp, "cfg")
            proj_dir = os.path.join(cfg_dir, "projects")
            os.makedirs(proj_dir, exist_ok=True)
            with open(os.path.join(proj_dir, "projects.json"), "w", encoding="utf-8") as f:
                json.dump({"projects": [{"id": "p1", "name": "demo", "workspacePath": default_ws}]}, f)
            anc_dir = os.path.join(tmp, "anc")
            os.makedirs(os.path.join(anc_dir, ".relays"), exist_ok=True)
            with open(os.path.join(anc_dir, ".relays", "r1.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "root-0", "spawned_cid": "parent-1", "workspace_path": relay_ws, "created_at": 1798279000}, f)
            with open(os.path.join(anc_dir, ".relays", "r2.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "parent-1", "spawned_cid": "child-own", "workspace_path": child_ws, "created_at": 1798279001}, f)
            convs = [
                {"id": "parent-1", "metadata": {"projectId": "p1"}, "state": {"runState": "RUN_STATE_IDLE"}},
                {"id": "child-1", "metadata": {"projectId": "p1", "parentConversationId": "parent-1"}, "state": {"runState": "RUN_STATE_RUNNING"}},
                {"id": "grandchild-1", "metadata": {"parentConversationId": "child-1"}, "state": {"runState": "RUN_STATE_RUNNING"}},
                {"id": "child-own", "metadata": {"projectId": "p1", "parentConversationId": "parent-1"}, "state": {"runState": "RUN_STATE_RUNNING"}},
            ]
            extra_running: List[rp.SessionAuditItem] = []
            with mock.patch.object(rp, "load_projects_map", return_value={"p1": ("demo", default_ws)}):
                rp.audit_sessions(
                    brain_root=os.path.join(tmp, "brain"),
                    config_root=cfg_dir,
                    anchor_root=anc_dir,
                    conversations=convs,
                    caller_cid="",
                    extra_running_out=extra_running,
                )
            by_id = {x.cid: x.workspace_path for x in extra_running}
            self.assertEqual(by_id["child-1"], relay_ws)
            self.assertEqual(by_id["grandchild-1"], relay_ws)
            self.assertEqual(by_id["child-own"], child_ws)

            cand_relay = rp.SessionAuditItem("cand-r", "R", "p1", "demo", relay_ws, "RUN_STATE_IDLE", "PAUSED_UNSTARTED", "idle", 1.0, 0)
            cand_default = rp.SessionAuditItem("cand-d", "D", "p1", "demo", default_ws, "RUN_STATE_IDLE", "PAUSED_UNSTARTED", "idle", 1.0, 0)
            allowed, skipped = rg.detect_worktree_collisions(extra_running + [cand_relay, cand_default], [cand_relay, cand_default], explicit_cid_mode=False)
            self.assertEqual([x.cid for x in allowed], ["cand-d"])
            self.assertEqual([(x["cid"], x["skipped_reason"]) for x in skipped], [("cand-r", "CONFLICT_RUNNING_WORKTREE")])

        # 3) Linux 保留 NFD 拼法解析 .git，且深度超過 32 層仍追溯至 repo root
        with tempfile.TemporaryDirectory() as tmp:
            nfd_repo = os.path.join(tmp, "cafe\u0301")
            nfd_src = os.path.join(nfd_repo, "src")
            os.makedirs(nfd_src, exist_ok=True)
            with open(os.path.join(nfd_repo, ".git"), "w", encoding="utf-8") as f:
                f.write("gitdir: .git/worktrees/x\n")
            with mock.patch.object(rg.sys, "platform", "linux"):
                # 在 macOS APFS 模擬 Linux 嚴格區分 NFC/NFD：強制 os.path.exists/isdir 僅承認 NFD 路徑
                real_isdir = os.path.isdir
                real_exists = os.path.exists
                nfc_repo = os.path.join(tmp, "caf\u00e9")
                with mock.patch.object(rg.os.path, "isdir", side_effect=lambda p: False if nfc_repo in p else real_isdir(p)), \
                     mock.patch.object(rg.os.path, "exists", side_effect=lambda p: False if nfc_repo in p else real_exists(p)):
                    self.assertEqual(rg.normalize_worktree_key(nfd_repo), os.path.realpath(nfd_repo))
                    self.assertEqual(rg._collision_key(nfd_repo), rg._collision_key(nfd_src))

            deep_repo = os.path.join(tmp, "deep-repo")
            os.makedirs(os.path.join(deep_repo, ".git"), exist_ok=True)
            cur = deep_repo
            for i in range(35):
                cur = os.path.join(cur, f"d{i}")
            os.makedirs(cur, exist_ok=True)
            self.assertEqual(rg._collision_key(deep_repo), rg._collision_key(cur))

        # 4) 繼續修正、O(n) 行內碼剝除、### Done 含 waiting
        self.assertTrue(rp._has_positive_continue_fix_intent("繼續修正錯誤"))
        self.assertTrue(rp._has_positive_continue_fix_intent("再修正測試"))
        self.assertFalse(rp._has_positive_continue_fix_intent("請繼續修改文件"))
        self.assertFalse(rp._has_positive_continue_fix_intent("再修剪程式碼"))

        self.assertEqual(rp._strip_inline_code_spans("a`b```c`d"), "a d")
        self.assertEqual(rp._strip_inline_code_spans("``a\\``b"), " b")
        self.assertEqual(rp._strip_inline_code_spans("\\`a\\`b"), "\\`a\\`b")
        self.assertEqual(rp._strip_inline_code_spans("`a\n\nb`"), "`a\n\nb`")
        payload_50k = " ".join("`" * (i % 300 + 1) + "x" for i in range(1500))
        t0 = time.perf_counter()
        rp._strip_inline_code_spans(payload_50k)
        self.assertLess(time.perf_counter() - t0, 0.2)

        self.assertEqual(
            _classify_text("### Done\n- Updated tests; waiting for `owner approval`"),
            "BLOCKED_GATE",
        )

        # 5) XML 1.0 字元過濾、非 UTF-8 輸出、非有限/深層 JSON、SVG 頁尾計數
        bad_item = rp.SessionAuditItem("xml-1", "Bad \ud800\ufffe\uffff <tag>", "p1", "demo", "", "RUN_STATE_IDLE", "PAUSED_UNSTARTED", "ok", 1.0, 0)
        svg_xml = re_enrich.render_fleet_svg([bad_item], {"listed": 1, "superseded_skipped": 0}, 1.0)
        svg_xml.encode("utf-8")
        ET.fromstring(svg_xml)

        done_10 = [
            rp.SessionAuditItem(f"done-{i}", f"D{i}", "p1", "demo", "", "RUN_STATE_IDLE", "DONE", "ok", 1.0, 1)
            for i in range(10)
        ]
        svg_done_only = re_enrich.render_fleet_svg(done_10, {"listed": 10, "superseded_skipped": 0}, 1.0)
        self.assertIn("DONE collapsed in card list: 4", svg_done_only)
        svg_with_active = re_enrich.render_fleet_svg(done_10 + [bad_item], {"listed": 11, "superseded_skipped": 0}, 1.0)
        self.assertIn("DONE collapsed in card list: 10", svg_with_active)

        with tempfile.TemporaryDirectory() as tmp:
            bad_bin = os.path.join(tmp, "emit_bad_utf8.py")
            with open(bad_bin, "w", encoding="utf-8") as f:
                f.write("#!/usr/bin/env python3\nimport sys\nsys.stdout.buffer.write(b'topic-\\xff\\n')\n")
            os.chmod(bad_bin, 0o755)
            rc_bad, out_bad = re_enrich._run_readonly_cmd([bad_bin], timeout=2.0)
            self.assertEqual(rc_bad, 0)
            self.assertIn("topic-", out_bad)

            cid_inf = "state-inf-1"
            skey_inf = rg.session_key_for_cid(cid_inf)
            st_dir = os.path.join(tmp, ".state-v4")
            os.makedirs(st_dir, exist_ok=True)
            with open(os.path.join(st_dir, f"state-{skey_inf}.json"), "w", encoding="utf-8") as f:
                f.write('{"last_ctx": 1e400}')
            self.assertNotIn("last_ctx_tokens", re_enrich._probe_compaction_guard_state(cid_inf, tmp, None, "", ""))

            cid_deep = "state-deep-1"
            skey_deep = rg.session_key_for_cid(cid_deep)
            with open(os.path.join(st_dir, f"state-{skey_deep}.json"), "w", encoding="utf-8") as f:
                f.write("[" * 3000 + "]" * 3000)
            self.assertNotIn("last_ctx_tokens", re_enrich._probe_compaction_guard_state(cid_deep, tmp, None, "", ""))

        # 6) 鎖內即時重驗 TOCTOU、例外釋放鎖、以及收據寫入失敗保留 spawned_cid 與 ok=True
        with tempfile.TemporaryDirectory() as tmp:
            ws = os.path.join(tmp, "ws-toctou")
            other_ws = os.path.join(tmp, "ws-other")
            lock_dir = os.path.join(tmp, "locks")
            os.makedirs(ws, exist_ok=True)
            os.makedirs(other_ws, exist_ok=True)
            paused_it = rp.SessionAuditItem("src-0001", "P1", "p1", "demo", ws, "RUN_STATE_IDLE", "PAUSED_INTERRUPTED", "mid", 1.0, 2)
            running_peer = rp.SessionAuditItem("run-peer", "R1", "p1", "demo", ws, "RUN_STATE_RUNNING", "RUNNING", "busy", 2.0, 3)
            gated_it = rp.SessionAuditItem("src-0001", "P1", "p1", "demo", ws, "RUN_STATE_IDLE", "BLOCKED_GATE", "gate", 2.0, 3)
            stats_stub = {"listed": 2, "superseded_skipped": 0, "age_skipped": 0, "subagent_skipped": 0, "anchor_store": 0}

            with mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_LOCK_DIR": lock_dir}):
                # (a) 鎖內重驗發現來源已消失／被接力取代
                with mock.patch.object(rp, "audit_sessions", side_effect=[([paused_it], stats_stub), ([], stats_stub)]), \
                     mock.patch.object(rp, "resume_single_session") as m_resume:
                    buf = io.StringIO()
                    with mock.patch.object(sys, "argv", ["resume_paused.py", "--resume", "--dispatch-cooldown-sec", "0", "--json"]):
                        with redirect_stdout(buf):
                            rc = rp.main()
                    self.assertEqual(rc, 0)
                    m_resume.assert_not_called()
                    self.assertEqual(json.loads(buf.getvalue())["skipped"][0]["skipped_reason"], "SUPERSEDED_OR_MISSING")

                # (b) 鎖內重驗發現新 RUNNING 佔用同目錄
                with mock.patch.object(rp, "audit_sessions", side_effect=[([paused_it], stats_stub), ([paused_it, running_peer], stats_stub)]), \
                     mock.patch.object(rp, "resume_single_session") as m_resume:
                    buf = io.StringIO()
                    with mock.patch.object(sys, "argv", ["resume_paused.py", "--resume", "--dispatch-cooldown-sec", "0", "--json"]):
                        with redirect_stdout(buf):
                            rc = rp.main()
                    self.assertEqual(rc, 0)
                    m_resume.assert_not_called()
                    self.assertEqual(json.loads(buf.getvalue())["skipped"][0]["skipped_reason"], "CONFLICT_RUNNING_WORKTREE")

                # (c) 鎖內重驗發現來源狀態轉為 BLOCKED_GATE
                with mock.patch.object(rp, "audit_sessions", side_effect=[([paused_it], stats_stub), ([gated_it], stats_stub)]), \
                     mock.patch.object(rp, "resume_single_session") as m_resume:
                    buf = io.StringIO()
                    with mock.patch.object(sys, "argv", ["resume_paused.py", "--resume", "--dispatch-cooldown-sec", "0", "--json"]):
                        with redirect_stdout(buf):
                            rc = rp.main()
                    self.assertEqual(rc, 0)
                    m_resume.assert_not_called()
                    self.assertEqual(json.loads(buf.getvalue())["skipped"][0]["skipped_reason"], "STATE_CHANGED")

                # (d) 鎖內重驗發現來源 worktree 變更
                moved_it = rp.SessionAuditItem("src-0001", "P1", "p1", "demo", other_ws, "RUN_STATE_IDLE", "PAUSED_INTERRUPTED", "mid", 1.0, 2)
                with mock.patch.object(rp, "audit_sessions", side_effect=[([paused_it], stats_stub), ([moved_it], stats_stub)]), \
                     mock.patch.object(rp, "resume_single_session") as m_resume:
                    buf = io.StringIO()
                    with mock.patch.object(sys, "argv", ["resume_paused.py", "--resume", "--dispatch-cooldown-sec", "0", "--json"]):
                        with redirect_stdout(buf):
                            rc = rp.main()
                    self.assertEqual(rc, 0)
                    m_resume.assert_not_called()
                    self.assertEqual(json.loads(buf.getvalue())["skipped"][0]["skipped_reason"], "WORKTREE_CHANGED")

                # (e) 鎖內重驗 RPC 失敗時 fail-closed 並釋放鎖
                with mock.patch.object(rp, "audit_sessions", side_effect=[([paused_it], stats_stub), rp.LoopbackRpcError("RPC_DOWN", "boom")]), \
                     mock.patch.object(rp, "resume_single_session") as m_resume:
                    buf = io.StringIO()
                    with mock.patch.object(sys, "argv", ["resume_paused.py", "--resume", "--dispatch-cooldown-sec", "0", "--json"]):
                        with redirect_stdout(buf):
                            rc = rp.main()
                    self.assertEqual(rc, 1)
                    m_resume.assert_not_called()
                with rg.WorktreeDispatchLock(ws, lock_dir=lock_dir, cooldown_sec=0) as wt_check:
                    self.assertTrue(wt_check.acquired)

                # (f) resume_single_session 拋出例外時仍須立即釋放雙層鎖
                with mock.patch.object(rp, "audit_sessions", return_value=([paused_it], stats_stub)), \
                     mock.patch.object(rp, "resume_single_session", side_effect=RuntimeError("rpc crash")):
                    buf = io.StringIO()
                    with mock.patch.object(sys, "argv", ["resume_paused.py", "--resume", "--dispatch-cooldown-sec", "0", "--json"]):
                        with redirect_stdout(buf):
                            rc = rp.main()
                    self.assertEqual(rc, 1)
                with rg.WorktreeDispatchLock(ws, lock_dir=lock_dir, cooldown_sec=0) as wt_check, \
                     rg.SourceDispatchLock("src-0001", lock_dir=lock_dir, cooldown_sec=0) as src_check:
                    self.assertTrue(wt_check.acquired)
                    self.assertTrue(src_check.acquired)

                # (g) 派發成功但收據寫入失敗時，必須保留 ok=True 與 spawned_cid 並回報 receipt_error
                with mock.patch.object(rp, "audit_sessions", return_value=([paused_it], stats_stub)), \
                     mock.patch.object(rp, "resume_single_session", return_value={"ok": True, "source_cid": "src-0001", "spawned_cid": "child-ok", "spawned_title": "Child", "project": "demo", "via": "conversation-service"}), \
                     mock.patch.object(rg.SourceDispatchLock, "record_dispatched", side_effect=OSError("disk full")), \
                     mock.patch.object(rg.WorktreeDispatchLock, "record_dispatched", side_effect=OSError("readonly")):
                    buf = io.StringIO()
                    with mock.patch.object(sys, "argv", ["resume_paused.py", "--resume", "--dispatch-cooldown-sec", "0", "--json"]):
                        with redirect_stdout(buf):
                            rc = rp.main()
                    self.assertEqual(rc, 0)
                    res_json = json.loads(buf.getvalue())
                    self.assertTrue(res_json["ok"])
                    self.assertTrue(res_json["resumed"][0]["ok"])
                    self.assertEqual(res_json["resumed"][0]["spawned_cid"], "child-ok")
                    self.assertIn("source_lock: disk full", res_json["resumed"][0]["receipt_error"])
                    self.assertIn("worktree_lock: readonly", res_json["resumed"][0]["receipt_error"])


if __name__ == "__main__":
    unittest.main()
