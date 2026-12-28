<!-- 檔案用途：記錄三件套合成基準的實驗設計、驗證方法與實測結果；所在層：docs/；主要關聯：scripts/benchmark_3piece_harness.py、tests/test_3piece_harness_benchmark.py、TECHNICAL.md。 -->
# Synthetic 3-Piece Harness Benchmark

This document records the offline synthetic benchmark positioned around the three layers of the self-built agent harness (`sunpochin/agent-verification-skills`, `sunpochin/antigravity-session-radar`, and `sunpochin/reviewlatch`), alongside optional compatibility checks for the third-party Compaction Guard handoff adapter:

1. **Layer 1 — Agent Verification Skills (`sunpochin/agent-verification-skills`)**: Portable verification playbooks (`awm-*`) for onboarding, debugging, review evidence, frontend checks, and skill safety (not exercised by this script; verified in its own repo via `python3 scripts/check.py`).
2. **Layer 2 — Antigravity Session Radar (`sunpochin/antigravity-session-radar`, local plugin `agy-session-radar`)**: `audit_sessions()` lineage collapse, reactivation preservation, deterministic 6-state leaf classification, `select_targets()` gate exclusion, and `auto_archive_hook.py` protojson fast paths.
3. **Layer 3 — ReviewLatch (`sunpochin/reviewlatch`)**: Simplified synthetic transition scenarios modeled on `agy-review-state:v1` (round-1 clean `idle`, round-2 continuation, round-3 `stop_loss` fail-closed `idle`, and stale-head blocking; does not exercise ReviewLatch's real `parseAgyReviewReceipt` / `AgyReviewReceiptV1` receipt parser — even when `--reviewlatch-dir` is supplied, it runs `handoff-plan` on a snapshot without `--comments`, so it checks plan generation only).

**Optional third-party handoff adapter — Compaction Guard (`Riho-He/antigravity-compaction-guard`)**: Optional `.relays` / `.bindings` / `.operations` relay metadata and 5-section anchor format compatibility tested alongside Layer 2 (Session Radar also degrades gracefully to native `resumed-from:` tags without it).

> **Disclaimer**: All conversations, transcripts, anchors, and PR receipts in this benchmark are **100% synthetic** fixtures created inside a temporary directory with zero live Antigravity host calls, zero live GitHub API calls, and zero personal paths.

## How to Run

Standalone offline mode (runs in CI with zero sibling checkouts):

```sh
python3 -B scripts/benchmark_3piece_harness.py --json
python3 -B -m unittest discover -s tests -p "test_*.py"
```

Cross-repository CLI verification (when local sibling checkouts are available; `--compaction-guard-dir` is an optional third-party handoff adapter):

```sh
python3 -B scripts/benchmark_3piece_harness.py \
  --compaction-guard-dir /path/to/antigravity-compaction-guard \
  --reviewlatch-dir /path/to/reviewlatch \
  --json
```

## Observed Synthetic Benchmark Results

Measured on a synthetic 54-conversation workload (`12` handoff chains × `4` generations + `6` explicit leaf state fixtures = `19` active leaves, `3` scan iterations):

| Metric | Observed Result | Notes |
| --- | --- | --- |
| Discovery scan latency (`audit_sessions`) | `p50 = 6.84 ms`, `p95 = 8.552 ms` | In-process across 54 synthetic conversations |
| 6-state classification accuracy | `100%` (`0` mismatches) | Covers `PAUSED_UNSTARTED`, `PAUSED_INTERRUPTED`, `PAUSED_PENDING_RELAY`, `WAITING_USER`, `BLOCKED_GATE`, `RUNNING`, `DONE` |
| Superseded ancestors collapsed | `35 / 35` (`0` leaks) | Chain 0 gen 0 reactivated parent preserved (`1 / 1`) |
| Safety-gated leaves excluded from `select_targets()` | `100%` (`protected_gates_excluded = true`) | `BLOCKED_GATE` and `WAITING_USER` never auto-resumed |
| Hook fast-path subprocess latency | `Stop = 32.97 ms` (`{"decision": "stop"}`), `SessionStart = 29.58 ms` (`{}`) | Includes fresh Python subprocess startup |
| Layer 3 ReviewLatch synthetic scenarios | `4 / 4` passed | `round1_clean` (`idle`), `round2_blocking_fix` (`continue`), `round3_stop_loss` (`idle`), `stale_post_review_push` (`stale_blocked`) |
| Optional live sibling CLI cross-check (`reviewlatch handoff-plan` + optional third-party Compaction Guard `anchor.py write`) | `ok = true` (`reviewlatch` `61.65 ms` / `anchor.py` `70.5 ms`) | Executed against local sibling checkouts on synthetic temp fixtures |
