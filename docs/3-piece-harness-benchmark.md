<!-- 檔案用途：記錄三件套合成基準的實驗設計、驗證方法與實測結果；所在層：docs/；主要關聯：scripts/benchmark_3piece_harness.py、tests/test_3piece_harness_benchmark.py、TECHNICAL.md。 -->
# Synthetic 3-Piece Harness Benchmark

This document records the offline synthetic end-to-end benchmark across the three layers of the agent harness:

1. **Layer 1 — Compaction Guard (`antigravity-compaction-guard`)**: 5-section anchor format contract, `.relays` / `.bindings` / `.operations` handoff artifacts, and token-watermark relay edges.
2. **Layer 2 — Antigravity Session Radar (`antigravity-session-radar`)**: `audit_sessions()` lineage collapse, reactivation preservation, deterministic 6-state leaf classification, `select_targets()` gate exclusion, and `auto_archive_hook.py` protojson fast paths.
3. **Layer 3 — ReviewLatch (`reviewlatch`)**: `agy-review-state:v1` receipt parsing, round-2 continuation, round-3 `stop_loss` fail-closed `idle`, and stale-head blocking.

> **Disclaimer**: All conversations, transcripts, anchors, and PR receipts in this benchmark are **100% synthetic** fixtures created inside a temporary directory with zero live Antigravity host calls, zero live GitHub API calls, and zero personal paths.

## How to Run

Standalone offline mode (runs in CI with zero sibling checkouts):

```sh
python3 -B scripts/benchmark_3piece_harness.py --json
python3 -B -m unittest discover -s tests -p "test_*.py"
```

Cross-repository CLI verification (when local sibling checkouts are available):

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
| Live sibling CLI cross-check (`anchor.py write` + `reviewlatch handoff-plan`) | `ok = true` (`70.5 ms` / `61.65 ms`) | Executed against local sibling checkouts on synthetic temp fixtures |
