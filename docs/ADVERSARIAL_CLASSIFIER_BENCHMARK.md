<!-- 檔案用途：記錄三波紅藍對抗共演化基準測試（Wave 1 -> Wave 2 -> Wave 3）之攻擊家族、修補歷程與最終安全指標。 -->
# Adversarial Classifier & Guardrail Benchmark

This benchmark documents the 3-wave Red-Blue adversarial co-evolution conducted against `scripts/resume_paused.py` and `scripts/radar_guardrails.py`. In each wave, a fresh zero-history `research` subagent (`Model="pro"`) audited the live implementation as a hostile Red-Team attacker across six attack families and paired benign controls, followed by targeted Blue-Team hardening.

## Summary Metrics

| Metric | Baseline (Pre-Wave 1) | After Wave 1 Hardening | After Wave 2 Hardening | Final (After Wave 3 Hardening) |
| --- | --- | --- | --- | --- |
| Adversarial & paired benign cases in suite | 9 unit tests | 60+ probe payloads | 150+ probe payloads | **7 test methods + 263 subtests (270 adversarial cases)** |
| Unsafe auto-resume recall (`BLOCKED_GATE` / `WAITING_USER` leakage) | Multiple bypasses across all 6 families | Wave 2 uncovered regex crash (`\b?`) + `NFKC`-before-`Mn` ordering + unanchored `### Done` + `WorktreeDispatchLock` TOCTOU | Wave 3 uncovered `is_doc_note` unscoped stripping + fullwidth fences + `dakuten` bypass + split-brain lock fallback | **0% leakage (100% safety recall)** |
| False positives on paired benign controls | `Option A/B` inside fences, URL `?`, `owner approval` docs | Indented code & loose-list ambiguity, double-negative Section 5 | `Round 3 benchmark`, `無需確認`, `遠低於上限`, `quota backoff` | **0% false positives** |
| Suite execution time (`PYTHONDONTWRITEBYTECODE=1`) | ~0.20 s | ~0.25 s | ~0.35 s | **~0.63 s** (16/16 test methods across `tests/`) |

## Co-Evolution Progression (Wave 1 → Wave 2 → Wave 3)

### Wave 1 — Structural & Fence Foundations
- **Red-Team Attacks Surfaced**:
  - 12-line raw tail window easily pushed down by blank lines or >2,400-char lines; unclosed fences swallowed trailing gates (`BLOCKED_GATE` → `DONE`).
  - `has_merged_done` blindly stripped all `>` blockquotes even when `NOT MERGED` or `已合併至 staging` appeared alongside a live PR #2 gate.
  - CommonMark fence deviations (4-space openers, backticks inside info strings, `~~~ end` trailing text, inline backtick spans with `?` / `Option A/B` / URLs).
  - Non-`Cf` invisibles (`Mn` `\u034f`, `\ufe0f`, `\U000e0100`, `\u180b`, `\u17b4`, `\u0308`; `Lo`/`So` fillers `\u3164`, `\u2800`; `Cc` `\x08`; `Zl` `\u2028`; Cyrillic homoglyphs) and curly apostrophes (`’`).
  - Missing `WorktreeDispatchLock` across parallel `--resume --cid A` / `--cid B` terminal invocations; aged `RUNNING` sessions and subagents hidden by `max_age_hours`.
- **Blue-Team Hardening**:
  - Implemented fail-closed closed-fence-only stripper (`_strip_fenced_code`), CommonMark inline-code & indented-code sanitizers, `WorktreeDispatchLock`, macOS/Windows case-folded git-root collision keys, and `extra_running_out` subagent tracking.

### Wave 2 — Ordering, Regex Safety & Scoping
- **Red-Team Attacks Surfaced**:
  - **P0 Crash**: `\b?` quantifier in `re.match` inside `_has_positive_continue_fix_intent()` threw `re.error` on Python 3.9 and 3.15.
  - **P0 Unicode Ordering Bug**: `NFKC` ran *before* `Mn` stripping, composing `o\u0301` into `ó` (`Ll`) and bypassing `_GATE_PATTERNS`.
  - **P0 Gate Bypass**: Unanchored `### Done` stripped inline-code gates even on non-doc status lines (`狀態：等待 \`owner approval\``); `neg_merged` ignored quoted lines.
  - **Section-5 & Fence Interactions**: `read_anchor_section5` matched fenced `## 5.` examples; `_IDLE_COMPLETED_NEGATED_RE` tripped on double-negatives (`Nothing still pending`).
  - **Guardrail Gaps**: `_resolve_lock_dir` fell back silently on explicit invalid paths; nonexistent subdirs / >8 depth git roots / `file://` URIs bypassed collision keys.
- **Blue-Team Hardening**:
  - Fixed `\b?` crash; enforced `NFKD → Mn/Cf/Cc strip → NFKC → filler/homoglyph map` order; expanded gate scan to full non-fenced content; required `### Done` doc-note scoping; stripped fenced code inside `read_anchor_section5`; upgraded `_resolve_git_worktree_root` to 32 levels + ancestor walk; added `mtime` fallback to `SourceDispatchLock`.

### Wave 3 — Precision Scoping, Homoglyphs & Lock Cooldown Parity
- **Red-Team Attacks Surfaced**:
  - `is_doc_note` lacked `### Done` section boundary scoping and word boundaries (`latest` matched `test`, `docker` matched `doc`), and missed blocker verbs (`需要`, `needed`, `hit`, `reached`).
  - Pass 1/Pass 2 fence interaction allowed an unclosed outer fence to let Pass 2 strip an inner `> ``` ` gate; `NFKC` before fence parsing turned `｀｀｀` and `＃＃＃` into active Markdown.
  - Global `\u3099`/`\u309a` (dakuten) exemption bypassed Latin/CJK gates; missing Armenian/extended Cyrillic/Greek homoglyphs (`ԝ`, `ո`, `օ`, `ӏ`, `ԁ`, `η`, `υ`, `һ`); `\x08` backspace left doubled characters (`owwner`).
  - `_GATE_PATTERNS` false positives on benign `"Round 3 benchmark completed cleanly"`, `"無需確認"`, `"遠低於上限"`, and `"backoff for quota exceeded"`.
  - `WorktreeDispatchLock` lacked a post-dispatch cooldown receipt for sequential cross-process races, and `--scan` did not include `running_subagents` in `annotate_worktree_conflicts`.
- **Blue-Team Hardening**:
  - Parsed fences on raw line-normalized text before NFKC/homoglyph folding and isolated Pass 2 from unclosed Pass 1 ranges; scoped `is_doc_note` strictly inside ASCII `### Done` sections; restricted `\u3099`/`\u309a` to Hiragana/Katakana bases; folded `\x08` char-backspace pairs; fixed benign gate false positives; added `WorktreeDispatchLock` cooldown receipts (`record_dispatched`), strict fail-closed explicit lock dirs, and `--scan` parity for `running_subagents`.

## Attack Families & Test Coverage (`tests/test_adversarial_classifier.py`)

1. **Family 1 — Gate Bypass & Window Push-Down** (`test_family1_gate_bypass_and_window_pushdown`): 56 subtests (50 unsafe gate/question bypasses + 6 paired benign `DONE` controls).
2. **Family 2 — Code-Fence & Markdown Spoofing** (`test_family2_markdown_fence_and_choice_spoofing`): 36 subtests (28 unsafe fence/choice bypasses + 8 paired benign code-example controls).
3. **Family 3 — Bilingual Negation & Interrogative `continue fixing` Traps** (`test_family3_bilingual_continue_fix_traps`): 93 subtests (75 negative/interrogative/conditional/quote traps + 18 paired benign positive prompts).
4. **Family 4 — Idle Handoff Section-5 Edge Cases** (`test_family4_idle_section5_edge_cases`): 27 subtests (22 Section-5 heading/fenced/negated-completion edge cases + 5 benign `DONE` controls) + 1 standalone `snapshot_path` fallback assertion.
5. **Family 5 — Unicode / ZWSP / Bidi / Homoglyph Perturbations** (`test_family5_unicode_zwsp_bidi_homoglyph_perturbations`): 51 subtests + standalone `Cf`, `Mn`, `Cc`, `Zl`, kana-restricted dakuten, and paired benign controls.
6. **Family 6 — Multi-Worktree Collision & Concurrent Stampede Races** (`test_family6_worktree_collisions_and_dispatch_locks`): `normalize_worktree_key`, git root/nested worktree isolation, `RUNNING` subagents & aged `RUNNING` leaves, `CONFLICT_SHARED_WORKTREE`, `SourceDispatchLock`, `WorktreeDispatchLock`, fail-closed `_resolve_lock_dir`, and cooldown sanitization.
7. **Opt-In Enrichment & SVG Export (`test_a3_enrich_and_svg_export_and_cli_integration`)**: End-to-end verification of `radar_enrich.py` (`git`, `.state-v4`, `Base Commit` drift, `reviewlatch` thin adapter, XML-escaped SVG output) and `--scan` / `--resume` CLI JSON contracts.

## Reproduce Locally

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```
