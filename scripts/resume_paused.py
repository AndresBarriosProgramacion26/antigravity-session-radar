#!/usr/bin/env python3
"""
檔案用途：以單次確定性本機掃描取代多輪 LLM 翻查，於 0.5 秒內清查並平行續跑所有暫停／未啟動／中途斷線的 Antigravity 對話。
設計邊界：零外部套件依賴、零硬編碼專案路徑、零個資；選配整合 Compaction Guard，未安裝時自動降級為原生 ConversationService 標籤接力。
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
import glob
import hashlib
import ipaddress
import json
import math
import os
import re
import shlex
import sys
import time
from typing import Any, Dict, List, Optional, Set, Tuple
import urllib.error
import urllib.parse
import urllib.request

MAX_RPC_BYTES = 256 * 1024
RESUMED_FROM_PREFIX = "resumed-from:"
AUTO_RESUMABLE_STATES = {
    "PAUSED_UNSTARTED",
    "PAUSED_INTERRUPTED",
    "PAUSED_PENDING_RELAY",
}
MOBILE_BRIEF_MAX_LINES = 15
DEFAULT_SCAN_LIMIT = 80
DEFAULT_MAX_AGE_HOURS = 72.0
_MOBILE_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\x85\u2028\u2029]+")
_MOBILE_SPACE_OR_CONTROL_RE = re.compile(r"[\s\x00-\x1f\x7f\x85\u2028\u2029]")
_MOBILE_STATUS_TAGS = {
    "RUNNING": "執行中",
    "WAITING_USER": "待拍板",
    "DONE": "已交付",
    "BLOCKED_GATE": "閘門",
    "PAUSED_INTERRUPTED": "中斷",
    "PAUSED_PENDING_RELAY": "交棒",
    "PAUSED_UNSTARTED": "未啟",
}


class AmbiguousCidError(ValueError):
    """--cid 前綴命中多筆非執行中對話時拋出，強制 fail-closed 避免誤傷其他對話。"""

    def __init__(self, prefix: str, matches: List["SessionAuditItem"]) -> None:
        self.prefix = prefix
        self.matches = matches
        sample = ", ".join(it.cid for it in matches[:5])
        suffix = f" (and {len(matches) - 5} more)" if len(matches) > 5 else ""
        super().__init__(
            f"CID prefix '{prefix}' matched {len(matches)} sessions: {sample}{suffix}. Use a full CID."
        )


def _format_shell_path(
    raw_path: str,
    *,
    home_dir: Optional[str] = None,
    use_realpath: bool = True,
) -> str:
    """安全跳脫執行路徑；位於家目錄下時保留未引號 ~/ 以維持跨機可攜性與隱私。"""
    if not use_realpath and os.sep not in raw_path and (not os.altsep or os.altsep not in raw_path):
        return shlex.quote(raw_path)

    # 腳本檔用 realpath 追回實際安裝目錄；Python 執行檔僅用 abspath，避免破壞 venv 的 pyvenv.cfg 解析
    resolved_path = os.path.realpath(raw_path) if use_realpath else os.path.abspath(raw_path)
    raw_home = home_dir if home_dir is not None else os.environ.get("HOME", "")
    if raw_home:
        base_home = os.path.realpath(raw_home) if use_realpath else os.path.abspath(raw_home)
        if os.path.isabs(base_home) and base_home != os.sep:
            try:
                if os.path.commonpath([base_home, resolved_path]) == base_home:
                    rel = os.path.relpath(resolved_path, base_home)
                    if rel != ".":
                        # ~ 必須留在引號外並緊接 /，POSIX shell 才會展開家目錄，僅對相對後綴做 shlex.quote
                        return "~/" + shlex.quote(rel)
            except ValueError:
                pass
    return shlex.quote(resolved_path)


def _resolve_default_mobile_script_cmd(
    *,
    script_path: Optional[str] = None,
    python_exe: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> str:
    """由實際執行中的腳本位置推導指令，同時支援 plugin 與 standalone 安裝路徑。"""
    py = (python_exe if python_exe is not None else sys.executable) or "python3"
    target = script_path if script_path is not None else __file__
    py_tok = _format_shell_path(py, home_dir=home_dir, use_realpath=False)
    script_tok = _format_shell_path(target, home_dir=home_dir, use_realpath=True)
    return f"{py_tok} {script_tok}"


DEFAULT_MOBILE_SCRIPT_CMD = _resolve_default_mobile_script_cmd()

DEFAULT_CONTINUE_PROMPT = (
    "請接續前次未完成的已授權任務範圍，先確認目前分支／worktree 與相關檔案狀態，直接完成剩餘實作、驗證與交付回報；"
    "若遇到憲法安全閘門（如正式環境發布、破壞性操作或需擁有者決策之審查上限）則停下回報。"
)

CROSS_VENDOR_REVIEW_TAG = "[Cross-Vendor Re-Review Policy]"
CROSS_VENDOR_REVIEW_POLICY_BODY = (
    "完成修正與測試後，必須先進行「跨公司／跨廠商」的獨立唯讀複審，禁止只在原本修 code 的同一脈絡下自己審自己：\n"
    "1. **跨廠商優先**：若開發主力為 Gemini，優先使用 OpenAI GPT（本機唯讀 `codex exec --sandbox read-only --ephemeral` / `codex exec review`），"
    "其次改用 Anthropic Claude（唯讀 `claude -p --permission-mode plan`）。"
    "若開發主力為 Claude 或 GPT，則優先換用另一家公司模型。\n"
    "2. **配額／速率限制降級（Quota Limit Fallback）**：若指定複審模型回報 quota limit / rate limit / 429 / usage limit / capacity 或 CLI 不可用，"
    "立即依序改用：① 次順位跨廠商模型 → ② 目前廠商的其他層級模型 → ③ **乾淨上下文的自身模型**（全新零歷史的 `research` subagent，`Model: \"inherit\"`）。\n"
    "3. **嚴格不變量與留痕**：外部複審僅限唯讀檢視，嚴禁改檔、commit 或於自動化審查 payload／回覆夾帶外部 PR 審查機器人觸發字樣（external PR bot-trigger mentions）；"
    "最終回報必須註明實際複審的模型與（若有）配額降級原因。"
)

# 僅在無否定詞的明確繼續修復動作時自動附加政策；純提及 cross-vendor/重審 狀態須顯式加 --cross-vendor-review
_CONTINUE_FIX_PATTERNS = re.compile(
    r"(繼續修|再修|接著修|continue\s+fix(?:ing)?|keep\s+fixing)",
    re.IGNORECASE,
)
_CONTINUE_FIX_NEGATION_RE = re.compile(
    r"(?:不要|不再|先不|別再|別|不用|無需|不需要|免|暫不|勿|停止|禁止|不可|不得|不能|不打算|忽略|略過|不(?!錯)|"
    r"\bdo\s+not\b|\bdon't\b|\bdont\b|\bnot\b|\bno\s+need\b|\bno\s+longer\b|\bskip\b|\bnever\b|\bstop\b|\bavoid\b|\bwithout\b|\bwon't\b|\bcannot\b|\bcan't\b|\bshould\s+not\b|\bshouldn't\b|\bmust\s+not\b|\bignore\b|\bdisregard\b)",
    re.IGNORECASE,
)


def _has_positive_continue_fix_intent(prompt: str) -> bool:
    """檢查指令是否含未遭同子句否定詞修飾的明確繼續修復意圖，避免誤判「不再修」或純狀態查詢。"""
    cleaned = (prompt or "").replace(CROSS_VENDOR_REVIEW_TAG, "")
    for m in _CONTINUE_FIX_PATTERNS.finditer(cleaned):
        # 回溯至同一子句起點（不限字數緊鄰），確保子句前段的否定詞「不要再／禁止／don't blindly／no longer」皆能攔截
        prefix = cleaned[:m.start()]
        clause_prefix = re.split(r"[，。；,.!?;\n]", prefix)[-1]
        if not _CONTINUE_FIX_NEGATION_RE.search(clause_prefix):
            return True
    return False


def build_cross_vendor_policy_text(category: str) -> str:
    """依來源對話狀態產生精準前言，避免非 BLOCKED_GATE 對話誤收 `BLOCKED_GATE` 字樣。"""
    if category == "BLOCKED_GATE":
        lead = "本對話是由使用者明確授權自 `BLOCKED_GATE` 繼續修復。"
    else:
        lead = "本對話已由使用者顯式啟用跨廠商獨立複審規範。"
    return f"{CROSS_VENDOR_REVIEW_TAG}\n{lead}{CROSS_VENDOR_REVIEW_POLICY_BODY}"


CROSS_VENDOR_REVIEW_POLICY_PROMPT = build_cross_vendor_policy_text("BLOCKED_GATE")


def build_effective_continue_prompt(
    item: SessionAuditItem,
    prompt: str,
    *,
    cross_vendor_review: bool = False,
) -> Tuple[str, bool]:
    """
    為授權繼續修復的 BLOCKED_GATE 對話附加跨廠商複審與配額降級規範。
    僅在使用者明確要求「繼續修」（且未遭否定）或顯式傳入 --cross-vendor-review 時注入，避免一般批次 --resume 誤改提示或繞過安全閘門。
    """
    base = prompt.strip() or DEFAULT_CONTINUE_PROMPT
    should_attach = cross_vendor_review or (
        item.category == "BLOCKED_GATE" and _has_positive_continue_fix_intent(prompt)
    )
    already_has_policy = CROSS_VENDOR_REVIEW_POLICY_BODY in base
    if should_attach and not already_has_policy:
        policy_text = build_cross_vendor_policy_text(item.category)
        effective = f"{base}\n\n{policy_text}"
    else:
        effective = base
    attached = (CROSS_VENDOR_REVIEW_TAG in effective) and (CROSS_VENDOR_REVIEW_POLICY_BODY in effective)
    return effective, attached

# 命中安全閘門或審查阻斷的關鍵字必須優先攔截，避免自動續跑誤觸未授權合併或無限重試配額已滿的 bot
_GATE_PATTERNS = re.compile(
    r"(codex-review/current|codex-review-waived|待擁有者|交擁有者決定|Upon owner approval|"
    r"owner approval|唯一阻擋項|破壞性指令|請確認是否合併\s*main|3\s*輪.*上限|Round\s*3)",
    re.IGNORECASE,
)


def matches_gate_pattern(text: str) -> bool:
    """檢查內文是否命中預設或透過環境變數擴充的安全閘門正則，讓不同團隊可無侵入自訂停損規則。"""
    if _GATE_PATTERNS.search(text):
        return True
    extra = os.getenv("AGY_SESSION_RADAR_EXTRA_GATE_REGEX", "").strip()
    if extra:
        try:
            return bool(re.search(extra, text, re.IGNORECASE))
        except re.error:
            return False
    return False

# 尾段若是明確請使用者拍板選擇題，預設不可盲目續跑，以免替使用者亂選方案
_USER_CHOICE_PATTERNS = re.compile(
    r"(下一步請你決定|請選擇您要的下一步|要直接做嗎|請問要選|你要選哪|Which option|Would you like me to|"
    r"(?:^|\n)\s*[-*]\s*Option\s+A\b[\s\S]{0,400}\n\s*[-*]\s*Option\s+B\b)",
    re.IGNORECASE,
)

_IDLE_COMPLETED_PATTERNS = re.compile(
    r"(無剩餘待辦|已全部完成|100%\s*完成|no remaining (?:work|steps|tasks)|all authorized steps (?:are )?complete)",
    re.IGNORECASE,
)

_DONE_MARKERS = re.compile(
    r"(###\s+Done\b|###\s+Git\b|Pull Request URL:|MERGED\b|已合併至)",
    re.IGNORECASE,
)


class LoopbackRpcError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    # 禁止重導向，防止本機 CSRF token 被惡意重導向洩漏至外部位址
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        fp.close()
        raise LoopbackRpcError("REDIRECT_REFUSED", f"HTTP {code}")


def validate_loopback_url(raw_address: str) -> str:
    """驗證位址必須為本機 loopback，杜絕 SSRF 或憑證外洩至非本機端點。"""
    addr = (raw_address or "").strip()
    if not addr:
        raise LoopbackRpcError("NOT_CONFIGURED", "ANTIGRAVITY_LS_ADDRESS is unset")
    parsed = urllib.parse.urlsplit(addr if "://" in addr else f"http://{addr}")
    if (
        not parsed.hostname
        or parsed.scheme not in ("http", "https")
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
    ):
        raise LoopbackRpcError("INVALID_ADDRESS", addr)
    host = "127.0.0.1" if parsed.hostname.lower() == "localhost" else parsed.hostname
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise LoopbackRpcError("NON_LOOPBACK_REFUSED", host) from exc
    if not ip.is_loopback:
        raise LoopbackRpcError("NON_LOOPBACK_REFUSED", host)
    netloc = f"[{ip}]" if ip.version == 6 else str(ip)
    port_suffix = f":{parsed.port}" if parsed.port is not None else ""
    return f"{parsed.scheme}://{netloc}{port_suffix}"


def call_conversation_rpc(
    method: str,
    payload: Dict[str, Any],
    *,
    ls_address: Optional[str] = None,
    csrf_token: Optional[str] = None,
    timeout_sec: float = 5.0,
) -> Dict[str, Any]:
    base_url = validate_loopback_url(
        ls_address if ls_address is not None else os.getenv("ANTIGRAVITY_LS_ADDRESS", "")
    )
    token = csrf_token if csrf_token is not None else os.getenv("ANTIGRAVITY_CSRF_TOKEN", "")
    if not token:
        raise LoopbackRpcError("AUTH_REQUIRED", "ANTIGRAVITY_CSRF_TOKEN is unset")

    req = urllib.request.Request(
        f"{base_url}/product.v1.ConversationService/{method}",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
        },
        method="POST",
    )
    req.add_unredirected_header("x-antigravity-csrf-token", token)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
    )
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            raw = resp.read(MAX_RPC_BYTES + 1)
            if len(raw) > MAX_RPC_BYTES:
                raise LoopbackRpcError("RESPONSE_TOO_LARGE", method)
            return json.loads(raw.decode("utf-8")) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        raise LoopbackRpcError(f"HTTP_{exc.code}", method) from exc
    except urllib.error.URLError as exc:
        raise LoopbackRpcError("SERVICE_OFFLINE_OR_SANDBOX_BLOCKED", str(exc.reason)) from exc


def _as_dict(value: Any) -> Dict[str, Any]:
    """確保解析後的 JSON 欄位為 dict，防止異常型別引發 AttributeError。"""
    return value if isinstance(value, dict) else {}


def _optional_dict(value: Any) -> Optional[Dict[str, Any]]:
    """將省略欄位（None）視為空 dict；若欄位存在卻非 dict，回傳 None 以利封存路徑 fail-closed。"""
    if value is None:
        return {}
    return value if isinstance(value, dict) else None


def _validated_run_state(state: Dict[str, Any]) -> Optional[str]:
    """讀取並驗證 runState；省略或空值時沿用預設 IDLE，非字串異常型別回傳 None 避免誤封存。"""
    raw_run_state = state.get("runState")
    if raw_run_state is None:
        return "RUN_STATE_IDLE"
    if not isinstance(raw_run_state, str):
        return None
    return raw_run_state or "RUN_STATE_IDLE"


def _as_str_list(value: Any) -> List[str]:
    """只接受真正的 list 並抽出字串元素，避免將字串拆成字元或對 int 迭代而崩潰。"""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _parse_nonneg_int(value: Any) -> int:
    """安全轉型非負整數序號，拒絕 bool、負數、浮點字串與超長數字字串。"""
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value if value >= 0 else 0
    if isinstance(value, str):
        s = value.strip()
        if not s or not s.isascii() or not s.isdigit() or len(s) > 12:
            return 0
        try:
            return int(s)
        except ValueError:
            return 0
    return 0


def parse_iso_epoch(ts: Any) -> float:
    if not isinstance(ts, str) or not ts:
        return 0.0
    clean = ts.strip()
    if not clean:
        return 0.0
    if clean.endswith(("Z", "z")):
        clean = clean[:-1] + "+00:00"
    try:
        epoch = datetime.fromisoformat(clean).timestamp()
    except (ValueError, OverflowError, OSError):
        return 0.0
    return epoch if math.isfinite(epoch) else 0.0


def session_key_for_cid(cid: str) -> str:
    """與 Compaction Guard 一致的 O(1) 雜湊鍵，避免每次 Hook 觸發都掃描整個目錄。"""
    c = (cid or "").strip()
    if not c:
        return ""
    if c.startswith("cid-") and len(c) == 28 and re.fullmatch(r"cid-[0-9a-f]{24}", c):
        return c
    return "cid-" + hashlib.sha256(c.encode("utf-8")).hexdigest()[:24]


def archive_conversation(
    cid: str,
    *,
    dry_run: bool = False,
    ls_address: Optional[str] = None,
    csrf_token: Optional[str] = None,
) -> Dict[str, Any]:
    """將已交棒完畢且處於 IDLE 的舊對話設為 archived=true（僅收進封存區，完整保留歷史紀錄）。"""
    target = (cid or "").strip()
    if not target:
        return {"ok": False, "cid": target, "error": "EMPTY_CID"}
    if dry_run:
        return {"ok": True, "cid": target, "archived": True, "dry_run": True}
    resp = call_conversation_rpc(
        "UpdateConversation",
        {"conversationId": target, "annotations": {"archived": True}},
        ls_address=ls_address,
        csrf_token=csrf_token,
    )
    conv = _as_dict(resp.get("conversation")) if isinstance(resp, dict) else {}
    if not conv and isinstance(resp, dict):
        conv = resp
    ann = _as_dict(conv.get("annotations"))
    return {"ok": bool(ann.get("archived", True)), "cid": target, "archived": True, "dry_run": False}


def _finite_epoch(value: Any) -> float:
    """將時間戳正規化為有限且大於 0 的 epoch 秒數，拒絕 bool/NaN/Inf/負數以維持 fail-closed。"""
    if isinstance(value, bool):
        return 0.0
    try:
        num = float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0
    return num if math.isfinite(num) and num > 0 else 0.0


def effective_supersession_epoch(
    brain_dir: str,
    relay_ts: float,
    child_cid: str = "",
    *,
    source_cid: str = "",
    active_cids: Optional[Set[str]] = None,
    transcript_cache: Optional[Dict[str, TranscriptSummary]] = None,
    max_epoch: Optional[float] = None,
) -> float:
    """
    計算父對話被子對話接棒的有效時間點：取交棒時間與子對話最新使用者發言時間的較大值。
    原因：若使用者先在父對話補問一題、之後才點擊進入子對話繼續，Compaction Guard 重用冪等 relay
    時不會改寫 created_at；納入子對話最新使用者發言時間可避免誤判為 REACTIVATED_BY_USER 而漏封存，
    同時若使用者後來又回到父對話發言（時間更新），仍安全保留不封存。
    若指定 max_epoch，任何嚴重偏未來的時間戳皆 fail-closed 不得用來壓制父對話。
    """
    raw_relay_ts = _finite_epoch(relay_ts)
    if max_epoch is not None and raw_relay_ts > max_epoch:
        return 0.0
    eff = raw_relay_ts
    dst = (child_cid or "").strip()
    src = (source_cid or "").strip()
    # 阻擋自指接棒與已封存／不存在於活躍清單的子對話，避免誤讀過期磁碟紀錄而錯誤壓制父對話。
    if dst and dst != "tag-successor" and dst != src and (active_cids is None or dst in active_cids):
        if transcript_cache is not None and dst in transcript_cache:
            child_info = transcript_cache[dst]
        else:
            child_info = inspect_transcript(brain_dir, dst)
            if transcript_cache is not None:
                transcript_cache[dst] = child_info
        child_epoch = _finite_epoch(child_info.last_user_epoch)
        # 子對話若因時鐘偏差出現未來時間戳，僅忽略該偏差值而不覆蓋正常的 relay_ts。
        if max_epoch is not None and child_epoch > max_epoch:
            child_epoch = 0.0
        if child_epoch > eff:
            eff = child_epoch
    return eff


def archive_after_stop_worker(
    source_cid: str,
    verify_child_cid: str = "",
    *,
    brain_root: Optional[str] = None,
    anchor_root: Optional[str] = None,
    max_wait_sec: float = 4.0,
    now_epoch: Optional[float] = None,
) -> Dict[str, Any]:
    """
    由 Stop / SessionStart Hook 背景呼叫：等待舊對話完全離開 RUNNING 並確認新對話存在後，才安全封存舊對話。
    避免在舊對話尚於回合內輸出最後一段交接連結時將自己強制封存。
    """
    src = (source_cid or "").strip()
    child = (verify_child_cid or "").strip()
    if not src or src == child:
        return {"ok": False, "reason": "INVALID_SOURCE_OR_SELF"}

    anc_dir = os.path.expanduser(anchor_root or "~/.antigravity-anchors")
    brain_dir = os.path.expanduser(brain_root or "~/.gemini/antigravity/brain")

    # 若未顯式傳入 child，嘗試由 O(1) relay 紀錄反查；必須同時驗證 source_cid 與 spawned_cid 完全相符
    relay_ts = 0.0
    skey = session_key_for_cid(src)
    relay_fp = os.path.join(anc_dir, ".relays", f"relay-{skey}.json")
    if os.path.isfile(relay_fp):
        try:
            with open(relay_fp, "r", encoding="utf-8") as f:
                rel = json.load(f)
            if isinstance(rel, dict):
                rel_src = str(rel.get("source_cid") or "").strip()
                rel_spawned = str(rel.get("spawned_cid") or "").strip()
                if not rel_src or rel_src == src:
                    if not child:
                        child = rel_spawned
                    if child and rel_spawned == child:
                        relay_ts = _finite_epoch(rel.get("created_at"))
        except (OSError, ValueError, RecursionError):
            pass

    if not child or child == src:
        return {"ok": False, "reason": "NO_CHILD_TO_VERIFY"}

    # 若 relay 缺失、格式異常或指向不同子對話，改查完全吻合的 binding 紀錄；仍無有效正時間戳時於此直接 fail-closed，
    # 嚴禁以子對話 transcript 時間戳把 0.0 偷升成有效交棒時間。
    if relay_ts <= 0:
        ckey = session_key_for_cid(child)
        binding_fp = os.path.join(anc_dir, ".bindings", f"binding-{ckey}.json")
        if os.path.isfile(binding_fp):
            try:
                with open(binding_fp, "r", encoding="utf-8") as f:
                    bnd = json.load(f)
                if isinstance(bnd, dict):
                    bnd_parent = str(bnd.get("parent_cid") or "").strip()
                    bnd_spawned = str(bnd.get("spawned_cid") or "").strip()
                    if bnd_parent == src and (not bnd_spawned or bnd_spawned == child):
                        relay_ts = _finite_epoch(bnd.get("created_at"))
            except (OSError, ValueError, RecursionError):
                pass

    if relay_ts <= 0:
        return {"ok": False, "reason": "MISSING_SUPERSESSION_TIMESTAMP"}

    # 未指定時鐘覆寫時預設採用真實系統時間，避免 CLI / Hook 正式路徑關閉未來時間戳防護；
    # 若明確傳入 bool 或非有限值，直接 fail-closed 而非靜默解除上限。
    now = time.time() if now_epoch is None else now_epoch
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        return {"ok": False, "reason": "INVALID_NOW_EPOCH"}
    max_epoch = now + 300.0
    if relay_ts > max_epoch:
        return {"ok": False, "reason": "FUTURE_SUPERSESSION_TIMESTAMP"}

    # 若父對話在交棒（含子對話最新活動）後又有新的使用者發言，代表使用者重新啟用原視窗
    ts_info = inspect_transcript(brain_dir, src)
    eff_ts = effective_supersession_epoch(
        brain_dir,
        relay_ts,
        child,
        source_cid=src,
        max_epoch=max_epoch,
    )
    if eff_ts <= 0:
        return {"ok": False, "reason": "MISSING_SUPERSESSION_TIMESTAMP"}
    if ts_info.last_user_epoch > (eff_ts + 10.0):
        return {"ok": False, "reason": "REACTIVATED_BY_USER"}

    # 確認新對話確實存在且未封存，防止交接中途失敗或接棒目標已封存卻把唯一舊視窗藏起來
    try:
        child_resp = call_conversation_rpc("GetConversation", {"conversationId": child})
        child_conv = (
            _as_dict(child_resp.get("conversation")) or child_resp
            if isinstance(child_resp, dict)
            else {}
        )
        if not isinstance(child_conv, dict) or not child_conv.get("id"):
            return {"ok": False, "reason": "CHILD_NOT_FOUND"}
        # 存在但非 dict 的 annotations 無法確認子對話是否已封存，必須 fail-closed 不得繼續封存父對話。
        child_ann = _optional_dict(child_conv.get("annotations"))
        if child_ann is None:
            return {"ok": False, "reason": "INVALID_CHILD_ANNOTATIONS"}
        if child_ann.get("archived"):
            return {"ok": False, "reason": "CHILD_ARCHIVED"}
    except LoopbackRpcError as exc:
        return {"ok": False, "reason": f"CHILD_CHECK_FAILED:{exc.code}"}

    # 輪詢等待舊對話從 RUNNING 轉為 IDLE（通常 Stop 返回後 <0.5 秒即完成狀態切換）
    deadline = time.monotonic() + max(0.5, max_wait_sec)
    while True:
        try:
            src_resp = call_conversation_rpc("GetConversation", {"conversationId": src})
            src_conv = (
                _as_dict(src_resp.get("conversation")) or src_resp
                if isinstance(src_resp, dict)
                else {}
            )
            if not isinstance(src_conv, dict) or not src_conv.get("id"):
                return {"ok": False, "reason": "SOURCE_NOT_FOUND"}
            # 不可將畸形 annotations / state / runState 靜默正規化為未封存的 IDLE，必須先驗證再決定封存。
            src_ann = _optional_dict(src_conv.get("annotations"))
            if src_ann is None:
                return {"ok": False, "reason": "INVALID_SOURCE_ANNOTATIONS"}
            if src_ann.get("archived"):
                return {"ok": True, "cid": src, "already_archived": True}
            src_state = _optional_dict(src_conv.get("state"))
            if src_state is None:
                return {"ok": False, "reason": "INVALID_SOURCE_STATE"}
            rs = _validated_run_state(src_state)
            if rs is None:
                return {"ok": False, "reason": "INVALID_SOURCE_STATE"}
            if rs == "RUN_STATE_IDLE":
                return archive_conversation(src)
        except LoopbackRpcError as exc:
            return {"ok": False, "reason": f"SOURCE_CHECK_FAILED:{exc.code}"}

        if time.monotonic() >= deadline:
            return {"ok": False, "reason": "SOURCE_STILL_RUNNING"}
        time.sleep(0.5)


def load_projects_map(config_root: str) -> Dict[str, Tuple[str, str]]:
    """讀取 ~/.gemini/config/projects/*.json，回傳 project_id -> (project_name, workspace_path)。"""
    projects_dir = os.path.join(config_root, "projects")
    mapping: Dict[str, Tuple[str, str]] = {}
    if not os.path.isdir(projects_dir):
        return mapping
    for fp in sorted(glob.glob(os.path.join(projects_dir, "*.json"))):
        try:
            with open(fp, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                continue
            pid = str(data.get("id") or "").strip()
            if not pid:
                continue
            name = str(data.get("name") or pid[:8]).strip()
            ws_path = ""
            resources = _as_dict(data.get("projectResources")).get("resources")
            if isinstance(resources, list):
                for res in resources:
                    if not isinstance(res, dict):
                        continue
                    uri = res.get("folderUri") or _as_dict(res.get("gitFolder")).get("folderUri") or ""
                    if isinstance(uri, str) and uri.startswith("file://"):
                        ws_path = urllib.parse.unquote(urllib.parse.urlsplit(uri).path)
                        break
            mapping[pid] = (name, ws_path)
        except (OSError, ValueError, TypeError, RecursionError):
            continue
    return mapping


@dataclass
class AnchorLineageStore:
    available: bool = False
    outgoing_by_source: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    incoming_by_spawned: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    bindings_by_op: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    pending_ops_by_source: Dict[str, Dict[str, Any]] = field(default_factory=dict)


def load_anchor_store(anchor_root: str) -> AnchorLineageStore:
    """選配讀取 Compaction Guard 資料；若使用者未安裝該插件則自動回傳空結構，不產生耦合錯誤。"""
    store = AnchorLineageStore()
    if not os.path.isdir(anchor_root):
        return store
    store.available = True

    bindings_dir = os.path.join(anchor_root, ".bindings")
    if os.path.isdir(bindings_dir):
        for fp in sorted(glob.glob(os.path.join(bindings_dir, "*.json"))):
            try:
                with open(fp, "r", encoding="utf-8") as f:
                    b = json.load(f)
                if not isinstance(b, dict):
                    continue
                op_id = str(b.get("operation_id") or "").strip()
                if op_id:
                    store.bindings_by_op[op_id] = b
            except (OSError, ValueError, RecursionError):
                continue

    completed_ops: Set[Tuple[str, str]] = set()
    relays_dir = os.path.join(anchor_root, ".relays")
    if os.path.isdir(relays_dir):
        for fp in sorted(glob.glob(os.path.join(relays_dir, "*.json"))):
            try:
                with open(fp, "r", encoding="utf-8") as f:
                    r = json.load(f)
                if not isinstance(r, dict):
                    continue
                src = str(r.get("source_cid") or "").strip()
                dst = str(r.get("spawned_cid") or "").strip()
                op_id = str(r.get("operation_id") or "").strip()
                rel_ts = _finite_epoch(r.get("created_at"))
                # 排除自指 relay，防止偽造或異常紀錄覆蓋真正的父->子交棒紀錄
                if src and dst and src == dst:
                    continue
                if src:
                    store.outgoing_by_source.setdefault(src, []).append(r)
                if dst and rel_ts > 0:
                    prev = store.incoming_by_spawned.get(dst)
                    if not prev or rel_ts >= _finite_epoch(prev.get("created_at")):
                        store.incoming_by_spawned[dst] = r
                    if src and op_id:
                        completed_ops.add((src, op_id))
            except (OSError, ValueError, RecursionError):
                continue

    ops_dir = os.path.join(anchor_root, ".operations")
    if os.path.isdir(ops_dir):
        for fp in sorted(glob.glob(os.path.join(ops_dir, "cid-*.json"))):
            try:
                with open(fp, "r", encoding="utf-8") as f:
                    op = json.load(f)
                if not isinstance(op, dict):
                    continue
                src = str(op.get("source_cid") or "").strip()
                phase = str(op.get("phase") or "").strip()
                op_id = str(op.get("operation_id") or "").strip()
                # 若同筆 operation_id 已寫出完整 relay，視為當機殘留的孤兒交易檔，不應永久卡在 PAUSED_PENDING_RELAY
                if src and op_id and (src, op_id) in completed_ops:
                    continue
                # 僅標記尚未完成綁定且未放棄的中途卡死交易；多檔併存時保留時間戳最新者
                if src and phase in {"writing", "prepared", "dispatching", "created"}:
                    prev_op = store.pending_ops_by_source.get(src)
                    op_ts = _finite_epoch(op.get("updated_at") or op.get("created_at"))
                    prev_ts = (
                        _finite_epoch(prev_op.get("updated_at") or prev_op.get("created_at"))
                        if prev_op
                        else 0.0
                    )
                    if prev_op is None or op_ts >= prev_ts:
                        store.pending_ops_by_source[src] = op
            except (OSError, ValueError, RecursionError):
                continue

    return store


@dataclass
class TranscriptSummary:
    exists: bool = False
    step_count: int = 0
    planner_count: int = 0
    last_user_epoch: float = 0.0
    last_user_text: str = ""
    last_type: str = ""
    last_status: str = ""
    last_content: str = ""
    last_model: str = ""


def inspect_transcript(brain_root: str, cid: str) -> TranscriptSummary:
    """只掃描輕量 transcript.jsonl 取得最後狀態與最新使用者發言時間，避免載入巨型 transcript_full.jsonl。"""
    tf = os.path.join(brain_root, cid, ".system_generated", "logs", "transcript.jsonl")
    summary = TranscriptSummary()
    if not os.path.isfile(tf):
        return summary
    summary.exists = True
    try:
        with open(tf, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return summary

    summary.step_count = len(lines)
    for raw in lines:
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except (ValueError, RecursionError):
            continue
        if not isinstance(obj, dict):
            continue
        tp = str(obj.get("type") or "")
        if tp == "PLANNER_RESPONSE":
            summary.planner_count += 1
            if obj.get("model"):
                summary.last_model = str(obj["model"])
        elif tp == "USER_INPUT" and obj.get("source") == "USER_EXPLICIT":
            ts = parse_iso_epoch(str(obj.get("created_at") or ""))
            if ts >= summary.last_user_epoch:
                summary.last_user_epoch = ts
                summary.last_user_text = extract_user_request_body(str(obj.get("content") or ""))
        summary.last_type = tp
        summary.last_status = str(obj.get("status") or "")
        summary.last_content = str(obj.get("content") or "")
    return summary


def extract_user_request_body(raw: str) -> str:
    m = re.search(r"<USER_REQUEST>\s*([\s\S]*?)\s*</USER_REQUEST>", raw)
    body = m.group(1) if m else raw
    return re.sub(r"\s+", " ", body).strip()


@dataclass
class SessionAuditItem:
    cid: str
    title: str
    project_id: str
    project_name: str
    workspace_path: str
    run_state: str
    category: str
    reason: str
    update_epoch: float
    step_count: int
    model: str = ""
    incoming_relay: Optional[Dict[str, Any]] = None
    incoming_binding: Optional[Dict[str, Any]] = None
    last_user_text: str = ""
    last_reply_tail: str = ""


def _collect_tag_lineage_details(
    conversations: List[Dict[str, Any]],
    anchor_store: Optional[AnchorLineageStore] = None,
) -> Tuple[
    Dict[str, float],
    Set[str],
    Dict[str, List[Tuple[float, str]]],
    Dict[str, Tuple[str, float]],
]:
    """
    從原生 tags 解析去重關係並保留真實子對話 CID 邊與 lineage 終端節點資訊，供 audit 與 auto-archive 共用。
    """
    superseded_at: Dict[str, float] = {}
    tag_edges: Dict[str, List[Tuple[float, str]]] = {}
    lineage_members: Dict[str, List[Tuple[int, int, float, float, str]]] = {}

    for conv in conversations:
        if not isinstance(conv, dict):
            continue
        cid = str(conv.get("id") or "").strip()
        if not cid:
            continue
        meta = _as_dict(conv.get("metadata"))
        ann_opt = _optional_dict(conv.get("annotations"))
        ann = ann_opt if ann_opt is not None else {}
        state = _as_dict(conv.get("state"))
        tags = _as_str_list(meta.get("tags")) + _as_str_list(ann.get("tags"))
        created_ts = _finite_epoch(parse_iso_epoch(meta.get("createTime")))
        updated_ts = _finite_epoch(parse_iso_epoch(state.get("updateTime"))) or created_ts
        is_running = 1 if str(state.get("runState") or "") in {"RUN_STATE_RUNNING", "RUN_STATE_CANCELLING"} else 0

        inc = _as_dict(anchor_store.incoming_by_spawned.get(cid)) if anchor_store else {}
        seq = _parse_nonneg_int(inc.get("seq"))
        if not seq:
            title_str = str(ann.get("title") or state.get("summary") or "")
            m_seq = re.search(r"·\s*(?:续|續)\s*#(\d+)\b", title_str)
            if m_seq:
                seq = _parse_nonneg_int(m_seq.group(1))
        lineage_id = str(inc.get("lineage_id") or "").strip()

        for tag in tags:
            if tag.startswith(RESUMED_FROM_PREFIX):
                parent_cid = tag[len(RESUMED_FROM_PREFIX) :].strip()
                # 排除自指標籤，並保留真實子對話 cid 以便計算子對話最新使用者活動時間
                if parent_cid and parent_cid != cid:
                    edge_ts = created_ts or updated_ts
                    superseded_at[parent_cid] = max(superseded_at.get(parent_cid, 0.0), edge_ts)
                    if edge_ts > 0:
                        tag_edges.setdefault(parent_cid, []).append((edge_ts, cid))
            elif tag.startswith("lineage:") and not lineage_id:
                lineage_id = tag.split(":", 1)[1].strip()

        # 已封存節點、畸形 annotations 與子代理不得競逐 lineage tip，避免把唯一仍活躍的主對話誤判為舊兄弟節點
        if lineage_id and ann_opt is not None and not ann.get("archived") and not meta.get("parentConversationId"):
            lineage_members.setdefault(lineage_id, []).append(
                (is_running, seq, created_ts, updated_ts, cid)
            )

    older_lineage_siblings: Set[str] = set()
    older_lineage_tips: Dict[str, Tuple[str, float]] = {}
    for members in lineage_members.values():
        if len(members) <= 1:
            continue
        # 同時保留「最高 seq／最晚建立的最終葉節點」以及「任何仍在 RUNNING 的分岔節點」，避免較早分岔執行中時誤封存最終葉節點
        tip = max(members, key=lambda m: (m[1], m[2], m[3], m[4]))
        tip_cid = tip[4]
        tip_ts = tip[2] or tip[3]
        for is_running, _, _, _, m_cid in members:
            if m_cid != tip_cid and not is_running:
                older_lineage_siblings.add(m_cid)
                prev_tip = older_lineage_tips.get(m_cid)
                if prev_tip is None or (tip_ts, tip_cid) > (prev_tip[1], prev_tip[0]):
                    older_lineage_tips[m_cid] = (tip_cid, tip_ts)

    return superseded_at, older_lineage_siblings, tag_edges, older_lineage_tips


def _collect_tag_lineage_with_edges(
    conversations: List[Dict[str, Any]],
    anchor_store: Optional[AnchorLineageStore] = None,
) -> Tuple[Dict[str, float], Set[str], Dict[str, List[Tuple[float, str]]]]:
    """
    從原生 tags 解析去重關係並保留真實子對話 CID 邊，供 audit 與 auto-archive 共用。
    """
    superseded_at, older_lineage_siblings, tag_edges, _ = _collect_tag_lineage_details(
        conversations, anchor_store
    )
    return superseded_at, older_lineage_siblings, tag_edges


def collect_tag_lineage(
    conversations: List[Dict[str, Any]],
    anchor_store: Optional[AnchorLineageStore] = None,
) -> Tuple[Dict[str, float], Set[str]]:
    """
    從原生 tags 解析兩類去重關係：
    1. resumed-from:<cid> 明確交棒時間；
    2. lineage:<id> 同一任務鏈中較舊的分岔／舊序號兄弟節點（例如 续 #2 未用、改由父節點另開 续 #3..#8）。
    """
    superseded_at, older_lineage_siblings, _ = _collect_tag_lineage_with_edges(conversations, anchor_store)
    return superseded_at, older_lineage_siblings


def _build_supersession_edges(
    anchor_store: AnchorLineageStore,
    tag_edges: Dict[str, List[Tuple[float, str]]],
) -> Dict[str, List[Tuple[float, str]]]:
    """整併原生標籤與 Compaction Guard relay 的有效出向交棒邊，過濾無效時間戳與自指循環。"""
    edges: Dict[str, List[Tuple[float, str]]] = {}
    for src_cid, edge_list in tag_edges.items():
        for ts, dst in edge_list:
            clean_ts = _finite_epoch(ts)
            if dst and dst != src_cid and clean_ts > 0:
                edges.setdefault(src_cid, []).append((clean_ts, dst))
    for src_cid, rel_list in anchor_store.outgoing_by_source.items():
        for rel in rel_list:
            dst = str(rel.get("spawned_cid") or "").strip()
            clean_ts = _finite_epoch(rel.get("created_at"))
            if dst and dst != src_cid and clean_ts > 0:
                edges.setdefault(src_cid, []).append((clean_ts, dst))
    return edges


def _has_active_target(
    target_cid: str,
    active_cids: Set[str],
    edges: Dict[str, List[Tuple[float, str]]],
    *,
    source_cid: str = "",
) -> bool:
    """
    確認目標子對話或其後代中至少存在一個仍在活躍（未封存／未刪除）的會話，同時保留多跳接力鏈保護。
    若 source_cid 可被 target_cid 回達（形成循環），必須存在無法回達 source_cid 的活躍下游節點才可判定淘汰，避免純循環全滅。
    """
    seen: Set[str] = set()
    stack = [target_cid]
    while stack:
        cur = stack.pop()
        if not cur or cur in seen:
            continue
        seen.add(cur)
        for _, nxt in edges.get(cur, ()):
            if nxt not in seen:
                stack.append(nxt)
    active_reachable = [cid for cid in seen if cid in active_cids]
    if not active_reachable:
        return False
    src = (source_cid or "").strip()
    if src and src in seen:
        rev: Dict[str, List[str]] = {}
        for node in seen:
            for _, nxt in edges.get(node, ()):
                if nxt in seen:
                    rev.setdefault(nxt, []).append(node)
        can_reach_src: Set[str] = set()
        r_stack = [src]
        while r_stack:
            node = r_stack.pop()
            if node in can_reach_src:
                continue
            can_reach_src.add(node)
            for prev in rev.get(node, ()):
                if prev not in can_reach_src:
                    r_stack.append(prev)
        return any(cand not in can_reach_src for cand in active_reachable)
    return True


def _best_supersession_target(
    brain_dir: str,
    src_cid: str,
    edges: Dict[str, List[Tuple[float, str]]],
    *,
    active_cids: Set[str],
    transcript_cache: Dict[str, TranscriptSummary],
    max_epoch: Optional[float] = None,
) -> Tuple[float, str]:
    """在所有存在活躍接棒目標的出向邊中選出有效時間點最大的子對話（避免早期 relay 的較新子對話活動被後建邊覆蓋）。"""
    best_eff = 0.0
    best_sup = 0.0
    best_dst = ""
    for sup_ts, dst in edges.get(src_cid, ()):
        if not _has_active_target(dst, active_cids, edges, source_cid=src_cid):
            continue
        eff = effective_supersession_epoch(
            brain_dir,
            sup_ts,
            dst,
            source_cid=src_cid,
            active_cids=active_cids,
            transcript_cache=transcript_cache,
            max_epoch=max_epoch,
        )
        if (eff, sup_ts, dst) > (best_eff, best_sup, best_dst):
            best_eff = eff
            best_sup = sup_ts
            best_dst = dst
    return best_eff, best_dst


def read_anchor_section5(relay: Optional[Dict[str, Any]]) -> str:
    """讀取 Compaction Guard 交接筆記第五節，辨識依憲法 § 7 故意停在 --mode idle 的安全閘門或選擇題。"""
    if not isinstance(relay, dict):
        return ""
    for key in ("anchor_path", "snapshot_path"):
        p = str(relay.get(key) or "")
        if p and os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    txt = f.read()
                idx = txt.find("## 5.")
                return txt[idx:] if idx != -1 else txt[-800:]
            except OSError:
                continue
    return ""


def classify_leaf_session(
    conv: Dict[str, Any],
    ts_info: TranscriptSummary,
    anchor_store: AnchorLineageStore,
    project_name: str,
    workspace_path: str,
) -> SessionAuditItem:
    cid = str(conv.get("id") or "")
    meta = _as_dict(conv.get("metadata"))
    ann = _as_dict(conv.get("annotations"))
    state = _as_dict(conv.get("state"))
    run_state = str(state.get("runState") or "RUN_STATE_IDLE")
    title = str(ann.get("title") or state.get("summary") or f"Session {cid[:8]}").strip()
    update_epoch = parse_iso_epoch(state.get("updateTime") or meta.get("createTime"))
    project_id = str(meta.get("projectId") or "")

    raw_relay = anchor_store.incoming_by_spawned.get(cid)
    incoming_relay = raw_relay if isinstance(raw_relay, dict) else None
    incoming_binding = None
    if incoming_relay:
        if incoming_relay.get("workspace_path"):
            workspace_path = str(incoming_relay["workspace_path"])
        op_id = str(incoming_relay.get("operation_id") or "").strip()
        raw_binding = anchor_store.bindings_by_op.get(op_id)
        incoming_binding = raw_binding if isinstance(raw_binding, dict) else None

    model = (
        ts_info.last_model
        or str((incoming_relay or {}).get("model") or (incoming_relay or {}).get("requested_model") or "")
    )
    tail_snippet = re.sub(r"\s+", " ", ts_info.last_content.strip())[-180:]

    if run_state in {"RUN_STATE_RUNNING", "RUN_STATE_CANCELLING"}:
        return SessionAuditItem(
            cid=cid,
            title=title,
            project_id=project_id,
            project_name=project_name,
            workspace_path=workspace_path,
            run_state=run_state,
            category="RUNNING",
            reason="正在執行中",
            update_epoch=update_epoch,
            step_count=ts_info.step_count,
            model=model,
            incoming_relay=incoming_relay,
            incoming_binding=incoming_binding,
            last_user_text=ts_info.last_user_text,
            last_reply_tail=tail_snippet,
        )

    # 1. Compaction Guard 交接寫到一半中斷的交易
    if cid in anchor_store.pending_ops_by_source:
        op = anchor_store.pending_ops_by_source[cid]
        return SessionAuditItem(
            cid=cid,
            title=title,
            project_id=project_id,
            project_name=project_name,
            workspace_path=workspace_path,
            run_state=run_state,
            category="PAUSED_PENDING_RELAY",
            reason=f"交接交易未完成 (phase={op.get('phase')})",
            update_epoch=update_epoch,
            step_count=ts_info.step_count,
            model=model,
            incoming_relay=incoming_relay,
            incoming_binding=incoming_binding,
            last_user_text=ts_info.last_user_text,
            last_reply_tail=tail_snippet,
        )

    # 2. 已建立 handoff 續集（如 --mode idle）但尚未啟動：先檢查第五節是否為故意停在安全閘門／選擇題／已完工
    unconsumed_binding = bool(
        incoming_binding
        and incoming_binding.get("delivery_state") != "acknowledged"
        and not incoming_binding.get("consumed_at")
    )
    if (unconsumed_binding and ts_info.planner_count == 0) or (
        incoming_relay and ts_info.planner_count == 0
    ) or (not ts_info.exists) or (ts_info.step_count > 0 and ts_info.planner_count == 0):
        sec5 = read_anchor_section5(incoming_relay)
        if sec5:
            if matches_gate_pattern(sec5):
                return SessionAuditItem(
                    cid=cid,
                    title=title,
                    project_id=project_id,
                    project_name=project_name,
                    workspace_path=workspace_path,
                    run_state=run_state,
                    category="BLOCKED_GATE",
                    reason="Idle 交接筆記標明需擁有者／審查閘門核准後才可執行",
                    update_epoch=update_epoch,
                    step_count=ts_info.step_count,
                    model=model,
                    incoming_relay=incoming_relay,
                    incoming_binding=incoming_binding,
                    last_user_text=ts_info.last_user_text,
                    last_reply_tail=re.sub(r"\s+", " ", sec5)[:180],
                )
            if _USER_CHOICE_PATTERNS.search(sec5):
                return SessionAuditItem(
                    cid=cid,
                    title=title,
                    project_id=project_id,
                    project_name=project_name,
                    workspace_path=workspace_path,
                    run_state=run_state,
                    category="WAITING_USER",
                    reason="Idle 交接筆記列出多方案選項（Option A/B），待使用者拍板",
                    update_epoch=update_epoch,
                    step_count=ts_info.step_count,
                    model=model,
                    incoming_relay=incoming_relay,
                    incoming_binding=incoming_binding,
                    last_user_text=ts_info.last_user_text,
                    last_reply_tail=re.sub(r"\s+", " ", sec5)[:180],
                )
            if _IDLE_COMPLETED_PATTERNS.search(sec5):
                return SessionAuditItem(
                    cid=cid,
                    title=title,
                    project_id=project_id,
                    project_name=project_name,
                    workspace_path=workspace_path,
                    run_state=run_state,
                    category="DONE",
                    reason="Idle 交接筆記已標明任務 100% 完成無待辦",
                    update_epoch=update_epoch,
                    step_count=ts_info.step_count,
                    model=model,
                    incoming_relay=incoming_relay,
                    incoming_binding=incoming_binding,
                    last_user_text=ts_info.last_user_text,
                    last_reply_tail=re.sub(r"\s+", " ", sec5)[:180],
                )
        return SessionAuditItem(
            cid=cid,
            title=title,
            project_id=project_id,
            project_name=project_name,
            workspace_path=workspace_path,
            run_state=run_state,
            category="PAUSED_UNSTARTED",
            reason="已建立對話或交接快照，但尚未開始執行",
            update_epoch=update_epoch,
            step_count=ts_info.step_count,
            model=model,
            incoming_relay=incoming_relay,
            incoming_binding=incoming_binding,
            last_user_text=ts_info.last_user_text,
            last_reply_tail=tail_snippet,
        )

    # 3. 執行中途斷線：最後一步不是完成的文字回覆（例如停在工具輸出、錯誤、取消或空白回應）
    if (
        ts_info.last_type != "PLANNER_RESPONSE"
        or ts_info.last_status != "DONE"
        or not ts_info.last_content.strip()
    ):
        return SessionAuditItem(
            cid=cid,
            title=title,
            project_id=project_id,
            project_name=project_name,
            workspace_path=workspace_path,
            run_state=run_state,
            category="PAUSED_INTERRUPTED",
            reason=f"執行中途停住 (last={ts_info.last_type or 'EMPTY'}:{ts_info.last_status or 'NONE'})",
            update_epoch=update_epoch,
            step_count=ts_info.step_count,
            model=model,
            incoming_relay=incoming_relay,
            incoming_binding=incoming_binding,
            last_user_text=ts_info.last_user_text,
            last_reply_tail=tail_snippet,
        )

    # 4. 命中憲法安全閘門或審查上限，必須由人類決策
    last_text = ts_info.last_content.strip()
    tail_block = "\n".join(last_text.splitlines()[-12:])
    if matches_gate_pattern(tail_block):
        return SessionAuditItem(
            cid=cid,
            title=title,
            project_id=project_id,
            project_name=project_name,
            workspace_path=workspace_path,
            run_state=run_state,
            category="BLOCKED_GATE",
            reason="停在審查／擁有者安全閘門，需人工確認",
            update_epoch=update_epoch,
            step_count=ts_info.step_count,
            model=model,
            incoming_relay=incoming_relay,
            incoming_binding=incoming_binding,
            last_user_text=ts_info.last_user_text,
            last_reply_tail=tail_snippet,
        )

    # 5. 結尾是詢問使用者的選擇題或確認問句
    last_line = last_text.splitlines()[-1].strip() if last_text else ""
    if _USER_CHOICE_PATTERNS.search(tail_block) or (
        (last_line.endswith("?") or last_line.endswith("？"))
        and not _DONE_MARKERS.search(tail_block)
    ):
        return SessionAuditItem(
            cid=cid,
            title=title,
            project_id=project_id,
            project_name=project_name,
            workspace_path=workspace_path,
            run_state=run_state,
            category="WAITING_USER",
            reason="停在選擇題或確認提問，等待使用者回覆",
            update_epoch=update_epoch,
            step_count=ts_info.step_count,
            model=model,
            incoming_relay=incoming_relay,
            incoming_binding=incoming_binding,
            last_user_text=ts_info.last_user_text,
            last_reply_tail=tail_snippet,
        )

    # 6. 正常完成回覆
    return SessionAuditItem(
        cid=cid,
        title=title,
        project_id=project_id,
        project_name=project_name,
        workspace_path=workspace_path,
        run_state=run_state,
        category="DONE",
        reason="已完成當輪交付",
        update_epoch=update_epoch,
        step_count=ts_info.step_count,
        model=model,
        incoming_relay=incoming_relay,
        incoming_binding=incoming_binding,
        last_user_text=ts_info.last_user_text,
        last_reply_tail=tail_snippet,
    )


def find_superseded_conversations(
    *,
    limit: int = 200,
    caller_cid: Optional[str] = None,
    brain_root: Optional[str] = None,
    anchor_root: Optional[str] = None,
    conversations: Optional[List[Dict[str, Any]]] = None,
    now_epoch: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """找出目前未封存清單中「已確認交棒給後續對話、且本身處於 IDLE」的所有舊世代對話。"""
    caller = (
        caller_cid
        if caller_cid is not None
        else os.getenv("ANTIGRAVITY_CONVERSATION_ID", "")
    ).strip()
    brain_dir = os.path.expanduser(brain_root or "~/.gemini/antigravity/brain")
    anc_dir = os.path.expanduser(anchor_root or "~/.antigravity-anchors")

    convs = conversations if conversations is not None else list_recent_conversations(limit)
    anchor_store = load_anchor_store(anc_dir)
    _, older_lineage_siblings, tag_edges, older_lineage_tips = _collect_tag_lineage_details(
        convs, anchor_store
    )
    supersession_edges = _build_supersession_edges(anchor_store, tag_edges)
    # 畸形 annotations 無法確認是否已封存，排除於 active_cids 之外以免誤壓制或觸發父對話封存。
    active_cids: Set[str] = set()
    for conv in convs:
        if not isinstance(conv, dict):
            continue
        conv_id = str(conv.get("id") or "").strip()
        if not conv_id:
            continue
        conv_ann = _optional_dict(conv.get("annotations"))
        if conv_ann is not None and not conv_ann.get("archived"):
            active_cids.add(conv_id)
    transcript_cache: Dict[str, TranscriptSummary] = {}
    # 未指定時鐘覆寫時預設採用真實系統時間，確保正式路徑同樣執行未來時間戳防護；非有限值或 bool 直接 fail-closed。
    now = time.time() if now_epoch is None else now_epoch
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        return []
    max_epoch = now + 300.0

    candidates: List[Dict[str, Any]] = []
    for conv in convs:
        if not isinstance(conv, dict):
            continue
        cid = str(conv.get("id") or "").strip()
        if not cid or cid == caller:
            continue
        ann = _optional_dict(conv.get("annotations"))
        if ann is None or ann.get("archived"):
            continue
        state = _optional_dict(conv.get("state"))
        if state is None:
            continue
        run_state = _validated_run_state(state)
        # 絕對不可封存仍在執行中、或 state/annotations/runState 畸形而無法確認已停止的對話
        if run_state != "RUN_STATE_IDLE":
            continue

        title = str(ann.get("title") or state.get("summary") or f"Session {cid[:8]}").strip()
        if cid in older_lineage_siblings:
            ts_info = transcript_cache.get(cid) or inspect_transcript(brain_dir, cid)
            transcript_cache[cid] = ts_info
            tip_cid, tip_ts = older_lineage_tips.get(cid, ("", 0.0))
            eff_tip_ts = effective_supersession_epoch(
                brain_dir,
                tip_ts,
                tip_cid,
                source_cid=cid,
                active_cids=active_cids,
                transcript_cache=transcript_cache,
                max_epoch=max_epoch,
            )
            # 若 tip 時間戳被判定為未來偏差（tip_ts > 0 但 eff_tip_ts == 0），一律 fail-closed 不得封存兄弟節點；
            # 若使用者在終端葉節點之後又回到舊兄弟節點發言，同樣保留不封存。
            if (eff_tip_ts > 0 or tip_ts <= 0) and ts_info.last_user_epoch <= (eff_tip_ts + 10.0):
                candidates.append(
                    {
                        "cid": cid,
                        "title": title,
                        "reason": "older_lineage_sibling",
                    }
                )
                continue

        eff_ts, dst = _best_supersession_target(
            brain_dir,
            cid,
            supersession_edges,
            active_cids=active_cids,
            transcript_cache=transcript_cache,
            max_epoch=max_epoch,
        )
        if eff_ts > 0 and dst:
            ts_info = transcript_cache.get(cid) or inspect_transcript(brain_dir, cid)
            transcript_cache[cid] = ts_info
            if ts_info.last_user_epoch <= (eff_ts + 10.0):
                candidates.append(
                    {
                        "cid": cid,
                        "title": title,
                        "reason": f"handed_off_to:{dst[:8]}",
                    }
                )
    return candidates


def archive_superseded_sessions(
    *,
    limit: int = 200,
    dry_run: bool = False,
    caller_cid: Optional[str] = None,
    brain_root: Optional[str] = None,
    anchor_root: Optional[str] = None,
    conversations: Optional[List[Dict[str, Any]]] = None,
    now_epoch: Optional[float] = None,
) -> List[Dict[str, Any]]:
    targets = find_superseded_conversations(
        limit=limit,
        caller_cid=caller_cid,
        brain_root=brain_root,
        anchor_root=anchor_root,
        conversations=conversations,
        now_epoch=now_epoch,
    )
    if not targets:
        return []
    results: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
        fut_map = {
            pool.submit(archive_conversation, item["cid"], dry_run=dry_run): item
            for item in targets
        }
        for fut in as_completed(fut_map):
            item = fut_map[fut]
            try:
                res = fut.result()
                results.append({**item, **res})
            except Exception as exc:
                results.append({**item, "ok": False, "error": str(exc)})
    return results


def list_recent_conversations(limit: int, ls_address: Optional[str] = None, csrf_token: Optional[str] = None) -> List[Dict[str, Any]]:
    collected: List[Dict[str, Any]] = []
    page_token = ""
    while len(collected) < limit:
        page_size = min(100, limit - len(collected))
        body: Dict[str, Any] = {"pageSize": page_size, "includeArchived": False}
        if page_token:
            body["pageToken"] = page_token
        resp = call_conversation_rpc(
            "ListConversations",
            body,
            ls_address=ls_address,
            csrf_token=csrf_token,
        )
        if not isinstance(resp, dict):
            break
        batch = resp.get("conversations") or []
        if not isinstance(batch, list) or not batch:
            break
        collected.extend(batch)
        page_token = str(resp.get("nextPageToken") or "")
        if not page_token:
            break
    return collected[:limit]


def audit_sessions(
    *,
    limit: int = DEFAULT_SCAN_LIMIT,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    caller_cid: Optional[str] = None,
    brain_root: Optional[str] = None,
    config_root: Optional[str] = None,
    anchor_root: Optional[str] = None,
    conversations: Optional[List[Dict[str, Any]]] = None,
    now_epoch: Optional[float] = None,
) -> Tuple[List[SessionAuditItem], Dict[str, int]]:
    now = time.time() if now_epoch is None else now_epoch
    caller = (
        caller_cid
        if caller_cid is not None
        else os.getenv("ANTIGRAVITY_CONVERSATION_ID", "")
    ).strip()
    brain_dir = os.path.expanduser(brain_root or "~/.gemini/antigravity/brain")
    cfg_dir = os.path.expanduser(config_root or "~/.gemini/config")
    anc_dir = os.path.expanduser(anchor_root or "~/.antigravity-anchors")

    convs = conversations if conversations is not None else list_recent_conversations(limit)
    projects_map = load_projects_map(cfg_dir)
    anchor_store = load_anchor_store(anc_dir)
    _, older_lineage_siblings, tag_edges, older_lineage_tips = _collect_tag_lineage_details(
        convs, anchor_store
    )
    supersession_edges = _build_supersession_edges(anchor_store, tag_edges)
    active_cids = {
        str(conv.get("id") or "").strip()
        for conv in convs
        if isinstance(conv, dict)
        and str(conv.get("id") or "").strip()
        and not _as_dict(conv.get("annotations")).get("archived")
    }
    transcript_cache: Dict[str, TranscriptSummary] = {}
    max_epoch = (now + 300.0) if math.isfinite(now) else None

    cutoff_epoch = (
        now - (max_age_hours * 3600.0)
        if math.isfinite(now) and math.isfinite(max_age_hours) and max_age_hours > 0
        else 0.0
    )
    stats = {
        "listed": len(convs),
        "superseded_skipped": 0,
        "age_skipped": 0,
        "subagent_skipped": 0,
        "anchor_store": 1 if anchor_store.available else 0,
    }
    items: List[SessionAuditItem] = []

    for conv in convs:
        if not isinstance(conv, dict):
            continue
        cid = str(conv.get("id") or "").strip()
        if not cid or cid == caller:
            continue
        meta = _as_dict(conv.get("metadata"))
        ann = _as_dict(conv.get("annotations"))
        state = _as_dict(conv.get("state"))
        # 即使呼叫端傳入含已封存對話的清單，也不得將其視為活躍葉節點回報或納入續跑
        if ann.get("archived"):
            continue
        if meta.get("parentConversationId"):
            stats["subagent_skipped"] += 1
            continue

        update_ts = parse_iso_epoch(state.get("updateTime") or meta.get("createTime"))
        if cutoff_epoch and update_ts and update_ts < cutoff_epoch:
            stats["age_skipped"] += 1
            continue

        ts_info = transcript_cache.get(cid) or inspect_transcript(brain_dir, cid)
        transcript_cache[cid] = ts_info
        run_state = str(state.get("runState") or "RUN_STATE_IDLE")
        # 若父對話仍在執行中、或交棒後使用者又回到原視窗輸入新指令（>10 秒寬限），不可將其視為已淘汰的舊節點
        if run_state not in {"RUN_STATE_RUNNING", "RUN_STATE_CANCELLING"}:
            if cid in older_lineage_siblings:
                tip_cid, tip_ts = older_lineage_tips.get(cid, ("", 0.0))
                eff_tip_ts = effective_supersession_epoch(
                    brain_dir,
                    tip_ts,
                    tip_cid,
                    source_cid=cid,
                    active_cids=active_cids,
                    transcript_cache=transcript_cache,
                    max_epoch=max_epoch,
                )
                if (eff_tip_ts > 0 or tip_ts <= 0) and ts_info.last_user_epoch <= (eff_tip_ts + 10.0):
                    stats["superseded_skipped"] += 1
                    continue

            eff_ts, dst = _best_supersession_target(
                brain_dir,
                cid,
                supersession_edges,
                active_cids=active_cids,
                transcript_cache=transcript_cache,
                max_epoch=max_epoch,
            )
            if eff_ts > 0 and dst and ts_info.last_user_epoch <= (eff_ts + 10.0):
                stats["superseded_skipped"] += 1
                continue

        pid = str(meta.get("projectId") or "")
        proj_name, ws_path = projects_map.get(pid, (pid[:8] if pid else "global", ""))
        item = classify_leaf_session(conv, ts_info, anchor_store, proj_name, ws_path)
        items.append(item)

    return items, stats


def synthesize_five_section_anchor(item: SessionAuditItem) -> str:
    """當暫停對話無既有 handoff 筆記時，自動合成合法五段式交接摘要，供 Compaction Guard 或原生提示詞接力。"""
    if item.incoming_relay:
        for key in ("anchor_path", "snapshot_path"):
            p = str(item.incoming_relay.get(key) or "")
            if p and os.path.isfile(p):
                try:
                    with open(p, "r", encoding="utf-8", errors="replace") as f:
                        text = f.read()
                    idx = text.find("## 1.")
                    if idx != -1:
                        return text[idx:].strip() + "\n"
                except OSError:
                    pass

    goal = item.last_user_text or item.title
    ws = item.workspace_path or "(use project default workspace)"
    tail = item.last_reply_tail or "(no final assistant output before interruption)"
    return (
        f"## 1. Goal and constraints\n"
        f"- Resume interrupted session `{item.cid}` (`{item.title}`).\n"
        f"- Latest authorized user request: {goal}\n"
        f"- Workspace: `{ws}`\n\n"
        f"## 2. Changed files and symbols\n"
        f"- Inspect `git status` and recent commits/worktrees in `{ws}` before making edits.\n\n"
        f"## 3. Open failures and checks\n"
        f"- Previous session stopped in state `{item.category}` ({item.reason}).\n"
        f"- Tail context: {tail}\n\n"
        f"## 4. Rejected approaches\n"
        f"- Do not redo already committed/merged work; verify current HEAD first.\n\n"
        f"## 5. Next steps and active files\n"
        f"- Verify current branch/PR state in `{ws}` and complete remaining authorized steps.\n"
    )


def resume_single_session(
    item: SessionAuditItem,
    *,
    prompt: str,
    model_override: str = "",
    dry_run: bool = False,
    archive_source: bool = True,
    cross_vendor_review: bool = False,
    cg_scripts_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """優先透過 Compaction Guard execute_relay 保留完整 lineage，無安裝或跨目錄不符時自動降級為原生 CreateConversation。"""
    anchor_md = synthesize_five_section_anchor(item)
    instruction, cross_vendor_attached = build_effective_continue_prompt(
        item,
        prompt,
        cross_vendor_review=cross_vendor_review,
    )
    chosen_model = model_override.strip() or item.model or ""
    cg_dir = os.path.expanduser(
        cg_scripts_dir or "~/.gemini/config/plugins/compaction-guard/scripts"
    )

    # 路徑 A：若已安裝 Compaction Guard 且對話具備明確 workspace_path，優先走官方 execute_relay
    if os.path.isfile(os.path.join(cg_dir, "handoff_session.py")) and item.workspace_path and os.path.isdir(item.workspace_path):
        try:
            if cg_dir not in sys.path:
                sys.path.insert(0, cg_dir)
            import handoff_session  # type: ignore

            res = handoff_session.execute_relay(
                workspace_path=item.workspace_path,
                anchor_markdown=anchor_md,
                mode="continue",
                title=item.title,
                continue_prompt=instruction,
                model=chosen_model,
                task=str((item.incoming_relay or {}).get("task") or ""),
                source_cid=item.cid,
                project_id=item.project_id or None,
                dry_run=dry_run,
            )
            if res.get("ok"):
                source_archived = False
                if archive_source and not dry_run and item.run_state == "RUN_STATE_IDLE":
                    try:
                        source_archived = bool(archive_conversation(item.cid).get("ok"))
                    except Exception:
                        source_archived = False
                return {
                    "ok": True,
                    "source_cid": item.cid,
                    "title": item.title,
                    "project": item.project_name,
                    "via": "compaction-guard",
                    "dry_run": dry_run,
                    "source_archived": source_archived,
                    "cross_vendor_review": cross_vendor_attached,
                    "spawned_cid": res.get("spawned_cid", ""),
                    "spawned_title": res.get("spawned_title", item.title),
                }
        except Exception:
            # 若因 worktree 切換導致 TARGET_MISMATCH 等限制，無縫降級至路徑 B 原生接力
            pass

    # 路徑 B：原生 ConversationService/CreateConversation 接力（加上 resumed-from:<cid> 標籤確保下次掃描自動去重）
    base_title = re.sub(r"\s*·\s*(?:续|續)\s*#\d+\s*$", "", item.title).strip() or item.title
    new_title = f"{base_title} · 續"
    composed_prompt = (
        f"{instruction}\n\n"
        f"---\n"
        f"### Handoff Summary (from `{item.cid[:8]}`)\n"
        f"{anchor_md}"
    )
    rpc_body: Dict[str, Any] = {
        "title": new_title,
        "tags": [f"{RESUMED_FROM_PREFIX}{item.cid}"],
        "prompt": [{"text": composed_prompt}],
    }
    if item.project_id:
        rpc_body["projectId"] = item.project_id
    if chosen_model:
        rpc_body["model"] = chosen_model

    if dry_run:
        return {
            "ok": True,
            "source_cid": item.cid,
            "title": item.title,
            "project": item.project_name,
            "via": "conversation-service",
            "dry_run": True,
            "cross_vendor_review": cross_vendor_attached,
            "spawned_cid": "(dry-run)",
            "spawned_title": new_title,
        }

    resp = call_conversation_rpc("CreateConversation", rpc_body)
    created = resp.get("conversation") or {}
    spawned_id = str(created.get("id") or "")
    source_archived = False
    if spawned_id and archive_source and item.run_state == "RUN_STATE_IDLE":
        try:
            source_archived = bool(archive_conversation(item.cid).get("ok"))
        except Exception:
            source_archived = False
    return {
        "ok": bool(spawned_id),
        "source_cid": item.cid,
        "title": item.title,
        "project": item.project_name,
        "via": "conversation-service",
        "dry_run": False,
        "source_archived": source_archived,
        "cross_vendor_review": cross_vendor_attached,
        "spawned_cid": spawned_id,
        "spawned_title": new_title,
    }


def format_markdown_report(
    items: List[SessionAuditItem],
    stats: Dict[str, int],
    elapsed_ms: float,
    include_done: bool = False,
) -> str:
    counts: Dict[str, int] = {}
    for it in items:
        counts[it.category] = counts.get(it.category, 0) + 1

    lines = [
        f"### Session Radar ({elapsed_ms:.0f} ms | listed={stats['listed']}, superseded={stats['superseded_skipped']}, leaves={len(items)})",
        (
            f"- **Auto-Resumable (`PAUSED_*`)**: "
            f"{sum(counts.get(k, 0) for k in AUTO_RESUMABLE_STATES)} | "
            f"**Waiting/Gate**: {counts.get('WAITING_USER', 0) + counts.get('BLOCKED_GATE', 0)} | "
            f"**Running**: {counts.get('RUNNING', 0)} | "
            f"**Done**: {counts.get('DONE', 0)}"
        ),
        "",
    ]

    visible = [
        it
        for it in items
        if include_done or it.category != "DONE"
    ]
    if not visible:
        lines.append("目前沒有任何暫停或待處理的對話（所有葉節點皆為 `DONE`）。")
        return "\n".join(lines)

    lines.append("| ID | State | Project | Steps | Title | Reason |")
    lines.append("| --- | --- | --- | ---: | --- | --- |")
    for it in visible:
        safe_title = re.sub(r"\s+", " ", it.title).strip().replace("|", "\\|")[:44]
        safe_reason = re.sub(r"\s+", " ", it.reason).strip().replace("|", "\\|")[:48]
        lines.append(
            f"| `{it.cid[:8]}` | `{it.category}` | `{it.project_name[:18]}` | "
            f"{it.step_count} | [{safe_title}](conversation://{it.cid}) | {safe_reason} |"
        )
    return "\n".join(lines)


def _sanitize_mobile_text(text: str, max_len: int) -> str:
    # 先壓平所有空白／控制字元／Unicode 行分隔符並截斷，最後才跳脫反斜線，避免截斷劈開 \\ 導致連結毀損
    cleaned = _MOBILE_CONTROL_RE.sub(" ", text or "")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    cleaned = cleaned.replace("[", "(").replace("]", ")").replace("|", "/")
    if len(cleaned) > max_len:
        cleaned = cleaned[: max(1, max_len - 1)] + "…"
    return cleaned.replace("\\", "\\\\")


def _md_inline_code(text: str) -> str:
    # 若內容含反引號，依 CommonMark 改用更長反引號圍欄，避免破壞手機版 Markdown 程式碼區塊
    runs = re.findall(r"`+", text)
    fence = "`" * (max((len(r) for r in runs), default=0) + 1)
    needs_pad = text.startswith("`") or text.endswith("`") or (
        bool(text) and text.startswith(" ") and text.endswith(" ")
    )
    if needs_pad:
        return f"{fence} {text} {fence}"
    return f"{fence}{text}{fence}"


def _format_mobile_cid_display(cid: str) -> str:
    compact = _MOBILE_CONTROL_RE.sub(" ", cid or "")
    compact = re.sub(r"\s+", " ", compact).strip()[:8] or "?"
    return _md_inline_code(compact)


def _sanitize_conversation_uri(cid: str) -> str:
    cleaned = _MOBILE_CONTROL_RE.sub("", cid or "").strip()
    return urllib.parse.quote(cleaned, safe="-_.~:")


def _is_valid_cid_for_cmd(cid: str) -> bool:
    # 含空白或控制字元（含換行）的 CID 一律拒絕產生指令，防止突破 15 行上限與複製貼上異常
    return bool(cid) and _MOBILE_SPACE_OR_CONTROL_RE.search(cid) is None


def _is_single_line_script_cmd(script_cmd: str) -> bool:
    return bool(script_cmd) and _MOBILE_CONTROL_RE.search(script_cmd) is None


def _format_scope_args(
    *,
    limit: int = DEFAULT_SCAN_LIMIT,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
) -> str:
    age_val = float(max_age_hours)
    if not math.isfinite(age_val):
        raise ValueError("max_age_hours must be finite")
    parts: List[str] = []
    lim_val = int(limit)
    if lim_val != DEFAULT_SCAN_LIMIT:
        lim_str = str(lim_val)
        parts.append(
            f"--limit={shlex.quote(lim_str)}" if lim_val < 0 else f"--limit {shlex.quote(lim_str)}"
        )
    if age_val != DEFAULT_MAX_AGE_HOURS:
        age_str = str(int(age_val)) if age_val.is_integer() else f"{age_val:g}"
        parts.append(
            f"--max-age-hours={shlex.quote(age_str)}"
            if age_val < 0
            else f"--max-age-hours {shlex.quote(age_str)}"
        )
    return (" " + " ".join(parts)) if parts else ""


def _enforce_mobile_line_cap(lines: List[str], max_lines: int) -> str:
    # 最後一層防線：壓平任何殘留行分隔符，確保實際物理行數嚴格不超過 max_lines
    flattened = [_MOBILE_CONTROL_RE.sub(" ", line) for line in lines]
    return "\n".join(flattened[: max(0, max_lines)])


def _classify_mobile_buckets(
    items: List[SessionAuditItem],
) -> Tuple[List[SessionAuditItem], List[SessionAuditItem], List[SessionAuditItem]]:
    running = sorted(
        (it for it in items if it.category == "RUNNING"),
        key=lambda it: -it.update_epoch,
    )
    # 待驗收優先把需人類拍板的 WAITING_USER 排在最近完成的 DONE 之前，避免被大量已完成對話洗掉
    review = sorted(
        (it for it in items if it.category in {"WAITING_USER", "DONE"}),
        key=lambda it: (0 if it.category == "WAITING_USER" else 1, -it.update_epoch),
    )
    blocked_order = {
        "BLOCKED_GATE": 0,
        "PAUSED_INTERRUPTED": 1,
        "PAUSED_PENDING_RELAY": 2,
        "PAUSED_UNSTARTED": 3,
    }
    blocked = sorted(
        (it for it in items if it.category in blocked_order),
        key=lambda it: (blocked_order[it.category], -it.update_epoch),
    )
    return running, review, blocked


def _build_mobile_refresh_line(script_cmd: str, scope_suffix: str, note: str = "") -> str:
    if not _is_single_line_script_cmd(script_cmd):
        return "⚡ 指令路徑含控制字元，已略過自動指令"
    return f"⚡ 重整戰報：{_md_inline_code(f'{script_cmd} --scan --mobile{scope_suffix}')}{note}"


def _build_mobile_resume_commands(
    review: List[SessionAuditItem],
    blocked: List[SessionAuditItem],
    script_cmd: str,
    *,
    limit: int = DEFAULT_SCAN_LIMIT,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
) -> List[str]:
    scope_suffix = _format_scope_args(limit=limit, max_age_hours=max_age_hours)
    if not _is_single_line_script_cmd(script_cmd):
        return ["⚡ 指令路徑含控制字元，已略過自動指令"]

    auto_resumable = [it for it in blocked if it.category in AUTO_RESUMABLE_STATES]
    gated = [it for it in blocked if it.category == "BLOCKED_GATE"]
    waiting = [it for it in review if it.category == "WAITING_USER"]

    def _session_cmd(label: str, cid: str, tail: str) -> str:
        # 完整 CID + --cid=shlex.quote(cid) 可同時消除前綴撞碼、shell 注入與前導減號旗標注入
        if not _is_valid_cid_for_cmd(cid):
            return f"⚡ {label}：CID 含異常字元，已略過自動指令"
        quoted_cid = shlex.quote(cid)
        return f"⚡ {label}：{_md_inline_code(f'{script_cmd} --resume{scope_suffix} --cid={quoted_cid} {tail}')}"

    if auto_resumable:
        cmds = [f"⚡ 續跑卡住：{_md_inline_code(f'{script_cmd} --resume{scope_suffix}')}"]
        if gated:
            cmds.append(_session_cmd("閘門續修", gated[0].cid, '--cross-vendor-review --prompt "繼續修"'))
        elif waiting:
            cmds.append(_session_cmd("拍板續跑", waiting[0].cid, '--prompt "<決策>"'))
        return cmds
    if gated:
        return [_session_cmd("授權續修", gated[0].cid, '--cross-vendor-review --prompt "繼續修"')]
    if waiting:
        return [_session_cmd("拍板續跑", waiting[0].cid, '--prompt "<決策>"')]
    return [_build_mobile_refresh_line(script_cmd, scope_suffix, note="（目前無需續跑）")]


def format_mobile_brief(
    items: List[SessionAuditItem],
    stats: Dict[str, int],
    elapsed_ms: float,
    *,
    max_lines: int = MOBILE_BRIEF_MAX_LINES,
    script_cmd: Optional[str] = None,
    limit: int = DEFAULT_SCAN_LIMIT,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
) -> str:
    """輸出 <=15 行的手機極簡戰報，依預算保留進行中／待驗收／卡住三欄與底部一鍵續跑指令。"""
    resolved_cmd = DEFAULT_MOBILE_SCRIPT_CMD if script_cmd is None else script_cmd
    running, review, blocked = _classify_mobile_buckets(items)
    cmd_lines = _build_mobile_resume_commands(
        review,
        blocked,
        resolved_cmd,
        limit=limit,
        max_age_hours=max_age_hours,
    )

    # 先扣掉表頭、三個區段標題與底部續跑指令的固定行數，確保一鍵指令絕不會被截斷
    fixed_lines = 1 + 3 + len(cmd_lines)
    non_empty_count = sum(1 for bucket in (running, review, blocked) if bucket)
    if len(cmd_lines) == 2 and (max_lines - fixed_lines) < non_empty_count:
        cmd_lines = cmd_lines[:1]
        fixed_lines = 1 + 3 + len(cmd_lines)

    item_budget = max(0, max_lines - fixed_lines)
    buckets = {"blocked": blocked, "review": review, "running": running}
    alloc = {"blocked": 0, "review": 0, "running": 0}
    priority_order = ("blocked", "review", "running")

    # 1. 先讓每個非空欄位至少顯示 1 筆，避免有資料卻完全看不見
    for key in priority_order:
        if item_budget <= 0:
            break
        if buckets[key]:
            alloc[key] = 1
            item_budget -= 1

    # 2. 再依卡住 > 待驗收 > 進行中的建議配額補足（預設上限 4 / 3 / 2）
    target_caps = {"blocked": 4, "review": 3, "running": 2}
    for key in priority_order:
        if item_budget <= 0:
            break
        cap = min(len(buckets[key]), target_caps[key])
        add = min(item_budget, max(0, cap - alloc[key]))
        alloc[key] += add
        item_budget -= add

    # 3. 若有欄位為空而仍有剩餘預算，順移給其他仍有未顯示項目的欄位
    while item_budget > 0:
        progressed = False
        for key in priority_order:
            if item_budget <= 0:
                break
            if alloc[key] < len(buckets[key]):
                alloc[key] += 1
                item_budget -= 1
                progressed = True
        if not progressed:
            break

    lines = [
        f"📡 Radar 戰報 ({elapsed_ms:.0f}ms)｜進行中 {len(running)}｜待驗收 {len(review)}｜卡住 {len(blocked)}"
    ]
    sections = (
        ("running", "▶", "進行中"),
        ("review", "✅", "待驗收"),
        ("blocked", "🚧", "卡住"),
    )
    for key, icon, label in sections:
        bucket = buckets[key]
        shown = alloc[key]
        if not bucket:
            lines.append(f"{icon} {label} (0)：無")
            continue
        if shown < len(bucket):
            lines.append(f"{icon} {label} ({len(bucket)}，前 {shown})")
        else:
            lines.append(f"{icon} {label} ({len(bucket)})")
        for it in bucket[:shown]:
            tag = _MOBILE_STATUS_TAGS.get(it.category, _sanitize_mobile_text(it.category, 12))
            proj = _sanitize_mobile_text(it.project_name, 12)
            title = _sanitize_mobile_text(it.title, 24)
            cid_md = _format_mobile_cid_display(it.cid)
            uri_cid = _sanitize_conversation_uri(it.cid)
            lines.append(f"- {cid_md} [{tag}] {proj}｜[{title}](conversation://{uri_cid})")

    lines.extend(cmd_lines)
    return _enforce_mobile_line_cap(lines, max_lines)


def format_mobile_resume_results(
    results: List[Dict[str, Any]],
    elapsed_ms: float,
    *,
    dry_run: bool = False,
    max_lines: int = MOBILE_BRIEF_MAX_LINES,
    script_cmd: Optional[str] = None,
    limit: int = DEFAULT_SCAN_LIMIT,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
) -> str:
    """輸出 <=15 行的手機極簡續跑結果，失敗項目排最前確保錯誤訊息絕不被截斷。"""
    resolved_cmd = DEFAULT_MOBILE_SCRIPT_CMD if script_cmd is None else script_cmd
    scope_suffix = _format_scope_args(limit=limit, max_age_hours=max_age_hours)
    ok_cnt = sum(1 for r in results if r.get("ok"))
    fail_cnt = len(results) - ok_cnt
    mode_tag = "DRY-RUN " if dry_run else ""

    ordered = sorted(results, key=lambda r: 0 if not r.get("ok") else 1)
    header = f"📡 {mode_tag}續跑結果 ({elapsed_ms:.0f}ms)｜成功 {ok_cnt}｜失敗 {fail_cnt}"
    refresh_line = _build_mobile_refresh_line(resolved_cmd, scope_suffix)
    if max_lines <= 1:
        return _enforce_mobile_line_cap([header], max_lines)

    item_slots = max(0, max_lines - 2)
    truncated = 0
    if len(ordered) > item_slots:
        visible_slots = max(0, item_slots - 1)
        truncated = len(ordered) - visible_slots
        visible = ordered[:visible_slots]
    else:
        visible = ordered

    lines = [header]
    for r in visible:
        cid_md = _format_mobile_cid_display(str(r.get("source_cid") or ""))
        proj = _sanitize_mobile_text(str(r.get("project") or ""), 12)
        if r.get("ok"):
            scid = str(r.get("spawned_cid") or "")
            stitle = _sanitize_mobile_text(str(r.get("spawned_title") or r.get("title") or ""), 20)
            if scid and scid != "(dry-run)":
                link = f"[{stitle}](conversation://{_sanitize_conversation_uri(scid)})"
            else:
                link = stitle
            via = _sanitize_mobile_text(str(r.get("via") or ""), 16)
            lines.append(f"- {cid_md} [OK] {proj}｜{link} ({via})")
        else:
            err = _sanitize_mobile_text(str(r.get("error") or "unknown error"), 28)
            lines.append(f"- {cid_md} [FAIL] {proj}｜{err}")
    if truncated > 0:
        lines.append(f"… 另有 {truncated} 筆已省略")
    lines.append(refresh_line)
    return _enforce_mobile_line_cap(lines, max_lines)


def select_targets(
    items: List[SessionAuditItem],
    cid_filters: List[str],
    include_waiting: bool,
) -> List[SessionAuditItem]:
    if cid_filters:
        prefixes = [c.strip().lower() for c in cid_filters if c.strip()]
        non_running = [it for it in items if it.category != "RUNNING"]
        selected: List[SessionAuditItem] = []
        seen: Set[str] = set()
        for prefix in prefixes:
            # 先嘗試完整 CID 精確匹配，否則前綴撞到多筆非執行中對話時必須 fail-closed
            exact = [it for it in non_running if it.cid.lower() == prefix]
            if len(exact) == 1:
                matched = exact
            else:
                matched = [it for it in non_running if it.cid.lower().startswith(prefix)]
                if len(matched) > 1:
                    raise AmbiguousCidError(prefix, matched)
            for it in matched:
                if it.cid not in seen:
                    seen.add(it.cid)
                    selected.append(it)
        return selected
    allowed = set(AUTO_RESUMABLE_STATES)
    if include_waiting:
        allowed.add("WAITING_USER")
    return [it for it in items if it.category in allowed]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sub-second deterministic scanner and parallel resumer for paused Antigravity sessions."
    )
    parser.add_argument("--scan", action="store_true", help="Scan and classify active leaf sessions (default).")
    parser.add_argument("--resume", action="store_true", help="Resume matching paused leaf sessions in parallel.")
    parser.add_argument("--archive-superseded", action="store_true", help="Archive all IDLE conversations already superseded by a successor.")
    parser.add_argument("--no-archive-source", action="store_true", help="Do not auto-archive the paused source conversation after --resume.")
    parser.add_argument("--archive-after-stop", default="", help="Internal background worker: archive source CID once IDLE and child exists.")
    parser.add_argument("--verify-child", default="", help="Internal background worker: child CID to verify before archiving source.")
    parser.add_argument("--cid", action="append", default=[], help="Target specific conversation ID or prefix (repeatable).")
    parser.add_argument("--include-waiting", action="store_true", help="Also resume WAITING_USER sessions during bulk --resume.")
    parser.add_argument("--include-done", action="store_true", help="Include DONE sessions in --scan output.")
    parser.add_argument("--prompt", default="", help="Custom continuation prompt.")
    parser.add_argument("--cross-vendor-review", action="store_true", help="Attach cross-vendor re-review and quota-limit fallback policy to continuation prompt.")
    parser.add_argument("--model", default="", help="Override model for spawned sessions.")
    parser.add_argument("--limit", type=int, default=DEFAULT_SCAN_LIMIT, help="Max conversations to fetch (default: 80).")
    parser.add_argument("--max-age-hours", type=float, default=DEFAULT_MAX_AGE_HOURS, help="Only inspect sessions updated within N hours (default: 72).")
    parser.add_argument("--dry-run", action="store_true", help="Preview resume actions without creating conversations.")
    parser.add_argument("--mobile", action="store_true", help="Output a compact <=15-line mobile status brief with one-click resume command.")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    args = parser.parse_args(argv)

    if not math.isfinite(args.max_age_hours):
        err_detail = "--max-age-hours must be a finite number."
        if args.json:
            print(json.dumps({"ok": False, "error_code": "INVALID_ARGS", "detail": err_detail}, ensure_ascii=False, indent=2))
        else:
            print(f"ERROR [INVALID_ARGS]: {err_detail}", file=sys.stderr)
        return 2

    t0 = time.perf_counter()
    if args.archive_after_stop:
        res = archive_after_stop_worker(args.archive_after_stop, args.verify_child)
        if args.json:
            print(json.dumps(res, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.archive_superseded:
        try:
            archived = archive_superseded_sessions(limit=max(args.limit, 200), dry_run=args.dry_run)
        except LoopbackRpcError as exc:
            print(f"ERROR [{exc.code}]: {exc.detail}", file=sys.stderr)
            return 3
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if args.json:
            print(json.dumps({"ok": True, "elapsed_ms": round(elapsed_ms, 1), "count": len(archived), "archived": archived}, ensure_ascii=False, indent=2))
        else:
            tag = "DRY-RUN " if args.dry_run else ""
            ok_cnt = sum(1 for r in archived if r.get("ok"))
            print(f"### {tag}Archived {ok_cnt}/{len(archived)} Superseded IDLE Session(s) ({elapsed_ms:.0f} ms)")
            for r in archived:
                status = "OK" if r.get("ok") else f"ERR:{r.get('error')}"
                print(f"- `{r['cid'][:8]}` [{status}] {r['title'][:52]} ({r['reason']})")
        return 0

    try:
        items, stats = audit_sessions(limit=args.limit, max_age_hours=args.max_age_hours)
    except LoopbackRpcError as exc:
        err_payload = {"ok": False, "error_code": exc.code, "detail": exc.detail}
        if args.json:
            print(json.dumps(err_payload, ensure_ascii=False, indent=2))
        else:
            print(f"ERROR [{exc.code}]: {exc.detail}", file=sys.stderr)
        return 3

    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    if not args.resume:
        if args.json:
            payload: Dict[str, Any] = {
                "ok": True,
                "elapsed_ms": round(elapsed_ms, 1),
                "stats": stats,
                "sessions": [
                    {
                        "cid": it.cid,
                        "title": it.title,
                        "project_id": it.project_id,
                        "project_name": it.project_name,
                        "workspace_path": it.workspace_path,
                        "category": it.category,
                        "reason": it.reason,
                        "step_count": it.step_count,
                        "model": it.model,
                    }
                    for it in items
                    if args.include_done or it.category != "DONE"
                ],
            }
            if args.mobile:
                payload["mobile_brief"] = format_mobile_brief(
                    items,
                    stats,
                    elapsed_ms,
                    limit=args.limit,
                    max_age_hours=args.max_age_hours,
                )
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        elif args.mobile:
            print(
                format_mobile_brief(
                    items,
                    stats,
                    elapsed_ms,
                    limit=args.limit,
                    max_age_hours=args.max_age_hours,
                )
            )
        else:
            print(format_markdown_report(items, stats, elapsed_ms, include_done=args.include_done))
        return 0

    try:
        targets = select_targets(items, args.cid, args.include_waiting)
    except AmbiguousCidError as exc:
        err_payload = {
            "ok": False,
            "error_code": "AMBIGUOUS_CID",
            "detail": str(exc),
            "prefix": exc.prefix,
            "matches": [it.cid for it in exc.matches],
        }
        if args.json:
            print(json.dumps(err_payload, ensure_ascii=False, indent=2))
        else:
            print(f"ERROR [AMBIGUOUS_CID]: {exc}", file=sys.stderr)
        return 2

    if not targets:
        msg: Dict[str, Any] = {
            "ok": True,
            "elapsed_ms": round(elapsed_ms, 1),
            "resumed": [],
            "message": "No matching paused sessions to resume.",
        }
        if args.json:
            if args.mobile:
                msg["mobile_brief"] = format_mobile_brief(
                    items,
                    stats,
                    elapsed_ms,
                    limit=args.limit,
                    max_age_hours=args.max_age_hours,
                )
            print(json.dumps(msg, ensure_ascii=False, indent=2))
        elif args.mobile:
            print(
                format_mobile_brief(
                    items,
                    stats,
                    elapsed_ms,
                    limit=args.limit,
                    max_age_hours=args.max_age_hours,
                )
            )
        else:
            print(format_markdown_report(items, stats, elapsed_ms, include_done=False))
            print("\n無符合自動續跑條件的 `PAUSED_*` 對話（停在 `WAITING_USER` / `BLOCKED_GATE` 的對話已受安全保護略過；若要強制指定請加 `--cid <prefix> --prompt \"...\"`）。")
        return 0

    results: List[Dict[str, Any]] = []
    # 平行派發續跑請求，避免多對話串行等待 RPC
    with ThreadPoolExecutor(max_workers=min(6, len(targets))) as pool:
        fut_map = {
            pool.submit(
                resume_single_session,
                it,
                prompt=args.prompt,
                model_override=args.model,
                dry_run=args.dry_run,
                archive_source=not args.no_archive_source,
                cross_vendor_review=args.cross_vendor_review,
            ): it
            for it in targets
        }
        for fut in as_completed(fut_map):
            it = fut_map[fut]
            try:
                results.append(fut.result())
            except Exception as exc:
                results.append(
                    {
                        "ok": False,
                        "source_cid": it.cid,
                        "title": it.title,
                        "project": it.project_name,
                        "error": str(exc),
                    }
                )

    total_ms = (time.perf_counter() - t0) * 1000.0
    if args.json:
        res_payload: Dict[str, Any] = {
            "ok": all(r.get("ok") for r in results),
            "elapsed_ms": round(total_ms, 1),
            "resumed": results,
        }
        if args.mobile:
            res_payload["mobile_brief"] = format_mobile_resume_results(
                results,
                total_ms,
                dry_run=args.dry_run,
                limit=args.limit,
                max_age_hours=args.max_age_hours,
            )
        print(json.dumps(res_payload, ensure_ascii=False, indent=2))
    elif args.mobile:
        print(
            format_mobile_resume_results(
                results,
                total_ms,
                dry_run=args.dry_run,
                limit=args.limit,
                max_age_hours=args.max_age_hours,
            )
        )
    else:
        mode_tag = "DRY-RUN " if args.dry_run else ""
        print(f"### {mode_tag}Resumed {len(results)} Session(s) ({total_ms:.0f} ms)")
        for r in results:
            if r.get("ok"):
                scid = r.get("spawned_cid", "")
                link = f"[{r.get('spawned_title')}](conversation://{scid})" if scid and scid != "(dry-run)" else r.get("spawned_title")
                cv_note = ", cross-vendor-review" if r.get("cross_vendor_review") else ""
                print(f"- `{r['source_cid'][:8]}` → {link} (`{r['project']}`, via `{r['via']}`{cv_note})")
            else:
                print(f"- `{r['source_cid'][:8]}` FAILED: {r.get('error')}")
    return 0 if all(r.get("ok") for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
