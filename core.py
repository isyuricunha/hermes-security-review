"""Coordinator for security-review: hooks in, reviews in the background, findings out.

Layer 2 (turn-end diff review). ``pre_tool_call`` snapshots each file before its first edit in a
turn. When the agent first tries to finish (``pre_verify`` attempt 0) the review starts in the
background, so it overlaps the verification the agent does next; at the next stop attempt the hook
waits for it (bounded) and, when there are findings, keeps the turn going once with them. A review
that is still running when the turn ends is delivered later, like Claude Code's ``asyncRewake``.

Layer 3 (commit/push review). ``post_tool_call`` on a successful ``git commit`` / ``git push``
starts an agentic review of the new commits in the background (rate limited) and delivers the
findings as a follow-up message.

Delivery: ``ctx.inject_message`` (a new turn in the same CLI/TUI/gateway conversation) when allowed,
otherwise the findings are added as context to the session's next turn.
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections import OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import _upstream as up
from . import diffs, extensibility
from .engine import EngineLimits, RepoTools, ReviewError, Reviewer, ReviewResult, format_findings

logger = logging.getLogger(__name__)

DEFAULTS: Dict[str, Any] = {
    "enabled": True,
    "stop_review": True,
    "commit_review": True,
    "push_review": True,
    "project_patterns": True,
    "rewake": True,
    "stop_wait_seconds": 150,
    "llm_timeout_seconds": 420,
    "max_tokens": 16000,
    "max_diff_files": 30,
    "diff_per_file_bytes": 60_000,
    "diff_total_bytes": 160_000,
    "file_context_bytes": 120_000,
    "commit_reviews_per_hour": 20,
    "agentic_rounds": 4,
    "agentic_requests_per_round": 6,
    "second_pass": True,
    "max_push_commits": 50,
    "snapshot_max_bytes": 524_288,
    "max_concurrent_reviews": 2,
    "recent_records": 25,
}

FINDINGS_TTL_SECONDS = 3600
WRITE_TOOLS = {"write_file": ("path", ("content",)), "patch": ("path", ("new_string", "patch"))}
_V4A_PATH = re.compile(r"^\*\*\* (?:Update|Add|Delete) File: (.+?)\s*$|^\*\*\* Move to: (.+?)\s*$", re.MULTILINE)
_SEP = r"(?:^|[;&|()\n]|\s)"
_GIT_PREFIX = r"git(?:\s+-C\s+\S+|\s+-c\s+\S+|\s+--no-pager)*\s+"
_COMMIT_RE = re.compile(_SEP + r"(?:" + _GIT_PREFIX + r"commit\b|gt\s+(?:create|modify)\b)")
_PUSH_RE = re.compile(_SEP + r"(?:" + _GIT_PREFIX + r"push\b|gt\s+submit\b)")
_GIT_C_RE = re.compile(r"\bgit\s+-C\s+(\"[^\"]+\"|'[^']+'|\S+)")

KIND_LABELS = {"stop": "Turn-end", "commit": "Commit", "push": "Push"}

NUDGE_PREFIX = ("Security review of the code you changed this turn (automated). "
                "Address each finding before you finish, or say in your final answer why it does not apply.\n\n")


@dataclass(frozen=True)
class Settings:
    enabled: bool = True
    stop_review: bool = True
    commit_review: bool = True
    push_review: bool = True
    project_patterns: bool = True
    rewake: bool = True
    stop_wait_seconds: int = 150
    llm_timeout_seconds: int = 420
    max_tokens: int = 16000
    max_diff_files: int = 30
    diff_per_file_bytes: int = 60_000
    diff_total_bytes: int = 160_000
    file_context_bytes: int = 120_000
    commit_reviews_per_hour: int = 20
    agentic_rounds: int = 4
    agentic_requests_per_round: int = 6
    second_pass: bool = True
    max_push_commits: int = 50
    snapshot_max_bytes: int = 524_288
    max_concurrent_reviews: int = 2
    recent_records: int = 25

    @classmethod
    def load(cls, get: Callable[[str, Any], Any]) -> "Settings":
        values: Dict[str, Any] = {}
        for key, default in DEFAULTS.items():
            raw = get(key, default)
            values[key] = _as_bool(raw, default) if isinstance(default, bool) else _as_positive_int(raw, default)
        return cls(**values)

    def limits(self) -> EngineLimits:
        return EngineLimits(diff_per_file_bytes=self.diff_per_file_bytes, diff_total_bytes=self.diff_total_bytes,
                            file_context_bytes=self.file_context_bytes, agentic_rounds=self.agentic_rounds,
                            requests_per_round=self.agentic_requests_per_round, second_pass=self.second_pass,
                            max_tokens=self.max_tokens, timeout_seconds=self.llm_timeout_seconds)


def _as_bool(raw: Any, default: bool) -> bool:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str) and raw.strip().lower() in ("1", "true", "yes", "on", "0", "false", "no", "off"):
        return raw.strip().lower() in ("1", "true", "yes", "on")
    return default


def _as_positive_int(raw: Any, default: int) -> int:
    if isinstance(raw, bool):
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def tool_targets(tool_name: str, args: Any) -> List[str]:
    """Paths a write tool is about to touch (``patch`` in V4A mode can touch several)."""
    if tool_name not in WRITE_TOOLS or not isinstance(args, dict):
        return []
    path_key, _ = WRITE_TOOLS[tool_name]
    paths = [args[path_key]] if isinstance(args.get(path_key), str) and args.get(path_key) else []
    if tool_name == "patch" and isinstance(args.get("patch"), str):
        for update, moved in _V4A_PATH.findall(args["patch"]):
            for p in (update, moved):
                if p and p not in paths:
                    paths.append(p)
    return paths


def classify_git(command: str) -> Optional[str]:
    """"push" when the command pushes (it also covers commits made in the same command), "commit"
    when it only commits, else None."""
    if not isinstance(command, str):
        return None
    if _PUSH_RE.search(command):
        return "push"
    if _COMMIT_RE.search(command):
        return "commit"
    return None


def git_c_dir(command: str) -> Optional[str]:
    match = _GIT_C_RE.search(command or "")
    return match.group(1).strip("\"'") if match else None


def finding_key(finding: Dict[str, Any]) -> Tuple[str, str]:
    return str(finding.get("filePath", "")), str(finding.get("category", "")).strip().lower()


def _read_text(path: str, limit: int) -> Optional[str]:
    try:
        if os.path.getsize(path) > limit:
            return None
        with open(path, "rb") as fh:
            data = fh.read(limit + 1)
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def _short(text: Any, limit: int) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

@dataclass
class StopJob:
    fingerprint: str
    future: Future
    started: float
    files: int
    late: bool = False
    consumed: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)

    def claim(self) -> bool:
        """Take the right to deliver this job's findings (exactly one caller wins)."""
        with self.lock:
            if self.consumed:
                return False
            self.consumed = True
            return True


@dataclass
class SessionState:
    snapshots: Dict[str, Optional[str]] = field(default_factory=dict)
    job: Optional[StopJob] = None
    nudged: bool = False
    turn_open: bool = False
    surfaced: List[Tuple[float, Dict[str, Any]]] = field(default_factory=list)
    pending: List[str] = field(default_factory=list)   # next turn's context (no follow-up turn possible)
    deferred: List[str] = field(default_factory=list)  # follow-ups held while a turn is running
    unconfirmed: List[str] = field(default_factory=list)  # injected, not yet seen as a turn
    session_key: str = ""
    parent: str = ""
    task_id: str = ""
    cwd: str = ""


class Stats:
    def __init__(self, state: Any) -> None:
        self._state = state
        self._lock = threading.Lock()

    def record(self, entry: Dict[str, Any], keep: int) -> None:
        with self._lock:
            try:
                totals = dict(self._state.get("totals", {}) or {})
                key = f"{entry.get('kind')}:{entry.get('outcome')}"
                totals[key] = int(totals.get(key, 0)) + 1
                recent = list(self._state.get("recent", []) or [])
                recent.append(entry)
                self._state.set("totals", totals)
                self._state.set("recent", recent[-keep:])
            except Exception:
                pass

    def totals(self) -> Dict[str, int]:
        try:
            return dict(self._state.get("totals", {}) or {})
        except Exception:
            return {}

    def recent(self) -> List[Dict[str, Any]]:
        try:
            return list(self._state.get("recent", []) or [])
        except Exception:
            return []


# ---------------------------------------------------------------------------
# Coordinator
# ---------------------------------------------------------------------------

class Coordinator:
    def __init__(self, *, reviewer: Reviewer, settings_loader: Callable[[], Settings], state: Any,
                 inject: Callable[[str, str], bool], resolve_path: Callable[[str, str], str],
                 session_cwd: Callable[[str], Optional[str]], session_key: Callable[[], str],
                 rg: Optional[str] = None, clock: Callable[[], float] = time.time,
                 reminder_prefix: str = NUDGE_PREFIX) -> None:
        self.reminder_prefix = reminder_prefix
        self.reviewer = reviewer
        self.load_settings = settings_loader
        self.store = state
        self.stats = Stats(state)
        self.inject = inject
        self.resolve_path = resolve_path
        self.session_cwd = session_cwd
        self.current_session_key = session_key
        self.rg = rg
        self.clock = clock
        self._lock = threading.RLock()
        self._sessions: "OrderedDict[str, SessionState]" = OrderedDict()
        self._executor: Optional[ThreadPoolExecutor] = None

    # -- plumbing ----------------------------------------------------------------------------------
    def _session(self, session_id: str) -> SessionState:
        with self._lock:
            st = self._sessions.get(session_id)
            if st is None:
                st = self._sessions[session_id] = SessionState()
                while len(self._sessions) > 128:
                    self._sessions.popitem(last=False)
            self._sessions.move_to_end(session_id)
            return st

    def _submit(self, fn: Callable, *args: Any) -> Future:
        with self._lock:
            if self._executor is None:
                workers = self.load_settings().max_concurrent_reviews
                self._executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="security-review")
            return self._executor.submit(fn, *args)

    def shutdown(self) -> None:
        with self._lock:
            if self._executor is not None:
                self._executor.shutdown(wait=False, cancel_futures=True)
                self._executor = None

    def _previous(self, st: SessionState) -> List[Dict[str, Any]]:
        now = self.clock()
        with self._lock:
            st.surfaced = [(ts, f) for ts, f in st.surfaced if now - ts <= FINDINGS_TTL_SECONDS]
            return [f for _, f in st.surfaced]

    def _new_findings(self, st: SessionState, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        seen = {finding_key(f) for f in self._previous(st)}
        fresh, now = [], self.clock()
        with self._lock:
            for f in findings:
                if finding_key(f) not in seen:
                    seen.add(finding_key(f))
                    fresh.append(f)
                    st.surfaced.append((now, f))
        return fresh

    def _remember(self, message: str) -> None:
        try:
            self.store.set("last_delivery", {"ts": int(self.clock()), "text": message})
        except Exception:
            pass

    def _record(self, settings: Settings, **entry: Any) -> None:
        entry.setdefault("ts", int(self.clock()))
        self.stats.record(entry, settings.recent_records)

    # -- delivery --------------------------------------------------------------------------------
    def _deliver_followup(self, session_id: str, kind: str, findings: List[Dict[str, Any]]) -> str:
        """Send findings that arrive outside a stop gate: a new turn when allowed, else next-turn context."""
        st = self._session(session_id)
        target_id = st.parent or session_id
        target = self._session(target_id)
        fresh = self._new_findings(target, findings)
        if not fresh:
            return "duplicate"
        message = up.REWAKE_MESSAGES.get(kind, up.REWAKE_MESSAGES["stop"]) + "\n\n" + format_findings(fresh)
        self._remember(message)
        with self._lock:
            if target.turn_open:
                # Injecting now would land in the CLI interrupt queue / a busy gateway session and could
                # cut the running turn short; hold it until the turn ends.
                target.deferred.append(message)
                return "after-turn"
        return self._send(target, message, st.session_key)

    def _send(self, target: SessionState, message: str, fallback_key: str = "") -> str:
        if self.load_settings().rewake:
            try:
                if self.inject(message, target.session_key or fallback_key):
                    # "Accepted" is not "delivered" (the gateway can accept and then fail to route it);
                    # keep it until the injected turn shows up, otherwise the next turn gets it as context.
                    with self._lock:
                        target.unconfirmed.append(message)
                    return "rewake"
            except Exception:
                pass
        with self._lock:
            target.pending.append(message)
        return "next-turn"

    # -- hooks: turn lifecycle ---------------------------------------------------------------------
    def on_turn_start(self, session_id: str = "", task_id: str = "", parent_session_id: str = "",
                      user_message: Any = None, **_: Any) -> Optional[Dict[str, str]]:
        if not session_id:
            return None
        st = self._session(session_id)
        text = user_message if isinstance(user_message, str) else str(user_message or "")
        with self._lock:
            arrived = [m for m in st.unconfirmed if m[:200] in text]
            st.pending.extend(m for m in st.unconfirmed if m not in arrived)
            st.unconfirmed = []
            st.snapshots.clear()
            st.nudged = False
            st.turn_open = True
            st.task_id = task_id or st.task_id
            st.parent = parent_session_id or st.parent
            st.session_key = self.current_session_key() or st.session_key
            st.cwd = self.session_cwd(st.task_id) or st.cwd
            pending, st.pending = st.pending, []
        if pending and self.load_settings().enabled:
            return {"context": "\n\n".join(pending)}
        return None

    def on_turn_end(self, session_id: str = "", **_: Any) -> None:
        if not session_id:
            return
        st = self._session(session_id)
        with self._lock:
            st.turn_open = False
            job = st.job
            deferred, st.deferred = st.deferred, []
        for message in deferred:
            self._send(st, message)
        if job is None or job.consumed:
            return
        job.late = True
        if job.future.done():
            self._deliver_stop_job(session_id, job)

    # -- hooks: layer 1 extension ------------------------------------------------------------------
    def on_pre_tool_call(self, tool_name: str = "", args: Any = None, task_id: str = "", session_id: str = "", **_: Any) -> None:
        settings = self.load_settings()
        if not (settings.enabled and settings.stop_review and session_id):
            return None
        targets = tool_targets(tool_name, args)
        if not targets:
            return None
        st = self._session(session_id)
        for raw in targets:
            path = self.resolve_path(raw, task_id or st.task_id)
            with self._lock:
                if path in st.snapshots or len(st.snapshots) >= 200:
                    continue
            before = _read_text(path, settings.snapshot_max_bytes) if os.path.exists(path) else None
            if os.path.exists(path) and before is None:
                continue  # binary or too large: not reviewable as text anyway
            with self._lock:
                st.snapshots.setdefault(path, before)
        return None

    def on_transform_tool_result(self, tool_name: str = "", args: Any = None, result: Any = None, task_id: str = "",
                                 session_id: str = "", **_: Any) -> Optional[str]:
        """Project/user pattern rules (``security-patterns.yaml``), appended like the bundled layer 1."""
        settings = self.load_settings()
        if not (settings.enabled and settings.project_patterns) or not isinstance(result, str):
            return None
        if tool_name not in WRITE_TOOLS or not isinstance(args, dict):
            return None
        try:
            parsed = json.loads(result)
            if isinstance(parsed, dict) and (parsed.get("error") or parsed.get("success") is False):
                return None
        except (ValueError, TypeError):
            pass
        st = self._session(session_id) if session_id else SessionState()
        hits: List[Tuple[str, str]] = []
        path_key, content_keys = WRITE_TOOLS[tool_name]
        raw_path = args.get(path_key) if isinstance(args.get(path_key), str) else ""
        abs_path = self.resolve_path(raw_path, task_id or st.task_id) if raw_path else ""
        project = diffs.repo_root(abs_path) if abs_path else None
        rules = extensibility.load_rules(project or st.cwd or None)
        if not rules:
            return None
        for key in content_keys:
            value = args.get(key)
            if isinstance(value, str) and value:
                for hit in extensibility.scan(raw_path or abs_path, value, rules):
                    if hit not in hits:
                        hits.append(hit)
        if not hits:
            return None
        from .host import egress_redactor
        warning = egress_redactor()(extensibility.format_pattern_block(hits))
        if warning is None:
            warning = "Project security rules matched. Inspect the affected code; details withheld by redaction."
        try:
            data = json.loads(result)
        except (ValueError, TypeError):
            data = None
        if isinstance(data, dict):
            data["project_security_guidance"] = warning
            return json.dumps(data, ensure_ascii=False)
        return result + "\n\n" + warning

    def on_tool_execution(self, tool_name="", args=None, next_call=None, **kwargs):
        # The native execution chain composes results and enforces one downstream call.
        result = next_call(args)
        transformed = self.on_transform_tool_result(tool_name=tool_name, args=args, result=result, **kwargs)
        return result if transformed is None else transformed

    # -- hooks: layer 2 --------------------------------------------------------------------------
    def _display(self, path: str, st: SessionState) -> str:
        if st.cwd and (path == st.cwd or path.startswith(st.cwd.rstrip("/") + "/")):
            return os.path.relpath(path, st.cwd)
        return path

    def stop_files(self, st: SessionState, changed_paths: List[str], settings: Settings) -> List[diffs.FileDiff]:
        files: List[diffs.FileDiff] = []
        for raw in changed_paths:
            path = str(raw)
            if not os.path.isabs(path):
                path = os.path.normpath(os.path.join(st.cwd or os.getcwd(), path))
            if not diffs.is_reviewable(path):
                continue
            after = _read_text(path, settings.snapshot_max_bytes) if os.path.exists(path) else None
            if after is None:
                continue
            with self._lock:
                known = path in st.snapshots
                before = st.snapshots.get(path)
            if not known:
                root = diffs.repo_root(path)
                if not root:
                    continue  # no baseline: diffing against nothing would flag pre-existing code
                before = diffs.git(root, "show", f"HEAD:{os.path.relpath(path, root)}")
            label = self._display(path, st)
            diff = diffs.unified_diff(label, before, after)
            if diff.strip():
                files.append((label, diff))
        files, _ = diffs.prioritize(files, settings.max_diff_files)
        return files

    def on_pre_verify(self, session_id: str = "", attempt: int = 0, changed_paths: Any = None, **_: Any) -> Optional[Dict[str, str]]:
        settings = self.load_settings()
        if not (settings.enabled and settings.stop_review and session_id and changed_paths):
            return None
        st = self._session(session_id)
        files = self.stop_files(st, list(changed_paths), settings)
        if not files:
            return None
        fp = diffs.fingerprint(files)
        with self._lock:
            job = st.job
            if job is None or job.fingerprint != fp:
                job = self._start_stop_job(session_id, st, files, settings)
                st.job = job
            already = st.nudged
        if attempt == 0 or already:
            return None  # first stop: let the other gates run while the review works in the background
        remaining = max(settings.stop_wait_seconds - (self.clock() - job.started), 5)
        try:
            result: ReviewResult = job.future.result(timeout=remaining)
        except Exception:
            if not job.future.done():
                job.late = True  # delivered when it lands
            return None
        if not job.claim():
            return None
        fresh = self._new_findings(st, result.findings)
        if not fresh:
            return None
        with self._lock:
            st.nudged = True
        message = self.reminder_prefix + format_findings(fresh)
        self._remember(message)
        self._record(settings, kind="stop", session=session_id[-12:], outcome="delivered", delivered="nudge",
                     findings=len(fresh))
        return {"action": "continue", "message": message}

    def _start_stop_job(self, session_id: str, st: SessionState, files: List[diffs.FileDiff], settings: Settings) -> StopJob:
        previous = self._previous(st)
        project = diffs.repo_root(st.cwd) if st.cwd else None
        guidance = extensibility.load_guidance(project or st.cwd or None)
        started = self.clock()

        def run() -> ReviewResult:
            t0 = time.monotonic()
            try:
                result = self.reviewer.diff_review(files, previous=previous, guidance=guidance, limits=settings.limits())
            except ReviewError as exc:
                self._record(settings, kind="stop", session=session_id[-12:], outcome="error", error=_short(exc, 240),
                             files=len(files), latency_s=round(time.monotonic() - t0, 1))
                raise
            self._record(settings, kind="stop", session=session_id[-12:],
                         outcome="findings" if result.findings else "clean", files=len(files),
                         findings=len(result.findings), latency_s=round(time.monotonic() - t0, 1),
                         model=result.model, tokens=result.tokens)
            return result

        job = StopJob(fingerprint=diffs.fingerprint(files), future=self._submit(run), started=started, files=len(files))
        job.future.add_done_callback(lambda _f: self._on_stop_done(session_id, job))
        return job

    def _on_stop_done(self, session_id: str, job: StopJob) -> None:
        if job.late:
            self._deliver_stop_job(session_id, job)

    def _deliver_stop_job(self, session_id: str, job: StopJob) -> None:
        if job.future.exception() is not None or not job.claim():
            return
        findings = job.future.result().findings
        if findings:
            how = self._deliver_followup(session_id, "stop", findings)
            settings = self.load_settings()
            self._record(settings, kind="stop", session=session_id[-12:], outcome="delivered", delivered=how,
                         findings=len(findings))

    # -- hooks: layer 3 --------------------------------------------------------------------------
    def on_post_tool_call(self, tool_name: str = "", args: Any = None, result: Any = None, task_id: str = "",
                          session_id: str = "", **_: Any) -> None:
        settings = self.load_settings()
        if tool_name != "terminal" or not settings.enabled or not isinstance(args, dict):
            return None
        kind = classify_git(str(args.get("command") or ""))
        if kind is None or (kind == "commit" and not settings.commit_review) or (kind == "push" and not settings.push_review):
            return None
        try:
            payload = json.loads(result) if isinstance(result, str) else (result or {})
        except (ValueError, TypeError):
            payload = {}
        if not isinstance(payload, dict) or payload.get("exit_code") not in (0, "0"):
            return None
        st = self._session(session_id) if session_id else SessionState()
        if session_id:
            with self._lock:
                st.session_key = self.current_session_key() or st.session_key
        cwd = str(payload.get("cwd") or args.get("workdir") or self.session_cwd(task_id or st.task_id) or st.cwd or os.getcwd())
        sub = git_c_dir(str(args.get("command") or ""))
        if sub:
            cwd = sub if os.path.isabs(sub) else os.path.join(cwd, sub)
        root = diffs.repo_root(cwd)
        if not root:
            return None
        output = str(payload.get("output") or "")
        self._submit(self._commit_job_logged, session_id, kind, root, output)
        return None

    def _commit_job_logged(self, *args: Any) -> None:
        try:
            self._commit_job(*args)
        except Exception as exc:  # a background job must never die silently
            logger.warning("security-review: commit review failed: %s", exc, exc_info=True)
            self._record(self.load_settings(), kind=args[1], session=str(args[0])[-12:], outcome="error",
                         error=_short(f"{type(exc).__name__}: {exc}", 240))

    def _reviewed(self) -> Dict[str, List[str]]:
        try:
            return dict(self.store.get("reviewed_shas", {}) or {})
        except Exception:
            return {}

    def _mark_reviewed(self, root: str, shas: List[str]) -> None:
        with self._lock:
            book = self._reviewed()
            known = [s for s in book.get(root, []) if s not in shas] + list(shas)
            book[root] = known[-500:]
            try:
                self.store.set("reviewed_shas", book)
            except Exception:
                pass

    def _rate_ok(self, settings: Settings) -> bool:
        with self._lock:
            now = self.clock()
            try:
                stamps = [t for t in (self.store.get("commit_review_times", []) or []) if now - t < 3600]
            except Exception:
                stamps = []
            if len(stamps) >= settings.commit_reviews_per_hour:
                return False
            stamps.append(now)
            try:
                self.store.set("commit_review_times", stamps)
            except Exception:
                pass
            return True

    def _commit_job(self, session_id: str, kind: str, root: str, output: str) -> None:
        settings = self.load_settings()
        base = {"kind": kind, "session": session_id[-12:], "repo": os.path.basename(root)}
        reviewed = set(self._reviewed().get(root, []))
        if kind == "commit":
            head = diffs.head_sha(root)
            shas = [head] if head else []
        else:
            shas = diffs.pushed_commits(root, output, settings.max_push_commits)
        shas = [s for s in shas if s and s not in reviewed]
        if not shas:
            return
        files = [(p, d) for p, d in diffs.commit_files(root, shas) if diffs.is_reviewable(p)]
        if not files:
            self._mark_reviewed(root, shas)
            self._record(settings, **base, outcome="skipped", error="no reviewable source files", commits=len(shas))
            return
        files, dropped = diffs.prioritize(files, settings.max_diff_files)
        if not self._rate_ok(settings):
            self._record(settings, **base, outcome="limited", commits=len(shas), files=len(files))
            return
        guidance = extensibility.load_guidance(root)
        t0 = time.monotonic()
        try:
            result = self.reviewer.agentic_review(files, tools=RepoTools(root, self.rg), guidance=guidance,
                                                  limits=settings.limits())
        except ReviewError as first:
            try:
                result = self.reviewer.diff_review(files, guidance=guidance, limits=settings.limits())
                result.mode = "diff-fallback"
                result.metrics["agentic_error"] = _short(first, 160)
            except ReviewError as exc:
                self._record(settings, **base, outcome="error", error=_short(exc, 240), commits=len(shas),
                             files=len(files), latency_s=round(time.monotonic() - t0, 1))
                return
        self._mark_reviewed(root, shas)
        delivered = self._deliver_followup(session_id, kind, result.findings) if result.findings else "none"
        self._record(settings, **base, outcome="findings" if result.findings else "clean", delivered=delivered,
                     commits=len(shas), files=len(files), dropped_files=dropped, findings=len(result.findings),
                     mode=result.mode, lookups=result.lookups, calls=result.calls, model=result.model,
                     tokens=result.tokens, latency_s=round(time.monotonic() - t0, 1))

    # -- /security-review -----------------------------------------------------------------------
    def status_text(self, route: str) -> str:
        s = self.load_settings()
        onoff = lambda v: "on" if v else "off"  # noqa: E731
        totals = self.stats.totals()
        by_kind: Dict[str, Dict[str, int]] = {}
        for key, count in totals.items():
            kind, _, outcome = key.partition(":")
            by_kind.setdefault(kind, {})[outcome] = count
        lines = [
            f"Security review: {onoff(s.enabled)} · model: {route}",
            f"Layers: turn-end diff {onoff(s.stop_review)} · commit {onoff(s.commit_review)} · push "
            f"{onoff(s.push_review)} · project patterns {onoff(s.project_patterns)} · follow-up messages {onoff(s.rewake)}",
        ]
        for kind in ("stop", "commit", "push"):
            if kind in by_kind:
                parts = " · ".join(f"{n} {o}" for o, n in sorted(by_kind[kind].items()))
                lines.append(f"{KIND_LABELS[kind]} reviews: {parts}")
        recent = self.stats.recent()[-6:]
        if recent:
            lines.append("Recent:")
            for e in reversed(recent):
                when = time.strftime("%d/%m %H:%M", time.localtime(int(e.get("ts", 0))))
                detail = e.get("error") or (f"{e.get('findings', 0)} findings" if "findings" in e else "")
                extra = f" · {e['latency_s']}s" if e.get("latency_s") is not None else ""
                lines.append(f"  {when} {e.get('kind')} {e.get('outcome')} · {_short(detail, 80)}{extra}")
        return "\n".join(lines)

    def last_text(self) -> str:
        try:
            last = self.store.get("last_delivery", None) or {}
        except Exception:
            last = {}
        if not last.get("text"):
            return "No findings delivered yet."
        when = time.strftime("%d/%m %H:%M", time.localtime(int(last.get("ts", 0))))
        return f"Last findings delivered ({when}):\n\n{last['text']}"
