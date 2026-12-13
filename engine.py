"""The review engine: Anthropic's diff review (layer 2) and agentic commit review (layer 3).

Prompts and schemas derive from Anthropic's snapshot in ``_upstream.py`` (see NOTICE). For transport,
upstream uses structured outputs and the Claude Agent SDK with Read/Grep/Glob; here any chat model
behind ``ctx.llm`` answers in JSON, and read-only lookups run in rounds through ``RepoTools``
(jailed to the repository, no writes, no shell). ``tag_diff_anchor``, ``filter_by_severity`` and
``format_findings`` are ports of the upstream functions (Apache-2.0, see NOTICE).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import _upstream as up
from .diffs import FileDiff, cap_files
from .extensibility import wrap_guidance

TASK_KEY = "security_review"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
KEEP_SEVERITIES = ("critical", "high", "medium")
_THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_FENCE_RE = re.compile(r"^```[a-zA-Z]*\s*|\s*```$")

JSON_ONLY = ("\n\nOutput format: reply with ONE JSON object that matches this JSON Schema and nothing else "
             "(no prose, no code fences):\n{schema}")

TOOL_PROTOCOL = """

HOW TO USE THE TOOLS HERE: you cannot call tools directly. Work in rounds. To look something up, reply with ONE JSON object and nothing else:
{{"requests": [{{"tool": "read", "path": "src/app.py", "start_line": 1}}, {{"tool": "grep", "pattern": "def handle_upload", "glob": "*.py"}}, {{"tool": "glob", "pattern": "src/**/*.py"}}]}}
"read" is Read, "grep" is Grep (a regex, searched repository-wide unless "glob" narrows it), "glob" is Glob. Paths are relative to the repository root. Up to {per_round} requests per round; results come back in the next message. You have {rounds} rounds. When you are done, reply instead with the final JSON object: {final}"""

FINAL_FINDINGS = '{"findings": [ ... ]} where each finding has filePath, category, vulnerableCode, explanation, fix, severity, confidence'
FINAL_SURVIVED = '{"survived": [indices you could not refute], "refuted": [{"idx": 0, "reason": "..."}]}'

NO_MORE_ROUNDS = "No more lookups are available. Reply now with the final JSON object only."
REPAIR = "Your last reply was not a valid JSON object. Reply again with ONLY the JSON object, no prose."


class ReviewError(RuntimeError):
    """The review could not run (provider down, unparsable output, redaction failure)."""


@dataclass
class ReviewResult:
    findings: List[Dict[str, Any]]
    mode: str  # "diff" | "agentic" | "diff-fallback"
    model: str = ""
    tokens: int = 0
    calls: int = 0
    lookups: int = 0
    metrics: Dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# JSON handling
# ---------------------------------------------------------------------------

def extract_json(text: str) -> Optional[Dict[str, Any]]:
    """First JSON object in a model reply (tolerates think blocks, fences and leading prose)."""
    text = _THINK_RE.sub("", text or "").strip()
    text = _FENCE_RE.sub("", text).strip()
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", text):
        try:
            value, _ = decoder.raw_decode(text, match.start())
        except ValueError:
            continue
        if isinstance(value, dict):
            return value
    return None


def normalize_finding(raw: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    out = {k: str(raw.get(k) or "").strip() for k in ("filePath", "category", "vulnerableCode", "explanation", "fix")}
    severity = str(raw.get("severity") or "medium").strip().lower()
    out["severity"] = severity if severity in SEVERITY_ORDER else "medium"
    if raw.get("confidence") is not None:
        try:
            out["confidence"] = float(raw["confidence"])
        except (TypeError, ValueError):
            pass
    if raw.get("_diff_anchor"):
        out["_diff_anchor"] = raw["_diff_anchor"]
    return out if out["filePath"] and out["category"] else None


def filter_by_severity(findings: Sequence[Dict[str, Any]], keep: Sequence[str] = KEEP_SEVERITIES) -> List[Dict[str, Any]]:
    out = [f for f in findings if str(f.get("severity", "medium")).lower() in keep]
    out.sort(key=lambda f: SEVERITY_ORDER.get(f.get("severity", "medium"), 2))
    return out


def format_findings(findings: Sequence[Dict[str, Any]]) -> str:
    """Same text block the upstream plugin feeds back to Claude."""
    by_file: Dict[str, List[Dict[str, Any]]] = {}
    for f in findings:
        by_file.setdefault(f.get("filePath", "unknown"), []).append(f)
    lines = [up.FINDINGS_HEADER, "", f"Affected files: {', '.join(by_file)}", up.FINDINGS_INTRO, ""]
    n = 1
    for path, items in by_file.items():
        lines.append(f"  {path}:")
        for f in items:
            lines.append(f"    {n}. [{(f.get('severity') or 'medium').upper()}] [{f.get('category', 'Unknown')}] "
                         f"{f.get('vulnerableCode', 'N/A')}")
            lines.append(f"       Suggested fix: {f.get('fix', 'N/A')}")
            lines.append("")
            n += 1
    return "\n".join(lines)


def tag_diff_anchor(candidates: List[Dict[str, Any]], diff_text: str) -> List[Dict[str, Any]]:
    """Port of upstream ``tag_diff_anchor``: tag in_diff/off_diff, sort in_diff first, drop nothing."""
    added = [ln[1:] for ln in diff_text.splitlines() if ln.startswith("+") and not ln.startswith("+++")]
    removed = [ln[1:] for ln in diff_text.splitlines() if ln.startswith("-") and not ln.startswith("---")]

    def norm(s: str) -> str:
        return " ".join(t for t in " ".join(s.split()).split() if len(t) > 2)

    added_norm, removed_norm = norm("\n".join(added)), norm("\n".join(removed))

    def intersects(cand: Dict[str, Any]) -> bool:
        vc = norm(" ".join(str(cand.get("vulnerableCode") or "").split()))
        if len(vc) < 8:
            return True
        toks = vc.split()
        if any(" ".join(toks[i:i + 3]) in added_norm for i in range(max(1, len(toks) - 2))):
            return True
        if any(len(n := norm(ln)) >= 8 and n in vc for ln in added):
            return True
        if len(added) < len(removed):
            return any(" ".join(toks[i:i + 3]) in removed_norm for i in range(max(1, len(toks) - 2)))
        return False

    for cand in candidates:
        cand["_diff_anchor"] = "in_diff" if intersects(cand) else "off_diff"
    candidates.sort(key=lambda c: c.get("_diff_anchor") != "in_diff")
    return candidates


# ---------------------------------------------------------------------------
# Read-only repository tools
# ---------------------------------------------------------------------------

class RepoTools:
    """Read / Grep / Glob over one repository, jailed to its real path."""

    READ_LINES = 400
    READ_CHARS = 24_000
    GREP_LINES = 80
    GLOB_RESULTS = 200
    SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", ".next"}

    def __init__(self, root: str, rg: Optional[str] = None) -> None:
        self.root = Path(os.path.realpath(root))
        self.rg = rg if rg is not None else shutil.which("rg")

    def _inside(self, rel: str) -> Optional[Path]:
        if not rel or "\x00" in rel:
            return None
        path = Path(os.path.realpath(self.root / rel.lstrip("/")))
        return path if path == self.root or self.root in path.parents else None

    def read(self, path: str, start_line: Any = 1) -> str:
        target = self._inside(str(path))
        if target is None or not target.is_file():
            return f"[read {path}: not a file inside the repository]"
        try:
            start = max(int(start_line or 1), 1)
        except (TypeError, ValueError):
            start = 1
        try:
            with target.open(encoding="utf-8", errors="replace") as fh:
                lines = fh.read(4_000_000).splitlines()
        except OSError as exc:
            return f"[read {path}: {exc}]"
        chunk = lines[start - 1:start - 1 + self.READ_LINES]
        body = "\n".join(f"{start + i:>5}\t{line}" for i, line in enumerate(chunk))[: self.READ_CHARS]
        more = start - 1 + len(chunk) < len(lines)
        tail = f"\n[... {len(lines)} lines total; continue with start_line={start + len(chunk)}]" if more else ""
        return f"=== {path} (lines {start}-{start + len(chunk) - 1}) ===\n{body}{tail}"

    def grep(self, pattern: str, glob: Optional[str] = None) -> str:
        pattern = str(pattern or "")
        if not pattern or len(pattern) > 300:
            return "[grep: pattern missing or too long]"
        if self.rg:
            cmd = [self.rg, "-n", "--no-heading", "--color", "never", "--max-columns", "300", "--max-count", "20"]
            if glob:
                cmd += ["-g", str(glob)]
            cmd += ["-e", pattern, "--", "."]
            try:
                proc = subprocess.run(cmd, cwd=self.root, capture_output=True, text=True, timeout=20,
                                      errors="replace", stdin=subprocess.DEVNULL)
                out = proc.stdout if proc.returncode in (0, 1) else f"[grep failed: {proc.stderr.strip()[:200]}]"
            except (OSError, subprocess.SubprocessError) as exc:
                out = f"[grep failed: {exc}]"
        else:
            out = self._py_grep(pattern, glob)
        lines = out.splitlines()
        shown = "\n".join(lines[: self.GREP_LINES])
        extra = f"\n[... {len(lines) - self.GREP_LINES} more matching lines]" if len(lines) > self.GREP_LINES else ""
        return f"=== grep {pattern!r}{' in ' + glob if glob else ''} ===\n{shown or '(no matches)'}{extra}"

    def _py_grep(self, pattern: str, glob: Optional[str]) -> str:
        try:
            regex = re.compile(pattern)
        except re.error as exc:
            return f"[grep: bad regex: {exc}]"
        hits: List[str] = []
        for path in self._walk():
            rel = path.relative_to(self.root).as_posix()
            if glob and not Path(rel).match(glob):
                continue
            try:
                if path.stat().st_size > 1_000_000:
                    continue
                for n, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                    if regex.search(line):
                        hits.append(f"{rel}:{n}:{line[:300]}")
                        if len(hits) > self.GREP_LINES * 2:
                            return "\n".join(hits)
            except OSError:
                continue
        return "\n".join(hits)

    def _walk(self):
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if d not in self.SKIP_DIRS]
            for name in filenames:
                yield Path(dirpath) / name

    def glob(self, pattern: str) -> str:
        pattern = str(pattern or "")
        if not pattern or ".." in pattern or pattern.startswith("/"):
            return "[glob: pattern must be relative and must not contain '..']"
        found: List[str] = []
        try:
            for path in self.root.glob(pattern):
                rel = path.relative_to(self.root)
                if any(part in self.SKIP_DIRS for part in rel.parts) or not path.is_file():
                    continue
                found.append(rel.as_posix())
                if len(found) >= self.GLOB_RESULTS:
                    break
        except (ValueError, OSError) as exc:
            return f"[glob failed: {exc}]"
        return f"=== glob {pattern!r} ===\n" + ("\n".join(sorted(found)) or "(no files)")

    def run(self, request: Any) -> str:
        if not isinstance(request, dict):
            return "[invalid request]"
        tool = str(request.get("tool") or "").lower()
        if tool == "read":
            return self.read(str(request.get("path") or ""), request.get("start_line", 1))
        if tool == "grep":
            return self.grep(str(request.get("pattern") or ""), request.get("glob"))
        if tool == "glob":
            return self.glob(str(request.get("pattern") or ""))
        return f"[unknown tool {tool!r}; use read, grep or glob]"


# ---------------------------------------------------------------------------
# Reviewer
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EngineLimits:
    diff_per_file_bytes: int = 60_000
    diff_total_bytes: int = 160_000
    file_context_bytes: int = 120_000
    agentic_rounds: int = 4
    requests_per_round: int = 6
    second_pass: bool = True
    max_tokens: int = 16000
    timeout_seconds: int = 420


class Reviewer:
    def __init__(self, *, llm: Any, redactor: Callable[[str], Optional[str]], clock: Callable[[], float] = time.monotonic) -> None:
        self.llm = llm
        self.redact = redactor
        self.clock = clock

    # -- transport -----------------------------------------------------------------------------
    def _complete(self, messages: List[Dict[str, str]], limits: EngineLimits, stats: Dict[str, Any]) -> str:
        safe = []
        for message in messages:
            content = message["content"]
            if message["role"] != "system":
                content = self.redact(content)
                if content is None:
                    raise ReviewError("could not redact the review input safely, nothing was sent")
            safe.append({"role": message["role"], "content": content})
        try:
            result = self.llm.complete(safe, task=TASK_KEY, max_tokens=limits.max_tokens,
                                       timeout=float(limits.timeout_seconds), purpose="security-review")
        except Exception as exc:
            raise ReviewError(f"{type(exc).__name__}: {str(exc)[:240]}") from exc
        stats["calls"] = stats.get("calls", 0) + 1
        usage = getattr(result, "usage", None)
        stats["tokens"] = stats.get("tokens", 0) + int(getattr(usage, "total_tokens", 0) or 0)
        stats["model"] = "/".join(p for p in (getattr(result, "provider", ""), getattr(result, "model", "")) if p)
        return str(getattr(result, "text", "") or "")

    def _ask_json(self, messages: List[Dict[str, str]], limits: EngineLimits, stats: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        text = self._complete(messages, limits, stats)
        parsed = extract_json(text)
        if parsed is None:
            # An empty reply usually means the reasoning used up max_tokens; say so instead of sending "".
            retry = messages + [{"role": "assistant", "content": text[:4000] or "(empty reply)"},
                                {"role": "user", "content": REPAIR}]
            parsed = extract_json(self._complete(retry, limits, stats))
        return parsed

    # -- layer 2: single-shot diff review ------------------------------------------------------
    def diff_review(self, files: Sequence[FileDiff], *, previous: Sequence[Dict[str, Any]] = (), guidance: str = "",
                    limits: EngineLimits = EngineLimits()) -> ReviewResult:
        stats: Dict[str, Any] = {}
        languages = sorted({up.LANG_HINTS[os.path.splitext(p)[1].lower()] for p, _ in files
                            if os.path.splitext(p)[1].lower() in up.LANG_HINTS})
        capped, dropped = cap_files(files, limits.diff_per_file_bytes, limits.diff_total_bytes)
        files_text = "\n\n".join(f"=== DIFF: {p} ===\n```{os.path.splitext(p)[1].lstrip('.')}\n{c}\n```" for p, c in capped)
        prev = [f for f in previous if isinstance(f, dict)]
        prev_section = up.PREVIOUS_FINDINGS_SECTION.format(prev_lines="\n".join(
            f"  - {f.get('filePath', '?')} [{f.get('category', '?')}]: {f.get('vulnerableCode', '?')}" for f in prev)) if prev else ""
        prompt = up.STOP_REVIEW_PROMPT.format(
            language=", ".join(languages) or "server-side", content_desc="diff", diff_instruction=up.DIFF_INSTRUCTION,
            prev_section=prev_section, file_type="DIFF", files_text=files_text)
        prompt += wrap_guidance(guidance) + JSON_ONLY.format(schema=json.dumps(up.STOP_REVIEW_SCHEMA))
        analysis = self._ask_json([{"role": "system", "content": "You are a security reviewer. Reply with JSON only."},
                                   {"role": "user", "content": prompt}], limits, stats)
        if analysis is None:
            raise ReviewError("the reviewer did not return valid JSON")
        raw = analysis.get("vulnerabilities") if analysis.get("hasVulnerabilities") else []
        findings = filter_by_severity([f for f in map(normalize_finding, raw or []) if f])
        return ReviewResult(findings, "diff", stats.get("model", ""), stats.get("tokens", 0), stats.get("calls", 0),
                            metrics={"truncated_bytes": dropped, "files": len(files)})

    # -- layer 3: agentic review -----------------------------------------------------------------
    def _loop(self, system: str, user: str, final_key: str, tools: RepoTools, limits: EngineLimits,
              stats: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        for round_no in range(1, limits.agentic_rounds + 2):
            reply = self._ask_json(messages, limits, stats)
            if reply is None:
                return None
            if final_key in reply:
                return reply
            requests = reply.get("requests")
            if round_no > limits.agentic_rounds or not isinstance(requests, list) or not requests:
                messages += [{"role": "assistant", "content": json.dumps(reply)[:4000]},
                             {"role": "user", "content": NO_MORE_ROUNDS}]
                final = self._ask_json(messages, limits, stats)
                return final if final and final_key in final else None
            results = [tools.run(r) for r in requests[: limits.requests_per_round]]
            stats["lookups"] = stats.get("lookups", 0) + len(results)
            messages += [{"role": "assistant", "content": json.dumps(reply)[:4000]},
                         {"role": "user", "content": f"Lookup results (round {round_no} of {limits.agentic_rounds}):\n\n"
                                                     + "\n\n".join(results)}]
        return None

    def _context_note(self, touched: Sequence[str], tools: RepoTools, limits: EngineLimits) -> str:
        """Pre-read the changed files so the reviewer starts from full contents (upstream's first
        instruction is to Read every changed file in full)."""
        parts, used = [], 0
        for path in touched:
            text = tools.read(path)
            if text.startswith("[read"):
                continue
            if used + len(text) > limits.file_context_bytes:
                parts.append(f"[{path}: not pre-read, context budget reached; use read]")
                continue
            parts.append(text)
            used += len(text)
        if not parts:
            return ""
        return ("\n\nFull contents of the changed files, already read for you (numbered; long files are cut, "
                "continue with read):\n\n" + "\n\n".join(parts))

    def agentic_review(self, files: Sequence[FileDiff], *, tools: RepoTools, guidance: str = "",
                       limits: EngineLimits = EngineLimits()) -> ReviewResult:
        stats: Dict[str, Any] = {}
        touched = [p for p, _ in files]
        capped, dropped = cap_files(files, limits.diff_per_file_bytes, limits.diff_total_bytes)
        diff_text = "\n\n".join(f"=== DIFF: {p} ===\n{c}" for p, c in capped)
        user_prompt = up.INVESTIGATE_PROMPT.format(
            touched="\n".join(f"  - {p}" for p in touched[:50]), context_note=self._context_note(touched, tools, limits),
            diff_text=diff_text, guidance=wrap_guidance(guidance))
        protocol = TOOL_PROTOCOL.format(per_round=limits.requests_per_round, rounds=limits.agentic_rounds, final=FINAL_FINDINGS)
        system = up.INVESTIGATE_SYSTEM + protocol
        inv = self._loop(system, user_prompt, "findings", tools, limits, stats)
        if inv is None:
            raise ReviewError("the investigate pass returned no findings object")
        candidates = filter_by_severity([f for f in map(normalize_finding, inv.get("findings") or []) if f])
        metrics: Dict[str, Any] = {"pass1": len(candidates), "truncated_bytes": dropped}

        if limits.second_pass and 1 <= len(candidates) <= 2:
            def scrub(value: Any) -> str:
                cleaned = re.sub(r"\s+", " ", str(value or "")).strip()[:120]
                return cleaned.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            excluded = "\n".join(f"- {scrub(c['category'])} at {scrub(c['filePath'])}: {scrub(c['vulnerableCode'])}"
                                 for c in candidates)
            try:
                inv2 = self._loop(system, up.ITER2_PROMPT.format(user_prompt=user_prompt, excluded=excluded),
                                  "findings", tools, limits, stats)
            except ReviewError:
                inv2 = None
            seen = {(c["filePath"], c["category"]) for c in candidates}
            for f in filter_by_severity([f for f in map(normalize_finding, (inv2 or {}).get("findings") or []) if f]):
                if (f["filePath"], f["category"]) not in seen:
                    candidates.append(f)
                    seen.add((f["filePath"], f["category"]))
            metrics["pass2_added"] = len(candidates) - metrics["pass1"]

        if not candidates:
            return ReviewResult([], "agentic", stats.get("model", ""), stats.get("tokens", 0), stats.get("calls", 0),
                                stats.get("lookups", 0), metrics)

        tag_diff_anchor(candidates, diff_text)
        refute_system = up.REFUTE_SYSTEM + TOOL_PROTOCOL.format(per_round=limits.requests_per_round,
                                                                rounds=max(limits.agentic_rounds - 2, 1), final=FINAL_SURVIVED)
        refute_limits = replace(limits, agentic_rounds=max(limits.agentic_rounds - 2, 1))
        try:
            verdict = self._loop(refute_system, up.REFUTE_PROMPT.format(candidates_json=json.dumps(candidates, indent=2),
                                                                         diff_text=diff_text[:8000]),
                                 "survived", tools, refute_limits, stats)
        except ReviewError:
            verdict = None
        if verdict is None or not isinstance(verdict.get("survived"), list):
            survived = list(candidates)  # fail open, like upstream
            metrics["refute"] = "failed-open"
        else:
            keep = {i for i in verdict["survived"] if isinstance(i, int)}
            survived = [c for i, c in enumerate(candidates) if i in keep]
            metrics["refuted"] = len(candidates) - len(survived)
        return ReviewResult(filter_by_severity(survived), "agentic", stats.get("model", ""), stats.get("tokens", 0),
                            stats.get("calls", 0), stats.get("lookups", 0), metrics)
