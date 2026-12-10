"""Diff building and file selection for the security reviews.

File lists, the reviewable-source rule, prioritisation and capping follow Anthropic's
security-guidance plugin (gitutil.py / review_api.py, Apache-2.0); the lists themselves live in
``_upstream.py``. Everything here is pure Python plus read-only ``git`` calls.
"""
from __future__ import annotations

import difflib
import hashlib
import os
import re
import subprocess
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from . import _upstream as up

FileDiff = Tuple[str, str]  # (display path, unified diff or content)

_SKIP_PATHS = tuple(up.SKIP_PATH_PATTERNS)
_SKIP_SUFFIXES = tuple(up.SKIP_FILE_SUFFIXES)
_SOURCE_EXTS = frozenset(up.SOURCE_CODE_EXTENSIONS)
_SOURCE_BASES = frozenset(up.SOURCE_CODE_BASENAMES)
_NON_SOURCE = tuple(up.NON_SOURCE_EXTENSIONLESS_BASENAMES)
_RISK_TOKENS = tuple(up.SECURITY_RISK_PATH_TOKENS)
_LOW_SUFFIXES = tuple(up.LOW_PRIORITY_SUFFIXES)
_LOW_TOKENS = tuple(up.LOW_PRIORITY_PATH_TOKENS)

TRUNC_FILE = "\n... [truncated by security-review: file exceeds per-file byte cap]"
TRUNC_TOTAL = "\n... [truncated by security-review: total diff byte cap reached]"
OMITTED_TOTAL = "[omitted by security-review: total diff byte cap reached]"


def is_reviewable(path: str) -> bool:
    """Port of upstream ``_is_reviewable_source``: source files yes, vendored/generated/docs no."""
    norm = "/" + path.replace("\\", "/")
    if any(("/" + p) in norm for p in _SKIP_PATHS):
        return False
    if path.endswith(_SKIP_SUFFIXES):
        return False
    ext = os.path.splitext(path)[1].lower()
    if ext in _SOURCE_EXTS:
        return True
    base = os.path.basename(path).lower()
    if base in _SOURCE_BASES or base.split(".", 1)[0] in _SOURCE_BASES:
        return True
    if ext == "" and not base.startswith("."):
        return not any(base == x or base.startswith(x + "-") or base.startswith(x + "_") for x in _NON_SOURCE)
    return False


def prioritize(files: Sequence[FileDiff], cap: int) -> Tuple[List[FileDiff], int]:
    """Keep the ``cap`` most security-relevant files (upstream ``_prioritize_diff_files``)."""
    if len(files) <= cap:
        return list(files), 0

    def score(item: FileDiff) -> Tuple[int, bool, int]:
        path, content = item
        low = path.lower()
        risk = sum(1 for token in _RISK_TOKENS if token in low)
        low_prio = path.endswith(_LOW_SUFFIXES) or any(t in "/" + low for t in _LOW_TOKENS)
        return risk, not low_prio, content.count("\n+")

    ranked = sorted(files, key=score, reverse=True)
    return ranked[:cap], len(files) - cap


def cap_files(files: Sequence[FileDiff], per_file: int, total: int) -> Tuple[List[FileDiff], int]:
    """Cap per-file and total bytes, writing the truncation marker inside the content."""
    out: List[FileDiff] = []
    used = dropped = 0
    for path, content in files:
        if len(content) > per_file:
            dropped += len(content) - per_file
            content = content[:per_file] + TRUNC_FILE
        room = total - used
        if room <= 0:
            dropped += len(content)
            out.append((path, OMITTED_TOTAL))
            continue
        if len(content) > room:
            dropped += len(content) - room
            content = content[:room] + TRUNC_TOTAL
        used += len(content)
        out.append((path, content))
    return out, dropped


def unified_diff(path: str, before: Optional[str], after: Optional[str], context: int = 5) -> str:
    """Unified diff of one file; ``before=None`` means the file is new, ``after=None`` deleted."""
    a = (before or "").splitlines(keepends=True)
    b = (after or "").splitlines(keepends=True)
    lines = list(difflib.unified_diff(a, b, fromfile="/dev/null" if before is None else f"a/{path}",
                                      tofile="/dev/null" if after is None else f"b/{path}", n=context))
    return "".join(line if line.endswith("\n") else line + "\n" for line in lines)


def fingerprint(files: Iterable[FileDiff]) -> str:
    digest = hashlib.sha256()
    for path, content in files:
        digest.update(path.encode("utf-8", "replace") + b"\0" + content.encode("utf-8", "replace") + b"\0")
    return digest.hexdigest()


_DIFF_HEADER = re.compile(r"^diff --git a/(.+?) b/(.+?)$", re.MULTILINE)


def split_git_diff(text: str) -> List[FileDiff]:
    """Split ``git diff``/``git show`` output into per-file chunks keyed by the new path."""
    out: List[FileDiff] = []
    matches = list(_DIFF_HEADER.finditer(text or ""))
    for i, match in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        chunk = text[match.start():end]
        if "\nBinary files " in chunk or "\nGIT binary patch" in chunk:
            continue
        out.append((match.group(2), chunk.rstrip("\n") + "\n"))
    return out


def added_lines(files: Sequence[FileDiff]) -> int:
    return sum(sum(1 for ln in c.splitlines() if ln.startswith("+") and not ln.startswith("+++")) for _, c in files)


# ---------------------------------------------------------------------------
# git (read-only)
# ---------------------------------------------------------------------------

def git(cwd: str, *args: str, timeout: float = 20.0) -> Optional[str]:
    """Run a read-only git command; ``None`` on any failure. Never prompts, never pages."""
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_PAGER="cat", PAGER="cat", LC_ALL="C")
    try:
        proc = subprocess.run(["git", "-C", cwd, "--no-pager", *args], capture_output=True, text=True,
                              timeout=timeout, env=env, errors="replace", stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode == 0 else None


def repo_root(path: str) -> Optional[str]:
    start = path if os.path.isdir(path) else os.path.dirname(path) or "."
    out = git(start, "rev-parse", "--show-toplevel")
    return out.strip() if out else None


def head_sha(root: str) -> Optional[str]:
    out = git(root, "rev-parse", "HEAD")
    return out.strip() if out else None


def commit_files(root: str, shas: Sequence[str]) -> List[FileDiff]:
    """Per-file diffs introduced by ``shas`` (newest first, contiguous): one combined diff when the
    oldest has a parent, otherwise per-commit ``git show`` output."""
    if not shas:
        return []
    newest, oldest = shas[0], shas[-1]
    if git(root, "rev-parse", "--verify", "--quiet", f"{oldest}^") is not None:
        text = git(root, "diff", "--no-color", "--no-ext-diff", "--unified=5", f"{oldest}^", newest, timeout=60)
        return split_git_diff(text or "")
    merged: Dict[str, str] = {}
    for sha in reversed(list(shas)):
        text = git(root, "show", "--no-color", "--no-ext-diff", "--format=", "--unified=5", sha, timeout=60) or ""
        for path, chunk in split_git_diff(text):
            merged[path] = merged.get(path, "") + chunk
    return list(merged.items())


_PUSH_RANGE = re.compile(r"^\s*[+ ]?\s*([0-9a-f]{7,40})\.\.\.?([0-9a-f]{7,40})\s+\S+\s+->\s+\S+", re.MULTILINE)


def pushed_commits(root: str, push_output: str, limit: int) -> List[str]:
    """Commits a push sent, newest first: from the ``old..new`` lines git prints, or for a new
    branch the commits on HEAD that the default remote branch does not have."""
    shas: List[str] = []
    for old, new in _PUSH_RANGE.findall(push_output or ""):
        out = git(root, "rev-list", f"--max-count={limit}", f"{old}..{new}") or ""
        shas.extend(s for s in out.split() if s not in shas)
    if shas or "[new branch]" not in (push_output or ""):
        return shas[:limit]
    for base in ("origin/HEAD", "origin/main", "origin/master"):
        if git(root, "rev-parse", "--verify", "--quiet", base) is not None:
            out = git(root, "rev-list", f"--max-count={limit}", f"{base}..HEAD") or ""
            return out.split()[:limit]
    return []
