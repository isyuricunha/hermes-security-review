"""Project-specific security guidance and custom pattern rules.

Port of Anthropic's security-guidance ``extensibility.py`` (Apache-2.0) to Hermes paths:

  ~/.hermes/security-guidance.md                      user-wide rules
  <project>/.hermes/security-guidance.md              project rules (commit it)
  <project>/.hermes/security-guidance.local.md        local overrides (gitignore it)

  security-patterns.{yaml,yml,json} and security-patterns.local.{yaml,yml,json} in the same places
  add regex/substring rules to the instant pattern warnings (layer 1).

Guidance is additive only: it is wrapped in a block that tells the reviewer it may add checks but
never suppress findings. Custom regexes are screened for catastrophic-backtracking shapes.
"""
from __future__ import annotations

import fnmatch
import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import _upstream as up

logger = logging.getLogger(__name__)

GUIDANCE_BASENAME = "security-guidance.md"
PATTERNS_STEM = "security-patterns"

_REDOS = [re.compile(p) for p in up.REDOS_SHAPES]
_ALT_UNDER_REP = re.compile(up.ALT_UNDER_REPETITION)


def _hermes_home() -> Path:
    try:
        from hermes_constants import get_hermes_home
        return Path(get_hermes_home())
    except Exception:
        return Path(os.environ.get("HERMES_HOME") or Path.home() / ".hermes")


def _config_paths(project: Optional[str], basename: str) -> List[Tuple[str, Path]]:
    """Lowest precedence first: user, project, project-local."""
    paths = [("User", _hermes_home() / basename)]
    if project:
        stem, ext = os.path.splitext(basename)
        paths.append(("Project", Path(project) / ".hermes" / basename))
        paths.append(("Project (local)", Path(project) / ".hermes" / f"{stem}.local{ext}"))
    return paths


def load_guidance(project: Optional[str]) -> str:
    parts = []
    for label, path in _config_paths(project, GUIDANCE_BASENAME):
        try:
            text = path.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if text:
            parts.append(f"### {label} security guidance\n{text}")
    combined = "\n\n".join(parts)
    return combined[: up.GUIDANCE_MAX_BYTES]


def wrap_guidance(guidance: str) -> str:
    return up.GUIDANCE_WRAPPER.format(guidance=guidance) if guidance else ""


# ---------------------------------------------------------------------------
# Custom pattern rules
# ---------------------------------------------------------------------------

def has_redos_structure(regex: str) -> bool:
    """Heuristic catastrophic-backtracking check (upstream ``_has_redos_structure``). Not a proof."""
    if any(p.search(regex) for p in _REDOS):
        return True
    for match in _ALT_UNDER_REP.finditer(regex):
        branches = [b for b in match.group(0).strip("()*+").split("|") if b]
        for i, a in enumerate(branches):
            for b in branches[i + 1:]:
                if a.startswith(b) or b.startswith(a):
                    return True
    return False


def _glob_match(path: str, include: Tuple[str, ...], exclude: Tuple[str, ...]) -> bool:
    norm = path.replace(os.sep, "/")
    base = os.path.basename(norm)

    def hit(globs: Tuple[str, ...]) -> bool:
        return any(fnmatch.fnmatch(norm, g) or fnmatch.fnmatch(base, g) for g in globs)

    if include and not hit(include):
        return False
    return not (exclude and hit(exclude))


def validate_pattern(entry: Any, source: str) -> Optional[Dict[str, Any]]:
    """One user rule -> compiled rule dict, or None (logged) when invalid or unsafe."""
    if not isinstance(entry, dict):
        return None
    name = str(entry.get("rule_name", "")).strip()
    reminder = str(entry.get("reminder", "")).strip()[: up.PATTERN_REMINDER_MAX_BYTES]
    if not name or not reminder:
        logger.info("security-review: skipping pattern without rule_name/reminder (%s)", source)
        return None
    regex_text = str(entry.get("regex", "") or "").strip()
    substrings = entry.get("substrings") or []
    if not isinstance(substrings, list) or not all(isinstance(s, str) and s for s in substrings):
        substrings = []
    if not regex_text and not substrings:
        return None
    rule: Dict[str, Any] = {"name": f"user:{name}", "reminder": reminder, "source": source,
                            "substrings": tuple(substrings), "regex": None, "include": (), "exclude": ()}
    if regex_text:
        if has_redos_structure(regex_text):
            logger.warning("security-review: skipping %s, regex looks ReDoS-prone", name)
            return None
        try:
            rule["regex"] = re.compile(regex_text)
        except re.error as exc:
            logger.warning("security-review: skipping %s, invalid regex: %s", name, exc)
            return None
    paths, exclude = entry.get("paths") or [], entry.get("exclude_paths") or []
    if not isinstance(paths, list) or not isinstance(exclude, list):
        return None
    rule["include"], rule["exclude"] = tuple(map(str, paths)), tuple(map(str, exclude))
    return rule


def _safe_yaml(raw: str) -> Any:
    """Safe YAML load: Hermes' runtime ships ruamel.yaml (no PyYAML); PyYAML is the fallback."""
    try:
        from ruamel.yaml import YAML
    except ImportError:
        import yaml
        return yaml.safe_load(raw)
    return YAML(typ="safe", pure=True).load(raw)


def _read_config(path: Path) -> Optional[Dict[str, Any]]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return None
    if not raw.strip():
        return None
    try:
        if path.suffix == ".json":
            return json.loads(raw)
        return _safe_yaml(raw)
    except Exception as exc:
        logger.warning("security-review: skipping %s: %s", path, exc)
        return None


def load_rules(project: Optional[str]) -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    for label, base in _config_paths(project, PATTERNS_STEM):
        for ext in (".yaml", ".yml", ".json"):
            data = _read_config(base.with_name(base.name + ext))
            if data is None:
                continue
            for entry in (data or {}).get("patterns", []) if isinstance(data, dict) else []:
                rule = validate_pattern(entry, label)
                if rule:
                    rules.append(rule)
            break
    return rules[: up.PATTERN_MAX_RULES]


def scan(path: str, content: str, rules: List[Dict[str, Any]], max_bytes: int = 256 * 1024) -> List[Tuple[str, str]]:
    if not content or not rules or len(content.encode("utf-8", "ignore")) > max_bytes:
        return []
    hits = []
    for rule in rules:
        if (rule["include"] or rule["exclude"]) and not _glob_match(path, rule["include"], rule["exclude"]):
            continue
        if any(s in content for s in rule["substrings"]) or (rule["regex"] is not None and rule["regex"].search(content)):
            hits.append((rule["name"], rule["reminder"]))
    return hits


def format_pattern_block(hits: List[Tuple[str, str]]) -> str:
    names = ", ".join(name for name, _ in hits)
    lines = ["", "---", f"⚠️ Security guidance (project rules) — {len(hits)} pattern"
             f"{'s' if len(hits) != 1 else ''} matched ({names})", ""]
    for _, reminder in hits:
        lines += [reminder, ""]
    lines.append("Pattern matches can be false positives. If the construct is safe in this context, briefly "
                 "document why in a code comment and continue. Otherwise, fix the code before moving on.")
    return "\n".join(lines)
