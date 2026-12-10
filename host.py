"""The Hermes internals this plugin reads, in one place, each failing soft.

A Hermes update that moves one of them shows up as a failing contract test, not as a silent
behaviour change.
"""
from __future__ import annotations

import glob
import os
import shutil
from typing import Any, Callable, Optional


def active_agent() -> Any:
    try:
        from agent.subagent_lifecycle import get_active_subagent_parent
        return get_active_subagent_parent()
    except Exception:
        return None


def session_key() -> str:
    """Durable key of the conversation running now (gateway/TUI), "" in plain CLI or when unknown."""
    agent = active_agent()
    key = str(getattr(agent, "_gateway_session_key", "") or "") if agent is not None else ""
    if key:
        return key
    try:
        from tools.approval_context import get_current_session_key
        key = get_current_session_key("")
    except Exception:
        key = ""
    return "" if key in ("", "default") else key


def session_cwd(task_id: str) -> Optional[str]:
    try:
        from tools.terminal_tool import get_session_cwd
        return get_session_cwd(task_id or "default")
    except Exception:
        return None


def resolve_tool_path(path: str, task_id: str) -> str:
    """Absolute host path for a file-tool ``path`` argument, resolved the way the file tools do."""
    try:
        from tools.file_tools_paths import _resolve_path_for_task
        return str(_resolve_path_for_task(path, task_id or "default"))
    except Exception:
        expanded = os.path.expanduser(path)
        if os.path.isabs(expanded):
            return os.path.normpath(expanded)
        return os.path.normpath(os.path.join(session_cwd(task_id) or os.getcwd(), expanded))


def egress_redactor() -> Callable[[str], Optional[str]]:
    """Hermes' outbound scrub; ``None`` means "unsafe, do not send"."""
    try:
        from agent.redact import REDACTION_UNAVAILABLE, redact_for_egress
    except Exception:
        return lambda _text: None

    def _redact(text: str) -> Optional[str]:
        out = redact_for_egress(text)
        return None if out == REDACTION_UNAVAILABLE else out

    return _redact


def ripgrep() -> Optional[str]:
    found = shutil.which("rg")
    if found:
        return found
    try:
        from hermes_constants import get_hermes_home
        home = str(get_hermes_home())
    except Exception:
        home = os.path.expanduser("~/.hermes")
    candidates = sorted(glob.glob(os.path.join(home, "tools", "ripgrep-*", "rg")))
    return candidates[-1] if candidates else None


def aux_route(task_key: str) -> str:
    try:
        from hermes_cli.config import load_config_readonly
        cfg = ((load_config_readonly() or {}).get("auxiliary") or {}).get(task_key) or {}
    except Exception:
        cfg = {}
    label = f"{cfg.get('provider') or 'auto'}/{cfg.get('model') or 'default'}"
    if cfg.get("reasoning_effort"):
        label += f" (reasoning {cfg['reasoning_effort']})"
    chain = [c for c in cfg.get("fallback_chain") or [] if isinstance(c, dict)]
    if chain:
        label += ", fallback " + ", ".join(f"{c.get('provider')}/{c.get('model')}" for c in chain)
    return label
