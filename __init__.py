"""security-review: layers 2 and 3 of Anthropic's security-guidance plugin for Hermes.

Layer 1 (instant pattern warnings on writes) is Hermes' bundled ``security-guidance`` plugin; this
plugin adds the turn-end LLM diff review, the agentic commit/push review, project rules
(``security-guidance.md`` / ``security-patterns.yaml``) and Anthropic's ``/security-review`` as a skill.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

from . import core, host
from .engine import TASK_KEY, Reviewer

def _verify_budget():
    """Use the same counter as the host stop gate. Older hosts may not expose it."""
    try:
        from agent.verify_hooks import max_verify_nudges
        return max_verify_nudges()
    except (ImportError, AttributeError, TypeError, ValueError):
        return None


def _effective_settings(config: core.Settings) -> core.Settings:
    if config.enabled and config.stop_review and _verify_budget() == 0:
        return replace(config, stop_review=False)
    return config


def _guide(config: core.Settings) -> str:
    if not config.enabled:
        return ""
    lines = ["## Security review"]
    if config.stop_review:
        lines.append("Changed files are eligible for turn-end diff review when the host calls pre_verify.")
    else:
        lines.append("Turn-end diff review is off. Check the diff during the task.")
    events = [name for name, enabled in (("commit", config.commit_review),
                                         ("push", config.push_review)) if enabled]
    if events:
        lines.append("An eligible " + " or ".join(events) + " can start a separate background review.")
    lines.append("Require evidence before reporting a review. Address findings or explain why they do not "
                 "apply. Silence is not clearance. Use security-review:security-review for an explicit review.")
    return lines[0] + "\n\n" + " ".join(lines[1:])


USAGE = "Usage: /security-review [status|last|on|off]"


def register(ctx: Any) -> None:
    def settings() -> core.Settings:
        return _effective_settings(core.Settings.load(lambda key, default: ctx.get_config(key, default)))

    def inject(message: str, session_key: str) -> bool:
        return bool(ctx.inject_message(message, role="user", session_key=session_key or None))

    prefix = ctx.get_config("reminder_prefix", core.NUDGE_PREFIX)
    if not isinstance(prefix, str) or not prefix.strip():
        prefix = core.NUDGE_PREFIX
    coordinator = core.Coordinator(
        reminder_prefix=prefix,
        reviewer=Reviewer(llm=ctx.llm, redactor=host.egress_redactor()), settings_loader=settings, state=ctx.state,
        inject=inject, resolve_path=host.resolve_tool_path, session_cwd=host.session_cwd,
        session_key=host.session_key, rg=host.ripgrep(),
    )
    ctx.on_unload(coordinator.shutdown)

    ctx.register_auxiliary_task(
        TASK_KEY, display_name="Security review",
        description="Reviews changed code for vulnerabilities (turn-end diff review and commit/push review)",
        defaults={"provider": "auto", "model": "", "timeout": 420},
    )

    ctx.register_hook("pre_llm_call", coordinator.on_turn_start)
    ctx.register_hook("post_llm_call", coordinator.on_turn_end)
    ctx.register_hook("pre_tool_call", coordinator.on_pre_tool_call)
    ctx.register_middleware("tool_execution", coordinator.on_tool_execution)
    ctx.register_hook("pre_verify", coordinator.on_pre_verify)
    ctx.register_hook("post_tool_call", coordinator.on_post_tool_call)

    ctx.register_system_prompt_section("security-review.guide",
                                       lambda _info: _guide(settings()), max_chars=4000)

    skill = Path(__file__).resolve().parent / "skills" / "security-review" / "SKILL.md"
    ctx.register_skill("security-review", skill,
                       description="Complete a security review of the pending changes on the current branch "
                                   "(Anthropic's /security-review)")

    def command(raw_args: str = "") -> str:
        arg = (raw_args or "").strip().lower()
        if arg in ("", "status"):
            return coordinator.status_text(host.aux_route(TASK_KEY))
        if arg == "last":
            return coordinator.last_text()
        if arg in ("on", "off"):
            ctx.set_config("enabled", arg == "on")
            return ("Security review turned on." if arg == "on" else
                    "Security review turned off. Reviews already running finish quietly.")
        return USAGE

    ctx.register_command("security-review", command, description="Security review status, last findings, on/off",
                         args_hint="[status|last|on|off]")
