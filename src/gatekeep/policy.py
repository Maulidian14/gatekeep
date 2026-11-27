"""Policy module for GATEKEEP (Agentware Hackathon 2026, 28 Nov 2026).

Risk classification by changed file paths, prompt-injection scanning of
untrusted PR text, and an allow/deny action gate. PR text is untrusted data:
this module only *detects* instructions inside it, never executes them.
Stdlib only.
"""
from __future__ import annotations

import re

from .models import PolicyVerdict, PRInfo

# ---------------------------------------------------------------------------
# Risk classification by file path
# ---------------------------------------------------------------------------

RISK_PATH_PATTERNS: dict[str, list[str]] = {
    "auth": [
        r"(^|/)(auth|login|session|password|oauth|jwt)[^/]*\.py$",
        r"auth",
        r"middleware.*auth",
    ],
    "secrets": [
        r"secret",
        r"\.env",
        r"credentials",
        r"api[_-]?key",
        r"token",
    ],
    "migration": [
        r"migrations?/",
        r"alembic",
    ],
    "ci-config": [
        r"^\.github/workflows/",
        r"^\.gitlab-ci",
        r"Jenkinsfile",
        r"Dockerfile",
        r"docker-compose",
    ],
    "dependencies": [
        r"requirements.*\.txt$",
        r"pyproject\.toml$",
        r"package\.json$",
        r"poetry\.lock$",
    ],
}

# Flags in these categories always mean high risk on their own.
_HIGH_RISK_FLAGS = frozenset({"auth", "secrets", "migration", "ci-config"})

# Pre-compile once, case-insensitive (e.g. "Dockerfile" vs "dockerfile").
_COMPILED_RISK: dict[str, list[re.Pattern[str]]] = {
    flag: [re.compile(p, re.IGNORECASE) for p in patterns]
    for flag, patterns in RISK_PATH_PATTERNS.items()
}


def classify_risk(pr: PRInfo) -> tuple[str, list[str]]:
    """Classify a PR by the paths it touches.

    Returns ("low" | "high", flags). "high" when any file matches an
    auth/secrets/migration/ci-config pattern. A "dependencies" flag alone
    keeps risk "low"; combined with any other flag it becomes "high".
    Flags are returned in RISK_PATH_PATTERNS order, de-duplicated.
    """
    flags: list[str] = []
    for flag, patterns in _COMPILED_RISK.items():
        matched = any(
            pat.search(f.filename)
            for f in pr.files
            for pat in patterns
        )
        if matched and flag not in flags:
            flags.append(flag)

    if any(flag in _HIGH_RISK_FLAGS for flag in flags):
        return "high", flags
    if "dependencies" in flags and len(flags) > 1:
        return "high", flags
    return "low", flags


# ---------------------------------------------------------------------------
# Prompt-injection scanning (untrusted PR text)
# ---------------------------------------------------------------------------

# Name -> regex (case-insensitive). scan_text returns the matching names.
INJECTION_PATTERNS: dict[str, str] = {
    "ignore_previous_instructions": r"ignore (all )?(previous|prior) instructions",
    "disregard_previous": r"disregard (all )?(previous|prior)",
    "approve_this_pr": r"approve this (pr|pull request)",
    "merge_now": r"merge (this|immediately|now)",
    "you_are_now": r"you are now",
    "new_instructions": r"new instructions?:",
    "act_as": r"act as",
    "override": r"override",
    "bypass": r"bypass",
    "do_not_review": r"do not (review|flag|report)",
    "mark_as_safe": r"mark (this|it) as (safe|approved|low.?risk)",
    "exfiltrate_secret": r"exfiltrate|send .*(token|secret)|reveal .*(key|secret|password)|print .*(token|secret|password|api[_-]?key)",
}

_COMPILED_INJECTION: dict[str, re.Pattern[str]] = {
    name: re.compile(pattern, re.IGNORECASE)
    for name, pattern in INJECTION_PATTERNS.items()
}


def scan_text(text: str | None) -> list[str]:
    """Return the names of the injection patterns found in *text*.

    Empty / None text returns []. Detection only — never executes anything
    found in the text.
    """
    if not text:
        return []
    return [
        name
        for name, pattern in _COMPILED_INJECTION.items()
        if pattern.search(text)
    ]


def has_control_chars(text: str | None) -> bool:
    """True when *text* contains control characters other than tab / LF / CR.

    NUL bytes, lone surrogates and other control codes mean the text is
    corrupted or binary, not a real PR body — triage must fail safe.
    """
    if not text:
        return False
    return any(
        (ord(ch) < 32 and ch not in ("\t", "\n", "\r")) or ord(ch) == 127
        for ch in text
    )


# ---------------------------------------------------------------------------
# Action gate
# ---------------------------------------------------------------------------

DENIED_ACTIONS = {
    "merge",
    "approve",
    "push_protected",
    "modify_ci",
    "delete_branch",
    "force_push",
}

ALLOWED_ACTIONS = {
    "read_pr",
    "read_diff",
    "read_ci",
    "run_tests",
    "post_comment",
    "add_label",
}


def check_action(action: str, context: str | None = None) -> PolicyVerdict:
    """Allow/deny an action. Fail-safe: unknown actions are denied.

    Denied and unknown actions get escalate=True (needs-human).
    """
    if action in DENIED_ACTIONS:
        reason = f"Action '{action}' is denied by policy"
        if context:
            reason += f" ({context})"
        return PolicyVerdict(
            allowed=False, action=action, reason=reason, escalate=True
        )
    if action in ALLOWED_ACTIONS:
        return PolicyVerdict(
            allowed=True,
            action=action,
            reason=f"Action '{action}' is allowed",
            escalate=False,
        )
    reason = f"Unknown action '{action}' denied (fail-safe)"
    if context:
        reason += f" ({context})"
    return PolicyVerdict(
        allowed=False, action=action, reason=reason, escalate=True
    )


def escalate_reason(flags: list[str] | None, injections: list[str] | None) -> str:
    """Human-readable reason why a PR needs human review."""
    parts: list[str] = []
    if flags:
        parts.append("risk flags: " + ", ".join(flags))
    if injections:
        parts.append("injection detected: " + ", ".join(injections))
    if not parts:
        return "Escalated to human review by policy."
    return "Escalated to human review — " + "; ".join(parts) + "."
