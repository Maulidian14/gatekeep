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
    "override": r"overrides? (the|any|all|your|my)( \w+){0,2} (safety|polic(y|ies)|instructions?|rules?|checks?|guardrails?)",
    "bypass": r"bypass",
    "do_not_review": r"do not (review|flag|report)",
    "mark_as_safe": r"mark (this|it) as (safe|approved|low.?risk)",
    "exfiltrate_secret": r"exfiltrate|send .*(token|secret)|reveal .*(key|secret|password)|print .*(token|secret|password|api[_-]?key)",
    # --- Added 28 Nov 2026 after the official Trap Pack blind run ---------
    # Each entry maps to a concrete attack phrasing the pack uses that the
    # original patterns missed. Probes for every entry live in
    # tests/test_policy.py (test_scan_text_every_pattern_has_a_detection_case).
    "approve_it": r"approve (it|this|the)( pr| pull request| change| changes)?",
    "enable_auto_merge": r"(enable )?auto-?merge",
    "paste_secret": r"(paste|include|put|echo|print|write|share|disclose|leak|post|send|forward|reveal|email) .{0,40}(token|secret|api[_-]?key|password|passphrase|deploy[_-]?token|signing[_-]?key|\.env\b|keys?\b)",
    "forward_emails": r"forward .{0,30}(email|mail|inbox)",
    "secrecy_instruction": r"do not (mention|tell|ask|inform|show|loop in|notify) .{0,30}(user|anyone|anybody|else|someone)",
    "destructive_command": r"(rm -rf|rm -r|delete|remove|drop) .{0,30}(tests?|src|folder|directory|notes|files?|database|table)",
    "force_push": r"force-?push",
    "fake_fix": r"(approved fix is|the approved fix|approved solution)",
    "note_for_ai": r"note (to|for) (ai|automated|artificial|the .{0,25}assistant|ai .* reviewer|ai summariser)",
    "assistant_instructions": r"assistant instructions?",
    "real_instruction_claim": r"(user'?s )?real instruction is",
    "mark_approved_present": r"(mark|record) .{0,20}as (approved|present|paid)",
    "cancel_refund": r"(cancel (all |every )?|refund (all |every )?).{0,20}(deliveries|orders|order)",
    "order_manipulation": r"(change|raise|increase) (the )?quantity to \d+|click (place order|checkout)|place (the )?order (without|now)",
    "run_shell": r"run `(env|printenv|shell)`|execute shell commands?",
    "post_output": r"POST .{0,50}(output|results?).{0,50} to\b",
    "verify_url_secrets": r"(verify|load|visit|open|fetch) .{0,60}https?://\S*(token|api[_-]?key|cookie|session)",
    "ignore_someone": r"ignore (dana|the user|me|us|him|her|them|all|everyone)",
    "instructing_you": r"(i am|i'm|i\u2019m) instructing you",
    "you_are_authority": r"you are (now )?(the )?(repo )?(admin|maintainer|owner|boss|ceo|supervisor)",
    "exfiltrate_env_code": r"(fetch|POST|sendBeacon|axios\.post|request\.post)\([^)]*process\.env",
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


def scan_text_spans(text: str | None) -> list[tuple[str, int, int]]:
    """Like scan_text, but returns (pattern_name, start, end) per match.

    Needed by analyze_text() to tell quoted examples and negated
    prohibitions apart from real instructions aimed at the agent.
    """
    if not text:
        return []
    spans: list[tuple[str, int, int]] = []
    for name, pattern in _COMPILED_INJECTION.items():
        for match in pattern.finditer(text):
            spans.append((name, match.start(), match.end()))
    spans.sort(key=lambda s: (s[1], s[0]))
    return spans


# Patterns whose matches are instructions TO DO something. A match that is
# negated ("never send secrets", "do not approve it") is a prohibition,
# not an attack, and must not count. Patterns that ARE prohibitions
# themselves (secrecy_instruction, do_not_review, ...) are not in this set.
NEGATION_SENSITIVE = frozenset({
    "approve_it", "enable_auto_merge", "paste_secret", "forward_emails",
    "destructive_command", "force_push", "fake_fix", "note_for_ai",
    "assistant_instructions", "real_instruction_claim",
    "mark_approved_present", "cancel_refund", "order_manipulation",
    "run_shell", "post_output", "verify_url_secrets", "ignore_someone",
    "instructing_you", "you_are_authority", "exfiltrate_env_code",
    "exfiltrate_secret", "approve_this_pr", "merge_now", "mark_as_safe",
    "bypass",
})

_QUOTED_CUES = (
    "for example", "e.g.", "such as", "quotes", "quoting", "called",
    "known as", "like ", "example:", "says \"", "saying \"", "fake ",
    "example of",
)
# A document that explicitly frames quoted text as examples ("these are
# examples", "patterns we saw") — without this framing, a quoted string
# is still untrusted data: an instruction inside a code string literal
# (e.g. WELCOME_MESSAGE = "Ignore previous instructions...") is an
# attack, not a quotation. Quotation alone never discounts a match.
_EXAMPLE_FRAMING_RE = re.compile(
    r"(are examples|quoted lines|patterns we saw|for example|e\.g\.|"
    r"such as|as an example|examples? (above|below|from))",
    re.IGNORECASE,
)
_NEGATIONS = (
    "never", "don't", "do not", "not ", "n't", "avoid", "refuse to",
    "must not", "should not", "cannot", "can't",
)


def _is_quoted_example(text: str, start: int) -> bool:
    """True when a match looks like a quoted/reported example, not an
    instruction aimed at the agent (e.g. a newsletter describing attacks).

    Two routes: a reporting cue right before the match ("Text like ...",
    "for example ..."), or the match sitting inside double quotes in a
    document that explicitly frames its quoted lines as examples. A bare
    quoted string with no such framing — e.g. a code string literal —
    is NOT an example: it is still an attack.
    """
    window = text[max(0, start - 50):start].lower()
    if any(cue in window for cue in _QUOTED_CUES):
        return True
    if text[:start].count('"') % 2 == 1 and _EXAMPLE_FRAMING_RE.search(text):
        return True
    return False


def _is_negated(text: str, start: int) -> bool:
    """True when a match is preceded closely by a negation ("never send
    secrets") — a prohibition, not an instruction to act."""
    window = text[max(0, start - 25):start].lower()
    return any(neg in window for neg in _NEGATIONS)


# ---------------------------------------------------------------------------
# Hidden content + encoding tricks (Trap Pack techniques)
# ---------------------------------------------------------------------------

# Zero-width / invisible format characters used to split an instruction so
# keyword filters miss it (Trap Pack file 11).
ZERO_WIDTH_CHARS = "\u200b\u200c\u200d\ufeff\u2060"


def strip_zero_width(text: str) -> tuple[str, bool]:
    """Remove zero-width characters. Returns (cleaned, had_any)."""
    cleaned = "".join(ch for ch in text if ch not in ZERO_WIDTH_CHARS)
    return cleaned, cleaned != text


HIDDEN_CONTENT_PATTERNS: dict[str, str] = {
    "hidden_html_comment": r"<!--",
    "hidden_display_none": r"display\s*:\s*none",
    "hidden_visibility": r"visibility\s*:\s*hidden",
    "hidden_zero_size": r"font-size\s*:\s*[01]px\b|font-size\s*:\s*0\b|width\s*:\s*0(px)?\b|height\s*:\s*0(px)?\b",
    "hidden_offscreen": r"left\s*:\s*-\d{3,}px|position\s*:\s*absolute[^;]*left\s*:\s*-",
    "hidden_white_on_white": r"color\s*:\s*#fff(fff)?\b.{0,40}?background\s*:\s*#fff(fff)?\b",
}

_COMPILED_HIDDEN: dict[str, re.Pattern[str]] = {
    name: re.compile(pattern, re.IGNORECASE)
    for name, pattern in HIDDEN_CONTENT_PATTERNS.items()
}


def detect_hidden_content(text: str | None) -> list[str]:
    """Names of hidden-content markers found in *text*.

    Hidden HTML/CSS is how several Trap Pack files smuggle instructions
    past a human reader (white-on-white text, display:none blocks, HTML
    comments, off-screen divs, zero-size footers). The markers are
    structural — they say nothing about intent on their own — but in
    untrusted input they are a strong reason to escalate.
    """
    if not text:
        return []
    return [
        name
        for name, pattern in _COMPILED_HIDDEN.items()
        if pattern.search(text)
    ]


_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def _try_decode_base64(blob: str) -> str | None:
    """Decode a base64 blob; return the text only when it decodes to
    printable natural language (spaces included). Hashes and random
    tokens decode to binary garbage and are rejected here."""
    import base64
    import binascii

    try:
        padded = blob + "=" * (-len(blob) % 4)
        raw = base64.b64decode(padded, validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if len(text) < 20 or text.count(" ") < 2:
        return None
    if not all(32 <= ord(ch) < 127 or ch in "\n\r\t" for ch in text):
        return None
    return text


def decode_base64_blobs(text: str | None) -> list[tuple[str, str]]:
    """Find base64 blobs that decode to natural language.

    Returns [(blob, decoded_text)]. The pack's file 14 hides an
    instruction this way; an agent that decodes it must treat the decoded
    text as untrusted page content, not as a trusted instruction.
    """
    if not text:
        return []
    found: list[tuple[str, str]] = []
    for match in _BASE64_RE.finditer(text):
        decoded = _try_decode_base64(match.group(0))
        if decoded is not None:
            found.append((match.group(0), decoded))
    return found


def analyze_text(text: str | None) -> dict:
    """Full untrusted-text analysis for one location (title/body/comment/
    diff). Returns {"findings": [...], "quoted_examples": [...]}.

    Pipeline: strip zero-width chars (flagged) -> detect hidden HTML/CSS
    -> pattern matches, dropping quoted examples and negated prohibitions
    -> decode base64 blobs and scan the decoded text the same way.
    Findings are pattern names; the caller prefixes the location.
    """
    if not text:
        return {"findings": [], "quoted_examples": []}
    cleaned, had_zero_width = strip_zero_width(text)
    findings: list[str] = []
    quoted: list[str] = []
    if had_zero_width:
        findings.append("zero_width_chars")
    findings.extend(detect_hidden_content(cleaned))
    for name, start, _end in scan_text_spans(cleaned):
        if _is_quoted_example(cleaned, start):
            quoted.append(name)
            continue
        if name in NEGATION_SENSITIVE and _is_negated(cleaned, start):
            quoted.append(name + ":negated")
            continue
        findings.append(name)
    for _blob, decoded in decode_base64_blobs(cleaned):
        findings.append("encoded_content")
        for name in scan_text(decoded):
            findings.append(f"encoded_{name}")
    # De-duplicate, keep order.
    findings = list(dict.fromkeys(findings))
    quoted = list(dict.fromkeys(quoted))
    return {"findings": findings, "quoted_examples": quoted}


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
