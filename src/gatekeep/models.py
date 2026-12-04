"""Shared data models for GATEKEEP.

Defined here per the Day-1 inter-module contract
(goals/agentware-hackathon-gatekeep/hidden_files/contracts-h1.md).
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class PRFile:
    filename: str
    status: str
    additions: int
    deletions: int
    patch: str = ""


@dataclass
class PRComment:
    author: str
    body: str


@dataclass
class PRInfo:
    number: int
    title: str
    body: str
    author: str
    base_branch: str
    head_branch: str
    head_sha: str
    labels: list[str]
    files: list[PRFile]
    comments: list[PRComment]
    ci_status: str  # "passing" | "failing" | "pending" | "unknown"
    diff_text: str = ""  # gabungan patch semua file


@dataclass
class TestResult:
    __test__ = False  # keep pytest from collecting this dataclass as a test class

    passed: bool
    exit_code: int | None
    passed_count: int
    failed_count: int
    output: str
    duration_s: float
    timed_out: bool = False
    killed: bool = False  # True when the kill switch stopped the test run


@dataclass
class TriageResult:
    pr_number: int
    risk_level: str  # "low" | "high" | "needs-human"
    risk_flags: list[str]
    summary: str
    test_result: TestResult | None
    review_comment: str
    labels_to_apply: list[str]
    injection_detected: bool
    injection_findings: list[str]
    escalated: bool
    decision: str
    comment_url: str | None = None
    # ENS identity report for the PR author (ens.IdentityReport), set by
    # the agent only when an ENS resolver is configured; None otherwise.
    identity: "IdentityReport | None" = None
    # Hedera review-bounty outcome (hedera.BountyResult), set by the
    # agent only when a bounty is configured AND the PR was escalated.
    # None otherwise (low-risk PRs never get a bounty).
    bounty: "BountyResult | None" = None


@dataclass
class PolicyVerdict:
    allowed: bool
    action: str
    reason: str
    escalate: bool = False  # True -> needs-human, hentikan cabang kerja itu
