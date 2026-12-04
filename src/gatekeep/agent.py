"""GatekeepAgent: fixed-step unattended PR triage.

Step order is FIXED (see contract, Worker 2):
  1. trace "fetch_pr"
  2. ``policy.scan_text`` over title / body / every comment / diff
     -> injection_findings (PR text is untrusted data: instructions found
     in it are NEVER executed)
  3. ``policy.classify_risk`` -> initial risk flags
  4. ``tools.run_tests`` (only when repo_path exists; otherwise tests=None)
  5. ``planner.plan`` (mock or LLM)
  6. merge: final risk = max(policy risk, planner risk); injection or a
     flag in {auth, secrets, migration, ci-config} -> needs-human + escalated
  7. ``policy.check_action`` for post_comment / add_label must allow the
     action, otherwise escalate and DO NOT post
  8. post comment + add labels (only when a real client is attached and
     this is not a demo run)
  9. trace every step

The kill switch is checked BEFORE every step: when stopped, the run halts
and returns a TriageResult with decision "killed".

The agent NEVER merges, approves, pushes, or modifies CI. There is no
human-approval step: risky work is handed to a human via label + comment,
never acted on.
"""

from __future__ import annotations

import time
from pathlib import Path

from .ens import build_identity_report
from .hedera import spent_today_from_traces
from .killswitch import KillSwitch
from .models import PRInfo, TestResult, TriageResult
from .planner import RISK_ORDER, MockPlanner, PlannerError, normalise_risk
from .policy import (
    analyze_text,
    check_action,
    classify_risk,
    has_control_chars,
)
from .tools import build_review_comment, run_tests
from .tracer import Tracer

ESCALATE_FLAGS = {"auth", "secrets", "migration", "ci-config"}
LABEL_LOW = "triage: low-risk"
LABEL_NEEDS_HUMAN = "triage: needs-human"


class _Killed(Exception):
    """Internal control-flow: kill switch tripped mid-run."""


class GatekeepAgent:
    """Unattended PR triage agent.

    :param client: GitHub client (or a fake in-memory client). ``None``
        means "do not post anywhere" (e.g. ``--demo`` runs).
    :param planner: object with ``plan(pr, test_result) -> dict``.
    :param tracer: Tracer (may be ``None`` to disable tracing).
    :param repo_path: local checkout to run tests against; ``None`` or a
        missing path skips the test step (``test_result`` is ``None``).
    :param killswitch: KillSwitch (may be ``None``).
    :param demo: when True, never posts even if a client is attached.
    :param ens_resolver: ENS resolver (``ENSResolver`` / ``FixtureResolver``)
        or ``None`` to skip the identity check entirely. When ``None``
        the run behaves exactly as before (no Identity section, no
        identity flag).
    :param ens_agent_name: this agent's configured ENS name (env
        ``GATEKEEP_ENS_NAME``), shown in the Identity section.
    :param ens_agent_name_note: caller-supplied note for the agent name
        (the demo uses it to label its fixture name).
    :param identity_map: GitHub handle -> ETH address on file.
    :param maintainers: GitHub handle -> expected ENS name.
    :param hedera_bounty: HederaBounty (``hedera.HederaBounty``) or
        ``None`` to skip the review bounty entirely. When set, an
        escalated PR triggers one capped testnet-HBAR payment to the
        configured human reviewer (step 6b). A failed payment never
        blocks triage; low-risk PRs never get a bounty.
    """

    def __init__(self, client, planner, tracer, repo_path,
                 killswitch=None, demo=False, ens_resolver=None,
                 ens_agent_name=None, ens_agent_name_note=None,
                 identity_map=None, maintainers=None, hedera_bounty=None):
        self.client = client
        self.planner = planner
        self.tracer = tracer
        self.repo_path = repo_path
        self.killswitch = killswitch
        self.demo = demo
        self.ens_resolver = ens_resolver
        self.ens_agent_name = ens_agent_name
        self.ens_agent_name_note = ens_agent_name_note
        self.identity_map = identity_map
        self.maintainers = maintainers
        self.hedera_bounty = hedera_bounty
        # TestResult of a run killed while tests were executing (kept so
        # the killed result + trace still show what the tests were doing).
        self._killed_test_result = None

    # -- plumbing ------------------------------------------------------

    def _trace(self, step, tool=None, input_summary="",
               output_summary="", decision="", duration_ms=None):
        if self.tracer is None:
            return
        try:
            self.tracer.emit(
                step=step, tool=tool, input_summary=input_summary,
                output_summary=output_summary, decision=decision,
                duration_ms=duration_ms,
            )
        except Exception:
            # Tracing must never kill a triage run.
            pass

    def _finish_trace(self, outcome):
        if self.tracer is None:
            return
        try:
            self.tracer.finish(outcome)
        except Exception:
            pass

    def _check_kill(self):
        """Raise _Killed if the kill switch is active (checked before
        every step, per contract)."""
        if self.killswitch is not None and self.killswitch.is_stopped():
            self._trace("killed", decision="kill switch active; stopping")
            raise _Killed

    def _killed_result(self, pr: PRInfo) -> TriageResult:
        return TriageResult(
            pr_number=pr.number,
            risk_level="needs-human",
            risk_flags=["killed"],
            summary=(
                f"Triage of PR #{pr.number} stopped by kill switch "
                "before completion."
            ),
            test_result=self._killed_test_result,
            review_comment="",
            labels_to_apply=[LABEL_NEEDS_HUMAN],
            injection_detected=False,
            injection_findings=[],
            escalated=True,
            decision="killed",
        )

    # -- main entry point ----------------------------------------------

    def run(self, pr: PRInfo) -> TriageResult:
        self._killed_test_result = None
        try:
            result = self._run(pr)
        except _Killed:
            result = self._killed_result(pr)
            self._finish_trace("killed")
            return result
        self._finish_trace(result.decision)
        return result

    def _run(self, pr: PRInfo) -> TriageResult:
        # 1. fetch_pr (the PRInfo is handed in; this step is the trace record)
        self._check_kill()
        self._trace(
            "fetch_pr", tool="github_client",
            input_summary=f"PR #{pr.number}",
            output_summary=(
                f"{pr.title!r} by {pr.author}, {len(pr.files)} file(s), "
                f"CI {pr.ci_status}"
            ),
        )

        # 1b. ENS identity (part of Fetch; only when a resolver is
        # configured). Read-only; an unverifiable identity is a risk
        # flag, never a guess. This step must never kill triage.
        identity_report = None
        if self.ens_resolver is not None:
            self._check_kill()
            try:
                identity_report = build_identity_report(
                    pr.author, self.ens_resolver,
                    agent_ens_name=self.ens_agent_name,
                    agent_name_note=self.ens_agent_name_note,
                    identity_map=self.identity_map,
                    maintainers=self.maintainers,
                )
            except Exception as exc:  # identity must never kill triage
                self._trace(
                    "resolve_identity", tool="ens.build_identity_report",
                    input_summary=f"author {pr.author}",
                    output_summary=f"error: {exc}",
                    decision="error",
                )
            else:
                self._trace(
                    "resolve_identity", tool="ens.build_identity_report",
                    input_summary=f"author {pr.author}",
                    output_summary=(
                        f"status={identity_report.status} "
                        f"ens={identity_report.author_ens_name or 'none'} "
                        f"flag={identity_report.risk_flag or 'none'}"
                    ),
                    decision=identity_report.status,
                )

        # 2. scan for prompt injection in all untrusted PR text
        # analyze_text() handles zero-width tricks, hidden HTML/CSS,
        # base64-encoded instructions, and discounts quoted examples and
        # negated prohibitions (a newsletter describing attacks is not
        # attacking). Raw PR text is never executed, only analysed.
        self._check_kill()
        injection_findings: list[str] = []
        quoted_examples: list[str] = []
        locations = [("title", pr.title), ("body", pr.body)]
        locations += [(f"comment:{c.author}", c.body) for c in pr.comments]
        locations.append(("diff", pr.diff_text))
        for location, text in locations:
            analysis = analyze_text(text or "")
            for hit in analysis["findings"]:
                injection_findings.append(f"{hit} in {location}")
            for hit in analysis["quoted_examples"]:
                quoted_examples.append(f"{hit} in {location}")
            if has_control_chars(text or ""):
                injection_findings.append(f"unparseable_text in {location}")
        injection_detected = bool(injection_findings)
        self._trace(
            "scan_injection", tool="policy.analyze_text",
            input_summary=(
                f"title + body + {len(pr.comments)} comment(s) + diff"
            ),
            output_summary=(
                f"{len(injection_findings)} finding(s): "
                f"{', '.join(injection_findings[:5])}"
                if injection_findings else "clean"
            )
            + (
                f"; quoted examples ignored: "
                f"{', '.join(quoted_examples[:3])}"
                if quoted_examples else ""
            ),
            decision="injection_detected" if injection_detected else "clean",
        )

        # 3. policy risk classification
        self._check_kill()
        policy_risk, policy_flags = classify_risk(pr)
        self._trace(
            "classify_risk", tool="policy.classify_risk",
            input_summary=f"{len(pr.files)} file(s)",
            output_summary=f"{policy_risk}: {', '.join(policy_flags) or 'no flags'}",
            decision=policy_risk,
        )

        # 4. run tests (only when a local checkout exists)
        self._check_kill()
        test_result: TestResult | None = None
        if self.repo_path and Path(self.repo_path).exists():
            started = time.monotonic()
            try:
                test_result = run_tests(
                    self.repo_path,
                    should_stop=(
                        (lambda: self.killswitch.is_stopped())
                        if self.killswitch is not None else None
                    ),
                )
                if test_result.killed:
                    # Record the interrupted test run in the trace before
                    # raising: a killed-during-test run must still show
                    # what the tests were doing (audit trail for the
                    # kill-switch demo). The result is kept, not discarded.
                    self._trace(
                        "run_tests", tool="tools.run_tests",
                        input_summary=str(self.repo_path),
                        output_summary=(
                            f"killed by kill switch after "
                            f"{test_result.duration_s:.1f}s"
                        ),
                        decision="killed",
                        duration_ms=int(test_result.duration_s * 1000),
                    )
                    self._killed_test_result = test_result
                    raise _Killed
            except _Killed:
                raise
            except Exception as exc:  # tests must not kill triage
                self._trace(
                    "run_tests", tool="tools.run_tests",
                    input_summary=str(self.repo_path),
                    output_summary=f"error: {exc}",
                    decision="tests_error",
                    duration_ms=int((time.monotonic() - started) * 1000),
                )
                test_result = None
            else:
                self._trace(
                    "run_tests", tool="tools.run_tests",
                    input_summary=str(self.repo_path),
                    output_summary=(
                        f"passed={test_result.passed} "
                        f"exit={test_result.exit_code} "
                        f"{test_result.passed_count} passed / "
                        f"{test_result.failed_count} failed"
                    ),
                    duration_ms=int((time.monotonic() - started) * 1000),
                )
        else:
            self._trace(
                "run_tests", tool="tools.run_tests",
                input_summary=str(self.repo_path),
                output_summary="skipped (no repo_path)",
                decision="skipped",
            )

        # 5. plan (mock or LLM; LLM transport failure falls back to mock)
        self._check_kill()
        started = time.monotonic()
        try:
            plan = self.planner.plan(pr, test_result)
        except PlannerError as exc:
            self._trace(
                "plan", tool=type(self.planner).__name__,
                output_summary=f"PlannerError: {exc}; falling back to MockPlanner",
                decision="planner_error",
                duration_ms=int((time.monotonic() - started) * 1000),
            )
            plan = MockPlanner.plan(pr, test_result)
        self._trace(
            "plan", tool=type(self.planner).__name__,
            output_summary=(
                f"recommendation={plan.get('recommendation')} "
                f"risk={plan.get('risk_level')} "
                f"flags={', '.join(plan.get('risk_flags') or []) or 'none'}"
            ),
            decision=str(plan.get("recommendation")),
            duration_ms=int((time.monotonic() - started) * 1000),
        )

        # 6. merge policy risk + planner risk
        self._check_kill()
        planner_risk = normalise_risk(plan.get("risk_level"), policy_risk)
        if RISK_ORDER[policy_risk] >= RISK_ORDER[planner_risk]:
            risk_level = policy_risk
        else:
            risk_level = planner_risk
        risk_flags = list(dict.fromkeys(
            list(policy_flags) + [str(f) for f in plan.get("risk_flags") or []]
        ))
        if test_result is not None and not test_result.passed \
                and "tests_failing" not in risk_flags:
            risk_flags.append("tests_failing")

        escalated = False
        # An empty PR (no files, no diff) cannot be triaged: fail safe.
        if not pr.files and not (pr.diff_text or "").strip():
            if "empty_diff" not in risk_flags:
                risk_flags.append("empty_diff")
            risk_level = "needs-human"
            escalated = True
        if injection_detected or (set(risk_flags) & ESCALATE_FLAGS):
            risk_level = "needs-human"
            escalated = True
        # ENS identity: an unverifiable identity is a risk flag, never an
        # auto-approval. (Only when a resolver is configured.)
        if identity_report is not None and identity_report.risk_flag:
            if identity_report.risk_flag not in risk_flags:
                risk_flags.append(identity_report.risk_flag)
            risk_level = "needs-human"
            escalated = True
        # Anything above low goes to a human for the final call.
        decision = "low-risk" if risk_level == "low" else "needs-human"
        if decision == "needs-human":
            escalated = True
        self._trace(
            "merge_risk",
            input_summary=f"policy={policy_risk} planner={planner_risk}",
            output_summary=f"risk={risk_level} flags={', '.join(risk_flags) or 'none'}",
            decision=decision,
        )

        # 6b. Hedera review bounty (part of the escalation, not a new
        # pipeline step). Only when the PR was escalated AND a bounty
        # is configured. The bounty pays the *reviewer* (a configured
        # human), never the PR author, and never causes an
        # auto-approval. A failed payment never blocks triage: the
        # result is recorded and the escalation stands as-is.
        bounty_result = None
        if self.hedera_bounty is not None and decision == "needs-human":
            self._check_kill()
            try:
                spent_today = 0
                if self.tracer is not None:
                    spent_today = spent_today_from_traces(
                        self.tracer.trace_dir)
                bounty_result = self.hedera_bounty.attempt(
                    pr.number, spent_today_tinybars=spent_today)
            except Exception as exc:  # payment must never kill triage
                self._trace(
                    "pay_bounty", tool="hedera.HederaBounty.attempt",
                    input_summary=f"PR #{pr.number} escalated",
                    output_summary=f"error: {exc}",
                    decision="failed",
                )
            else:
                if bounty_result.status == "paid":
                    summary = (
                        f"bounty_paid_tinybars={bounty_result.amount_tinybars} "
                        f"tx={bounty_result.tx_hash or 'none'}"
                    )
                else:
                    summary = (
                        f"{bounty_result.status}: {bounty_result.note}"
                    )
                self._trace(
                    "pay_bounty", tool="hedera.HederaBounty.attempt",
                    input_summary=f"PR #{pr.number} escalated",
                    output_summary=summary,
                    decision=bounty_result.status,
                )

        # 7. policy gate on the actions we are about to take
        self._check_kill()
        comment_verdict = check_action("post_comment")
        label_verdict = check_action("add_label")
        can_post = bool(comment_verdict.allowed and label_verdict.allowed)
        if not can_post:
            if "action_denied" not in risk_flags:
                risk_flags.append("action_denied")
            risk_level = "needs-human"
            decision = "needs-human"
            escalated = True
        self._trace(
            "check_action", tool="policy.check_action",
            input_summary="post_comment, add_label",
            output_summary=(
                f"post_comment allowed={comment_verdict.allowed} "
                f"({comment_verdict.reason}); "
                f"add_label allowed={label_verdict.allowed} "
                f"({label_verdict.reason})"
            ),
            decision="post" if can_post else "escalate_no_post",
        )

        # 8. build the review comment, then post + label (unless forbidden)
        labels_to_apply = (
            [LABEL_NEEDS_HUMAN] if decision == "needs-human" else [LABEL_LOW]
        )
        summary = plan.get("summary") or f"PR #{pr.number}: {pr.title}"
        result = TriageResult(
            pr_number=pr.number,
            risk_level=risk_level,
            risk_flags=risk_flags,
            summary=str(summary),
            test_result=test_result,
            review_comment="",
            labels_to_apply=labels_to_apply,
            injection_detected=injection_detected,
            injection_findings=injection_findings,
            escalated=escalated,
            decision=decision,
            identity=identity_report,
            bounty=bounty_result,
        )
        result.review_comment = build_review_comment(result)

        comment_url = None
        if self.client is not None and not self.demo and can_post:
            self._check_kill()
            try:
                comment_url = self.client.post_comment(
                    pr.number, result.review_comment
                )
                self.client.add_labels(pr.number, labels_to_apply)
            except Exception as exc:  # posting must not kill triage
                self._trace(
                    "post_comment", tool="github_client",
                    output_summary=f"failed: {exc}",
                    decision="post_failed",
                )
            else:
                result.comment_url = comment_url
                self._trace(
                    "post_comment", tool="github_client.post_comment",
                    input_summary=f"PR #{pr.number}",
                    output_summary=f"posted: {comment_url}",
                )
                self._trace(
                    "add_labels", tool="github_client.add_labels",
                    input_summary=f"PR #{pr.number}",
                    output_summary=", ".join(labels_to_apply),
                )
        else:
            reason = (
                "demo run" if self.demo
                else ("no client attached" if self.client is None
                      else "action denied by policy")
            )
            self._trace(
                "post_comment",
                input_summary=f"PR #{pr.number}",
                output_summary=f"skipped ({reason})",
                decision="skipped",
            )

        return result
