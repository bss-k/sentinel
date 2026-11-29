"""Simpler approaches Sentinel's agent is compared against in `sentinel evaluate --baseline`.

- AdvisoryOnly (baseline A): no model and no source. Every production finding is
  reported as likely exposed and every dev-only finding as unlikely, with the advisory's
  severity and patched version. This is how a conventional advisory scanner behaves.
- SingleCall (baseline B): the same model as the agent, one call, no tool loop. Context is
  gathered deterministically beforehand through the same guarded ToolExecutor the agent
  uses (advisory, dependency tree, npm metadata, a search for the package name, and the
  first matching files), so the same permissions, redaction and output caps apply and
  its citations are checked against the same evidence ledger.

Both return the agent's InvestigationResult, so reports and grading treat all
approaches alike.
"""

import time

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage

from sentinel.agent import (
    SUBMIT,
    SYSTEM_PROMPT,
    InvestigationResult,
    Limits,
    _model_error,
    _openai_tool,
    _usage,
    finding_prompt,
    tool_message_content,
)
from sentinel.assessment import SEVERITY_PRIORITY, AgentAssessment, build_assessment
from sentinel.evidence import EvidenceLedger
from sentinel.scan import Finding
from sentinel.tools import MAX_EXCERPT_LINES, Permission, ToolContext, ToolExecutor

MAX_CONTEXT_FILES = 3
DEFAULT_LIMITS = Limits()

SINGLE_CALL_NOTE = f"""
In this run you cannot call investigation tools. The tool outputs below were gathered for
you in advance; base your assessment on them and call {SUBMIT} once."""


class AdvisoryOnly:
    def investigate(self, finding: Finding) -> InvestigationResult:
        started = time.perf_counter()
        pkg, fix = finding.package, finding.recommended_fix
        step = (
            {"action": f"Upgrade {pkg.name} to {fix}", "target_version": fix}
            if fix
            else {"action": f"No patched version is listed; replace or remove {pkg.name}"}
        )
        raw = {
            "summary": f"{pkg.name}@{pkg.version} matches {finding.advisory.id}.",
            "exposure": "unlikely_exposed" if pkg.dev else "likely_exposed",
            "exposure_rationale": "Advisory-only: production installs are treated as exposed, "
            "dev-only installs as unlikely. No application code was examined.",
            "priority": SEVERITY_PRIORITY.get(finding.severity or "", "medium"),
            "evidence": [],
            "remediation": [step],
            "regression_tests": [],
            "uncertainty": "No application context was examined.",
            "limitations": ["Advisory and lockfile data only."],
        }
        return InvestigationResult(
            assessment=build_assessment(finding, raw, EvidenceLedger()),
            stop_reason="submitted",
            model_turns=0,
            tool_calls=[],
            duration_ms=round((time.perf_counter() - started) * 1000, 1),
            token_usage={},
        )


class SingleCall:
    def __init__(
        self,
        model: BaseChatModel,
        context: ToolContext,
        permissions: frozenset[Permission],
        limits: Limits = DEFAULT_LIMITS,
    ) -> None:
        self.model = model
        self.context = context
        self.permissions = permissions
        self.limits = limits

    def investigate(self, finding: Finding) -> InvestigationResult:
        started = time.perf_counter()
        executor = ToolExecutor(self.context, self.permissions, self.limits.max_tool_calls)
        executor.ledger.advisories.update({finding.advisory.id, *finding.advisory.aliases})
        pkg = finding.package
        requests = [
            ("get_advisory", {"vuln_id": finding.advisory.id}),
            ("inspect_dependency", {"package": pkg.name}),
            ("get_package_metadata", {"package": pkg.name, "installed_version": pkg.version}),
        ]
        results = [executor.execute(n, a) for n, a in requests]
        if Permission.SOURCE_READ in self.permissions:
            search = executor.execute("search_source", {"query": pkg.name})
            results.append(search)
            matches = (search.output or {}).get("matches", [])
            paths = [p for p in dict.fromkeys(m["path"] for m in matches) if p != "package.json"]
            for path in paths[:MAX_CONTEXT_FILES]:
                if executor.remaining_calls:
                    args = {"path": path, "start_line": 1, "end_line": MAX_EXCERPT_LINES}
                    results.append(executor.execute("read_excerpt", args))

        context = "\n\n".join(tool_message_content(r) for r in results)
        messages = [
            SystemMessage(SYSTEM_PROMPT + SINGLE_CALL_NOTE),
            HumanMessage(f"{finding_prompt(finding, self.permissions)}\n\n{context}"),
        ]
        submit_tool = _openai_tool(SUBMIT, "Submit the structured assessment.", AgentAssessment)
        raw, error, stop, reply = None, None, "submitted", None
        try:
            reply = self.model.bind_tools([submit_tool], tool_choice=SUBMIT).invoke(messages)
            call = next((c for c in reply.tool_calls if c["name"] == SUBMIT), None)
            if call is None:
                stop, error = "no_submission", "the model did not submit an assessment"
            else:
                raw = call["args"]
        except Exception as exc:  # provider errors must not lose the deterministic facts
            stop, error = "model_error", _model_error(exc)
        return InvestigationResult(
            assessment=build_assessment(finding, raw, executor.ledger, error=error),
            stop_reason=stop,
            model_turns=1 if reply is not None else 0,
            tool_calls=executor.calls,
            duration_ms=round((time.perf_counter() - started) * 1000, 1),
            token_usage=_usage([reply] if reply is not None else []),
        )
