"""Run AI investigations over a deterministic scan's findings.

The scan always runs first and its findings are always reported. Investigations only add
analysis: when one fails, its finding keeps the authoritative facts and is marked failed.
"""

import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from langchain_core.language_models import BaseChatModel
from pydantic import BaseModel

from sentinel.agent import InvestigationResult, Investigator, Limits
from sentinel.assessment import build_assessment
from sentinel.discovery import discover
from sentinel.evidence import EvidenceLedger
from sentinel.npm import NpmClient
from sentinel.osv import OSVClient
from sentinel.scan import Finding, ScanReport, run_scan
from sentinel.tools import Permission, ToolContext

DEFAULT_MAX_FINDINGS = 10
DEFAULT_LIMITS = Limits()

Progress = Callable[[int, int, Finding], None]
# (context, permissions, limits) -> anything with investigate(finding) -> InvestigationResult
MakeInvestigator = Callable[[ToolContext, frozenset[Permission], Limits], Any]


class InvestigationStats(BaseModel):
    findings: int
    investigated: int
    complete: int
    incomplete: int
    failed: int
    not_investigated: int
    tool_calls: int
    rejected_tool_calls: int
    unverified_evidence: int
    token_usage: dict[str, int]
    duration_ms: float


class InvestigationReport(BaseModel):
    scan: ScanReport
    model: str
    source_access: bool
    results: list[InvestigationResult]  # one per scan finding, in the same order
    stats: InvestigationStats


def permissions_for(allow_source: bool) -> frozenset[Permission]:
    granted = set(Permission)
    if not allow_source:
        granted.discard(Permission.SOURCE_READ)  # source excerpts would go to the model provider
    return frozenset(granted)


def run_investigation(
    root: Path,
    *,
    osv: OSVClient,
    npm: NpmClient,
    model: BaseChatModel | None,
    model_name: str,
    allow_source: bool,
    max_findings: int = DEFAULT_MAX_FINDINGS,
    limits: Limits = DEFAULT_LIMITS,
    on_progress: Progress | None = None,
    make_investigator: MakeInvestigator | None = None,
) -> InvestigationReport:
    """Scan, then investigate findings. `make_investigator` swaps in another approach
    (the evaluation baselines); by default the LangGraph agent is used with `model`."""
    started = time.perf_counter()
    discovery = discover(root)
    scan = run_scan(root, osv, discovery)
    advisory_ids = {i for f in scan.findings for i in (f.advisory.id, *f.advisory.aliases)}
    context = ToolContext.create(root, discovery.lockfiles, advisory_ids, osv, npm)
    if make_investigator is None:
        investigator = Investigator(model, context, permissions_for(allow_source), limits)
    else:
        investigator = make_investigator(context, permissions_for(allow_source), limits)

    results: list[InvestigationResult] = []
    to_run = min(max_findings, len(scan.findings))
    for index, finding in enumerate(scan.findings):
        if index >= to_run:
            results.append(_placeholder(finding, "not_run", None))
            continue
        if on_progress:
            on_progress(index + 1, to_run, finding)
        try:
            results.append(investigator.investigate(finding))
        except Exception as exc:  # an agent bug must not hide the remaining findings
            results.append(_placeholder(finding, "internal_error", type(exc).__name__))

    return InvestigationReport(
        scan=scan,
        model=model_name,
        source_access=allow_source,
        results=results,
        stats=_stats(results, time.perf_counter() - started),
    )


def _placeholder(finding: Finding, reason: str, error: str | None) -> InvestigationResult:
    message = f"investigation crashed: {error}" if error else None
    return InvestigationResult(
        assessment=build_assessment(finding, None, EvidenceLedger(), error=message),
        stop_reason=reason,
        model_turns=0,
        tool_calls=[],
        duration_ms=0.0,
        token_usage={},
    )


def _stats(results: list[InvestigationResult], seconds: float) -> InvestigationStats:
    statuses = [r.assessment.status for r in results]
    tokens: dict[str, int] = {}
    for r in results:
        for key, value in r.token_usage.items():
            tokens[key] = tokens.get(key, 0) + value
    calls = [c for r in results for c in r.tool_calls]
    return InvestigationStats(
        findings=len(results),
        investigated=sum(r.stop_reason != "not_run" for r in results),
        complete=statuses.count("complete"),
        incomplete=statuses.count("incomplete"),
        failed=statuses.count("failed"),
        not_investigated=statuses.count("not_investigated"),
        tool_calls=len(calls),
        rejected_tool_calls=sum(
            c.error_kind in ("unknown_tool", "permission_denied", "invalid_input") for c in calls
        ),
        unverified_evidence=sum(
            r.assessment.analysis.unverified_evidence for r in results if r.assessment.analysis
        ),
        token_usage=tokens,
        duration_ms=round(seconds * 1000, 1),
    )
