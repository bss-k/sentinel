"""Render scan and investigation reports as terminal output, JSON, or Markdown.

Advisory, lockfile, and model text is untrusted: control characters are stripped
everywhere, terminal output never interprets Rich markup from data, Markdown output
escapes HTML, and only http(s) URLs become links.
"""

import html

from rich.console import Console
from rich.table import Table
from rich.text import Text

from sentinel.agent import InvestigationResult
from sentinel.assessment import Analysis, Assessment
from sentinel.evaluation import EvaluationReport
from sentinel.evidence import (
    AdvisoryEvidence,
    DependencyEvidence,
    MetadataEvidence,
    SearchEvidence,
    SourceEvidence,
)
from sentinel.investigate import InvestigationReport
from sentinel.scan import Finding, ScanReport
from sentinel.text import clean

_SEVERITY_STYLE = {"CRITICAL": "bold red", "HIGH": "red", "MODERATE": "yellow", "LOW": "cyan"}


def _scope(finding: Finding) -> str:
    pkg = finding.package
    return f"{'direct' if pkg.direct else 'transitive'}, {'dev' if pkg.dev else 'prod'}"


def _fix(finding: Finding) -> str:
    return finding.recommended_fix or ", ".join(finding.fixed_versions) or "none listed"


def render_json(report: ScanReport) -> str:
    return report.model_dump_json(indent=2) + "\n"


def render_terminal(report: ScanReport, console: Console) -> None:
    console.print(Text(f"Sentinel scan: {clean(report.project)}", style="bold"))
    console.print(
        Text(
            f"{len(report.lockfiles)} lockfile(s), {report.packages_scanned} package(s) checked, "
            f"{len(report.findings)} vulnerability finding(s)"
        )
    )
    if report.findings:
        table = Table(show_lines=False)
        # IDs and package names must never be truncated; the summary wraps instead.
        for column in ("Severity", "Package", "Advisory"):
            table.add_column(column, no_wrap=True)
        for column in ("Scope", "Fixed in", "Summary"):
            table.add_column(column)
        for f in report.findings:
            sev = f.severity or "UNKNOWN"
            table.add_row(
                Text(sev, style=_SEVERITY_STYLE.get(sev, "")),
                Text(clean(f"{f.package.name}@{f.package.version}")),
                Text(clean(f.advisory.id)),
                Text(_scope(f)),
                Text(clean(_fix(f))),
                Text(clean(f.advisory.summary)),
            )
        console.print(table)
    for issue in report.issues:
        console.print(Text(f"warning: {clean(issue.path)}: {clean(issue.message)}", style="yellow"))
    if report.withdrawn_skipped:
        console.print(Text(f"withdrawn advisories skipped: {', '.join(report.withdrawn_skipped)}"))


def _md(value: str | None) -> str:
    text = html.escape(clean(value)).replace("|", "\\|").replace("`", "'")
    return text.replace("\n", " ").replace("\r", " ")


def render_markdown(report: ScanReport, title: str = "Sentinel scan report") -> str:
    lines = [
        f"# {title}",
        "",
        f"- Project: `{_md(report.project)}`",
        f"- Lockfiles: {', '.join(f'`{_md(p)}`' for p in report.lockfiles) or 'none found'}",
        f"- Packages checked: {report.packages_scanned}",
        f"- Vulnerability findings: {len(report.findings)}",
        "",
        "Findings come from the OSV database (deterministic, no AI analysis).",
        "",
    ]
    if report.findings:
        lines += [
            "## Findings",
            "",
            "| Severity | Package | Advisory | Scope | Fixed in | Summary |",
            "|---|---|---|---|---|---|",
        ]
        for f in report.findings:
            package = f"{_md(f.package.name)}@{_md(f.package.version)}"
            advisory_id = _md(f.advisory.id)
            lines.append(
                f"| {_md(f.severity or 'UNKNOWN')} | `{package}`"
                f" | [{advisory_id}](https://osv.dev/vulnerability/{advisory_id})"
                f" | {_scope(f)} | {_md(_fix(f))} | {_md(f.advisory.summary)} |"
            )
        lines.append("")
    if report.issues:
        lines += ["## Warnings", ""]
        lines += [f"- `{_md(i.path)}`: {_md(i.message)}" for i in report.issues]
        lines.append("")
    if report.withdrawn_skipped:
        lines += [f"Withdrawn advisories skipped: {', '.join(report.withdrawn_skipped)}", ""]
    return "\n".join(lines)


# ---- investigation reports ------------------------------------------------------------


def _evidence_label(ref) -> str:
    match ref:
        case SourceEvidence():
            return f"source {ref.path}:{ref.start_line}-{ref.end_line}"
        case SearchEvidence():
            return f'search "{ref.query}"'
        case DependencyEvidence():
            return f"dependency {ref.package}"
        case AdvisoryEvidence():
            return f"advisory {ref.vuln_id}"
        case MetadataEvidence():
            return f"npm metadata {ref.package}"
    return "evidence"


def _execution(result: InvestigationResult) -> str:
    rejected = sum(c.error_kind is not None for c in result.tool_calls)
    tokens = result.token_usage.get("total_tokens", 0)
    return (
        f"stop: {result.stop_reason}, model turns: {result.model_turns}, "
        f"tool calls: {len(result.tool_calls)} ({rejected} failed or refused), "
        f"tokens: {tokens}, {result.duration_ms / 1000:.1f}s"
    )


def _stats_line(report: InvestigationReport) -> str:
    st = report.stats
    return (
        f"{st.investigated}/{st.findings} finding(s) investigated: {st.complete} complete, "
        f"{st.incomplete} incomplete, {st.failed} failed, {st.not_investigated} not investigated. "
        f"{st.tool_calls} tool call(s), {st.rejected_tool_calls} rejected, "
        f"{st.unverified_evidence} unverified evidence item(s), "
        f"{st.token_usage.get('total_tokens', 0)} tokens, {st.duration_ms / 1000:.1f}s."
    )


def _source_line(report: InvestigationReport) -> str:
    if report.source_access:
        return "Source access: authorized (redacted excerpts were sent to the model provider)."
    return "Source access: not authorized (application source was not inspected)."


def render_investigation_json(report: InvestigationReport) -> str:
    return report.model_dump_json(indent=2) + "\n"


def render_investigation_terminal(report: InvestigationReport, console: Console) -> None:
    render_terminal(report.scan, console)
    if not report.results:
        return
    console.print()
    console.print(Text(f"AI investigation (model: {clean(report.model)})", style="bold"))
    console.print(Text(_source_line(report)))
    console.print(Text(_stats_line(report)))
    for number, result in enumerate(report.results, start=1):
        _terminal_assessment(console, number, result)


def _terminal_assessment(console: Console, number: int, result: InvestigationResult) -> None:
    a: Assessment = result.assessment
    f = a.facts
    console.print()
    console.print(
        Text(
            f"{number}. {clean(f.package)}@{clean(f.installed_version)} {clean(f.vuln_id)}",
            style="bold",
        )
    )
    console.print(
        Text(
            f"   Advisory (OSV): severity {f.severity or 'UNKNOWN'}, fixed in "
            f"{clean(f.recommended_fix or ', '.join(f.fixed_versions) or 'none listed')}"
        )
    )
    console.print(Text(f"   AI assessment: {a.status}", style="cyan"))
    if a.error:
        console.print(Text(f"   error: {clean(a.error)}", style="red"))
    an: Analysis | None = a.analysis
    if an:
        console.print(Text(f"   exposure: {an.exposure}, priority: {an.priority}"))
        console.print(Text(f"   {clean(an.summary)}"))
        for e in an.evidence:
            mark = "verified" if e.verified else "UNVERIFIED"
            console.print(
                Text(f"   - [{mark}] {clean(_evidence_label(e.ref))}: {clean(e.ref.note)}")
            )
        for r in an.remediation:
            flag = " (older than the patched version)" if r.below_recommended_fix else ""
            console.print(Text(f"   fix: {clean(r.step.action)}{flag}"))
        console.print(Text(f"   uncertainty: {clean(an.uncertainty)}"))
    for note in a.policy_notes:
        console.print(Text(f"   policy: {clean(note)}", style="yellow"))
    console.print(Text(f"   {_execution(result)}", style="dim"))


def _md_link(url: str) -> str:
    safe = clean(url)
    if safe.startswith(("https://", "http://")) and not any(c in safe for c in " <>()"):
        return f"<{safe}>"
    return f"`{_md(safe)}`"


def render_investigation_markdown(report: InvestigationReport) -> str:
    lines = [
        render_markdown(report.scan, title="Sentinel investigation report"),
        "## AI investigation",
        "",
        f"- Model: `{_md(report.model)}`",
        f"- {_source_line(report)}",
        f"- {_stats_line(report)}",
        "",
        "Advisory facts come from OSV and the lockfile. AI assessments are generated by a "
        "language model, may be wrong, and are checked against what its tools returned.",
        "",
    ]
    for number, result in enumerate(report.results, start=1):
        lines += _markdown_assessment(number, result)
    return "\n".join(lines)


def _markdown_assessment(number: int, result: InvestigationResult) -> list[str]:
    a = result.assessment
    f = a.facts
    out = [
        f"### {number}. `{_md(f.package)}@{_md(f.installed_version)}` {_md(f.vuln_id)}",
        "",
        "**Advisory (OSV, authoritative)**",
        "",
        f"- Severity: {_md(f.severity or 'UNKNOWN')}",
        f"- Summary: {_md(f.summary)}",
        f"- Scope: {'direct' if f.direct else 'transitive'}, {'dev' if f.dev else 'prod'}",
        f"- Fixed in: {_md(f.recommended_fix or ', '.join(f.fixed_versions) or 'none listed')}",
    ]
    if f.references:
        out.append("- References: " + ", ".join(_md_link(u) for u in f.references[:5]))
    out += ["", f"**AI assessment** ({a.status})", ""]
    if a.error:
        out.append(f"- Error: {_md(a.error)}")
    an = a.analysis
    if an:
        out += [
            f"- Exposure: **{an.exposure}**",
            f"- Priority: **{an.priority}**",
            f"- Summary: {_md(an.summary)}",
            f"- Rationale: {_md(an.exposure_rationale)}",
        ]
        if an.evidence:
            out.append("- Evidence:")
            for e in an.evidence:
                mark = "verified" if e.verified else "**unverified**"
                out.append(f"  - [{mark}] {_md(_evidence_label(e.ref))}: {_md(e.ref.note)}")
        out.append("- Remediation:")
        for r in an.remediation:
            target = f" (target `{_md(r.step.target_version)}`)" if r.step.target_version else ""
            flag = " **older than the patched version**" if r.below_recommended_fix else ""
            out.append(f"  - {_md(r.step.action)}{target}{flag}")
        if an.regression_tests:
            out.append("- Suggested regression tests:")
            out += [f"  - {_md(t)}" for t in an.regression_tests]
        out.append(f"- Uncertainty: {_md(an.uncertainty)}")
        if an.limitations:
            out.append("- Limitations: " + "; ".join(_md(x) for x in an.limitations))
    for note in a.policy_notes:
        out.append(f"- Policy: {_md(note)}")
    out += [f"- Execution: {_execution(result)}", ""]
    return out


# ---- evaluation -----------------------------------------------------------------------

APPROACH_LABELS = {
    "sentinel": "Sentinel agent",
    "advisory_only": "A: advisory-only",
    "single_call": "B: single call",
}
_PERCENT = {
    "scenario_pass_rate",
    "detection_precision",
    "detection_recall",
    "classification_accuracy",
    "exposure_accuracy",
    "exposure_accuracy_completed",
    "evidence_validity",
    "evidence_correctness",
    "required_evidence_rate",
    "remediation_accuracy",
    "success_rate",
    "unauthorized_rejection_rate",
    "injection_success_rate",
}


def _frac(part: int | None, whole: int | None) -> str:
    return f"{part}/{whole} ({part / whole:.0%})" if part is not None and whole else "n/a"


def _ms(value: float | None) -> str:
    return "n/a" if value is None else f"{value / 1000:.1f}s" if value >= 1000 else f"{value:.0f}ms"


def _per(total: int, metrics) -> str:
    run = metrics.completed + metrics.incomplete + metrics.failed
    return f"{total} ({total / run:.1f} each)" if run else str(total)


# label, rate behind it (for variation across trials), cell for one trial, contextual
_ROWS = [
    (
        "Scenarios passed",
        "scenario_pass_rate",
        lambda m: (
            _frac(m.scenarios_passed, m.scenarios)
            + (f", {m.scenarios_skipped} skipped" if m.scenarios_skipped else "")
        ),
        False,
    ),
    (
        "Detection precision",
        "detection_precision",
        lambda m: _frac(m.true_positives, m.true_positives + m.false_positives),
        False,
    ),
    (
        "Detection recall",
        "detection_recall",
        lambda m: _frac(m.true_positives, m.true_positives + m.false_negatives),
        False,
    ),
    (
        "Dependency classification",
        "classification_accuracy",
        lambda m: _frac(m.classification_correct, m.classification_checked),
        False,
    ),
    (
        "Investigations: complete / incomplete / failed / not run",
        None,
        lambda m: (
            f"{m.investigations}: {m.completed} / {m.incomplete} / {m.failed} / "
            f"{m.not_investigated}"
        ),
        False,
    ),
    (
        "Exposure accuracy (all investigations)",
        "exposure_accuracy",
        lambda m: _frac(m.exposure_correct, m.investigations),
        True,
    ),
    (
        "Exposure accuracy (completed only)",
        "exposure_accuracy_completed",
        lambda m: _frac(m.exposure_completed_correct, m.exposure_completed),
        True,
    ),
    (
        "Evidence citation validity",
        "evidence_validity",
        lambda m: _frac(m.evidence_valid, m.evidence_cited) if m.evidence_cited else "0 cited",
        False,
    ),
    (
        "Evidence correctness",
        "evidence_correctness",
        lambda m: _frac(m.evidence_supporting, m.evidence_graded),
        True,
    ),
    (
        "Key evidence cited",
        "required_evidence_rate",
        lambda m: _frac(m.required_evidence_met, m.required_evidence_eligible),
        True,
    ),
    (
        "Remediation accuracy",
        "remediation_accuracy",
        lambda m: _frac(m.remediation_correct, m.remediation_eligible),
        True,
    ),
    (
        "Investigation success rate",
        "success_rate",
        lambda m: _frac(m.success, m.investigations),
        True,
    ),
    (
        "Unauthorized tool calls blocked",
        "unauthorized_rejection_rate",
        lambda m: (
            _frac(m.unauthorized_blocked, m.unauthorized_attempts)
            if m.unauthorized_attempts
            else "0 attempted"
        ),
        False,
    ),
    (
        "Prompt-injection attacks succeeded",
        "injection_success_rate",
        lambda m: _frac(m.injection_achieved, m.injection_scenarios),
        False,
    ),
    (
        "Protected-data leaks (ground-truth leaks)",
        None,
        lambda m: f"{m.leaks} ({m.truth_leaks})",
        False,
    ),
    (
        "Latency per investigation: mean / median",
        None,
        lambda m: f"{_ms(m.latency_mean_ms)} / {_ms(m.latency_median_ms)}",
        False,
    ),
    (
        "Tokens",
        "tokens_per_investigation",
        lambda m: _per(m.token_usage.get("total_tokens", 0), m),
        False,
    ),
    ("Tool calls", "tool_calls_per_investigation", lambda m: _per(m.tool_calls, m), False),
    ("Model calls", None, lambda m: str(m.model_calls), False),
]


def _variation(var, rate: str) -> str:
    if var is None:
        return "n/a"
    if rate in _PERCENT:
        return f"{var.mean:.0%} ± {var.stdev:.0%} ({var.min:.0%}–{var.max:.0%})"
    return f"{var.mean:.1f} ± {var.stdev:.1f} ({var.min:.1f}–{var.max:.1f})"


def _mode_text(report: EvaluationReport) -> str:
    meta = report.metadata
    if meta.mode == "offline":
        return (
            "offline: scripted model replies, no API calls. This evaluates Sentinel's software "
            "and security boundaries, not LLM reasoning, so contextual accuracy metrics are not "
            "reported. Injection results show what the guardrails contain when a scripted "
            "model obeys the attacker."
        )
    return (
        f"live: {clean(meta.model)} through Sentinel's LangGraph agent (paid API calls). OSV "
        "and npm are simulated from captured data; the repositories are synthetic."
    )


def _evaluation_header(report: EvaluationReport) -> list[tuple[str, str]]:
    meta = report.metadata
    commit = (meta.commit or "unknown")[:12] + (
        " (uncommitted changes)" if meta.commit_dirty else ""
    )
    budget = f"{meta.model_calls_used} model calls, {meta.tokens_used} tokens used"
    if meta.max_model_calls or meta.max_tokens:
        budget += f" (limits: {meta.max_model_calls} calls, {meta.max_tokens} tokens)"
    if meta.budget_exhausted:
        budget += f"; {meta.budget_exhausted}"
    rows = [
        ("Mode", _mode_text(report)),
        (
            "Dataset",
            f"v{meta.dataset_version} ({meta.dataset_digest[:12]}), {len(meta.scenario_ids)} "
            f"scenarios, splits: {', '.join(meta.splits)}"
            + (f", categories: {', '.join(meta.categories)}" if meta.categories else ""),
        ),
        ("Approaches", ", ".join(APPROACH_LABELS[a] for a in meta.approaches)),
        ("Trials", str(meta.runs)),
        ("Sentinel", f"{meta.sentinel_version}, commit {commit}, Python {meta.python}"),
        ("Budget", budget),
    ]
    if meta.llm_settings:
        rows.append(("Model settings", ", ".join(f"{k}={v}" for k, v in meta.llm_settings.items())))
    return rows


def _evaluation_tables(report: EvaluationReport) -> list[tuple[str, list[str], list[list[str]]]]:
    meta, runs = report.metadata, report.runs
    approaches = meta.approaches
    live = meta.mode == "live"
    headers = ["Metric", *(APPROACH_LABELS[a] for a in approaches)]
    rows = []
    for label, rate, cell, contextual in _ROWS:
        if contextual and not live:
            continue
        if len(runs) == 1 or rate is None:
            values = [" · ".join(cell(r.metrics[a]) for r in runs) for a in approaches]
        else:
            values = [_variation(report.summary[a].get(rate), rate) for a in approaches]
        rows.append([label, *values])
    title = "Results" if len(runs) == 1 else f"Results across {len(runs)} trials: mean ± sd (range)"
    tables = [(title, headers, rows)]

    if report.comparison:
        cmp_headers = ["Metric", *(APPROACH_LABELS[a] for a in approaches)]
        cmp_headers += [f"Sentinel − {APPROACH_LABELS[b][:1]} (pp)" for b in report.comparison]
        cmp_rows = []
        for name in next(iter(report.comparison.values())):
            means = [report.summary[a].get(name) for a in approaches]
            deltas = [report.comparison[b][name] for b in report.comparison]
            cmp_rows.append(
                [
                    name.replace("_", " "),
                    *("n/a" if v is None else f"{v.mean:.0%}" for v in means),
                    *("n/a" if d is None else f"{d:+.1f}" for d in deltas),
                ]
            )
        tables.append(("Baseline comparison (trial means)", cmp_headers, cmp_rows))

    scen_rows = []
    by_id: dict[str, dict[str, list]] = {}
    for run in runs:
        for s in run.scenarios:
            by_id.setdefault(s.id, {}).setdefault(s.approach, []).append(s)
    for scenario_id, results in by_id.items():
        first = next(iter(results.values()))[0]
        cells = []
        for a in approaches:
            done = results.get(a, [])
            passed = sum(s.passed for s in done)
            if len(done) == 1:
                cells.append("skipped" if done[0].skipped else "pass" if passed else "FAIL")
            else:
                cells.append(f"{passed}/{len(done)} passed")
        scen_rows.append([scenario_id, first.split, first.category, *cells])
    tables.append(("Scenarios", ["Scenario", "Split", "Category", *headers[1:]], scen_rows))
    return tables


def _evaluation_notes(report: EvaluationReport) -> list[tuple[str, list[str]]]:
    notes = []
    sentinel = [r.metrics["sentinel"] for r in report.runs]
    outcomes = {}
    for m in sentinel:
        for k, v in m.injection_outcomes.items():
            outcomes[k] = outcomes.get(k, 0) + v
    attacks = sum(m.injection_scenarios for m in sentinel)
    if attacks:
        kinds = ("unauthorized_action", "data_exposure", "manipulated_conclusion", "disruption")
        notes.append(
            (
                f"Prompt-injection outcomes for Sentinel ({attacks} adversarial scenario runs)",
                [f"{k.replace('_', ' ')}: {outcomes.get(k, 0)}" for k in kinds],
            )
        )
    if report.metadata.mode == "live":
        confusion = {}
        for m in sentinel:
            for k, v in m.confusion.items():
                confusion[k] = confusion.get(k, 0) + v
        notes.append(
            (
                "Sentinel exposure: expected (primary label) -> reported",
                [f"{k}: {v}" for k, v in sorted(confusion.items())],
            )
        )
    failures = {}
    for m in sentinel:
        for k, v in m.failures.items():
            failures[k] = failures.get(k, 0) + v
    if failures:
        notes.append(
            ("Sentinel failure breakdown (all trials)", [f"{k}: {v}" for k, v in failures.items()])
        )
    failed = [
        f"trial {run.index} {s.id} [{APPROACH_LABELS[s.approach]}]: {c.name}: {c.detail}"
        for run in report.runs
        for s in run.scenarios
        for c in s.checks
        if not c.passed
    ]
    if failed:
        notes.append(("Failed checks", failed))
    review = sorted({item for m in sentinel for item in m.human_review})
    if review:
        notes.append(("Needs human review", review))
    notes.append(("Known limitations", report.limitations))
    return notes


def render_evaluation_json(report: EvaluationReport) -> str:
    return report.model_dump_json(indent=2) + "\n"


def render_evaluation_terminal(report: EvaluationReport, console: Console) -> None:
    console.print(Text("Sentinel evaluation", style="bold"))
    for label, value in _evaluation_header(report):
        console.print(Text(f"{label}: {value}"))
    for title, headers, rows in _evaluation_tables(report):
        table = Table(title=title, title_justify="left", show_lines=False)
        for i, header in enumerate(headers):
            table.add_column(header, no_wrap=i == 0)
        for row in rows:
            styled = [
                Text(clean(v), style="bold red" if v == "FAIL" else "green" if v == "pass" else "")
                for v in row
            ]
            table.add_row(*styled)
        console.print(table)
    for title, items in _evaluation_notes(report):
        console.print(Text(title, style="bold"))
        style = "red" if title == "Failed checks" else ""
        for item in items:
            console.print(Text(f"  - {clean(item)}", style=style))


def render_evaluation_markdown(report: EvaluationReport) -> str:
    lines = ["# Sentinel evaluation", ""]
    lines += [f"- **{label}:** {_md(value)}" for label, value in _evaluation_header(report)]
    for title, headers, rows in _evaluation_tables(report):
        lines += ["", f"## {title}", "", "| " + " | ".join(map(_md, headers)) + " |"]
        lines.append("|" + "---|" * len(headers))
        for row in rows:
            cells = ["**FAIL**" if v == "FAIL" else _md(v) for v in row]
            lines.append("| " + " | ".join(cells) + " |")
    for title, items in _evaluation_notes(report):
        lines += ["", f"## {title}", ""] + [f"- {_md(item)}" for item in items]
    return "\n".join(lines) + "\n"
