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
