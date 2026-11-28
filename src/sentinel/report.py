"""Render scan reports as terminal output, JSON, or Markdown.

Advisory and lockfile text is untrusted: control characters are stripped everywhere,
terminal output never interprets Rich markup from data, and Markdown output escapes HTML.
"""

import html
import re

from rich.console import Console
from rich.table import Table
from rich.text import Text

from sentinel.scan import Finding, ScanReport

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_SEVERITY_STYLE = {"CRITICAL": "bold red", "HIGH": "red", "MODERATE": "yellow", "LOW": "cyan"}


def clean(value: str | None) -> str:
    return _CONTROL.sub("", value or "")


def _scope(finding: Finding) -> str:
    pkg = finding.package
    return f"{'direct' if pkg.direct else 'transitive'}, {'dev' if pkg.dev else 'prod'}"


def _fix(finding: Finding) -> str:
    return ", ".join(finding.fixed_versions) or "none listed"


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


def render_markdown(report: ScanReport) -> str:
    lines = [
        "# Sentinel scan report",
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
