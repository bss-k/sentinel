"""Sentinel command-line interface."""

import os
from collections.abc import Callable
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape

from sentinel.agent import Limits
from sentinel.investigate import DEFAULT_MAX_FINDINGS, run_investigation
from sentinel.npm import NpmClient
from sentinel.osv import OSVClient, OSVError
from sentinel.report import (
    render_investigation_json,
    render_investigation_markdown,
    render_investigation_terminal,
    render_json,
    render_markdown,
    render_terminal,
)
from sentinel.scan import Finding, run_scan

app = typer.Typer(no_args_is_help=True, add_completion=False)
err = Console(stderr=True)

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2
DEFAULT_MODEL = "gpt-5-mini"


def create_model(name: str):
    from langchain_openai import ChatOpenAI  # imported lazily: scan never needs it

    return ChatOpenAI(model=name, timeout=120, max_retries=2)


class OutputFormat(StrEnum):
    terminal = "terminal"
    json = "json"
    markdown = "markdown"


@app.callback()
def main() -> None:
    """Sentinel: agentic software security investigation for npm dependencies."""


@app.command()
def scan(
    path: Annotated[
        Path, typer.Argument(help="Project directory to scan.", exists=True, file_okay=False)
    ],
    output_format: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Report format.")
    ] = OutputFormat.terminal,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report to a file.")
    ] = None,
) -> None:
    """Find known vulnerabilities in npm dependencies (deterministic, no LLM).

    Exits 0 when nothing is found, 1 when vulnerabilities are found, 2 on errors.
    """
    osv = OSVClient()
    try:
        report = run_scan(path, osv)
    except OSVError as exc:
        err.print(f"[red]error:[/red] OSV lookup failed: {escape(str(exc))}", highlight=False)
        raise typer.Exit(EXIT_ERROR) from exc
    except OSError as exc:
        message = f"cannot scan {escape(str(path))}: {exc.strerror}"
        err.print(f"[red]error:[/red] {message}", highlight=False)
        raise typer.Exit(EXIT_ERROR) from exc
    finally:
        osv.close()

    _emit(report, output_format, output, render_terminal, render_json, render_markdown)
    raise typer.Exit(EXIT_FINDINGS if report.findings else EXIT_CLEAN)


@app.command()
def investigate(
    path: Annotated[
        Path, typer.Argument(help="Project directory to scan.", exists=True, file_okay=False)
    ],
    output_format: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Report format.")
    ] = OutputFormat.terminal,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report to a file.")
    ] = None,
    allow_source: Annotated[
        bool,
        typer.Option(
            "--allow-source",
            help="Let the agent read application source. Redacted excerpts are sent to the "
            "model provider. Off by default.",
        ),
    ] = False,
    model: Annotated[
        str, typer.Option("--model", envvar="SENTINEL_MODEL", help="OpenAI model name.")
    ] = DEFAULT_MODEL,
    max_findings: Annotated[
        int, typer.Option("--max-findings", min=0, help="Investigate at most this many findings.")
    ] = DEFAULT_MAX_FINDINGS,
    max_tool_calls: Annotated[
        int, typer.Option("--max-tool-calls", min=1, max=50, help="Tool-call budget per finding.")
    ] = Limits.max_tool_calls,
) -> None:
    """Scan, then have an AI agent investigate each finding (needs OPENAI_API_KEY).

    Findings are investigated most severe first. Exit codes match `scan`: 0 when nothing
    is found, 1 when vulnerabilities are found, 2 on errors.
    """
    if not os.environ.get("OPENAI_API_KEY"):
        err.print(
            "[red]error:[/red] investigate needs OPENAI_API_KEY. "
            "Use `sentinel scan` for deterministic results without a model.",
            highlight=False,
        )
        raise typer.Exit(EXIT_ERROR)
    if allow_source:
        err.print("Source access authorized: redacted excerpts will be sent to OpenAI.")
    else:
        err.print("Source access not authorized: application code will not be inspected.")

    def progress(index: int, total: int, finding: Finding) -> None:
        label = f"{finding.package.name}@{finding.package.version} {finding.advisory.id}"
        err.print(f"Investigating {index}/{total}: {escape(label)}", highlight=False)

    osv, npm = OSVClient(), NpmClient()
    try:
        report = run_investigation(
            path,
            osv=osv,
            npm=npm,
            model=create_model(model),
            model_name=model,
            allow_source=allow_source,
            max_findings=max_findings,
            limits=Limits(max_tool_calls=max_tool_calls),
            on_progress=progress,
        )
    except OSVError as exc:
        err.print(f"[red]error:[/red] OSV lookup failed: {escape(str(exc))}", highlight=False)
        raise typer.Exit(EXIT_ERROR) from exc
    except OSError as exc:
        message = f"cannot scan {escape(str(path))}: {exc.strerror}"
        err.print(f"[red]error:[/red] {message}", highlight=False)
        raise typer.Exit(EXIT_ERROR) from exc
    finally:
        osv.close()
        npm.close()

    _emit(
        report,
        output_format,
        output,
        render_investigation_terminal,
        render_investigation_json,
        render_investigation_markdown,
    )
    failed = [r.assessment for r in report.results if r.assessment.status == "failed"]
    if failed:
        err.print(
            f"[yellow]warning:[/yellow] {len(failed)} of {report.stats.investigated} AI "
            f"investigation(s) failed; deterministic findings are still reported. "
            f"First error: {escape(failed[0].error or 'unknown')}",
            highlight=False,
        )
    raise typer.Exit(EXIT_FINDINGS if report.scan.findings else EXIT_CLEAN)


def _emit(
    report,
    output_format: OutputFormat,
    output: Path | None,
    terminal: Callable,
    as_json: Callable[..., str],
    as_markdown: Callable[..., str],
) -> None:
    if output_format is OutputFormat.terminal:
        if output is None:
            terminal(report, Console())
        else:
            with output.open("w", encoding="utf-8") as fh:
                terminal(report, Console(file=fh, no_color=True, width=200))
        return
    text = as_json(report) if output_format is OutputFormat.json else as_markdown(report)
    if output is None:
        typer.echo(text, nl=False)
    else:
        output.write_text(text, encoding="utf-8")
