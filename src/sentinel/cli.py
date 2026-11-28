"""Sentinel command-line interface."""

from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape

from sentinel.osv import OSVClient, OSVError
from sentinel.report import render_json, render_markdown, render_terminal
from sentinel.scan import run_scan

app = typer.Typer(no_args_is_help=True, add_completion=False)
err = Console(stderr=True)

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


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

    if output_format is OutputFormat.terminal:
        if output is None:
            render_terminal(report, Console())
        else:
            with output.open("w", encoding="utf-8") as fh:
                render_terminal(report, Console(file=fh, no_color=True, width=200))
    else:
        render = render_json if output_format is OutputFormat.json else render_markdown
        text = render(report)
        if output is None:
            typer.echo(text, nl=False)
        else:
            output.write_text(text, encoding="utf-8")

    raise typer.Exit(EXIT_FINDINGS if report.findings else EXIT_CLEAN)
