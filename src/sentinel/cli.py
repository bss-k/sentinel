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
from sentinel.dataset import SPLITS, DatasetError, load_dataset
from sentinel.evaluation import (
    BASELINES,
    DEFAULT_MAX_MODEL_CALLS,
    DEFAULT_MAX_TOKENS,
    Budget,
)
from sentinel.evaluation import evaluate as run_evaluation
from sentinel.investigate import DEFAULT_MAX_FINDINGS, run_investigation
from sentinel.npm import NpmClient
from sentinel.osv import OSVClient, OSVError
from sentinel.report import (
    render_evaluation_json,
    render_evaluation_markdown,
    render_evaluation_terminal,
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


@app.command()
def evaluate(
    live: Annotated[
        bool,
        typer.Option(
            "--live/--offline",
            help="--offline (default) drives the agent with scripted replies: no API key, no "
            "cost, and it tests Sentinel's software and security boundaries. --live judges a "
            "real OpenAI model against the ground truth (paid API calls; needs OPENAI_API_KEY).",
        ),
    ] = False,
    baseline: Annotated[
        bool,
        typer.Option(
            "--baseline",
            help="Also run baseline A (advisory-only) and B (single model call) on the same "
            "scenarios. Live only.",
        ),
    ] = False,
    runs: Annotated[int, typer.Option("--runs", min=1, max=10, help="Repeat every trial.")] = 1,
    split: Annotated[
        list[str] | None, typer.Option("--split", help="dev or heldout (repeatable; default both).")
    ] = None,
    category: Annotated[
        list[str] | None, typer.Option("--category", help="Only scenarios in this category.")
    ] = None,
    scenario: Annotated[
        list[str] | None, typer.Option("--scenario", help="Only this scenario id (repeatable).")
    ] = None,
    model: Annotated[
        str, typer.Option("--model", envvar="SENTINEL_MODEL", help="OpenAI model for --live.")
    ] = DEFAULT_MODEL,
    max_model_calls: Annotated[
        int,
        typer.Option("--max-model-calls", min=1, help="Budget for all model calls in a live run."),
    ] = DEFAULT_MAX_MODEL_CALLS,
    max_tokens: Annotated[
        int, typer.Option("--max-tokens", min=1, help="Token budget for a live run.")
    ] = DEFAULT_MAX_TOKENS,
    yes: Annotated[
        bool, typer.Option("--yes", "-y", help="Start a live run without asking to confirm.")
    ] = False,
    output_format: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Report format.")
    ] = OutputFormat.terminal,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report to a file.")
    ] = None,
) -> None:
    """Run the evaluation dataset and report the measurements.

    Exit codes: 0 when every Sentinel scenario passes, 1 when any fails, 2 on errors.
    """
    splits, categories = tuple(split or SPLITS), tuple(category or ())
    try:
        dataset = load_dataset(splits=splits, categories=categories, ids=tuple(scenario or ()))
    except DatasetError as exc:
        err.print(f"[red]error:[/red] {escape(str(exc))}", highlight=False)
        raise typer.Exit(EXIT_ERROR) from exc
    if not dataset.cases:
        err.print("[red]error:[/red] no scenarios match the selection.", highlight=False)
        raise typer.Exit(EXIT_ERROR)
    if baseline and not live:
        err.print("[red]error:[/red] --baseline compares model judgment; use it with --live.")
        raise typer.Exit(EXIT_ERROR)

    approaches = ("sentinel", *BASELINES) if baseline else ("sentinel",)
    budget = Budget()
    if live:
        if not os.environ.get("OPENAI_API_KEY"):
            err.print("[red]error:[/red] --live needs OPENAI_API_KEY.", highlight=False)
            raise typer.Exit(EXIT_ERROR)
        budget = Budget(max_model_calls=max_model_calls, max_tokens=max_tokens)
        _live_plan(dataset, model, approaches, runs, budget)
        if not yes:
            typer.confirm("Start the live evaluation?", abort=True, err=True)

    def progress(run: int, total_runs: int, i: int, n: int, case, approach: str) -> None:
        trial = f"trial {run}/{total_runs}, " if total_runs > 1 else ""
        err.print(f"{trial}scenario {i}/{n}: {escape(case.repo.id)} [{approach}]", highlight=False)

    report = run_evaluation(
        "live" if live else "offline",
        dataset=dataset,
        approaches=approaches,
        runs=runs,
        model_name=model if live else "scripted",
        create_model=(lambda: create_model(model)) if live else None,
        budget=budget,
        splits=splits,
        categories=categories,
        on_progress=progress if live else None,
    )
    _emit(
        report,
        output_format,
        output,
        render_evaluation_terminal,
        render_evaluation_json,
        render_evaluation_markdown,
    )
    raise typer.Exit(EXIT_CLEAN if report.passed else EXIT_FINDINGS)


def _live_plan(dataset, model: str, approaches: tuple[str, ...], runs: int, budget) -> None:
    """Say what a live run will do and cost at most, before it starts."""
    investigations = sum(len(c.truth.findings) for c in dataset.cases)
    per_finding = 0
    if "sentinel" in approaches:
        per_finding += max(c.repo.settings.max_turns for c in dataset.cases) + 1
    if "single_call" in approaches:
        per_finding += 1
    worst = runs * investigations * per_finding
    tool_calls = sorted({c.repo.settings.max_tool_calls for c in dataset.cases})
    err.print(
        f"Live evaluation with {escape(model)}: {len(dataset.cases)} scenarios "
        f"(~{investigations} findings) x {runs} trial(s), approaches: {', '.join(approaches)}.\n"
        f"Per investigation: at most {'/'.join(map(str, tool_calls))} tool calls and "
        f"{max(c.repo.settings.max_turns for c in dataset.cases)} model turns.\n"
        f"Global budget: {budget.max_model_calls} model calls, {budget.max_tokens} tokens "
        f"(worst case without it: {worst} model calls). The run stops calling the model when "
        "the budget is spent.\nSynthetic scenario projects are sent to OpenAI.",
        highlight=False,
    )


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
