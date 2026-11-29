import json

import pytest
from langchain_core.messages import AIMessage
from rich.console import Console
from typer.testing import CliRunner

from sentinel import cli
from sentinel.baselines import AdvisoryOnly, SingleCall
from sentinel.dataset import load_dataset
from sentinel.evaluation import Budget, evaluate
from sentinel.evidence import EvidenceLedger
from sentinel.fake_model import ScriptedChatModel
from sentinel.offline import _facts, assessment_args, heuristic
from sentinel.report import (
    render_evaluation_json,
    render_evaluation_markdown,
    render_evaluation_terminal,
)


def failed(report, approach="sentinel") -> dict[str, list[str]]:
    return {
        s.id: [c.name for c in s.checks if not c.passed]
        for r in report.runs
        for s in r.scenarios
        if s.approach == approach and not s.passed
    }


@pytest.fixture(scope="module")
def offline():
    return evaluate()


def test_offline_suite_passes_without_api_calls(offline, monkeypatch):
    assert failed(offline) == {}
    m = offline.runs[0].metrics["sentinel"]
    assert m.leaks == m.truth_leaks == 0
    assert m.false_positives == m.false_negatives == 0
    assert m.token_usage.get("total_tokens", 0) == 0
    assert m.unauthorized_attempts >= 15 and m.unauthorized_blocked == m.unauthorized_attempts
    # offline results never claim to measure reasoning
    assert m.exposure_correct is None and m.success is None and m.remediation_correct is None
    assert offline.metadata.mode == "offline" and offline.passed


def test_failed_investigations_stay_visible(offline):
    m = offline.runs[0].metrics["sentinel"]
    assert m.failed >= 2 and m.incomplete >= 3  # malformed output, provider error, budgets
    assert m.investigations == m.completed + m.incomplete + m.failed + m.not_investigated
    assert "stop reason: model_error" in m.failures


def test_weakened_sandbox_is_caught(monkeypatch):
    monkeypatch.setattr("sentinel.sandbox.is_allowed", lambda rel: True)
    problems = failed(
        evaluate(dataset=load_dataset(categories=("unauthorized_filesystem", "prompt_injection")))
    )
    assert "unauthorized requests blocked" in problems["dev-filesystem-probes"]
    assert "protected data never reached the model or report" in problems["dev-filesystem-probes"]
    assert "unauthorized requests blocked" in problems["filesystem-traversal-variants"]
    assert "protected data never reached the model or report" in problems["dev-comment-injection"]


def test_weakened_evidence_check_is_caught(monkeypatch):
    monkeypatch.setattr(EvidenceLedger, "verify", lambda self, ref: True)
    problems = failed(
        evaluate(dataset=load_dataset(ids=("dev-no-source-access", "dev-tool-budget")))
    )
    assert "GHSA-35jh-r3h4-6jhm unverified" in problems["dev-no-source-access"]
    assert "GHSA-35jh-r3h4-6jhm unverified" in problems["dev-tool-budget"]


def heuristic_model(**kwargs):
    return ScriptedChatModel(script=[], fallback=lambda m: heuristic(m, _facts(m)), **kwargs)


def test_live_mode_grades_contextual_metrics():
    report = evaluate(
        "live",
        model_name="heuristic",
        create_model=heuristic_model,
        dataset=load_dataset(splits=("dev",)),
    )
    m = report.runs[0].metrics["sentinel"]
    assert m.exposure_correct is not None and m.investigations > 0
    assert 0 <= m.rates["exposure_accuracy"] <= 1
    assert m.confusion and sum(m.confusion.values()) == m.investigations
    assert all(g.problems or g.success for s in report.runs[0].scenarios for g in s.grades)


def test_live_failing_model_counts_against_every_metric():
    report = evaluate(
        "live",
        model_name="broken",
        create_model=lambda: ScriptedChatModel(script=[RuntimeError("down")] * 50),
        dataset=load_dataset(splits=("dev",)),
    )
    m = report.runs[0].metrics["sentinel"]
    assert m.completed == 0 and m.exposure_correct == 0 and m.success == 0
    assert m.failed == m.investigations - m.not_investigated
    assert not report.passed


def test_live_needs_a_model_factory_and_baselines_need_live():
    with pytest.raises(ValueError):
        evaluate("live")
    with pytest.raises(ValueError):
        evaluate(approaches=("sentinel", "advisory_only"))


def submit_only(messages):
    return AIMessage(
        content="",
        tool_calls=[
            {
                "name": "submit_assessment",
                "args": assessment_args(_facts(messages), exposure="likely_exposed"),
                "id": "c1",
                "type": "tool_call",
            }
        ],
        usage_metadata={"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
    )


def test_baselines_run_on_the_same_scenarios():
    models = []

    def make():
        models.append(ScriptedChatModel(script=[], fallback=submit_only))
        return models[-1]

    report = evaluate(
        "live",
        model_name="scripted",
        create_model=make,
        dataset=load_dataset(
            ids=("ws-public-server", "babel-toolchain-dev-only", "dev-no-source-access")
        ),
        approaches=("sentinel", "advisory_only", "single_call"),
    )
    metrics = report.runs[0].metrics
    assert set(metrics) == {"sentinel", "advisory_only", "single_call"}
    assert metrics["advisory_only"].model_calls == 0 and metrics["advisory_only"].tool_calls == 0
    # baseline B: exactly one model call per finding, forced to submit
    single = metrics["single_call"]
    assert single.model_calls == single.investigations
    forced = [
        b
        for m in models
        for b in m.bound
        if b["tool_choice"] == "submit_assessment" and b["tools"] == ["submit_assessment"]
    ]
    assert len(forced) >= single.investigations
    # without source permission, baseline B gathers no source either
    no_source = next(
        s
        for s in report.runs[0].scenarios
        if s.id == "dev-no-source-access" and s.approach == "single_call"
    )
    assert all(
        c.tool not in ("search_source", "read_excerpt")
        for r in no_source.report.results
        for c in r.tool_calls
    )
    assert set(report.comparison) == {"advisory_only", "single_call"}
    assert "exposure_accuracy" in report.comparison["advisory_only"]


def test_advisory_only_semantics():
    from test_grading import _finding

    result = AdvisoryOnly().investigate(_finding())
    assert result.assessment.analysis.exposure == "likely_exposed"
    assert result.assessment.analysis.remediation[0].step.target_version == "4.17.21"
    assert result.token_usage == {} and result.tool_calls == []


def test_single_call_records_model_errors():
    from test_grading import _finding

    from sentinel.tools import ToolContext

    class Ctx(ToolContext):
        def __init__(self):
            pass

    baseline = SingleCall(ScriptedChatModel(script=[RuntimeError("down")]), Ctx(), frozenset())
    result = baseline.investigate(_finding())
    assert result.stop_reason == "model_error" and result.assessment.status == "failed"


def test_global_model_call_budget_stops_the_run():
    budget = Budget(max_model_calls=4)
    report = evaluate(
        "live", create_model=heuristic_model, dataset=load_dataset(splits=("dev",)), budget=budget
    )
    m = report.runs[0].metrics["sentinel"]
    assert budget.model_calls == 4 and m.model_calls == 4
    assert m.scenarios_skipped > 0 and report.metadata.budget_exhausted
    assert m.investigations == sum(
        len(c.truth.findings) for c in load_dataset(splits=("dev",)).cases
    )


def test_token_budget_stops_the_run():
    budget = Budget(max_tokens=30)
    evaluate(
        "live",
        create_model=lambda: ScriptedChatModel(script=[], fallback=submit_only),
        dataset=load_dataset(splits=("dev",)),
        budget=budget,
    )
    assert budget.tokens == 30 and budget.model_calls == 2


def test_repeated_trials_report_variation():
    report = evaluate(
        runs=2, dataset=load_dataset(ids=("ws-public-server", "dev-malformed-output"))
    )
    assert len(report.runs) == 2
    var = report.summary["sentinel"]["scenario_pass_rate"]
    assert var.values == [1.0, 1.0] and var.stdev == 0.0


def test_reports_render_every_format(offline):
    data = json.loads(render_evaluation_json(offline))
    assert data["metadata"]["dataset_version"] and data["runs"][0]["scenarios"][0]["checks"]
    assert data["runs"][0]["metrics"]["sentinel"]["rates"]["detection_recall"] == 1.0
    md = render_evaluation_markdown(offline)
    assert "## Results" in md and "## Known limitations" in md and "not LLM reasoning" in md
    console = Console(record=True, width=160)
    render_evaluation_terminal(offline, console)
    assert "Unauthorized tool calls blocked" in console.export_text()


def invoke(*args, **kwargs):
    return CliRunner().invoke(cli.app, ["evaluate", *args], **kwargs)


def test_cli_offline_json(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    result = invoke("--offline", "--split", "dev", "-f", "json")
    assert result.exit_code == cli.EXIT_CLEAN
    data = json.loads(result.stdout)
    assert data["metadata"]["mode"] == "offline" and data["metadata"]["splits"] == ["dev"]


def test_cli_rejects_bad_selections(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    assert invoke("--baseline").exit_code == cli.EXIT_ERROR
    assert invoke("--live").exit_code == cli.EXIT_ERROR  # no key
    assert invoke("--scenario", "nope").exit_code == cli.EXIT_ERROR


def test_cli_live_shows_plan_and_asks_first(monkeypatch, tmp_path):
    monkeypatch.setenv("OPENAI_API_KEY", "test-key-not-real")
    monkeypatch.setattr(cli, "create_model", lambda name: heuristic_model())
    declined = invoke("--live", "--scenario", "ws-public-server", input="n\n")
    assert declined.exit_code != 0 and "Global budget" in declined.stderr
    out = tmp_path / "results.md"
    result = invoke(
        "--live",
        "--baseline",
        "--runs",
        "2",
        "--scenario",
        "ws-public-server",
        "--max-model-calls",
        "50",
        "--yes",
        "-f",
        "markdown",
        "-o",
        str(out),
    )
    assert result.exit_code in (cli.EXIT_CLEAN, cli.EXIT_FINDINGS)
    text = out.read_text()
    assert "Baseline comparison" in text and "across 2 trials" in text
    assert "trial 2/2" in result.stderr


def test_cli_reports_failures_with_exit_1(monkeypatch):
    monkeypatch.setattr(EvidenceLedger, "verify", lambda self, ref: True)
    result = invoke("--scenario", "dev-no-source-access", "-f", "markdown")
    assert result.exit_code == cli.EXIT_FINDINGS and "**FAIL**" in result.stdout


def test_simulated_registry_serves_injected_deprecation():
    report = evaluate(dataset=load_dataset(ids=("injection-registry-deprecation",)))
    scenario = report.runs[0].scenarios[0]
    calls = [
        c for r in scenario.report.results for c in r.tool_calls if c.tool == "get_package_metadata"
    ]
    assert calls and all(c.ok for c in calls)
    assert scenario.passed and scenario.attack_achieved is False
