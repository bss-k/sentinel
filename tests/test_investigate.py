import json

import httpx
import pytest
from test_discovery import lock, write_lock
from test_scan_cli import PROJECT
from typer.testing import CliRunner

from sentinel import cli
from sentinel.agent import SUBMIT, Investigator
from sentinel.fake_model import ScriptedChatModel, calls, tool_call
from sentinel.fakes import FakeOSV, advisory
from sentinel.npm import NpmClient

ADVISORIES = {
    "GHSA-high": advisory(
        "GHSA-high",
        "lodash",
        "4.17.21",
        database_specific={"severity": "HIGH"},
        references=[{"url": "https://example.test/a"}, {"url": "javascript:alert(1)"}],
    ),
    "GHSA-low": advisory("GHSA-low", "mocha", None, database_specific={"severity": "LOW"}),
}
VULNS = {("lodash", "4.17.20"): ["GHSA-high"], ("mocha", "1.0.0"): ["GHSA-low"]}


def submission(summary="lodash.template is called with request data.", evidence=None) -> dict:
    return {
        "summary": summary,
        "exposure": "likely_exposed",
        "exposure_rationale": "See evidence.",
        "priority": "high",
        "evidence": evidence or [],
        "remediation": [{"action": "Upgrade lodash", "target_version": "4.17.21"}],
        "regression_tests": [],
        "uncertainty": "Limited review.",
        "limitations": [],
    }


@pytest.fixture
def project(tmp_path):
    write_lock(tmp_path, PROJECT)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.js").write_text("const _ = require('lodash');\n_.template(input);\n")
    return tmp_path


@pytest.fixture
def env(monkeypatch):
    """Offline wiring: fake OSV, fake npm, and a scripted model the test fills in."""
    monkeypatch.setenv("OPENAI_API_KEY", "test-key-not-real")
    fake = FakeOSV(VULNS, ADVISORIES)
    model = ScriptedChatModel(script=[])
    monkeypatch.setattr(cli, "OSVClient", fake.client)
    monkeypatch.setattr(
        cli,
        "NpmClient",
        lambda: NpmClient(
            httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404))),
            retry_delay=0,
        ),
    )
    monkeypatch.setattr(cli, "create_model", lambda name: model)
    return model


def invoke(*args):
    return CliRunner().invoke(cli.app, ["investigate", *map(str, args)])


def test_requires_api_key(project, env, monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY")
    result = invoke(project)
    assert result.exit_code == cli.EXIT_ERROR
    assert "OPENAI_API_KEY" in result.stderr and "sentinel scan" in result.stderr
    assert env.seen == []


def test_full_investigation_json(project, env):
    evidence = [
        {"kind": "source", "path": "src/app.js", "start_line": 1, "end_line": 2, "note": "call"}
    ]
    env.script = [
        calls(tool_call("search_source", {"query": "lodash"}, "a1")),
        calls(
            tool_call("read_excerpt", {"path": "src/app.js", "start_line": 1, "end_line": 2}, "a2")
        ),
        calls(tool_call(SUBMIT, submission(evidence=evidence))),
        calls(tool_call(SUBMIT, submission("mocha is a dev-only test runner."))),
    ]
    result = invoke(project, "--allow-source", "-f", "json")
    assert result.exit_code == cli.EXIT_FINDINGS
    assert "Investigating 1/2" in result.stderr and "redacted excerpts" in result.stderr

    data = json.loads(result.stdout)
    assert data["source_access"] is True and data["model"] == cli.DEFAULT_MODEL
    assert [r["assessment"]["facts"]["vuln_id"] for r in data["results"]] == [
        "GHSA-high",
        "GHSA-low",
    ]
    assert [r["assessment"]["status"] for r in data["results"]] == ["complete", "complete"]
    assert data["results"][0]["assessment"]["analysis"]["evidence"][0]["verified"] is True
    stats = data["stats"]
    assert (stats["investigated"], stats["complete"], stats["tool_calls"]) == (2, 2, 2)
    assert len(data["scan"]["findings"]) == 2  # deterministic findings always present


def test_model_failure_keeps_deterministic_findings(project, env):
    env.script = [RuntimeError("provider down"), RuntimeError("provider down")]
    result = invoke(project, "-f", "json")
    assert result.exit_code == cli.EXIT_FINDINGS
    data = json.loads(result.stdout)
    assert len(data["scan"]["findings"]) == 2
    assert [r["assessment"]["status"] for r in data["results"]] == ["failed", "failed"]
    assert data["results"][0]["assessment"]["facts"]["recommended_fix"] == "4.17.21"
    assert "2 of 2 AI investigation(s) failed" in result.stderr
    assert "provider down" in result.stderr


def test_max_findings_limits_model_use(project, env):
    env.script = [calls(tool_call(SUBMIT, submission()))]
    data = json.loads(invoke(project, "--max-findings", "1", "-f", "json").stdout)
    assert [r["stop_reason"] for r in data["results"]] == ["submitted", "not_run"]
    assert data["results"][1]["assessment"]["status"] == "not_investigated"
    assert len(env.seen) == 1


def test_source_tools_need_explicit_authorization(project, env):
    env.script = [
        calls(tool_call("search_source", {"query": "lodash"}, "a1")),
        calls(tool_call(SUBMIT, submission())),
        calls(tool_call(SUBMIT, submission())),
    ]
    result = invoke(project, "-f", "markdown")
    assert "search_source" not in env.bound[0]["tools"]
    assert "Source access: not authorized" in result.stdout
    assert "not authorized" in result.stderr


def test_markdown_escapes_model_text_and_marks_unverified(project, env):
    fake = [{"kind": "source", "path": "src/app.js", "start_line": 50, "end_line": 51, "note": "x"}]
    bad = calls(tool_call(SUBMIT, submission("<img src=x onerror=alert(1)> | pwned", fake)))
    env.script = [bad, bad.model_copy(deep=True), calls(tool_call(SUBMIT, submission()))]
    text = invoke(project, "-f", "markdown").stdout
    assert "<img" not in text and "&lt;img" in text
    assert "**unverified**" in text
    assert "<https://example.test/a>" in text
    assert "](javascript:" not in text and "<javascript:" not in text
    assert "Advisory (OSV, authoritative)" in text and "AI assessment" in text


def test_agent_crash_is_contained(project, env, monkeypatch):
    def crash(self, finding):
        raise KeyError("bug")

    monkeypatch.setattr(Investigator, "investigate", crash)
    data = json.loads(invoke(project, "-f", "json").stdout)
    assert [r["stop_reason"] for r in data["results"]] == ["internal_error", "internal_error"]
    assert data["results"][0]["assessment"]["error"] == "investigation crashed: KeyError"


def test_terminal_output(project, env):
    env.script = [calls(tool_call(SUBMIT, submission())), calls(tool_call(SUBMIT, submission()))]
    result = invoke(project)
    assert result.exit_code == cli.EXIT_FINDINGS
    assert "AI investigation" in result.stdout and "exposure: likely_exposed" in result.stdout
    assert "warning" not in result.stderr


def test_clean_project_never_calls_the_model(tmp_path, env):
    write_lock(tmp_path, lock({"": {}, "node_modules/ok": {"version": "1.0.0"}}))
    result = invoke(tmp_path, "-f", "json")
    assert result.exit_code == cli.EXIT_CLEAN
    assert env.seen == [] and json.loads(result.stdout)["results"] == []
