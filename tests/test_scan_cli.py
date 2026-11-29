import io
import json

import pytest
from rich.console import Console
from test_discovery import lock, write_lock
from typer.testing import CliRunner

from sentinel import cli
from sentinel.fakes import FakeOSV, advisory
from sentinel.report import render_terminal
from sentinel.scan import run_scan

PROJECT = lock(
    {
        "": {"dependencies": {"lodash": "^4", "safe": "^1"}, "devDependencies": {"mocha": "^1"}},
        "node_modules/lodash": {"version": "4.17.20"},
        "node_modules/safe": {"version": "1.0.0"},
        "node_modules/safe/node_modules/lodash": {"version": "4.17.20"},
        "node_modules/mocha": {"version": "1.0.0", "dev": True},
        "node_modules/from-git": {"version": "1.0.0", "resolved": "git+ssh://git@x/y.git#abc"},
    }
)

ADVISORIES = {
    "GHSA-low": advisory("GHSA-low", "mocha", None, database_specific={"severity": "LOW"}),
    "GHSA-high": advisory(
        "GHSA-high",
        "lodash",
        "4.17.21",
        database_specific={"severity": "HIGH"},
        summary="Prototype pollution <script>alert(1)</script> | [bold]x[/bold]\x1b[31m",
    ),
    "GHSA-gone": advisory("GHSA-gone", "lodash", withdrawn="2024-01-01T00:00:00Z"),
}
VULNS = {
    ("lodash", "4.17.20"): ["GHSA-gone", "GHSA-high"],
    ("mocha", "1.0.0"): ["GHSA-low"],
}


@pytest.fixture
def project(tmp_path):
    write_lock(tmp_path, PROJECT)
    return tmp_path


@pytest.fixture
def fake(monkeypatch):
    fake = FakeOSV(VULNS, ADVISORIES)
    monkeypatch.setattr(cli, "OSVClient", fake.client)
    return fake


def test_run_scan_merges_installs_and_orders_by_severity(project):
    report = run_scan(project, FakeOSV(VULNS, ADVISORIES).client())

    assert [f.advisory.id for f in report.findings] == ["GHSA-high", "GHSA-low"]
    lodash = report.findings[0]
    assert lodash.package.paths == ["node_modules/lodash", "node_modules/safe/node_modules/lodash"]
    assert lodash.package.direct and not lodash.package.dev
    assert lodash.fixed_versions == ["4.17.21"]
    assert lodash.recommended_fix == "4.17.21"
    assert report.findings[1].package.dev
    assert report.withdrawn_skipped == ["GHSA-gone"]
    assert report.packages_scanned == 3  # lodash, safe, mocha; the git dep is not queried
    assert any("not the npm registry" in i.message for i in report.issues)


def test_scan_json_output(project, fake):
    result = CliRunner().invoke(cli.app, ["scan", str(project), "--format", "json"])
    assert result.exit_code == cli.EXIT_FINDINGS
    data = json.loads(result.stdout)
    assert [f["advisory"]["id"] for f in data["findings"]] == ["GHSA-high", "GHSA-low"]


def test_scan_markdown_escapes_untrusted_text(project, fake, tmp_path):
    out = tmp_path / "report.md"
    result = CliRunner().invoke(cli.app, ["scan", str(project), "-f", "markdown", "-o", str(out)])
    assert result.exit_code == cli.EXIT_FINDINGS
    text = out.read_text()
    assert "<script>" not in text and "&lt;script&gt;" in text
    assert "\x1b" not in text
    assert "[GHSA-high](https://osv.dev/vulnerability/GHSA-high)" in text


def test_scan_terminal_output(project, fake):
    result = CliRunner().invoke(cli.app, ["scan", str(project)])
    assert result.exit_code == cli.EXIT_FINDINGS
    assert "GHSA-high" in result.stdout


def test_terminal_render_does_not_interpret_markup(project):
    buffer = io.StringIO()
    report = run_scan(project, FakeOSV(VULNS, ADVISORIES).client())
    render_terminal(report, Console(file=buffer, width=400))
    text = buffer.getvalue()
    assert "[bold]x[/bold]" in text  # shown literally, not rendered
    assert "\x1b" not in text


def test_scan_clean_project_exits_zero(tmp_path, fake):
    write_lock(tmp_path, lock({"": {}, "node_modules/ok": {"version": "1.0.0"}}))
    result = CliRunner().invoke(cli.app, ["scan", str(tmp_path)])
    assert result.exit_code == cli.EXIT_CLEAN


def test_scan_osv_failure_exits_with_error(project, fake):
    fake.fail_with = 500
    result = CliRunner().invoke(cli.app, ["scan", str(project)])
    assert result.exit_code == cli.EXIT_ERROR
    assert "OSV lookup failed" in result.stderr


def test_scan_rejects_missing_directory(tmp_path):
    result = CliRunner().invoke(cli.app, ["scan", str(tmp_path / "missing")])
    assert result.exit_code == 2
