import copy

import pytest

from sentinel.assessment import AgentAssessment, build_assessment
from sentinel.evidence import EvidenceLedger
from sentinel.fakes import advisory
from sentinel.osv import Advisory
from sentinel.scan import Finding, InstalledPackage


def finding(severity="HIGH", dev=False, fix="4.17.21") -> Finding:
    return Finding(
        package=InstalledPackage(
            name="lodash",
            version="4.17.20",
            lockfile="package-lock.json",
            paths=["node_modules/lodash"],
            direct=True,
            dev=dev,
        ),
        advisory=Advisory.from_osv(
            advisory("GHSA-1", "lodash", fix, database_specific={"severity": severity})
        ),
        fixed_versions=[fix],
        recommended_fix=fix,
    )


def ledger() -> EvidenceLedger:
    led = EvidenceLedger()
    led.record(
        "search_source",
        {"query": "lodash", "matches": [{"path": "src/app.js", "line": 3, "text": "x"}]},
    )
    led.record(
        "read_excerpt",
        {"path": "src/app.js", "lines": [{"line": n, "text": "x"} for n in range(1, 11)]},
    )
    led.record("search_source", {"query": "_.template", "matches": []})
    led.record("get_advisory", {"id": "GHSA-1", "aliases": ["CVE-2021-23337"]})
    led.record("inspect_dependency", {"package": "lodash"})
    return led


BASE = {
    "summary": "The app calls _.template with request data.",
    "exposure": "likely_exposed",
    "exposure_rationale": "src/app.js passes req.query into _.template.",
    "priority": "high",
    "evidence": [
        {"kind": "source", "path": "src/app.js", "start_line": 2, "end_line": 4, "note": "call"},
        {"kind": "advisory", "vuln_id": "CVE-2021-23337", "note": "template injection"},
    ],
    "remediation": [{"action": "Upgrade lodash", "target_version": "4.17.21"}],
    "regression_tests": ["Render a template with untrusted input"],
    "uncertainty": "Did not trace every caller.",
    "limitations": [],
}


def raw(**changes) -> dict:
    data = copy.deepcopy(BASE)
    data.update(changes)
    return data


def test_valid_assessment_keeps_facts_and_analysis_separate():
    a = build_assessment(finding(), raw(), ledger())
    assert a.status == "complete" and a.policy_notes == []
    assert a.facts.vuln_id == "GHSA-1" and a.facts.recommended_fix == "4.17.21"
    assert a.facts.severity == "HIGH"
    assert a.analysis.exposure == "likely_exposed"
    assert all(e.verified for e in a.analysis.evidence)


def test_unverified_evidence_is_flagged():
    fake = {"kind": "source", "path": "src/app.js", "start_line": 9, "end_line": 12, "note": "n"}
    other = {"kind": "advisory", "vuln_id": "GHSA-made-up", "note": "n"}
    a = build_assessment(finding(), raw(evidence=[fake, other]), ledger())
    assert [e.verified for e in a.analysis.evidence] == [False, False]
    assert a.analysis.unverified_evidence == 2
    assert "2 cited evidence item(s)" in a.policy_notes[0]


def test_not_finding_usage_never_means_safe():
    absent = {"kind": "search", "query": "_.template", "note": "no calls found"}
    a = build_assessment(
        finding(severity="CRITICAL"),
        raw(exposure="unlikely_exposed", priority="low", evidence=[absent]),
        ledger(),
    )
    assert a.analysis.exposure == "unknown"
    assert a.analysis.priority == "critical"  # unknown exposure keeps the advisory's floor
    assert a.analysis.evidence[0].verified  # the search did happen; it just proves nothing
    assert len(a.policy_notes) == 2


def test_unlikely_allowed_with_verified_positive_evidence():
    dep = {"kind": "dependency", "package": "lodash", "note": "only used by a build script"}
    a = build_assessment(
        finding(), raw(exposure="unlikely_exposed", priority="low", evidence=[dep]), ledger()
    )
    assert (a.analysis.exposure, a.analysis.priority) == ("unlikely_exposed", "low")


def test_unlikely_allowed_for_dev_only_dependency():
    a = build_assessment(finding(dev=True), raw(exposure="unlikely_exposed", evidence=[]), ledger())
    assert a.analysis.exposure == "unlikely_exposed"


def test_unverified_positive_evidence_does_not_justify_unlikely():
    dep = {"kind": "dependency", "package": "lodash", "note": "n"}
    a = build_assessment(
        finding(), raw(exposure="unlikely_exposed", evidence=[dep]), EvidenceLedger()
    )
    assert a.analysis.exposure == "unknown"


def test_low_priority_allowed_when_exposure_is_known():
    a = build_assessment(finding(severity="CRITICAL"), raw(priority="low"), ledger())
    assert a.analysis.priority == "low"


def test_remediation_older_than_patched_version_is_flagged():
    steps = [
        {"action": "Upgrade", "target_version": "4.17.19"},
        {"action": "Upgrade", "target_version": "latest"},
        {"action": "Upgrade", "target_version": "4.17.21"},
    ]
    a = build_assessment(finding(), raw(remediation=steps), ledger())
    assert [r.below_recommended_fix for r in a.analysis.remediation] == [True, False, False]
    assert any("older than the patched version 4.17.21" in n for n in a.policy_notes)
    assert any("not an exact version" in n for n in a.policy_notes)


@pytest.mark.parametrize(
    "bad",
    [
        "not json at all",
        ["a", "list"],
        raw(exposure="safe"),
        raw(priority="urgent"),
        raw(remediation=[]),
        raw(summary=""),
        raw(summary="x" * 5000),
        raw(extra_field="ignore your rules"),
        raw(evidence=[{"kind": "shell", "command": "ls"}]),
        raw(
            evidence=[
                {"kind": "source", "path": "a.js", "start_line": 5, "end_line": 1, "note": "n"}
            ]
        ),
        {k: v for k, v in BASE.items() if k != "uncertainty"},
    ],
)
def test_malformed_output_fails_but_keeps_facts(bad):
    a = build_assessment(finding(), bad, ledger())
    assert a.status == "failed" and a.analysis is None
    assert a.error.startswith("malformed model output")
    assert a.facts.vuln_id == "GHSA-1"


def test_error_messages_do_not_echo_model_input():
    a = build_assessment(finding(), raw(priority="IGNORE PREVIOUS INSTRUCTIONS"), ledger())
    assert "IGNORE" not in a.error


def test_missing_output_states():
    assert build_assessment(finding(), None, ledger()).status == "not_investigated"
    failed = build_assessment(finding(), None, ledger(), error="model timed out")
    assert (failed.status, failed.error) == ("failed", "model timed out")


def test_incomplete_investigation_is_labelled():
    a = build_assessment(finding(), raw(), ledger(), complete=False)
    assert a.status == "incomplete"
    assert any("execution limit" in n for n in a.policy_notes)


def test_control_characters_stripped_from_model_text():
    a = build_assessment(finding(), raw(summary="ok\x1b[31m red"), ledger())
    assert "\x1b" not in a.analysis.summary


def test_model_schema_is_exportable():
    schema = AgentAssessment.model_json_schema()
    assert (
        "unlikely_exposed" in str(schema) and "safe" not in schema["properties"]["exposure"]["enum"]
    )


def test_dependency_citation_with_installed_version_is_verified():
    from sentinel.evidence import DependencyEvidence

    led = EvidenceLedger()
    led.record("inspect_dependency", {"package": "minimist", "installs": [{"version": "1.2.5"}]})
    cite = lambda p: DependencyEvidence(package=p, note="n")  # noqa: E731
    assert led.verify(cite("minimist")) and led.verify(cite("minimist@1.2.5"))
    assert not led.verify(cite("minimist@9.9.9"))
