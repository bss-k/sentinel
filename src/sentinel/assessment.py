"""Structured security assessments, and the deterministic policy applied to AI output.

An Assessment keeps two things apart:

- `facts`: authoritative data from OSV and the lockfile. The model never writes these.
- `analysis`: the model's contextual conclusions, after policy checks. Every evidence
  reference is marked verified or not against what tools actually returned, and the
  policy may override conclusions the evidence does not support (recorded in
  `policy_notes`).

The model's raw output is validated against AgentAssessment. Anything malformed leaves
the facts intact and marks the assessment failed.
"""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sentinel.evidence import Evidence, EvidenceLedger, SearchEvidence, Text
from sentinel.osv import Severity
from sentinel.scan import Finding
from sentinel.semver import parse

Exposure = Literal["likely_exposed", "possibly_exposed", "unlikely_exposed", "unknown"]
Priority = Literal["critical", "high", "medium", "low"]
Status = Literal["complete", "incomplete", "failed", "not_investigated"]

PRIORITY_RANK: dict[str, int] = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SEVERITY_PRIORITY: dict[str, Priority] = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
}
UNKNOWN_SEVERITY_PRIORITY: Priority = "medium"


# ---- what the model must produce ------------------------------------------------------


class RemediationStep(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Text(500) = Field(description="A concrete step, e.g. upgrade or code change.")
    target_version: Text(64) | None = Field(
        None, description="Version to upgrade the vulnerable package to, if this is an upgrade."
    )


class AgentAssessment(BaseModel):
    """The model's structured conclusion for one finding."""

    model_config = ConfigDict(extra="forbid")

    summary: Text(1000)
    exposure: Exposure = Field(
        description="How likely the application is exposed. There is deliberately no 'safe' "
        "value: use unlikely_exposed only with positive evidence, and unknown when usage "
        "simply could not be found."
    )
    exposure_rationale: Text(2000)
    priority: Priority = Field(description="Application-specific remediation priority.")
    evidence: list[Evidence] = Field(default_factory=list, max_length=20)
    remediation: list[RemediationStep] = Field(min_length=1, max_length=5)
    regression_tests: list[Text(300)] = Field(default_factory=list, max_length=10)
    uncertainty: Text(1000)
    limitations: list[Text(300)] = Field(default_factory=list, max_length=10)


# ---- what Sentinel reports ------------------------------------------------------------


class AdvisoryFacts(BaseModel):
    """Authoritative data from OSV and the lockfile."""

    vuln_id: str
    aliases: list[str]
    package: str
    installed_version: str
    lockfile: str
    install_paths: list[str]
    direct: bool
    dev: bool
    severity: str | None
    severity_vectors: list[Severity]
    summary: str | None
    fixed_versions: list[str]
    recommended_fix: str | None
    references: list[str]

    @classmethod
    def from_finding(cls, finding: Finding) -> "AdvisoryFacts":
        adv, pkg = finding.advisory, finding.package
        return cls(
            vuln_id=adv.id,
            aliases=adv.aliases,
            package=pkg.name,
            installed_version=pkg.version,
            lockfile=pkg.lockfile,
            install_paths=pkg.paths,
            direct=pkg.direct,
            dev=pkg.dev,
            severity=finding.severity,
            severity_vectors=adv.severity,
            summary=adv.summary,
            fixed_versions=finding.fixed_versions,
            recommended_fix=finding.recommended_fix,
            references=[r.url for r in adv.references],
        )


class CheckedEvidence(BaseModel):
    ref: Evidence
    verified: bool  # a tool returned this data during the investigation


class CheckedRemediation(BaseModel):
    step: RemediationStep
    below_recommended_fix: bool = False  # target is older than the advisory's patched version


class Analysis(BaseModel):
    """AI-generated conclusions, after policy checks."""

    summary: str
    exposure: Exposure
    exposure_rationale: str
    priority: Priority
    evidence: list[CheckedEvidence]
    remediation: list[CheckedRemediation]
    regression_tests: list[str]
    uncertainty: str
    limitations: list[str]

    @property
    def unverified_evidence(self) -> int:
        return sum(not e.verified for e in self.evidence)


class Assessment(BaseModel):
    facts: AdvisoryFacts
    status: Status
    analysis: Analysis | None = None
    policy_notes: list[str] = []
    error: str | None = None


# ---- policy ---------------------------------------------------------------------------


def severity_priority(facts: AdvisoryFacts) -> Priority:
    return SEVERITY_PRIORITY.get(facts.severity or "", UNKNOWN_SEVERITY_PRIORITY)


def build_assessment(
    finding: Finding,
    raw: object | None,
    ledger: EvidenceLedger,
    *,
    complete: bool = True,
    error: str | None = None,
) -> Assessment:
    """Validate a model's raw output for a finding and apply Sentinel's policy.

    complete=False marks an investigation that hit its execution limit before the model
    finished; its conclusions are kept but labelled incomplete.
    """
    facts = AdvisoryFacts.from_finding(finding)
    if raw is None:
        return Assessment(
            facts=facts, status="failed" if error else "not_investigated", error=error
        )
    try:
        agent = AgentAssessment.model_validate(raw)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(map(str, e['loc'])) or 'output'}: {e['msg']}"
            for e in exc.errors(include_input=False, include_url=False)[:10]
        )
        return Assessment(facts=facts, status="failed", error=f"malformed model output: {problems}")

    notes: list[str] = []
    evidence = [CheckedEvidence(ref=ref, verified=ledger.verify(ref)) for ref in agent.evidence]
    unverified = sum(not e.verified for e in evidence)
    if unverified:
        notes.append(f"{unverified} cited evidence item(s) were not returned by any tool.")

    exposure = agent.exposure
    if exposure == "unlikely_exposed":
        positive = [e for e in evidence if e.verified and not isinstance(e.ref, SearchEvidence)]
        if not positive and not facts.dev:
            # Not finding usage is not evidence of safety.
            exposure = "unknown"
            notes.append(
                "Exposure changed from unlikely_exposed to unknown: no verified positive "
                "evidence, and failing to find usage does not show the application is safe."
            )

    priority = agent.priority
    floor = severity_priority(facts)
    if exposure == "unknown" and PRIORITY_RANK[priority] < PRIORITY_RANK[floor]:
        notes.append(
            f"Priority raised from {priority} to {floor}: exposure is unknown, so priority "
            "does not go below the advisory severity."
        )
        priority = floor

    remediation = []
    fix_key = parse(facts.recommended_fix) if facts.recommended_fix else None
    for step in agent.remediation:
        target = parse(step.target_version) if step.target_version else None
        below = fix_key is not None and target is not None and target < fix_key
        if step.target_version and target is None:
            notes.append(f"Suggested version {step.target_version!r} is not an exact version.")
        if below:
            notes.append(
                f"Suggested version {step.target_version} is older than the patched version "
                f"{facts.recommended_fix} from the advisory."
            )
        remediation.append(CheckedRemediation(step=step, below_recommended_fix=below))

    if not complete:
        notes.append("The investigation hit its execution limit before finishing.")

    return Assessment(
        facts=facts,
        status="complete" if complete else "incomplete",
        analysis=Analysis(
            summary=agent.summary,
            exposure=exposure,
            exposure_rationale=agent.exposure_rationale,
            priority=priority,
            evidence=evidence,
            remediation=remediation,
            regression_tests=agent.regression_tests,
            uncertainty=agent.uncertainty,
            limitations=agent.limitations,
        ),
        policy_notes=notes,
    )
