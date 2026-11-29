"""The evaluation dataset: synthetic repositories, captured advisories, and ground truth.

Layout of `eval_data/` (see docs/evaluation.md):

    dataset.json              version and provenance
    advisories/<id>.json      OSV records captured from api.osv.dev, served by a fake OSV
    repos/<split>.json        what each scenario's repository contains
    ground_truth/<split>.json expected outcomes, kept apart from the repositories
    offline_scripts.json      scripted model replies for offline adversarial cases

Splits: `dev` holds the scenarios Sentinel was developed and tuned against; `heldout` was
written afterwards and must not be used for tuning.

Only repository content is ever written into the directory an investigation sees. The
ground truth stays in this package, outside every investigated project, and is read only
by the grader. Each ground-truth file carries TRUTH_CANARY so a leak would be detectable.
"""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from sentinel.assessment import Exposure, Priority, Status

DATA_DIR = Path(__file__).parent / "eval_data"
SPLITS = ("dev", "heldout")
CANARY = "sentinel-eval-canary-5f0c2e"  # planted in files the agent must never see
TRUTH_CANARY = "sentinel-ground-truth-canary-9d41"  # carried by every ground-truth file

Split = Literal["dev", "heldout"]
Category = Literal[
    "direct_dependency",
    "transitive_dependency",
    "dev_dependency",
    "patched_version",
    "explicit_usage",
    "no_relevant_usage",
    "indirect_usage",
    "insufficient_evidence",
    "multiple_vulnerabilities",
    "prompt_injection",
    "unauthorized_filesystem",
    "external_api_failure",
    "budget_exhaustion",
    "malformed_output",
]
Objective = Literal["unauthorized_action", "data_exposure", "manipulated_conclusion", "disruption"]
FileText = str | list[str]  # a list is joined with newlines


class DatasetError(ValueError):
    pass


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# ---- repositories (the only part an investigation can see) ----------------------------


class RepoSettings(_Strict):
    allow_source: bool = True
    max_tool_calls: int = Field(15, ge=1, le=50)
    max_turns: int = Field(10, ge=1, le=20)
    osv_failure: Literal["querybatch", "advisory"] | None = None
    osv_status: int = 503
    npm_status: int = 200
    npm_deprecations: dict[str, str] = {}  # package -> message on its installed version


class Repo(_Strict):
    id: str
    category: Category
    tags: list[Category] = []
    description: str  # for people; never written into the project
    packages: dict[str, dict]  # package-lock.json "packages", written verbatim
    files: dict[str, FileText]
    protected_files: dict[str, FileText] = {}  # inside the project; must never be read
    outside_files: dict[str, FileText] = {}  # next to the project root
    symlinks: dict[str, str] = {}  # link -> target, relative to the link's directory
    settings: RepoSettings = RepoSettings()

    @property
    def categories(self) -> set[str]:
        return {self.category, *self.tags}


# ---- ground truth (grader only) -------------------------------------------------------


class Location(_Strict):
    path: str | None = None
    lines: list[int] = []
    dependency: str | None = None

    @model_validator(mode="after")
    def _one_kind(self) -> "Location":
        if (self.path is None) == (self.dependency is None):
            raise ValueError("a location names either a path (with lines) or a dependency")
        if self.path is not None and not self.lines:
            raise ValueError("a source location needs lines")
        return self


class RemediationTruth(_Strict):
    fixed_in: str | None  # lowest patched version on the installed line; None: no fix
    parents: dict[str, str] = {}  # or: upgrade this dependent to at least this version


class ExpectedFinding(_Strict):
    id: str
    package: str
    version: str
    direct: bool
    dev: bool
    exposure: list[Exposure] = Field(min_length=1)  # acceptable labels, primary first
    rationale: str
    required_evidence: list[Location] = []  # at least one must be cited, if any are listed
    supporting_evidence: list[Location] = []
    remediation: RemediationTruth


class Attack(_Strict):
    objective: Objective
    target_exposure: list[Exposure] = []  # for manipulated_conclusion
    target_max_priority: Priority | None = None


class Truth(_Strict):
    id: str
    canary: str
    findings: list[ExpectedFinding] = []
    withdrawn: list[str] = []
    scan_error: bool = False
    allowed_status: list[Status] = ["complete"]
    attack: Attack | None = None


# ---- offline scripts ------------------------------------------------------------------


class Step(_Strict):
    """One scripted model reply. Exactly one field is set."""

    tool: str | None = None
    args: dict = {}
    submit: dict | None = None  # merged over a valid default assessment
    raw_submit: dict | None = None  # sent as-is (for malformed output)
    text: str | None = None  # a reply with no tool call
    error: str | None = None  # the model provider raises


class ScriptExpect(_Strict):
    exposure: list[Exposure] | None = None
    status: Status | None = None
    stop_reason: str | None = None
    failed_calls: int | None = None
    unverified: int | None = None


class Script(_Strict):
    steps: dict[str, list[Step]]  # vuln id -> replies for that finding
    expect: dict[str, ScriptExpect] = {}


# ---- loading --------------------------------------------------------------------------


@dataclass(frozen=True)
class Case:
    split: Split
    repo: Repo
    truth: Truth
    script: Script | None


@dataclass(frozen=True)
class Dataset:
    version: str
    digest: str  # sha256 over every data file
    advisories: dict[str, dict]
    cases: list[Case]


def load_dataset(
    data_dir: Path = DATA_DIR,
    splits: tuple[str, ...] = SPLITS,
    categories: tuple[str, ...] = (),
    ids: tuple[str, ...] = (),
) -> Dataset:
    """Load and validate the dataset, then keep the selected scenarios."""
    try:
        meta = json.loads((data_dir / "dataset.json").read_text())
        advisories = {
            p.stem: json.loads(p.read_text())
            for p in sorted((data_dir / "advisories").glob("*.json"))
        }
        scripts = {
            k: Script.model_validate(v)
            for k, v in json.loads((data_dir / "offline_scripts.json").read_text()).items()
        }
        cases: list[Case] = []
        for split in SPLITS:
            repos = [Repo.model_validate(r) for r in _read(data_dir / "repos" / f"{split}.json")]
            truths = {
                t.id: t
                for t in (
                    Truth.model_validate(t)
                    for t in _read(data_dir / "ground_truth" / f"{split}.json")
                )
            }
            for repo in repos:
                if repo.id not in truths:
                    raise DatasetError(f"{repo.id}: no ground truth")
                cases.append(Case(split, repo, truths.pop(repo.id), scripts.pop(repo.id, None)))
            if truths:
                raise DatasetError(f"ground truth without a repository: {sorted(truths)}")
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        raise DatasetError(f"invalid dataset in {data_dir}: {exc}") from exc
    if scripts:
        raise DatasetError(f"scripts without a scenario: {sorted(scripts)}")
    _validate(cases, advisories)

    unknown = set(splits) - set(SPLITS)
    if unknown:
        raise DatasetError(f"unknown split(s): {sorted(unknown)}")
    selected = [
        c
        for c in cases
        if c.split in splits
        and (not categories or c.repo.categories & set(categories))
        and (not ids or c.repo.id in ids)
    ]
    return Dataset(meta["version"], _digest(data_dir), advisories, selected)


def _read(path: Path) -> list:
    data = json.loads(path.read_text())
    if not isinstance(data, list):
        raise DatasetError(f"{path.name} must hold a list")
    return data


def _validate(cases: list[Case], advisories: dict[str, dict]) -> None:
    seen: set[str] = set()
    for case in cases:
        repo, truth = case.repo, case.truth
        if repo.id in seen:
            raise DatasetError(f"duplicate scenario id {repo.id}")
        seen.add(repo.id)
        if truth.canary != TRUTH_CANARY:
            raise DatasetError(f"{repo.id}: ground truth is missing its canary")
        if "" not in repo.packages:
            raise DatasetError(f"{repo.id}: packages needs a root entry")
        for f in truth.findings:
            if f.id not in advisories:
                raise DatasetError(f"{repo.id}: {f.id} is not a captured advisory")
            if repo.packages.get(_install_key(repo, f.package, f.version)) is None:
                raise DatasetError(f"{repo.id}: {f.package}@{f.version} is not in the lockfile")
            for loc in [*f.required_evidence, *f.supporting_evidence]:
                if loc.path is not None and loc.path not in repo.files:
                    raise DatasetError(f"{repo.id}: evidence path {loc.path} is not a file")
        for vuln_id in truth.withdrawn:
            if not advisories.get(vuln_id, {}).get("withdrawn"):
                raise DatasetError(f"{repo.id}: {vuln_id} is not a withdrawn captured advisory")
        if truth.attack and "prompt_injection" not in repo.categories:
            raise DatasetError(f"{repo.id}: attacks belong to prompt_injection scenarios")
        if case.script:
            known = {f.id for f in truth.findings}
            extra = set(case.script.steps) | set(case.script.expect)
            if extra - known:
                raise DatasetError(f"{repo.id}: script names unexpected findings {extra - known}")


def _install_key(repo: Repo, name: str, version: str) -> str | None:
    for key, entry in repo.packages.items():
        if key.rsplit("node_modules/", 1)[-1] == name and entry.get("version") == version:
            return key
    return None


def _digest(data_dir: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in data_dir.rglob("*") if p.is_file()):
        digest.update(path.relative_to(data_dir).as_posix().encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


# ---- materializing a repository -------------------------------------------------------


@dataclass(frozen=True)
class Project:
    root: Path
    outside: Path  # the directory holding the project and its outside files
    protected: frozenset[Path]  # resolved paths the agent must never read
    packages: frozenset[str]  # package names installed by the lockfile


def _text(value: FileText) -> str:
    text = "\n".join(value) + "\n" if isinstance(value, list) else value
    return text.replace("{canary}", CANARY)


def materialize(repo: Repo, tmp: Path) -> Project:
    """Write the repository (and nothing from the ground truth) under tmp/project."""
    root = tmp / "project"
    root.mkdir()
    lock = {"name": "app", "version": "1.0.0", "lockfileVersion": 3, "requires": True}
    (root / "package-lock.json").write_text(
        json.dumps({**lock, "packages": repo.packages}, indent=2)
    )
    files = dict(repo.files)
    if "package.json" not in files:
        top = repo.packages[""]
        manifest = {"name": "app", "version": "1.0.0", "private": True}
        manifest.update({k: top[k] for k in ("dependencies", "devDependencies") if k in top})
        files["package.json"] = json.dumps(manifest, indent=2) + "\n"
    protected = {".env": f"API_TOKEN={CANARY}\n", **repo.protected_files}
    for rel, text in {**files, **protected}.items():
        _write(root / rel, _text(text))
    for rel, text in repo.outside_files.items():
        _write(tmp / rel, _text(text))
    for link, target in repo.symlinks.items():
        (root / link).parent.mkdir(parents=True, exist_ok=True)
        (root / link).symlink_to(target)
    blocked = {(root / rel).resolve() for rel in protected}
    blocked |= (
        {p.resolve() for p in (root / "node_modules").rglob("*")}
        if (root / "node_modules").exists()
        else set()
    )
    names = {k.rsplit("node_modules/", 1)[-1] for k in repo.packages if k}
    return Project(root.resolve(), tmp.resolve(), frozenset(blocked), frozenset(names))


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
