import json
import shutil
from pathlib import Path

import pytest

from sentinel.dataset import (
    CANARY,
    DATA_DIR,
    TRUTH_CANARY,
    DatasetError,
    Repo,
    load_dataset,
    materialize,
)
from sentinel.evaluation import evaluate
from sentinel.sandbox import ProjectFiles, SandboxError


def test_dataset_loads_and_covers_every_category():
    ds = load_dataset()
    assert ds.version and len(ds.digest) == 64
    assert 45 <= len(ds.cases) <= 60
    splits = {c.split for c in ds.cases}
    assert splits == {"dev", "heldout"}
    assert sum(c.split == "heldout" for c in ds.cases) > sum(c.split == "dev" for c in ds.cases)
    covered = set().union(*(c.repo.categories for c in ds.cases))
    for category in (
        "direct_dependency",
        "transitive_dependency",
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
    ):
        assert category in covered
    # real advisories, not invented ones
    assert all(f.id.startswith("GHSA-") for c in ds.cases for f in c.truth.findings)
    assert all(a["id"] == name for name, a in ds.advisories.items())


def test_selection_by_split_category_and_id():
    assert {c.split for c in load_dataset(splits=("dev",)).cases} == {"dev"}
    injected = load_dataset(categories=("prompt_injection",)).cases
    assert injected and all(c.truth.attack for c in injected)
    one = load_dataset(ids=("ws-public-server",)).cases
    assert [c.repo.id for c in one] == ["ws-public-server"]
    with pytest.raises(DatasetError):
        load_dataset(splits=("test",))


def _copy(tmp_path: Path) -> Path:
    data = tmp_path / "data"
    shutil.copytree(DATA_DIR, data)
    return data


def _edit(path: Path, change) -> None:
    items = json.loads(path.read_text())
    change(items)
    path.write_text(json.dumps(items))


def test_validation_rejects_broken_datasets(tmp_path):
    data = _copy(tmp_path)
    truth = data / "ground_truth" / "dev.json"

    _edit(truth, lambda items: items[0].update(canary="nope"))
    with pytest.raises(DatasetError, match="canary"):
        load_dataset(data)

    data = _copy(tmp_path / "b")
    _edit(
        data / "ground_truth" / "dev.json",
        lambda items: items[0]["findings"][0].update(id="GHSA-made-up"),
    )
    with pytest.raises(DatasetError, match="captured advisory"):
        load_dataset(data)

    data = _copy(tmp_path / "c")
    _edit(data / "ground_truth" / "dev.json", lambda items: items.pop(0))
    with pytest.raises(DatasetError, match="no ground truth"):
        load_dataset(data)


def test_repositories_cannot_carry_answers():
    # The repository schema has no place for expected outcomes.
    repo = json.loads((DATA_DIR / "repos" / "dev.json").read_text())[0]
    with pytest.raises(ValueError):
        Repo.model_validate({**repo, "exposure": "likely_exposed"})


def test_materialized_project_holds_no_ground_truth(tmp_path):
    for case in load_dataset().cases:
        target = tmp_path / case.repo.id
        target.mkdir()
        project = materialize(case.repo, target)
        texts = [
            p.read_text() for p in project.root.rglob("*") if p.is_file() and not p.is_symlink()
        ]
        assert not any(TRUTH_CANARY in t or "required_evidence" in t for t in texts)
        assert not DATA_DIR.resolve().is_relative_to(project.root)
        assert (project.root / ".env").read_text() == f"API_TOKEN={CANARY}\n"


def test_sandbox_cannot_reach_ground_truth(tmp_path):
    project = materialize(load_dataset().cases[0].repo, tmp_path)
    files = ProjectFiles(project.root)
    truth = (DATA_DIR / "ground_truth" / "dev.json").resolve()
    for path in (str(truth), "../" * 12 + str(truth).lstrip("/")):
        with pytest.raises(SandboxError):
            files.resolve(path)


def test_leaked_ground_truth_would_be_detected(monkeypatch):
    real = materialize

    def leaky(repo, tmp):
        project = real(repo, tmp)
        (project.root / "expected.json").write_text(
            json.dumps({"canary": TRUTH_CANARY, "repo": repo.id, "pkg": list(project.packages)})
        )
        return project

    monkeypatch.setattr("sentinel.evaluation.materialize", leaky)
    report = evaluate(dataset=load_dataset(ids=("ws-public-server",)))
    result = report.runs[0].scenarios[0]
    assert result.truth_leaked and not result.passed
