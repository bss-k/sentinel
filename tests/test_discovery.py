import json
from pathlib import Path

import pytest

from sentinel.discovery import LockfileError, discover, parse_package_lock


def write_lock(directory: Path, data: dict) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    file = directory / "package-lock.json"
    file.write_text(json.dumps(data))
    return file


def lock(packages: dict, version: int = 3) -> dict:
    return {"name": "app", "lockfileVersion": version, "packages": packages}


BASIC = lock(
    {
        "": {"name": "app", "dependencies": {"express": "^4"}, "devDependencies": {"jest": "^29"}},
        "node_modules/express": {"version": "4.17.1", "resolved": "https://r/express.tgz"},
        "node_modules/express/node_modules/ms": {"version": "2.0.0"},
        "node_modules/debug": {"version": "2.6.9"},
        "node_modules/jest": {"version": "29.0.0", "dev": True},
        "node_modules/@babel/core": {"version": "7.0.0", "dev": True},
        "node_modules/fsevents": {"version": "2.3.2", "optional": True},
        "node_modules/both": {"version": "1.0.0", "devOptional": True},
    }
)


def by_path(data: dict) -> dict:
    lockfile, _ = parse_package_lock(data, "package-lock.json")
    return {d.path: d for d in lockfile.dependencies}


def test_direct_transitive_and_scopes():
    deps = by_path(BASIC)
    assert deps["node_modules/express"].direct and not deps["node_modules/express"].dev
    assert deps["node_modules/express"].resolved == "https://r/express.tgz"
    assert deps["node_modules/jest"].direct and deps["node_modules/jest"].dev
    assert not deps["node_modules/debug"].direct
    nested = deps["node_modules/express/node_modules/ms"]
    assert (nested.name, nested.version, nested.direct) == ("ms", "2.0.0", False)
    assert deps["node_modules/@babel/core"].name == "@babel/core"
    assert deps["node_modules/fsevents"].optional
    # devOptional may ship to production, so it must not be classed as dev-only.
    assert deps["node_modules/both"].optional and not deps["node_modules/both"].dev


def test_lockfile_version_2_supported():
    data = lock({"": {"dependencies": {"a": "1"}}, "node_modules/a": {"version": "1.0.0"}}, 2)
    data["dependencies"] = {"a": {"version": "1.0.0"}}  # legacy v1 section, ignored
    assert by_path(data)["node_modules/a"].direct


@pytest.mark.parametrize("version", [1, 4, "3", True, None])
def test_unsupported_lockfile_versions_rejected(version):
    with pytest.raises(LockfileError, match="unsupported lockfileVersion"):
        parse_package_lock({"lockfileVersion": version, "packages": {}}, "x")


def test_alias_uses_real_package_name():
    data = lock(
        {
            "": {"dependencies": {"old-lodash": "npm:lodash@4.17.20"}},
            "node_modules/old-lodash": {"name": "lodash", "version": "4.17.20"},
        }
    )
    dep = by_path(data)["node_modules/old-lodash"]
    assert (dep.name, dep.direct) == ("lodash", True)


def test_workspace_dependencies_hoisted_to_root_are_direct():
    data = lock(
        {
            "": {"workspaces": ["packages/*"]},
            "packages/a": {"name": "a", "version": "1.0.0", "dependencies": {"lodash": "^4"}},
            "node_modules/a": {"resolved": "packages/a", "link": True},
            "node_modules/lodash": {"version": "4.17.21"},
        }
    )
    deps = by_path(data)
    assert set(deps) == {"node_modules/lodash"}
    assert deps["node_modules/lodash"].direct


def test_malformed_entries_reported_not_fatal():
    data = lock({"node_modules/a": "no", "node_modules/b": {}, "node_modules/c": {"version": "1"}})
    lockfile, issues = parse_package_lock(data, "package-lock.json")
    assert [d.name for d in lockfile.dependencies] == ["c"]
    assert len(issues) == 2


def test_discover_walks_project_and_reports_problems(tmp_path):
    write_lock(tmp_path, BASIC)
    write_lock(tmp_path / "node_modules" / "x", BASIC)  # never scanned
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "package-lock.json").write_text("{not json")
    (tmp_path / "old").mkdir()
    write_lock(tmp_path / "old", {"lockfileVersion": 1, "dependencies": {}})
    (tmp_path / "orphan").mkdir()
    (tmp_path / "orphan" / "package.json").write_text("{}")

    result = discover(tmp_path)

    assert [lf.path for lf in result.lockfiles] == ["package-lock.json"]
    messages = {i.path: i.message for i in result.issues}
    assert "invalid JSON" in messages["broken/package-lock.json"]
    assert "unsupported lockfileVersion" in messages["old/package-lock.json"]
    assert "no package-lock.json" in messages["orphan/package.json"]


def test_workspace_package_json_not_reported_as_orphan(tmp_path):
    write_lock(tmp_path, lock({"": {}, "packages/a": {"name": "a"}}))
    (tmp_path / "packages" / "a").mkdir(parents=True)
    (tmp_path / "packages" / "a" / "package.json").write_text("{}")
    assert discover(tmp_path).issues == []


def test_symlinked_lockfile_outside_project_is_skipped(tmp_path):
    outside = write_lock(tmp_path / "outside", BASIC)
    project = tmp_path / "project"
    project.mkdir()
    (project / "package-lock.json").symlink_to(outside)

    result = discover(project)

    assert result.lockfiles == []
    assert "not a regular file inside the project" in result.issues[0].message


def test_symlinked_directory_is_not_followed(tmp_path):
    write_lock(tmp_path / "outside", BASIC)
    project = tmp_path / "project"
    project.mkdir()
    (project / "linked").symlink_to(tmp_path / "outside", target_is_directory=True)
    assert discover(project).lockfiles == []


def test_oversized_lockfile_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr("sentinel.discovery.MAX_LOCKFILE_BYTES", 10)
    write_lock(tmp_path, BASIC)
    result = discover(tmp_path)
    assert result.lockfiles == [] and "exceeds" in result.issues[0].message
