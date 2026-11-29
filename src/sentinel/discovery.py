"""Discover npm dependencies from package-lock.json files (lockfileVersion 2 and 3).

Lockfiles are untrusted input: every field is type-checked, reads are size-bounded,
and the directory walk never follows symlinks out of the scanned project.
"""

import json
import os
from pathlib import Path

from pydantic import BaseModel, ConfigDict

SUPPORTED_LOCKFILE_VERSIONS = (2, 3)
MAX_LOCKFILE_BYTES = 50 * 1024 * 1024
SKIP_DIRS = frozenset({"node_modules", ".git"})
DECLARATION_FIELDS = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
)
# An installed package's devDependencies are never installed, so they are not edges.
INSTALLED_EDGE_FIELDS = ("dependencies", "optionalDependencies", "peerDependencies")


class Dependency(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    version: str
    path: str  # install location inside the lockfile, e.g. node_modules/a/node_modules/b
    direct: bool
    dev: bool
    optional: bool
    resolved: str | None = None
    depends_on: tuple[str, ...] = ()  # install paths this package's own dependencies resolve to


class Lockfile(BaseModel):
    path: str  # relative to the scanned project root, POSIX style
    lockfile_version: int
    dependencies: list[Dependency]
    workspaces: list[str] = []  # local package folders the lockfile covers, relative to it


class DiscoveryIssue(BaseModel):
    path: str
    message: str


class DiscoveryResult(BaseModel):
    lockfiles: list[Lockfile] = []
    issues: list[DiscoveryIssue] = []


class LockfileError(ValueError):
    """The lockfile is unreadable, malformed, or in an unsupported format."""


def discover(root: Path) -> DiscoveryResult:
    """Find and parse every package-lock.json under root, skipping node_modules and .git."""
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(str(root))

    result = DiscoveryResult()
    covered: set[Path] = set()  # folders whose package.json some lockfile accounts for

    def on_error(exc: OSError) -> None:
        where = os.path.relpath(exc.filename, root) if exc.filename else "."
        result.issues.append(
            DiscoveryIssue(path=where, message=f"cannot read directory: {exc.strerror}")
        )

    # followlinks=False (the default) keeps the walk from descending through symlinked dirs.
    for dirpath, dirnames, filenames in os.walk(root, onerror=on_error):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        here = Path(dirpath)
        rel_dir = here.relative_to(root)

        if "package-lock.json" in filenames:
            display = (rel_dir / "package-lock.json").as_posix()
            real = (here / "package-lock.json").resolve()
            if not real.is_relative_to(root) or not real.is_file():
                result.issues.append(
                    DiscoveryIssue(
                        path=display, message="skipped: not a regular file inside the project"
                    )
                )
                continue
            try:
                lockfile, issues = load_lockfile(real, display)
            except LockfileError as exc:
                result.issues.append(DiscoveryIssue(path=display, message=str(exc)))
                continue
            result.lockfiles.append(lockfile)
            result.issues.extend(issues)
            covered.add(rel_dir)
            covered.update(rel_dir / ws for ws in lockfile.workspaces)
        elif "package.json" in filenames and rel_dir not in covered:
            result.issues.append(
                DiscoveryIssue(
                    path=(rel_dir / "package.json").as_posix(),
                    message="no package-lock.json found; exact versions unknown, not scanned",
                )
            )
    return result


def load_lockfile(file: Path, display_path: str) -> tuple[Lockfile, list[DiscoveryIssue]]:
    try:
        with file.open("rb") as fh:
            raw = fh.read(MAX_LOCKFILE_BYTES + 1)
    except OSError as exc:
        raise LockfileError(f"cannot read file: {exc.strerror}") from exc
    if len(raw) > MAX_LOCKFILE_BYTES:
        raise LockfileError(f"file exceeds the {MAX_LOCKFILE_BYTES // (1024 * 1024)} MB limit")
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise LockfileError(f"invalid JSON: {exc}") from exc
    return parse_package_lock(data, display_path)


def parse_package_lock(data: object, path: str) -> tuple[Lockfile, list[DiscoveryIssue]]:
    if not isinstance(data, dict):
        raise LockfileError("lockfile root is not a JSON object")
    version = data.get("lockfileVersion")
    if type(version) is not int or version not in SUPPORTED_LOCKFILE_VERSIONS:
        raise LockfileError(
            f"unsupported lockfileVersion {version!r}; only versions 2 and 3 are supported"
        )
    packages = data.get("packages")
    if not isinstance(packages, dict):
        raise LockfileError("missing or invalid 'packages' object")

    issues: list[DiscoveryIssue] = []
    direct_paths = _direct_paths(packages)
    dependencies: list[Dependency] = []

    for key, entry in packages.items():
        if not _is_installed(key):
            continue  # the root project or a workspace/local package, not an installed dependency
        if not isinstance(entry, dict):
            issues.append(DiscoveryIssue(path=path, message=f"{key}: entry is not an object"))
            continue
        if entry.get("link") is True:
            continue  # symlink to a workspace or local folder; its target entry is parsed instead
        dep_version = entry.get("version")
        if not isinstance(dep_version, str) or not dep_version:
            issues.append(DiscoveryIssue(path=path, message=f"{key}: missing version, skipped"))
            continue
        name = entry.get("name")  # present when the install folder is an alias
        resolved = entry.get("resolved")
        dependencies.append(
            Dependency(
                name=name if isinstance(name, str) and name else _name_from_key(key),
                version=dep_version,
                path=key,
                direct=key in direct_paths,
                dev=entry.get("dev") is True,
                # devOptional: needed by dev deps and optionally by prod, so it may ship.
                optional=entry.get("optional") is True or entry.get("devOptional") is True,
                resolved=resolved if isinstance(resolved, str) else None,
                depends_on=_edges(packages, key, entry, INSTALLED_EDGE_FIELDS),
            )
        )
    workspaces = sorted(k for k in packages if k and not _is_installed(k))
    lockfile = Lockfile(
        path=path, lockfile_version=version, dependencies=dependencies, workspaces=workspaces
    )
    return lockfile, issues


def _is_installed(key: str) -> bool:
    return "node_modules" in key.split("/")


def _name_from_key(key: str) -> str:
    return key.rsplit("node_modules/", 1)[-1]


def _direct_paths(packages: dict) -> set[str]:
    """Install paths of packages declared by the root project or one of its workspaces."""
    direct: set[str] = set()
    for key, entry in packages.items():
        if not _is_installed(key) and isinstance(entry, dict):
            direct.update(_edges(packages, key, entry, DECLARATION_FIELDS))
    return direct


def _edges(packages: dict, key: str, entry: dict, fields: tuple[str, ...]) -> tuple[str, ...]:
    """Resolved install paths of the names entry declares in fields; unresolved ones are dropped."""
    targets: list[str] = []
    for field in fields:
        declared = entry.get(field)
        if not isinstance(declared, dict):
            continue
        for name in declared:
            target = _resolve(packages, key, name) if isinstance(name, str) else None
            if target is not None and target not in targets:
                targets.append(target)
    return tuple(targets)


def _resolve(packages: dict, from_key: str, name: str) -> str | None:
    """Node module resolution: nearest node_modules/<name> walking up from from_key."""
    parts = from_key.split("/") if from_key else []
    for i in range(len(parts), -1, -1):
        candidate = "/".join([*parts[:i], "node_modules", name])
        if candidate in packages:
            return candidate
    return None
