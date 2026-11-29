"""Semantic Versioning 2.0 precedence, and choosing the fix that applies to an installed version."""

import re

from sentinel.osv import ECOSYSTEM, Advisory, Range

_SEMVER = re.compile(
    r"v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)

Key = tuple


def parse(version: str) -> Key | None:
    """Sort key with SemVer precedence, or None if version is not valid SemVer."""
    match = _SEMVER.fullmatch(version.strip())
    if match is None:
        return None
    major, minor, patch, pre = match.groups()
    if pre is None:
        pre_key: tuple = (1,)  # a release sorts after all of its prereleases
    else:
        pre_key = (0, *((0, int(p)) if p.isdigit() else (1, p) for p in pre.split(".")))
    return (int(major), int(minor), int(patch), pre_key)


def is_prerelease(version: str) -> bool:
    key = parse(version)
    return key is not None and key[3] != (1,)


def _event_key(version: str) -> Key | None:
    return (-1,) if version == "0" else parse(version)  # OSV uses "0" for "since the start"


def range_fix(rng: Range, installed: str) -> tuple[bool, str | None]:
    """Whether installed falls in this OSV range, and the fixed version that closes it."""
    target = parse(installed)
    if target is None or rng.type not in ("SEMVER", "ECOSYSTEM"):
        return False, None
    events: list[tuple[Key, str, str]] = []
    for event in rng.events:
        for kind in ("introduced", "fixed", "last_affected"):
            value = getattr(event, kind)
            if value is not None:
                key = _event_key(value)
                if key is None:
                    return False, None  # unparseable range: refuse to guess
                events.append((key, kind, value))
    events.sort(key=lambda e: e[0])

    inside = False
    for key, kind, value in events:
        if kind == "introduced":
            if key > target:
                break
            inside = True
        elif kind == "fixed":
            if key > target:
                return inside, value if inside else None
            inside = False
        elif kind == "last_affected":
            if key >= target:
                return inside, None
            inside = False
    return inside, None


def affects(advisory: Advisory, package: str, version: str) -> bool:
    """Whether the advisory lists this npm package version as affected."""
    for affected in advisory.affected:
        ref = affected.package
        if ref is None or ref.ecosystem != ECOSYSTEM or ref.name != package:
            continue
        if version in affected.versions or any(range_fix(r, version)[0] for r in affected.ranges):
            return True
    return False


def applicable_fix(advisory: Advisory, package: str, installed: str) -> str | None:
    """The patched version on the installed version's release line, if the advisory has one."""
    for affected in advisory.affected:
        ref = affected.package
        if ref is None or ref.ecosystem != ECOSYSTEM or ref.name != package:
            continue
        for rng in affected.ranges:
            hit, fix = range_fix(rng, installed)
            if hit:
                return fix
    return None
