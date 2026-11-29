"""Deterministic scan: dependency discovery plus OSV lookup. No LLM is involved."""

from pathlib import Path

from pydantic import BaseModel

from sentinel.discovery import DiscoveryIssue, DiscoveryResult, discover
from sentinel.osv import Advisory, OSVClient
from sentinel.semver import applicable_fix

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3}
NON_REGISTRY_PREFIXES = ("git+", "git:", "github:", "file:")


class InstalledPackage(BaseModel):
    """One name@version in one lockfile, merged across every place it is installed."""

    name: str
    version: str
    lockfile: str
    paths: list[str]
    direct: bool  # declared by the root project or a workspace
    dev: bool  # every installed copy is development-only


class Finding(BaseModel):
    package: InstalledPackage
    advisory: Advisory
    fixed_versions: list[str]  # every patched version the advisory lists, all release lines
    recommended_fix: str | None = None  # the patched version on the installed release line

    @property
    def severity(self) -> str | None:
        sev = self.advisory.database_severity
        return sev.upper() if sev else None


class ScanReport(BaseModel):
    project: str
    lockfiles: list[str]
    packages_scanned: int
    findings: list[Finding]
    issues: list[DiscoveryIssue]
    withdrawn_skipped: list[str] = []


def run_scan(root: Path, osv: OSVClient, discovery: DiscoveryResult | None = None) -> ScanReport:
    discovery = discovery or discover(root)
    issues = list(discovery.issues)
    packages: dict[tuple[str, str, str], InstalledPackage] = {}

    for lockfile in discovery.lockfiles:
        for dep in lockfile.dependencies:
            if dep.resolved and dep.resolved.startswith(NON_REGISTRY_PREFIXES):
                issues.append(
                    DiscoveryIssue(
                        path=lockfile.path,
                        message=f"{dep.path}: installed from {dep.resolved.split(':', 1)[0]}, "
                        "not the npm registry; not checked against OSV",
                    )
                )
                continue
            key = (lockfile.path, dep.name, dep.version)
            pkg = packages.get(key)
            if pkg is None:
                packages[key] = InstalledPackage(
                    name=dep.name,
                    version=dep.version,
                    lockfile=lockfile.path,
                    paths=[dep.path],
                    direct=dep.direct,
                    dev=dep.dev,
                )
            else:
                pkg.paths.append(dep.path)
                pkg.direct = pkg.direct or dep.direct
                pkg.dev = pkg.dev and dep.dev

    vuln_ids = osv.query((name, version) for _, name, version in packages)
    findings: list[Finding] = []
    withdrawn: set[str] = set()
    for (_, name, version), pkg in sorted(packages.items()):
        for vuln_id in vuln_ids[(name, version)]:
            advisory = osv.advisory(vuln_id)
            if advisory.withdrawn:
                withdrawn.add(vuln_id)
                continue
            findings.append(
                Finding(
                    package=pkg,
                    advisory=advisory,
                    fixed_versions=advisory.fixed_versions(name),
                    recommended_fix=applicable_fix(advisory, name, version),
                )
            )

    findings.sort(
        key=lambda f: (
            SEVERITY_RANK.get(f.severity or "", len(SEVERITY_RANK)),
            f.package.lockfile,
            f.package.name,
            f.package.version,
            f.advisory.id,
        )
    )
    return ScanReport(
        project=str(root),
        lockfiles=[lf.path for lf in discovery.lockfiles],
        packages_scanned=len(packages),
        findings=findings,
        issues=issues,
        withdrawn_skipped=sorted(withdrawn),
    )
