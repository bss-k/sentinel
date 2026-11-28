"""Deterministic vulnerability lookup against the OSV API (https://osv.dev).

OSV responses are untrusted external data: they are validated into typed models and
nothing in them is ever executed or interpreted as instructions.
"""

import re
import time
from collections.abc import Iterable

import httpx
from pydantic import BaseModel, ValidationError

OSV_API = "https://api.osv.dev/v1"
ECOSYSTEM = "npm"
BATCH_SIZE = 1000  # OSV querybatch limit
MAX_ATTEMPTS = 3
TIMEOUT = httpx.Timeout(30.0)
VULN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}")


class OSVError(RuntimeError):
    """The OSV API could not be reached or returned an unusable response."""


class Severity(BaseModel):
    type: str
    score: str


class Reference(BaseModel):
    type: str | None = None
    url: str


class RangeEvent(BaseModel):
    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None
    limit: str | None = None


class Range(BaseModel):
    type: str
    events: list[RangeEvent] = []


class AffectedPackageRef(BaseModel):
    ecosystem: str | None = None
    name: str | None = None


class Affected(BaseModel):
    package: AffectedPackageRef | None = None
    ranges: list[Range] = []
    versions: list[str] = []


class Advisory(BaseModel):
    id: str
    aliases: list[str] = []
    summary: str | None = None
    details: str | None = None
    published: str | None = None
    modified: str | None = None
    withdrawn: str | None = None
    severity: list[Severity] = []
    database_severity: str | None = None  # e.g. GitHub's LOW / MODERATE / HIGH / CRITICAL
    affected: list[Affected] = []
    references: list[Reference] = []

    @classmethod
    def from_osv(cls, data: object) -> "Advisory":
        if not isinstance(data, dict):
            raise OSVError("advisory response is not a JSON object")
        db = data.get("database_specific")
        severity = db.get("severity") if isinstance(db, dict) else None
        try:
            return cls.model_validate(
                {**data, "database_severity": severity if isinstance(severity, str) else None}
            )
        except ValidationError as exc:
            raise OSVError(f"invalid advisory {data.get('id')!r}: {exc}") from exc

    def fixed_versions(self, package: str) -> list[str]:
        """Patched versions this advisory lists for an npm package, in advisory order."""
        fixed: list[str] = []
        for affected in self.affected:
            ref = affected.package
            if ref is None or ref.ecosystem != ECOSYSTEM or ref.name != package:
                continue
            for rng in affected.ranges:
                for event in rng.events:
                    if event.fixed and event.fixed not in fixed:
                        fixed.append(event.fixed)
        return fixed


class OSVClient:
    def __init__(
        self,
        client: httpx.Client | None = None,
        base_url: str = OSV_API,
        retry_delay: float = 0.5,
    ) -> None:
        self._client = client or httpx.Client(timeout=TIMEOUT)
        self._base_url = base_url.rstrip("/")
        self._retry_delay = retry_delay
        self._advisories: dict[str, Advisory] = {}

    def close(self) -> None:
        self._client.close()

    def query(self, packages: Iterable[tuple[str, str]]) -> dict[tuple[str, str], list[str]]:
        """Map each (name, version) to the sorted IDs of OSV vulnerabilities affecting it."""
        keys = sorted(set(packages))
        found: dict[tuple[str, str], set[str]] = {key: set() for key in keys}
        pending: list[tuple[tuple[str, str], str | None]] = [(key, None) for key in keys]

        while pending:
            batch, pending = pending[:BATCH_SIZE], pending[BATCH_SIZE:]
            queries = []
            for (name, version), token in batch:
                q: dict = {"package": {"name": name, "ecosystem": ECOSYSTEM}, "version": version}
                if token:
                    q["page_token"] = token
                queries.append(q)
            body = self._request("POST", "/querybatch", json={"queries": queries})
            results = body.get("results") if isinstance(body, dict) else None
            if not isinstance(results, list) or len(results) != len(batch):
                raise OSVError("querybatch returned an unexpected number of results")
            for (key, _), result in zip(batch, results, strict=True):
                if not isinstance(result, dict):
                    raise OSVError("querybatch result is not a JSON object")
                for vuln in result.get("vulns") or []:
                    vuln_id = vuln.get("id") if isinstance(vuln, dict) else None
                    # The id becomes a URL path segment, so only accept OSV's id alphabet.
                    if not isinstance(vuln_id, str) or not VULN_ID.fullmatch(vuln_id):
                        raise OSVError(f"querybatch returned invalid vulnerability id {vuln_id!r}")
                    found[key].add(vuln_id)
                token = result.get("next_page_token")
                if isinstance(token, str) and token:
                    pending.append((key, token))
        return {key: sorted(ids) for key, ids in found.items()}

    def advisory(self, vuln_id: str) -> Advisory:
        # shortcut: fetched one at a time; parallelize if large projects make scans slow.
        if not VULN_ID.fullmatch(vuln_id):
            raise OSVError(f"invalid vulnerability id {vuln_id!r}")
        if vuln_id not in self._advisories:
            data = self._request("GET", f"/vulns/{vuln_id}")
            advisory = Advisory.from_osv(data)
            if advisory.id != vuln_id:
                raise OSVError(f"requested {vuln_id} but OSV returned {advisory.id}")
            self._advisories[vuln_id] = advisory
        return self._advisories[vuln_id]

    def _request(self, method: str, path: str, **kwargs) -> object:
        last_error = "unknown error"
        for attempt in range(MAX_ATTEMPTS):
            if attempt:
                time.sleep(self._retry_delay * 2**attempt)
            try:
                response = self._client.request(method, self._base_url + path, **kwargs)
            except httpx.HTTPError as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                continue
            if response.status_code == 429 or response.status_code >= 500:
                last_error = f"HTTP {response.status_code}"
                continue
            if response.status_code != 200:
                raise OSVError(f"{method} {path} failed: HTTP {response.status_code}")
            try:
                return response.json()
            except ValueError as exc:
                raise OSVError(f"{method} {path} returned invalid JSON") from exc
        raise OSVError(f"{method} {path} failed after {MAX_ATTEMPTS} attempts: {last_error}")
