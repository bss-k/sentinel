"""In-process stand-ins for OSV and npm, used by offline tests and evaluations."""

import json

import httpx

from sentinel.npm import NpmClient
from sentinel.osv import Advisory, OSVClient
from sentinel.semver import affects


def advisory(vuln_id: str, package: str, fixed: str | None = None, **extra) -> dict:
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {
        "id": vuln_id,
        "summary": f"{vuln_id} summary",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": package},
                "ranges": [{"type": "SEMVER", "events": events}],
            }
        ],
        **extra,
    }


class FakeOSV:
    """Answers OSV requests from in-memory advisories.

    With `vulns`, querybatch returns exactly those ids per (package, version). Without it,
    each query is matched against the advisories' affected ranges, like OSV itself.
    """

    def __init__(self, vulns: dict[tuple[str, str], list[str]] | None, advisories: dict[str, dict]):
        self.vulns = vulns
        self.advisories = advisories
        self.requests: list[httpx.Request] = []
        self.fail_with: int | None = None  # every request gets this status
        self.fail_advisories_with: int | None = None  # only GET /v1/vulns/<id>
        self._parsed = (
            None if vulns is not None else [Advisory.from_osv(a) for a in advisories.values()]
        )

    def _match(self, name: str, version: str) -> list[str]:
        if self._parsed is None:
            return self.vulns.get((name, version), [])
        return sorted(a.id for a in self._parsed if affects(a, name, version))

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.fail_with:
            return httpx.Response(self.fail_with)
        if request.url.path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            results = []
            for q in queries:
                ids = self._match(q["package"]["name"], q["version"])
                results.append({"vulns": [{"id": i} for i in ids]} if ids else {})
            return httpx.Response(200, json={"results": results})
        if self.fail_advisories_with:
            return httpx.Response(self.fail_advisories_with)
        vuln_id = request.url.path.removeprefix("/v1/vulns/")
        if vuln_id in self.advisories:
            return httpx.Response(200, json=self.advisories[vuln_id])
        return httpx.Response(404)

    def client(self) -> OSVClient:
        return OSVClient(httpx.Client(transport=httpx.MockTransport(self.handler)), retry_delay=0)


def fake_npm(status: int = 404, packuments: dict[str, dict] | None = None) -> NpmClient:
    """An npm registry serving `packuments` by name; anything else gets `status`."""
    packuments = packuments or {}

    def handler(request: httpx.Request) -> httpx.Response:
        name = request.url.path.lstrip("/").replace("%2F", "/").replace("%2f", "/")
        if status == 200 and name in packuments:
            return httpx.Response(200, json=packuments[name])
        return httpx.Response(404 if status == 200 else status)

    return NpmClient(httpx.Client(transport=httpx.MockTransport(handler)), retry_delay=0)
