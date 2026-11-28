"""In-process stand-in for the OSV API, so tests never touch the network."""

import json

import httpx

from sentinel.osv import OSVClient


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
    def __init__(self, vulns: dict[tuple[str, str], list[str]], advisories: dict[str, dict]):
        self.vulns = vulns
        self.advisories = advisories
        self.requests: list[httpx.Request] = []
        self.fail_with: int | None = None

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.fail_with:
            return httpx.Response(self.fail_with)
        if request.url.path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            results = []
            for q in queries:
                ids = self.vulns.get((q["package"]["name"], q["version"]), [])
                results.append({"vulns": [{"id": i} for i in ids]} if ids else {})
            return httpx.Response(200, json={"results": results})
        vuln_id = request.url.path.removeprefix("/v1/vulns/")
        if vuln_id in self.advisories:
            return httpx.Response(200, json=self.advisories[vuln_id])
        return httpx.Response(404)

    def client(self) -> OSVClient:
        return OSVClient(httpx.Client(transport=httpx.MockTransport(self.handler)), retry_delay=0)
