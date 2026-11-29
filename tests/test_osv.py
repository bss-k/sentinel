import json

import httpx
import pytest

from sentinel.fakes import FakeOSV, advisory
from sentinel.http import fetch_json
from sentinel.osv import Advisory, OSVClient, OSVError


def test_query_dedupes_and_sorts_ids():
    fake = FakeOSV({("lodash", "4.17.20"): ["GHSA-b", "GHSA-a"]}, {})
    result = fake.client().query([("lodash", "4.17.20"), ("lodash", "4.17.20"), ("ok", "1.0.0")])
    assert result == {("lodash", "4.17.20"): ["GHSA-a", "GHSA-b"], ("ok", "1.0.0"): []}
    sent = json.loads(fake.requests[0].content)["queries"]
    assert len(sent) == 2 and sent[0]["package"]["ecosystem"] == "npm"


def test_query_follows_page_tokens():
    pages = iter(
        [
            {"results": [{"vulns": [{"id": "A"}], "next_page_token": "t1"}]},
            {"results": [{"vulns": [{"id": "B"}]}]},
        ]
    )
    seen = []

    def handler(request):
        seen.append(json.loads(request.content)["queries"][0].get("page_token"))
        return httpx.Response(200, json=next(pages))

    client = OSVClient(httpx.Client(transport=httpx.MockTransport(handler)), retry_delay=0)
    assert client.query([("x", "1")]) == {("x", "1"): ["A", "B"]}
    assert seen == [None, "t1"]


def test_advisory_parsing_and_fixed_versions():
    data = advisory("GHSA-1", "lodash", "4.17.21", database_specific={"severity": "HIGH"})
    data["affected"].append(
        {
            "package": {"ecosystem": "PyPI", "name": "lodash"},
            "ranges": [{"type": "X", "events": [{"fixed": "9"}]}],
        }
    )
    adv = Advisory.from_osv(data)
    assert adv.database_severity == "HIGH"
    assert adv.fixed_versions("lodash") == ["4.17.21"]  # PyPI range ignored
    assert adv.fixed_versions("other") == []


def test_advisory_is_cached():
    fake = FakeOSV({}, {"GHSA-1": advisory("GHSA-1", "x")})
    client = fake.client()
    client.advisory("GHSA-1")
    client.advisory("GHSA-1")
    assert len(fake.requests) == 1


@pytest.mark.parametrize("bad_id", ["../querybatch", "a/b", "", "x" * 200])
def test_invalid_vulnerability_ids_rejected(bad_id):
    fake = FakeOSV({("x", "1"): [bad_id]}, {})
    with pytest.raises(OSVError, match="invalid vulnerability id"):
        fake.client().query([("x", "1")])
    with pytest.raises(OSVError, match="invalid vulnerability id"):
        fake.client().advisory(bad_id)


def test_server_errors_are_retried_then_raised():
    fake = FakeOSV({}, {})
    fake.fail_with = 503
    with pytest.raises(OSVError, match="after 3 attempts"):
        fake.client().query([("x", "1")])
    assert len(fake.requests) == 3


def test_client_errors_are_not_retried():
    fake = FakeOSV({}, {})
    with pytest.raises(OSVError, match="HTTP 404"):
        fake.client().advisory("GHSA-missing")
    assert len(fake.requests) == 1


def test_network_failure_raises_osv_error():
    def handler(request):
        raise httpx.ConnectError("no network")

    client = OSVClient(httpx.Client(transport=httpx.MockTransport(handler)), retry_delay=0)
    with pytest.raises(OSVError, match="ConnectError"):
        client.query([("x", "1")])


def test_mismatched_result_count_rejected():
    transport = httpx.MockTransport(lambda r: httpx.Response(200, json={"results": []}))
    client = OSVClient(httpx.Client(transport=transport), retry_delay=0)
    with pytest.raises(OSVError, match="unexpected number"):
        client.query([("x", "1")])


def test_oversized_response_rejected():

    client = httpx.Client(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"a": "b" * 50}))
    )
    with pytest.raises(OSVError, match="exceeds"):
        fetch_json(client, "GET", "https://x/y", error=OSVError, max_bytes=10)
