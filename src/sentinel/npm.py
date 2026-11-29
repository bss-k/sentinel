"""npm registry package metadata (abbreviated install metadata format)."""

import re
from urllib.parse import quote

import httpx
from pydantic import BaseModel

from sentinel.http import ExternalServiceError, fetch_json

NPM_REGISTRY = "https://registry.npmjs.org"
ABBREVIATED = "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8"
# Registry names (legacy ones may contain capitals). Leading dots are rejected so a name
# can never become a "." or ".." URL segment.
PACKAGE_NAME = re.compile(r"(?:@[A-Za-z0-9_~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9_~-][A-Za-z0-9._~-]*")
MAX_NAME_CHARS = 214


class NpmError(ExternalServiceError):
    pass


class PackageVersion(BaseModel):
    version: str
    deprecated: str | None = None


class Packument(BaseModel):
    name: str
    modified: str | None = None
    dist_tags: dict[str, str] = {}
    versions: dict[str, PackageVersion] = {}


def valid_package_name(name: str) -> bool:
    return len(name) <= MAX_NAME_CHARS and PACKAGE_NAME.fullmatch(name) is not None


class NpmClient:
    def __init__(
        self,
        client: httpx.Client | None = None,
        base_url: str = NPM_REGISTRY,
        retry_delay: float = 0.5,
    ) -> None:
        self._client = client or httpx.Client(timeout=httpx.Timeout(30.0))
        self._base_url = base_url.rstrip("/")
        self._retry_delay = retry_delay
        self._cache: dict[str, Packument] = {}

    def close(self) -> None:
        self._client.close()

    def packument(self, name: str) -> Packument:
        if not valid_package_name(name):
            raise NpmError(f"invalid package name {name!r}")
        if name not in self._cache:
            data = fetch_json(
                self._client,
                "GET",
                f"{self._base_url}/{quote(name, safe='@')}",  # "@scope/pkg" -> "@scope%2Fpkg"
                error=NpmError,
                retry_delay=self._retry_delay,
                headers={"Accept": ABBREVIATED},
            )
            self._cache[name] = _parse(data, name)
        return self._cache[name]


def _parse(data: object, name: str) -> Packument:
    if not isinstance(data, dict) or data.get("name") != name:
        raise NpmError(f"registry returned unexpected metadata for {name}")
    tags = data.get("dist-tags")
    versions: dict[str, PackageVersion] = {}
    raw_versions = data.get("versions")
    if isinstance(raw_versions, dict):
        for version, info in raw_versions.items():
            if not isinstance(version, str) or not isinstance(info, dict):
                continue
            deprecated = info.get("deprecated")
            versions[version] = PackageVersion(
                version=version,
                deprecated=deprecated if isinstance(deprecated, str) and deprecated else None,
            )
    modified = data.get("modified")
    return Packument(
        name=name,
        modified=modified if isinstance(modified, str) else None,
        dist_tags={
            k: v for k, v in (tags.items() if isinstance(tags, dict) else []) if isinstance(v, str)
        },
        versions=versions,
    )
