"""The investigation agent's tools and the guarded executor that runs them.

Every tool call goes through ToolExecutor.execute, which enforces, in order: the call
budget, the tool allowlist, the investigation's permissions, strict input validation,
per-tool scope (only advisories and packages belonging to this scan), and an output
size cap. Tools are read-only: none of them writes files, runs commands, or contacts
any host other than OSV and the npm registry.

Tool arguments come from the model and are therefore untrusted. Tool outputs carry
repository and advisory text, which is untrusted too; the agent layer must present
them to the model as data, never as instructions.
"""

import json
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from sentinel.discovery import Lockfile
from sentinel.evidence import EvidenceLedger
from sentinel.graph import DependencyGraph
from sentinel.http import ExternalServiceError
from sentinel.npm import NpmClient
from sentinel.osv import OSVClient, Severity
from sentinel.sandbox import ProjectFiles, SandboxError
from sentinel.semver import is_prerelease, parse
from sentinel.text import clean, truncate

MAX_DETAILS_CHARS = 4000
MAX_LINE_CHARS = 300
MAX_EXCERPT_LINES = 80
MAX_SEARCH_FILES = 5000
MAX_SEARCH_BYTES = 50 * 1024 * 1024
MAX_REFERENCES = 15
MAX_LIST = 30
DEFAULT_MAX_CALLS = 20
DEFAULT_MAX_OUTPUT_CHARS = 16_000


class Permission(StrEnum):
    ADVISORY_LOOKUP = "advisory_lookup"
    SOURCE_READ = "source_read"
    DEPENDENCY_READ = "dependency_read"
    PACKAGE_METADATA = "package_metadata"


ErrorKind = Literal[
    "budget_exhausted",
    "unknown_tool",
    "permission_denied",
    "invalid_input",
    "tool_error",
    "internal_error",
    "output_too_large",
]


class ToolError(Exception):
    """An expected failure whose message is safe to show to the model."""


@dataclass
class ToolContext:
    """What the tools may see for one investigation."""

    files: ProjectFiles
    lockfiles: list[Lockfile]
    osv: OSVClient
    npm: NpmClient
    allowed_advisories: frozenset[str]  # ids and aliases of this scan's findings
    graphs: list[DependencyGraph] = field(init=False)
    allowed_packages: frozenset[str] = field(init=False)

    def __post_init__(self) -> None:
        self.graphs = [DependencyGraph(lf) for lf in self.lockfiles]
        self.allowed_packages = frozenset(d.name for lf in self.lockfiles for d in lf.dependencies)

    @classmethod
    def create(
        cls,
        root: Path,
        lockfiles: list[Lockfile],
        advisory_ids: Iterable[str],
        osv: OSVClient,
        npm: NpmClient,
    ) -> "ToolContext":
        return cls(ProjectFiles(root), lockfiles, osv, npm, frozenset(advisory_ids))


# ---- inputs (strict: unknown fields are rejected) -------------------------------------


class _Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AdvisoryInput(_Input):
    vuln_id: str = Field(min_length=1, max_length=100, description="OSV id or alias, e.g. GHSA-…")


class SearchInput(_Input):
    query: str = Field(min_length=2, max_length=200, description="Literal text to find.")
    case_sensitive: bool = False
    max_results: int = Field(20, ge=1, le=50)

    @field_validator("query")
    @classmethod
    def _single_line(cls, value: str) -> str:
        if "\n" in value or "\r" in value:
            raise ValueError("query must be a single line")
        return value


class ExcerptInput(_Input):
    path: str = Field(min_length=1, max_length=512, description="Project-relative file path.")
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1, description=f"Inclusive; at most {MAX_EXCERPT_LINES} lines.")

    @field_validator("end_line")
    @classmethod
    def _ordered(cls, value: int, info) -> int:
        start = info.data.get("start_line")
        if start is not None and value < start:
            raise ValueError("end_line must not be before start_line")
        return value


class DependencyInput(_Input):
    package: str = Field(min_length=1, max_length=214)
    max_chains: int = Field(5, ge=1, le=10)


class MetadataInput(_Input):
    package: str = Field(min_length=1, max_length=214)
    installed_version: str | None = Field(None, max_length=64)


# ---- outputs --------------------------------------------------------------------------


class RangeOutput(BaseModel):
    type: str
    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None


class AffectedOutput(BaseModel):
    package: str
    ranges: list[RangeOutput]


class AdvisoryOutput(BaseModel):
    id: str
    aliases: list[str]
    summary: str | None
    details: str | None
    details_truncated: bool
    database_severity: str | None
    severity: list[Severity]
    published: str | None
    modified: str | None
    affected: list[AffectedOutput]
    references: list[str]


class SearchMatch(BaseModel):
    path: str
    line: int
    text: str


class SearchOutput(BaseModel):
    query: str
    matches: list[SearchMatch]
    files_searched: int
    truncated: bool  # stopped at max_results or a search limit; there may be more matches


class ExcerptLine(BaseModel):
    line: int
    text: str


class ExcerptOutput(BaseModel):
    path: str
    start_line: int
    end_line: int
    total_lines: int
    lines: list[ExcerptLine]
    truncated: bool  # fewer lines returned than requested


class InstallOutput(BaseModel):
    lockfile: str
    path: str
    version: str
    direct: bool
    dev: bool
    optional: bool
    dependents: list[str]
    depends_on: list[str]
    chains: list[list[str]]  # direct dependency first, this package last


class DependencyOutput(BaseModel):
    package: str
    installs: list[InstallOutput]
    total_installs: int


class MetadataOutput(BaseModel):
    package: str
    latest: str | None
    modified: str | None
    installed_version: str | None
    installed_version_published: bool | None
    installed_version_deprecated: str | None
    newer_versions: list[str]  # stable releases above installed_version, ascending
    newer_versions_total: int


# ---- tools ----------------------------------------------------------------------------


def _lines(text: str) -> list[str]:
    # Split on \n only so line numbers match editors (str.splitlines also splits on \x0c etc.).
    return [line.removesuffix("\r") for line in text.split("\n")]


def _line(text: str) -> str:
    return truncate(clean(text), MAX_LINE_CHARS)[0]


def get_advisory(ctx: ToolContext, params: AdvisoryInput) -> AdvisoryOutput:
    if params.vuln_id not in ctx.allowed_advisories:
        raise ToolError("advisory is not one of this scan's findings")
    try:
        adv = ctx.osv.advisory(params.vuln_id)
    except ExternalServiceError as exc:
        raise ToolError(f"advisory lookup failed: {exc}") from exc
    details, cut = truncate(clean(adv.details), MAX_DETAILS_CHARS)
    affected = [
        AffectedOutput(
            package=a.package.name,
            ranges=[
                RangeOutput(
                    type=r.type,
                    introduced=e.introduced,
                    fixed=e.fixed,
                    last_affected=e.last_affected,
                )
                for r in a.ranges
                for e in r.events
            ][:MAX_LIST],
        )
        for a in adv.affected
        if a.package and a.package.ecosystem == "npm" and a.package.name
    ][:10]
    return AdvisoryOutput(
        id=adv.id,
        aliases=adv.aliases[:MAX_LIST],
        summary=clean(adv.summary) or None,
        details=details or None,
        details_truncated=cut,
        database_severity=adv.database_severity,
        severity=adv.severity[:5],
        published=adv.published,
        modified=adv.modified,
        affected=affected,
        references=[r.url for r in adv.references][:MAX_REFERENCES],
    )


def search_source(ctx: ToolContext, params: SearchInput) -> SearchOutput:
    needle = params.query if params.case_sensitive else params.query.casefold()
    matches: list[SearchMatch] = []
    files = scanned_bytes = 0
    truncated = False
    for rel, real in ctx.files.source_files():
        if files >= MAX_SEARCH_FILES or scanned_bytes >= MAX_SEARCH_BYTES:
            truncated = True
            break
        try:
            text = ctx.files.read_text(real)  # already redacted, so secrets cannot be matched
        except SandboxError:
            continue
        files += 1
        scanned_bytes += len(text)
        for number, line in enumerate(_lines(text), start=1):
            haystack = line if params.case_sensitive else line.casefold()
            if needle in haystack:
                if len(matches) == params.max_results:
                    truncated = True
                    break
                matches.append(SearchMatch(path=rel, line=number, text=_line(line.strip())))
        if truncated:
            break
    return SearchOutput(
        query=params.query, matches=matches, files_searched=files, truncated=truncated
    )


def read_excerpt(ctx: ToolContext, params: ExcerptInput) -> ExcerptOutput:
    try:
        rel, real = ctx.files.resolve(params.path)
        lines = _lines(ctx.files.read_text(real))
    except SandboxError as exc:
        raise ToolError(str(exc)) from exc
    total = len(lines)
    if params.start_line > total:
        raise ToolError(f"start_line is past the end of the file ({total} lines)")
    end = min(params.end_line, total, params.start_line + MAX_EXCERPT_LINES - 1)
    return ExcerptOutput(
        path=rel,
        start_line=params.start_line,
        end_line=end,
        total_lines=total,
        lines=[
            ExcerptLine(line=n, text=_line(lines[n - 1])) for n in range(params.start_line, end + 1)
        ],
        truncated=end < min(params.end_line, total),
    )


def inspect_dependency(ctx: ToolContext, params: DependencyInput) -> DependencyOutput:
    if params.package not in ctx.allowed_packages:
        raise ToolError("package is not installed in this project")
    installs: list[InstallOutput] = []
    for graph in ctx.graphs:
        for dep in graph.find(params.package):
            installs.append(
                InstallOutput(
                    lockfile=graph.lockfile.path,
                    path=dep.path,
                    version=dep.version,
                    direct=dep.direct,
                    dev=dep.dev,
                    optional=dep.optional,
                    dependents=[graph.label(p) for p in graph.parents[dep.path]][:MAX_LIST],
                    depends_on=[graph.label(p) for p in dep.depends_on if p in graph.nodes][
                        :MAX_LIST
                    ],
                    chains=graph.chains(dep.path, params.max_chains),
                )
            )
    return DependencyOutput(
        package=params.package, installs=installs[:10], total_installs=len(installs)
    )


def get_package_metadata(ctx: ToolContext, params: MetadataInput) -> MetadataOutput:
    if params.package not in ctx.allowed_packages:
        raise ToolError("package is not installed in this project")
    try:
        doc = ctx.npm.packument(params.package)
    except ExternalServiceError as exc:
        raise ToolError(f"npm registry lookup failed: {exc}") from exc
    installed = params.installed_version
    info = doc.versions.get(installed) if installed else None
    newer: list[str] = []
    installed_key = parse(installed) if installed else None
    if installed_key is not None:
        candidates = [
            (key, v)
            for v in doc.versions
            if not is_prerelease(v) and (key := parse(v)) is not None and key > installed_key
        ]
        newer = [v for _, v in sorted(candidates)]
    deprecated = truncate(clean(info.deprecated), MAX_LINE_CHARS)[0] if info else ""
    return MetadataOutput(
        package=doc.name,
        latest=doc.dist_tags.get("latest"),
        modified=doc.modified,
        installed_version=installed,
        installed_version_published=(info is not None) if installed else None,
        installed_version_deprecated=deprecated or None,
        newer_versions=newer[:MAX_LIST],
        newer_versions_total=len(newer),
    )


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    input_model: type[BaseModel]
    permission: Permission
    handler: Callable[[ToolContext, BaseModel], BaseModel]


TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        "get_advisory",
        "Fetch the full OSV advisory for one of this scan's vulnerability ids: description, "
        "affected and fixed version ranges, severity, and references.",
        AdvisoryInput,
        Permission.ADVISORY_LOOKUP,
        get_advisory,
    ),
    ToolSpec(
        "search_source",
        "Search the project's application source files (not node_modules) for literal text, "
        "such as a package name in import/require statements or a function name. Returns "
        "matching lines with file paths and line numbers.",
        SearchInput,
        Permission.SOURCE_READ,
        search_source,
    ),
    ToolSpec(
        "read_excerpt",
        f"Read up to {MAX_EXCERPT_LINES} numbered lines of one project source file, for "
        "example around a search match.",
        ExcerptInput,
        Permission.SOURCE_READ,
        read_excerpt,
    ),
    ToolSpec(
        "inspect_dependency",
        "Show where an installed package sits in the dependency tree: every installed copy, "
        "whether it is direct or transitive and dev-only, what depends on it, and the chains "
        "of packages that pull it in.",
        DependencyInput,
        Permission.DEPENDENCY_READ,
        inspect_dependency,
    ),
    ToolSpec(
        "get_package_metadata",
        "Fetch npm registry metadata for an installed package: latest version, whether the "
        "installed version is deprecated, and newer stable versions available.",
        MetadataInput,
        Permission.PACKAGE_METADATA,
        get_package_metadata,
    ),
)


# ---- executor -------------------------------------------------------------------------


def _small_json(value: object, limit: int = 2000) -> dict | None:
    if not isinstance(value, dict):
        return None
    try:
        return value if len(json.dumps(value)) <= limit else None
    except (TypeError, ValueError):
        return None


class ToolResult(BaseModel):
    tool: str
    ok: bool
    output: dict | None = None
    error: str | None = None  # safe to show the model
    error_kind: ErrorKind | None = None


class ToolCall(BaseModel):
    """Execution record for observability and evaluation (never shown to the model)."""

    tool: str
    ok: bool
    error_kind: ErrorKind | None = None
    detail: str | None = None
    duration_ms: float
    arguments: dict | None = None  # as requested by the model; None if not a small JSON object


class ToolExecutor:
    def __init__(
        self,
        context: ToolContext,
        permissions: Iterable[Permission],
        max_calls: int = DEFAULT_MAX_CALLS,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
    ) -> None:
        self.context = context
        self.permissions = frozenset(permissions)
        self.max_calls = max_calls
        self.max_output_chars = max_output_chars
        self.calls: list[ToolCall] = []
        self.ledger = EvidenceLedger()  # what the model has actually been shown
        self._tools = {spec.name: spec for spec in TOOLS}

    @property
    def remaining_calls(self) -> int:
        return max(0, self.max_calls - len(self.calls))

    def available(self) -> list[ToolSpec]:
        """Tools this investigation may offer the model."""
        return [spec for spec in TOOLS if spec.permission in self.permissions]

    def execute(self, name: object, arguments: object) -> ToolResult:
        started = time.perf_counter()
        result, detail = self._run(name, arguments)
        self.calls.append(
            ToolCall(
                tool=result.tool,
                ok=result.ok,
                error_kind=result.error_kind,
                detail=detail,
                duration_ms=round((time.perf_counter() - started) * 1000, 3),
                arguments=_small_json(arguments),
            )
        )
        return result

    def _run(self, name: object, arguments: object) -> tuple[ToolResult, str | None]:
        label = name if isinstance(name, str) and name in self._tools else "unknown"

        def fail(kind: ErrorKind, message: str, detail: str | None = None):
            return ToolResult(tool=label, ok=False, error=message, error_kind=kind), detail

        if len(self.calls) >= self.max_calls:
            return fail("budget_exhausted", f"tool-call budget of {self.max_calls} is exhausted")
        spec = self._tools.get(name) if isinstance(name, str) else None
        if spec is None:
            return fail("unknown_tool", "unknown tool; use one of the tools offered")
        if spec.permission not in self.permissions:
            return fail("permission_denied", f"{spec.name} is not permitted in this investigation")
        if not isinstance(arguments, dict):
            return fail("invalid_input", "arguments must be a JSON object")
        try:
            params = spec.input_model.model_validate(arguments)
        except ValidationError as exc:
            problems = "; ".join(
                f"{'.'.join(map(str, e['loc'])) or 'arguments'}: {e['msg']}"
                for e in exc.errors(include_input=False, include_url=False)
            )
            return fail("invalid_input", f"invalid arguments: {problems}")
        try:
            output = spec.handler(self.context, params)
        except ToolError as exc:
            return fail("tool_error", str(exc))
        except Exception as exc:  # never let a tool bug crash the investigation
            return fail("internal_error", "the tool failed unexpectedly", type(exc).__name__)
        data = output.model_dump(mode="json")
        if len(json.dumps(data)) > self.max_output_chars:
            return fail("output_too_large", "result too large; narrow the request")
        self.ledger.record(spec.name, data)
        return ToolResult(tool=spec.name, ok=True, output=data), None
