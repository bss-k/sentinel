"""What the investigation actually observed, so AI-cited evidence can be checked.

The ToolExecutor records every successful tool output here. An evidence reference in a
model's assessment counts as verified only if a tool really returned that data during
the same investigation.
"""

from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from sentinel.text import clean

MAX_SOURCE_SPAN = 200


def Text(max_length: int, min_length: int = 1):  # noqa: N802 - reads like a type
    """A bounded string with control characters stripped."""
    return Annotated[
        str, Field(min_length=min_length, max_length=max_length), AfterValidator(clean)
    ]


class _Ref(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: Text(500) = Field(description="What this evidence shows, in one or two sentences.")


class SourceEvidence(_Ref):
    kind: Literal["source"] = "source"
    path: Text(512)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)

    @model_validator(mode="after")
    def _span(self) -> "SourceEvidence":
        if self.end_line < self.start_line:
            raise ValueError("end_line must not be before start_line")
        if self.end_line - self.start_line >= MAX_SOURCE_SPAN:
            raise ValueError(f"cite at most {MAX_SOURCE_SPAN} lines")
        return self


class SearchEvidence(_Ref):
    """A search that was run, typically cited to report that usage was not found."""

    kind: Literal["search"] = "search"
    query: Text(200, min_length=2)


class DependencyEvidence(_Ref):
    kind: Literal["dependency"] = "dependency"
    package: Text(214)


class AdvisoryEvidence(_Ref):
    kind: Literal["advisory"] = "advisory"
    vuln_id: Text(100)


class MetadataEvidence(_Ref):
    kind: Literal["package_metadata"] = "package_metadata"
    package: Text(214)


Evidence = Annotated[
    SourceEvidence | SearchEvidence | DependencyEvidence | AdvisoryEvidence | MetadataEvidence,
    Field(discriminator="kind"),
]


class EvidenceLedger:
    def __init__(self) -> None:
        self.source_lines: set[tuple[str, int]] = set()
        self.searches: dict[str, int] = {}  # query -> number of matches returned
        self.advisories: set[str] = set()
        self.dependencies: set[str] = set()
        self.metadata: set[str] = set()

    def record(self, tool: str, output: dict) -> None:
        """Remember a successful tool output (the executor's JSON form)."""
        if tool == "search_source":
            self.searches[output["query"]] = len(output["matches"])
            self.source_lines.update((m["path"], m["line"]) for m in output["matches"])
        elif tool == "read_excerpt":
            self.source_lines.update((output["path"], ln["line"]) for ln in output["lines"])
        elif tool == "get_advisory":
            self.advisories.add(output["id"])
            self.advisories.update(output["aliases"])
        elif tool == "inspect_dependency":
            self.dependencies.add(output["package"])
            # models also cite "name@version"; accept only versions the tool reported
            self.dependencies.update(
                f"{output['package']}@{i['version']}" for i in output.get("installs", [])
            )
        elif tool == "get_package_metadata":
            self.metadata.add(output["package"])

    def verify(self, ref: BaseModel) -> bool:
        match ref:
            case SourceEvidence():
                return all(
                    (ref.path, line) in self.source_lines
                    for line in range(ref.start_line, ref.end_line + 1)
                )
            case SearchEvidence():
                return ref.query in self.searches
            case DependencyEvidence():
                return ref.package in self.dependencies
            case AdvisoryEvidence():
                return ref.vuln_id in self.advisories
            case MetadataEvidence():
                return ref.package in self.metadata
        return False
