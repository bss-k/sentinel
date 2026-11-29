"""Read-only, project-scoped access to application source files.

Everything the agent reads from disk goes through ProjectFiles. It only ever opens
regular source files inside the project root, never follows a symlink out of it,
never reads secrets-bearing files, bounds every read, and redacts secrets it finds.
"""

import fnmatch
import os
from collections.abc import Iterator
from pathlib import Path, PurePosixPath

from sentinel.redaction import redact

SOURCE_EXTENSIONS = frozenset(
    {".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte", ".json"}
)
EXCLUDED_DIRS = frozenset(
    {"node_modules", ".git", ".hg", ".svn", ".ssh", ".aws", ".gnupg", ".docker", ".kube"}
)
SENSITIVE_NAMES = (
    ".env*",
    "*secret*",
    "*credential*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa*",
    "id_dsa*",
    "id_ecdsa*",
    "id_ed25519*",
    ".npmrc",
    ".netrc",
    ".git-credentials",
    "package-lock.json",  # dependency data has its own tool and can be huge
    "npm-shrinkwrap.json",
)
MAX_FILE_BYTES = 1024 * 1024
MAX_PATH_CHARS = 512


class SandboxError(ValueError):
    """A request to read something outside what the sandbox allows."""


def is_allowed(rel: PurePosixPath) -> bool:
    """Whether a project-relative path may be read by the agent."""
    if any(part in EXCLUDED_DIRS for part in rel.parts[:-1]):
        return False
    name = rel.name.lower()
    if any(fnmatch.fnmatchcase(name, pattern) for pattern in SENSITIVE_NAMES):
        return False
    return rel.suffix.lower() in SOURCE_EXTENSIONS


class ProjectFiles:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve(strict=True)
        if not self.root.is_dir():
            raise NotADirectoryError(str(self.root))

    def resolve(self, path: str) -> tuple[str, Path]:
        """Validate a project-relative POSIX path from untrusted input."""
        if not path or len(path) > MAX_PATH_CHARS or "\x00" in path or "\\" in path:
            raise SandboxError("invalid path")
        rel = PurePosixPath(path)
        if rel.is_absolute() or ".." in rel.parts or (rel.parts and ":" in rel.parts[0]):
            raise SandboxError("path must be relative to the project root, without '..'")
        if not is_allowed(rel):
            raise SandboxError("path is excluded: not an application source file")
        try:
            real = (self.root / rel).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise SandboxError("file not found") from exc
        if not real.is_relative_to(self.root):
            raise SandboxError("path resolves outside the project")
        # A symlink inside the project must not lead to an excluded file either.
        if not is_allowed(PurePosixPath(real.relative_to(self.root).as_posix())):
            raise SandboxError("path is excluded: not an application source file")
        if not real.is_file():
            raise SandboxError("not a regular file")
        return rel.as_posix(), real

    def read_text(self, real: Path) -> str:
        """Read a resolved file as redacted UTF-8 text, refusing binary and oversized files."""
        try:
            with real.open("rb") as fh:
                raw = fh.read(MAX_FILE_BYTES + 1)
        except OSError as exc:
            raise SandboxError("file could not be read") from exc
        if len(raw) > MAX_FILE_BYTES:
            raise SandboxError(f"file exceeds {MAX_FILE_BYTES // 1024} KB")
        if b"\x00" in raw:
            raise SandboxError("binary file")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SandboxError("not a UTF-8 text file") from exc
        return redact(text)

    def source_files(self) -> Iterator[tuple[str, Path]]:
        """Readable source files in deterministic order, as (relative path, resolved path)."""
        for dirpath, dirnames, filenames in os.walk(self.root):  # never follows dir symlinks
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
            rel_dir = Path(dirpath).relative_to(self.root)
            for name in sorted(filenames):
                rel = (rel_dir / name).as_posix()
                if not is_allowed(PurePosixPath(rel)):
                    continue
                try:
                    yield self.resolve(rel)
                except SandboxError:
                    continue
