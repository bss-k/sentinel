"""Dependency relationships within one lockfile."""

from collections import deque

from sentinel.discovery import Dependency, Lockfile


class DependencyGraph:
    def __init__(self, lockfile: Lockfile) -> None:
        self.lockfile = lockfile
        self.nodes: dict[str, Dependency] = {d.path: d for d in lockfile.dependencies}
        self.parents: dict[str, list[str]] = {path: [] for path in self.nodes}
        for dep in lockfile.dependencies:
            for child in dep.depends_on:
                if child in self.parents and dep.path not in self.parents[child]:
                    self.parents[child].append(dep.path)

    def find(self, name: str) -> list[Dependency]:
        return [d for d in self.lockfile.dependencies if d.name == name]

    def label(self, path: str) -> str:
        dep = self.nodes[path]
        return f"{dep.name}@{dep.version}"

    def chains(self, path: str, limit: int = 5) -> list[list[str]]:
        """Shortest install paths from a direct dependency down to path, as name@version lists."""
        if path not in self.nodes:
            return []
        # Breadth-first search up the parent edges; each node is visited once, so cycles end.
        found: list[list[str]] = []
        queue: deque[list[str]] = deque([[path]])
        seen = {path}
        while queue and len(found) < limit:
            chain = queue.popleft()
            head = chain[0]
            if self.nodes[head].direct:
                found.append([self.label(p) for p in chain])
                continue  # longer chains through a direct dependency add nothing
            for parent in self.parents[head]:
                if parent not in seen:
                    seen.add(parent)
                    queue.append([parent, *chain])
        return found
