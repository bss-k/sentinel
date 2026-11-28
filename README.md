# Sentinel

Agentic software security investigation for npm dependencies.

Sentinel finds known vulnerabilities in a project's npm dependencies and, in later
versions, will use an AI agent to investigate how each vulnerable package is actually
used and recommend remediation.

## Status

Implemented so far (deterministic, no LLM):

- **Dependency discovery** from `package-lock.json` (lockfileVersion 2 and 3): exact
  versions, direct vs. transitive, dev vs. production, optional, workspaces, aliases.
- **Vulnerability detection** through the [OSV API](https://osv.dev).
- **`sentinel scan`** with terminal, JSON, and Markdown output.

Not implemented yet: `sentinel investigate` (the AI agent), `sentinel evaluate`, the
agent's sandboxed tools, and observability.

## Install

Requires Python 3.11+.

```bash
pip install -e '.[dev]'
```

## Usage

```bash
sentinel scan ./project
sentinel scan ./project --format markdown --output report.md
sentinel scan ./project --format json --output report.json
```

Exit codes: `0` no vulnerabilities, `1` vulnerabilities found, `2` error (for example,
OSV unreachable). `scan` needs no API key. It sends package names and versions to
`api.osv.dev` and nothing else from your project.

## Limitations

- npm only, and only `package-lock.json` v2/v3. v1 lockfiles, `npm-shrinkwrap.json`,
  Yarn, and pnpm are not read. A `package.json` with no lockfile is reported, not scanned.
- Dependencies installed from git or local paths are reported but not checked against OSV.
- Severity is the advisory database's label (for example GitHub's `HIGH`), when OSV
  provides one. CVSS vectors are kept in the JSON report but not scored.
- Advisory details are fetched one at a time, which is slow for projects with many findings.
- Withdrawn advisories are left out of the findings and listed separately.

## Development

```bash
pytest
ruff check . && ruff format --check .
```

Tests run offline against an in-process fake of the OSV API.
