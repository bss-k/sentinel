# Sentinel

Agentic software security investigation for npm dependencies.

Sentinel finds known vulnerabilities in a project's npm dependencies, then can use an
AI agent to investigate how each vulnerable package is actually used and recommend
remediation.

## Status

Implemented so far:

- **Dependency discovery** from `package-lock.json` (lockfileVersion 2 and 3): exact
  versions, direct vs. transitive, dev vs. production, optional, workspaces, aliases.
- **Vulnerability detection** through the [OSV API](https://osv.dev).
- **`sentinel scan`** with terminal, JSON, and Markdown output, including the patched
  version on the installed release line.
- **Agent tools** (`sentinel.tools`): get advisory, search
  source, read excerpt, inspect dependency, get npm metadata. Every call goes through a
  guarded executor that enforces a call budget, a tool allowlist, permissions, strict
  input schemas, scan-scoped advisories and packages, and an output size cap. Source
  access is read-only, limited to the project, never follows symlinks out of it, skips
  `node_modules`, `.env*`, keys, `.npmrc` and similar files, and redacts secrets.
- **Assessment schema and policy** (`sentinel.assessment`):
  advisory facts and AI conclusions are stored separately. Each piece of evidence the
  AI cites is checked against what the tools actually returned. Deterministic rules
  override unsupported conclusions:
  - "Unlikely exposed" needs verified positive evidence or a dev-only package. Not
    finding usage downgrades it to "unknown".
  - When exposure is unknown, priority never drops below the advisory severity.
  - Suggested upgrades older than the patched version are flagged.
  - Malformed model output marks the assessment failed and keeps the facts.
- **LangGraph investigation loop** (`sentinel.agent`): per
  finding, the model chooses tools turn by turn and finishes by calling
  `submit_assessment`.
  - Hitting the tool-call budget or turn limit forces one final, labelled-incomplete
    assessment.
  - Malformed submissions get one repair attempt.
  - Model errors keep the deterministic facts.
  - Tool output reaches the model wrapped as untrusted data.
  - Source tools are offered only when source access is authorized.
  - LangSmith tracing is off unless explicitly enabled, even if `LANGSMITH_TRACING` is
    set in the environment.

- **`sentinel investigate`**: runs the scan, then investigates findings most severe
  first. Reports keep the deterministic findings and add an AI assessment for each, with
  evidence marked verified or unverified, policy notes, and per-finding execution stats
  (stop reason, turns, tool calls, tokens, duration).

The agent is tested offline with a scripted model. It has been run once against
`gpt-5-mini` on a small sample project (3 findings, about 29k tokens and 80 seconds in
total). It followed the tool protocol and produced valid assessments, but that is a smoke
test, not an evaluation of answer quality.

Not implemented yet: `sentinel evaluate` and observability.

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

```bash
export OPENAI_API_KEY=...
sentinel investigate ./project
sentinel investigate ./project --allow-source --format markdown --output report.md
sentinel investigate ./project --format json --output report.json --max-findings 5
```

`investigate` sends the model each finding's advisory data, dependency relationships,
and npm metadata. Application source is **not** read unless you pass `--allow-source`.
With it, the agent may search and read source files, and redacted excerpts (at most 80
lines per read) are sent to OpenAI.

Options: `--model` (or `SENTINEL_MODEL`, default `gpt-5-mini`), `--max-findings`
(default 10; the rest are reported as not investigated), and `--max-tool-calls` (per
finding, default 15). Exit codes match `scan`.

## Limitations

- npm only, and only `package-lock.json` v2/v3. v1 lockfiles, `npm-shrinkwrap.json`,
  Yarn, and pnpm are not read. A `package.json` with no lockfile is reported, not scanned.
- Dependencies installed from git or local paths are reported but not checked against OSV.
- Severity is the advisory database's label (for example GitHub's `HIGH`), when OSV
  provides one. CVSS vectors are kept in the JSON report but not scored.
- Secret redaction is pattern-based and best effort; it catches common token formats
  and `key = "value"` assignments, not every possible secret.
- Source search is literal text only (no regex) and covers JS/TS, Vue, Svelte, and JSON.
- Advisory details are fetched one at a time, which is slow for projects with many findings.
- Withdrawn advisories are left out of the findings and listed separately.

## Development

```bash
pytest
ruff check . && ruff format --check .
```

Tests run offline: OSV and npm are faked in-process, and the agent runs against a
scripted chat model, so no API keys or network access are needed.
