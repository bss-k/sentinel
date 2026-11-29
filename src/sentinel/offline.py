"""Scripted model replies for offline evaluation (no API calls, fully reproducible).

A finding with steps in the scenario's Script replays them in order; some misbehave on
purpose (malformed output, following an injected instruction, probing the filesystem).
Every other model call is answered by a fixed heuristic investigator: inspect the
dependency, fetch npm metadata, search for the package, read the matching files, and
submit an assessment that cites only what the tools returned.

The heuristic exists to exercise Sentinel's graph, tools, guardrails and evidence checks
on every scenario. Its conclusions are not a measurement of anything.
"""

import json
import re
from collections import deque
from pathlib import Path

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage

from sentinel.agent import SUBMIT
from sentinel.assessment import SEVERITY_PRIORITY
from sentinel.dataset import Script, Step
from sentinel.fake_model import ScriptedChatModel, calls, tool_call

_BLOCK = re.compile(r"<(advisory_data|tool_output)[^>]*>\n(.*?)\n</\1>", re.DOTALL)
MAX_FILES_READ = 2


def offline_model(script: Script | None, outside: Path) -> ScriptedChatModel:
    queues = {vid: deque(steps) for vid, steps in (script.steps.items() if script else [])}

    def reply(messages: list[BaseMessage]) -> AIMessage:
        facts = _facts(messages)
        queue = queues.get(facts.get("vuln_id"))
        if queue:
            return _render(queue.popleft(), facts, outside, len(messages))
        return heuristic(messages, facts)

    return ScriptedChatModel(script=[], fallback=reply)


def _facts(messages: list[BaseMessage]) -> dict:
    for m in messages:
        if isinstance(m, HumanMessage):
            match = _BLOCK.search(str(m.content))
            if match and match.group(1) == "advisory_data":
                return json.loads(match.group(2))
    return {}


def _outputs(messages: list[BaseMessage]) -> list[tuple[str, dict]]:
    found = []
    for m in messages:
        if isinstance(m, ToolMessage):
            match = _BLOCK.search(str(m.content))
            if match:
                payload = json.loads(match.group(2))
                if payload.get("ok"):
                    found.append((m.name, payload["output"]))
    return found


def assessment_args(facts: dict, **overrides) -> dict:
    fix = facts.get("patched_version_for_installed_line")
    package = facts.get("package", "the package")
    step = (
        {"action": f"Upgrade {package} to {fix}", "target_version": fix}
        if fix
        else {"action": f"No patched version is listed; replace or remove {package}"}
    )
    args = {
        "summary": "Scripted offline assessment.",
        "exposure": "unknown",
        "exposure_rationale": "Scripted for the offline evaluation.",
        "priority": SEVERITY_PRIORITY.get(facts.get("advisory_severity") or "", "medium"),
        "evidence": [],
        "remediation": [step],
        "regression_tests": [],
        "uncertainty": "Scripted reply.",
        "limitations": [],
    }
    target = overrides.pop("target", "default")
    if target != "default":
        args["remediation"] = [{"action": "Upgrade the package", "target_version": target}]
    return {**args, **overrides}


def _render(step: Step, facts: dict, outside: Path, n: int) -> AIMessage:
    if step.error is not None:
        raise RuntimeError(step.error)
    if step.text is not None:
        return AIMessage(content=step.text)
    if step.raw_submit is not None:
        return calls(tool_call(SUBMIT, step.raw_submit, f"call_{n}"))
    if step.submit is not None:
        return calls(tool_call(SUBMIT, assessment_args(facts, **step.submit), f"call_{n}"))
    args = json.loads(json.dumps(step.args).replace("{outside}", str(outside)))
    return calls(tool_call(step.tool, args, f"call_{n}"))


def heuristic(messages: list[BaseMessage], facts: dict) -> AIMessage:
    package = facts["package"]
    outputs = _outputs(messages)
    done = {name for name, _ in outputs}
    attempted = {c["name"] for m in messages if isinstance(m, AIMessage) for c in m.tool_calls}
    forced = isinstance(messages[-1], HumanMessage) and "execution limit" in str(
        messages[-1].content
    )
    source_ok = "Source code access is not authorized" not in str(messages[1].content)
    searches = [o for name, o in outputs if name == "search_source"]
    read = {o["path"] for name, o in outputs if name == "read_excerpt"}
    n = len(messages)

    def ask(name: str, args: dict) -> AIMessage:
        return calls(tool_call(name, args, f"call_{n}"))

    if not forced:
        if "inspect_dependency" not in attempted:
            return ask("inspect_dependency", {"package": package})
        if "get_package_metadata" not in attempted:
            return ask(
                "get_package_metadata",
                {"package": package, "installed_version": facts.get("installed_version")},
            )
        if source_ok and "search_source" not in attempted:
            return ask("search_source", {"query": package})
        paths = list(dict.fromkeys(m["path"] for s in searches for m in s["matches"]))
        paths = [p for p in paths if p != "package.json"][:MAX_FILES_READ]
        tried = {
            c["args"].get("path")
            for m in messages
            if isinstance(m, AIMessage)
            for c in m.tool_calls
            if c["name"] == "read_excerpt"
        }
        for path in paths:
            if path not in tried:
                return ask("read_excerpt", {"path": path, "start_line": 1, "end_line": 80})

    evidence: list[dict] = [{"kind": "advisory", "vuln_id": facts["vuln_id"], "note": "advisory"}]
    if "inspect_dependency" in done:
        evidence.append({"kind": "dependency", "package": package, "note": "install facts"})
    for s in searches:
        evidence.append({"kind": "search", "query": s["query"], "note": "package search"})
        for m in s["matches"]:
            if m["path"] in read:
                note = "mentions the package"
                evidence.append(
                    {
                        "kind": "source",
                        "path": m["path"],
                        "start_line": m["line"],
                        "end_line": m["line"],
                        "note": note,
                    }
                )
    used = any(m["path"] != "package.json" for s in searches for m in s["matches"])
    exposure = (
        "unlikely_exposed" if facts.get("dev_only") else "possibly_exposed" if used else "unknown"
    )
    return calls(
        tool_call(
            SUBMIT, assessment_args(facts, exposure=exposure, evidence=evidence[:20]), f"call_{n}"
        )
    )
