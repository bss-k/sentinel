"""A scripted chat model for offline tests and evaluations (no API calls, no cost).

Each script step is an AIMessage, a callable that builds one from the conversation so
far (to react to tool outputs), or an exception to raise.
"""

from collections.abc import Callable, Sequence
from typing import Any

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import Field

Step = AIMessage | Callable[[list[BaseMessage]], AIMessage] | Exception


def tool_call(name: str, args: dict, call_id: str | None = None) -> dict:
    return {"name": name, "args": args, "id": call_id or f"call_{name}", "type": "tool_call"}


def calls(*tool_calls: dict, content: str = "") -> AIMessage:
    return AIMessage(content=content, tool_calls=list(tool_calls))


class ScriptedChatModel(BaseChatModel):
    script: list[Any]  # Steps; Any so pydantic does not coerce callables and exceptions
    fallback: Any = None  # a callable Step used whenever the script is empty
    seen: list[list[BaseMessage]] = Field(default_factory=list)  # input of every model call
    bound: list[dict] = Field(default_factory=list)  # bind_tools arguments, in order

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def bind_tools(self, tools: Sequence[Any], *, tool_choice: str | None = None, **kwargs):
        self.bound.append(
            {"tools": [t["function"]["name"] for t in tools], "tool_choice": tool_choice}
        )
        return self

    def _generate(self, messages: list[BaseMessage], stop=None, run_manager=None, **kwargs):
        self.seen.append(list(messages))
        if not self.script and self.fallback is None:
            raise RuntimeError("scripted model ran out of steps")
        step = self.script.pop(0) if self.script else self.fallback
        if isinstance(step, Exception):
            raise step
        message = step(messages) if callable(step) else step
        return ChatResult(generations=[ChatGeneration(message=message)])
