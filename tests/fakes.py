"""Test doubles for chat models. No network, deterministic."""

from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult


class ScriptedChatModel(BaseChatModel):
    """Returns pre-written AIMessages in order and records every prompt it receives."""

    responses: list[AIMessage]
    calls: list[list[BaseMessage]] = []

    def model_post_init(self, __context: Any) -> None:
        self.calls = []

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        self.calls.append(list(messages))
        if not self.responses:
            raise RuntimeError("ScriptedChatModel ran out of responses")
        return ChatResult(generations=[ChatGeneration(message=self.responses.pop(0))])

    def bind_tools(self, tools, **kwargs):
        return self


class FailingChatModel(BaseChatModel):
    """Always raises, like a provider returning HTTP 429."""

    @property
    def _llm_type(self) -> str:
        return "failing"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        raise RuntimeError("429 Too Many Requests")

    def bind_tools(self, tools, **kwargs):
        return self
