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


class ToolCheckingChatModel(ScriptedChatModel):
    """Like Groq: rejects (HTTP 400 tool_use_failed) a reply that calls a tool absent from the bound tools."""

    allowed: list[str] | None = None
    tool_choice: str | None = None
    choices: list[str | None] = []  # tool_choice of every call, in order (shared across bound copies)

    def model_post_init(self, __context: Any) -> None:
        super().model_post_init(__context)
        self.choices = []

    def bind_tools(self, tools, tool_choice=None, **kwargs):
        names = [t["function"]["name"] if isinstance(t, dict) else t.name for t in tools]
        # shallow copy: shares responses, calls and choices
        return self.model_copy(update={"allowed": names, "tool_choice": tool_choice})

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        self.choices.append(self.tool_choice)
        result = super()._generate(messages, stop, run_manager, **kwargs)
        calls = result.generations[0].message.tool_calls
        if self.tool_choice and not any(c["name"] == self.tool_choice for c in calls):
            # Groq: a forced tool_choice answered with another tool (or plain text) is a 400 too
            raise RuntimeError(f"Error code: 400 - tool_use_failed: does not match request.tool_choice: "
                               f"'{self.tool_choice}'")
        for call in calls:
            if self.allowed is not None and call["name"] not in self.allowed:
                raise RuntimeError(f"Error code: 400 - tool_use_failed: attempted to call tool "
                                   f"'{call['name']}' which was not in request.tools")
        return result


class FailingChatModel(BaseChatModel):
    """Always raises, like a provider returning HTTP 429."""

    @property
    def _llm_type(self) -> str:
        return "failing"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        raise RuntimeError("429 Too Many Requests")

    def bind_tools(self, tools, **kwargs):
        return self


from chromadb.api.types import EmbeddingFunction  # noqa: E402


class KeywordEmbedding(EmbeddingFunction):
    """Deterministic bag-of-words hashing embedder for Chroma in tests (no model download)."""

    DIM = 256

    def __init__(self) -> None:
        pass

    @staticmethod
    def build_from_config(config):
        return KeywordEmbedding()

    def get_config(self):
        return {}

    def supported_spaces(self):
        return ["cosine", "l2", "ip"]

    def __call__(self, input):  # Chroma EmbeddingFunction protocol
        import hashlib
        import re

        vectors = []
        for text in input:
            vec = [0.0] * self.DIM
            for word in re.findall(r"[a-z0-9]+", text.lower()):
                vec[int(hashlib.md5(word.encode()).hexdigest(), 16) % self.DIM] += 1.0
            vectors.append(vec)
        return vectors

    @staticmethod
    def name() -> str:
        return "keyword-hash"

    def is_legacy(self) -> bool:
        return False

    def embed_query(self, input):
        return self(input)
