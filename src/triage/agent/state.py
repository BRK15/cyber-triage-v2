"""LangGraph state for one triage run."""

from typing import Annotated, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.graph.message import add_messages

from triage.schemas import Decision, Incident, Verdict


class TriageState(TypedDict):
    incident: Incident
    messages: Annotated[list[AnyMessage], add_messages]
    steps: int  # tool calls executed so far
    verdict: Verdict | None
    finish_attempts: int
    decision: Decision | None
