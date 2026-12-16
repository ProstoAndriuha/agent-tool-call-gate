"""Public data structures for a proposed call and its decision."""

from dataclasses import dataclass, field
from time import time
from typing import Any
from uuid import uuid4


@dataclass
class ToolCall:
    tool: str
    arguments: dict[str, Any]
    call_id: str = field(default_factory=lambda: uuid4().hex)
    agent_id: str = "default"
    timestamp: float = field(default_factory=time)


@dataclass
class Decision:
    verdict: str
    reasons: list[str]
    risk_score: int
    redacted_arguments: dict[str, Any]
    call_id: str
    tool: str
    agent_id: str
    policy_hash: str
    budget_snapshot: dict[str, int]
    checked_arguments: dict[str, Any]
    # Bounded next-action strings for a deny or ask, derived from the
    # reason codes and the policy only. They never echo argument
    # values, tainted content, or credential material. Empty on allow.
    remedies: list[str] = field(default_factory=list)
