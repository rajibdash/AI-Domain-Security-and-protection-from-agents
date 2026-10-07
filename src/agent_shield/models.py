"""Shared types."""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
import time


class Verdict(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"
    QUARANTINE = "quarantine"


@dataclass
class ToolCall:
    agent_id: str
    tool: str
    args: dict
    task_id: str = "default"
    cost: float = 0.0  # estimated cost units, used for denial-of-wallet budgets
    ts: float = field(default_factory=time.time)


@dataclass
class Decision:
    verdict: Verdict
    layer: str
    reason: str = ""

    @property
    def allowed(self) -> bool:
        return self.verdict == Verdict.ALLOW
