"""L5: human-in-the-loop approval gate."""
from typing import Callable
from ..models import ToolCall


class ApprovalGate:
    """Plug in Slack/ticketing by passing a callback. Default: deny."""

    def __init__(self, callback: Callable[[ToolCall, str], bool] | None = None):
        self.callback = callback or (lambda call, reason: False)

    def request(self, call: ToolCall, reason: str) -> bool:
        try:
            return self.callback(call, reason) is True
        except Exception:
            return False  # fail closed
