"""L3: runtime behaviour monitor (rates, loops, budgets, drift)."""
import json
from collections import defaultdict, deque, Counter
from ..models import ToolCall, Decision, Verdict


class BehaviorMonitor:
    def __init__(self, limits_lookup):
        self.limits_lookup = limits_lookup
        self.recent = defaultdict(lambda: deque(maxlen=500))  # agent -> timestamps
        self.sigs = defaultdict(lambda: deque(maxlen=20))     # agent -> last call signatures
        self.task_counts = Counter()
        self.task_cost = Counter()
        self.denials = Counter()
        self.baseline = defaultdict(Counter)                  # agent -> tool usage baseline

    @staticmethod
    def _sig(c: ToolCall):
        return c.tool + json.dumps(c.args, sort_keys=True, default=str)

    def record_denial(self, agent_id):
        self.denials[agent_id] += 1

    def check(self, c: ToolCall) -> Decision:
        lim = self.limits_lookup(c.agent_id)
        now = c.ts
        q = self.recent[c.agent_id]
        q.append(now)
        per_min = sum(1 for t in q if now - t <= 60)
        if per_min > lim.get("calls_per_minute", 60):
            return Decision(Verdict.DENY, "monitor", f"rate limit exceeded ({per_min}/min)")

        key = (c.agent_id, c.task_id)
        self.task_counts[key] += 1
        if self.task_counts[key] > lim.get("max_calls_per_task", 200):
            return Decision(Verdict.QUARANTINE, "monitor", "task call budget exhausted (runaway agent)")

        self.task_cost[key] += c.cost
        if self.task_cost[key] > lim.get("max_cost_per_task", float("inf")):
            return Decision(Verdict.QUARANTINE, "monitor", "task cost budget exhausted (denial-of-wallet)")

        s = self._sig(c)
        self.sigs[c.agent_id].append(s)
        repeats = sum(1 for x in self.sigs[c.agent_id] if x == s)
        if repeats > lim.get("max_same_call_repeats", 5):
            return Decision(Verdict.QUARANTINE, "monitor", "identical call loop detected")

        if self.denials[c.agent_id] >= lim.get("max_denials", 5):
            return Decision(Verdict.QUARANTINE, "monitor", "repeated policy violations (possible hijack)")

        # Drift: tool never used in a mature baseline
        base = self.baseline[c.agent_id]
        if sum(base.values()) >= lim.get("drift_min_baseline", 50) and base[c.tool] == 0:
            base[c.tool] += 1
            return Decision(Verdict.REQUIRE_APPROVAL, "monitor", f"behaviour drift: first use of '{c.tool}'")
        base[c.tool] += 1
        return Decision(Verdict.ALLOW, "monitor")
