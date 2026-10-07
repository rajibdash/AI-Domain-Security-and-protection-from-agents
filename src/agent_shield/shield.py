"""Orchestrator wiring all layers together."""
from typing import Callable, Any
from .models import ToolCall, Decision, Verdict
from .core.policy import PolicyEngine
from .monitoring.monitor import BehaviorMonitor
from .core.input_guard import scan_untrusted, wrap_untrusted
from .core.output_guard import redact
from .core.approval import ApprovalGate
from .monitoring.audit import AuditLog
from .monitoring.killswitch import KillSwitch


class SecurityError(Exception):
    pass


class Shield:
    def __init__(self, policy: PolicyEngine, approval: ApprovalGate | None = None,
                 audit: AuditLog | None = None):
        self.policy = policy
        self.monitor = BehaviorMonitor(policy.limits)
        self.approval = approval or ApprovalGate()
        self.audit = audit or AuditLog()
        self.kill = KillSwitch()
        self.tools: dict[str, Callable[..., Any]] = {}

    def register(self, name: str, fn: Callable[..., Any]):
        self.tools[name] = fn

    def _log(self, call, d: Decision, **extra):
        self.audit.write({"agent": call.agent_id, "tool": call.tool, "args": call.args,
                          "task": call.task_id, "verdict": d.verdict.value,
                          "layer": d.layer, "reason": d.reason, **extra})

    def authorize(self, call: ToolCall) -> Decision:
        if self.kill.is_blocked(call.agent_id):
            return Decision(Verdict.DENY, "killswitch",
                            self.kill.quarantined.get(call.agent_id, "global halt"))
        for k, v in call.args.items():  # L1: agent may be relaying injected content
            if isinstance(v, str):
                d = scan_untrusted(v, f"arg:{k}")
                if not d.allowed:
                    return d
        d = self.policy.check(call)  # L2
        if d.verdict == Verdict.DENY:
            return d
        m = self.monitor.check(call)  # L3
        if m.verdict in (Verdict.DENY, Verdict.QUARANTINE):
            return m
        needs = d if d.verdict == Verdict.REQUIRE_APPROVAL else (
            m if m.verdict == Verdict.REQUIRE_APPROVAL else None)
        if needs:  # L5
            if self.approval.request(call, needs.reason):
                return Decision(Verdict.ALLOW, "approval", "human approved")
            return Decision(Verdict.DENY, "approval", f"not approved: {needs.reason}")
        return Decision(Verdict.ALLOW, "shield")

    def execute(self, call: ToolCall):
        d = self.authorize(call)
        if d.verdict in (Verdict.DENY, Verdict.QUARANTINE):
            self.monitor.record_denial(call.agent_id)
        if d.verdict == Verdict.QUARANTINE:
            self.kill.quarantine(call.agent_id, d.reason)
        self._log(call, d)
        if not d.allowed:
            raise SecurityError(f"[{d.layer}] {d.reason}")
        result = self.tools[call.tool](**call.args)
        text = str(result)  # result is untrusted: scan for injection, then redact
        inj = scan_untrusted(text, f"tool:{call.tool}")
        if not inj.allowed:
            self._log(call, inj, phase="result")
            self.monitor.record_denial(call.agent_id)
            raise SecurityError(f"[{inj.layer}] {inj.reason}")
        clean, hits = redact(text)
        if hits:
            self._log(call, Decision(Verdict.ALLOW, "output_guard", f"redacted {hits}"), phase="result")
        return wrap_untrusted(clean, call.tool)

    def filter_output(self, agent_id: str, text: str) -> str:
        """Redact secrets/PII from the agent's final user-facing output."""
        clean, hits = redact(text)
        if hits:
            self.audit.write({"agent": agent_id, "layer": "output_guard",
                              "verdict": "allow", "reason": f"redacted {hits}", "phase": "final"})
        return clean
