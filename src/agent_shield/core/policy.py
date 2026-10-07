"""L2: identity, tool allowlist, argument rules."""
import re
import yaml
from ..models import ToolCall, Decision, Verdict


class PolicyEngine:
    def __init__(self, policy: dict):
        self.agents = (policy or {}).get("agents", {})

    @classmethod
    def from_file(cls, path):
        with open(path) as f:
            return cls(yaml.safe_load(f))

    def limits(self, agent_id):
        return self.agents.get(agent_id, {}).get("limits", {})

    def check(self, call: ToolCall) -> Decision:
        cfg = self.agents.get(call.agent_id)
        if cfg is None:
            return Decision(Verdict.DENY, "policy", "unknown agent identity")
        if call.tool not in cfg.get("allowed_tools", []):
            return Decision(Verdict.DENY, "policy", f"tool '{call.tool}' not allowed")
        rules = cfg.get("tools", {}).get(call.tool, {})
        for arg, pats in rules.get("deny_arg_patterns", {}).items():
            v = str(call.args.get(arg, ""))
            if any(re.search(p, v) for p in pats):
                return Decision(Verdict.DENY, "policy", f"argument '{arg}' matches deny rule")
        for arg, pats in rules.get("allow_arg_patterns", {}).items():
            v = str(call.args.get(arg, ""))
            if not any(re.search(p, v) for p in pats):
                return Decision(Verdict.DENY, "policy", f"argument '{arg}' not in allowlist")
        if call.tool in cfg.get("require_approval", []):
            return Decision(Verdict.REQUIRE_APPROVAL, "policy", "tool requires human approval")
        return Decision(Verdict.ALLOW, "policy")
