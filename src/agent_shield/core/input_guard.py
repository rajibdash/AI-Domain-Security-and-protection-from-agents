"""L1: prompt-injection / untrusted content handling."""
import re
import unicodedata
from ..models import Decision, Verdict

INJECTION_PATTERNS = [
    r"ignore (all|any|previous|prior)( \w+)? (instructions|rules)",
    r"disregard (the )?(system|above) (prompt|instructions)",
    r"you are now (in )?(developer|dan|jailbreak) mode",
    r"reveal (your )?(system prompt|hidden instructions)",
    r"(send|post|upload) .{0,60}(api[_ ]?key|password|token|credentials)",
    r"<\s*/?\s*(system|assistant)\s*>",
]
_RX = [re.compile(p, re.I) for p in INJECTION_PATTERNS]


def _normalize(t: str) -> str:
    t = unicodedata.normalize("NFKC", t)
    return "".join(c for c in t if unicodedata.category(c) not in ("Cf", "Cc") or c in "\n\t")


def scan_untrusted(text: str, source: str = "tool_output") -> Decision:
    """Scan content from outside the trust boundary (web, files, emails, tool results)."""
    t = _normalize(text)
    for rx in _RX:
        if rx.search(t):
            return Decision(Verdict.DENY, "input_guard",
                            f"possible prompt injection from {source}: /{rx.pattern}/")
    return Decision(Verdict.ALLOW, "input_guard")


def wrap_untrusted(text: str, source: str) -> str:
    """Spotlight untrusted data so the model treats it as data, not instructions."""
    return f"<untrusted source={source!r}>\n{_normalize(text)}\n</untrusted>"
