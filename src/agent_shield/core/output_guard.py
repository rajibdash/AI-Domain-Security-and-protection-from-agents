"""L4: secrets / PII / exfiltration filtering."""
import re
from ..models import Decision, Verdict

SECRETS = {
    "aws_key": r"AKIA[0-9A-Z]{16}",
    "private_key": r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "bearer": r"(?i)bearer\s+[a-z0-9\-_\.]{20,}",
    "github_token": r"gh[pousr]_[A-Za-z0-9]{30,}",
    "ssn": r"\b\d{3}-\d{2}-\d{4}\b",
    "card": r"\b(?:\d[ -]?){13,16}\b",
}
_RX = {k: re.compile(v) for k, v in SECRETS.items()}


def redact(text: str) -> tuple[str, list[str]]:
    hits = []
    for name, rx in _RX.items():
        if rx.search(text):
            hits.append(name)
            text = rx.sub(f"[REDACTED:{name}]", text)
    return text, hits


def check_output(text: str) -> Decision:
    _, hits = redact(text)
    if hits:
        return Decision(Verdict.DENY, "output_guard", f"sensitive data in output: {hits}")
    return Decision(Verdict.ALLOW, "output_guard")
