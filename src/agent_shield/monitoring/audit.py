"""L6: tamper-evident, hash-chained JSONL audit log."""
import json
import hashlib
import time
import threading

GENESIS = "0" * 64


def _digest(rec: dict) -> str:
    return hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest()


class AuditLog:
    def __init__(self, path="audit.jsonl"):
        self.path, self.lock, self.prev = path, threading.Lock(), GENESIS
        try:
            with open(path) as f:
                for line in f:
                    if line.strip():
                        self.prev = json.loads(line)["hash"]
        except FileNotFoundError:
            pass

    def write(self, event: dict):
        with self.lock:
            rec = {"ts": time.time(), "prev": self.prev, **event}
            rec["hash"] = _digest(rec)
            with open(self.path, "a") as f:
                f.write(json.dumps(rec, default=str) + "\n")
            self.prev = rec["hash"]

    @staticmethod
    def verify(path) -> bool:
        prev = GENESIS
        try:
            with open(path) as f:
                for line in f:
                    if not line.strip():
                        continue
                    rec = json.loads(line)
                    h = rec.pop("hash")
                    if rec["prev"] != prev or _digest(rec) != h:
                        return False
                    prev = h
        except (ValueError, KeyError, TypeError):
            return False
        return True
