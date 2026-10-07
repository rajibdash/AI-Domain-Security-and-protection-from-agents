# Layers

| Layer | Module | Purpose |
|-------|--------|---------|
| L1 | `core/input_guard.py` | Prompt injection protection |
| L2 | `core/policy.py` | Identity and tool access control |
| L3 | `monitoring/monitor.py` | Rate limiting and behavioral monitoring |
| L4 | `core/output_guard.py` | Secrets/PII redaction |
| L5 | `core/approval.py` | Human approval gates |
| L6 | `monitoring/audit.py` | Tamper-evident audit log |
| L7 | `monitoring/killswitch.py` | Agent quarantine and global halt |
