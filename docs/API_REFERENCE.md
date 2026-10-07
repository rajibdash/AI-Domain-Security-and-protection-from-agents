# API Reference

Public names exported from `agent_shield`:

- `Shield`, `SecurityError` – orchestrator and its error
- `PolicyEngine` – loads policy (`PolicyEngine.from_file(path)`)
- `ToolCall`, `Verdict`, `Decision` – shared models
- `ApprovalGate` – human approval gate
- `AuditLog` – tamper-evident audit log
- `KillSwitch` – quarantine / global halt

Layer helpers: `agent_shield.core.input_guard` (`scan_untrusted`, `wrap_untrusted`),
`agent_shield.core.output_guard` (`redact`, `check_output`), `agent_shield.monitoring.monitor.BehaviorMonitor`.
