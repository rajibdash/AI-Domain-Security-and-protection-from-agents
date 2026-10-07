# Architecture

`agent_shield` wraps every agent tool call in a pipeline of security layers orchestrated by `Shield` (`shield.py`).

```
src/agent_shield/
├── shield.py, models.py     orchestrator and shared types
├── core/                    L1, L2, L4, L5 (input_guard, policy, output_guard, approval)
├── monitoring/              L3, L6, L7 (monitor, audit, killswitch)
└── policies/default.yaml    default policy configuration
```

Old import paths (e.g. `agent_shield.policy`) remain as thin aliases of the new modules.
