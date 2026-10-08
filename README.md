# AI-Domain-Security-and-protection-from-agents (__*work in progress*__)
To secure AI Agents operating within RAN, TN and Core Network (5G/6G) domains, we cannot rely on traditional static firewalls or basic LLM text-alignment guardrails.

The Telemetry data streams (whether classified and/or unclassified database), RRC signaling, and AMF/SMF control plane functions operate in milliseconds. So a single misconfigured or manipulated agent hallucinating a cell-shutdown or bulk-detaching subscribers, steal the vulnerable information of node/user could trigger a massive regional blackout.

# Strict Rules Adoption for AI Security with multi layer approach (detailing wil be done: Design & Mapping)
* A. Agent Identity and cross-domain delegation (layer 1)
* B. Inference Guardrails & Prompt Interception (Layer 2)
* C. Deterministic Policy and/or certificate Enforcement based on network state (Layer 3)
* D. The Isolated Execution Boundary (Layer 4)
* E. Telemetry Egress & Blast Radius Controls (Layer 5)

* __Security Evaluation Framework__: To evaluate the operational readiness of your security layer, monitor and benchmark these layers against unexpected agent behaviors.


```
User
↓
AI Agent
↓
Policy Engine
↓
Permission Gateway
↓
Tool Sandbox
↓
Infrastructure APIs

```

# A conceptualize thought:
The industry standard architecture for this environment is **3GPP-aligned Multi-Layer Agentic AI Security (MAAIS)**, heavily decoupling agent intelligence from security enforcement. A through sanitization or trusted boundary needed to control rougue agents.

```
[ AI Agent (RAN/Core Domain) ]
                 │
                 ▼ (Intent / Proposed API Call)
┌────────────────────────────────────────────────────────┐
│  AI AGENT SECURITY LAYER (ASL)                         │
│                                                        │
│  1. Prompt & Context Interception (Inference Guard)    │
│  2. Identity & Cross-Domain RBAC Validation            │
│  3. Deterministic Policy Engine (OPA / Rego)           │
│  4. Isolated Tool Sandbox (gVisor / WebAssembly)       │
└────────────────────────────────────────────────────────┘
                 │
                 ▼ (Verified, Sanitized 3GPP Command)
   [ Network Plane: Near-RT RIC / O-CU / AMF / SMF ]

```

## Agentic AI Creates New Infrastructure Challenges
Traditional AI applications typically follow a straightforward execution model: prompt to model to response. Agentic AI introduces planning, tool selection, execution, validation, and iteration.

As a result, modern agentic AI workloads generate significantly more activity across the system stack than traditional inference workloads. Organizations deploying coding agents, enterprise copilots, research assistants, operational automation systems, and AI-powered business workflows often discover that the limiting factor is not model generation speed. Instead, bottlenecks emerge across task orchestration, tool execution, memory access, storage operations, and runtime management.

# References
1. https://pipelab.org/learn/ai-agent-security/
2. https://securecontrolsframework.com/blog-posts/ai-agent-security-build-for-the-agent-that-never-gives-up
3. https://saviynt.com/blog/defense-in-depth-ai-agents-five-layers
4. https://vorlon.io/ai-security/ai-agent-security-monitoring-guide

---

__*AI Security is not One Tool, it is a Stack.*__

```
So, purchasing one security product and calling that your AI "secure" is like
locking the front door while leaving every window open. 

Real AI security is six layers deep(Current Best Thinking):

𝐋𝐀𝐘𝐄𝐑 𝟏: 𝐈𝐃𝐄𝐍𝐓𝐈𝐓𝐘 𝐀𝐍𝐃 𝐀𝐂𝐂𝐄𝐒𝐒 authorization
Purpose: Control who can access AI systems, models, and data.
What it includes: Model APIs, internal AI tools, agent-level permissions.
Key controls:
- Role-based and attribute-based access
- Zero-trust architecture (ZTA)
- API authentication

Rationale:
No identity layer means anyone or any agent can reach your models.

𝐋𝐀𝐘𝐄𝐑 𝟐: 𝐃𝐀𝐓𝐀 𝐏𝐑𝐎𝐓𝐄𝐂𝐓𝐈𝐎𝐍
Purpose: Safeguard sensitive organizational data before it is used by AI models.
What it protects: Personally identifiable information, financial records, internal business data.
Key controls:
- Data masking
- Tokenization
- Encryption (in transit and at rest)

𝐋𝐀𝐘𝐄𝐑 𝟑: 𝐏𝐑𝐎𝐌𝐏𝐓 𝐀𝐍𝐃 𝐈𝐍𝐏𝐔𝐓 𝐒𝐄𝐂𝐔𝐑𝐈𝐓𝐘
Purpose: Defend AI models against malicious or manipulated inputs.
Risks handled: Prompt injection attacks, data leakage through prompts, jailbreak attempts.
Key controls:
- Input validation
- Prompt filtering
- Policy enforcement
- Rate limiting

Rationale:
This is the layer most teams skip and where most AI-specific attacks happen.

𝐋𝐀𝐘𝐄𝐑 𝟒: 𝐆𝐎𝐕𝐄𝐑𝐍𝐀𝐍𝐂𝐄 𝐀𝐍𝐃 𝐂𝐎𝐌𝐏𝐋𝐈𝐀𝐍𝐂𝐄
Purpose: Ensure AI systems comply with regulations and internal policies.
Framework coverage: GDPR, EU AI Act, ISO 42001.
Key controls:
- Audit logging
- Risk classification
- Decision traceability
- Policy enforcement

𝐋𝐀𝐘𝐄𝐑 𝟓: 𝐎𝐔𝐓𝐏𝐔𝐓 𝐕𝐀𝐋𝐈𝐃𝐀𝐓𝐈𝐎𝐍
Purpose: Verify AI-generated responses before they are used or acted upon.
Risks addressed: Hallucinated outputs, compliance violations, unsafe or harmful responses.
Key controls:
- Fact-checking mechanisms
- Policy validation
- Output moderation

𝐋𝐀𝐘𝐄𝐑 𝟔: 𝐌𝐎𝐍𝐈𝐓𝐎𝐑𝐈𝐍𝐆 𝐀𝐍𝐃 𝐎𝐁𝐒𝐄𝐑𝐕𝐀𝐁𝐈𝐋𝐈𝐓𝐘
Purpose: Continuously track AI system behavior in production environments.
What it monitors: Usage patterns, response accuracy, model drift, latency.
Key controls:
- Behavior tracking
- Audit logs
- Performance monitoring

𝐖𝐇𝐄𝐑𝐄 𝐓𝐄𝐀𝐌𝐒 𝐆𝐎 𝐖𝐑𝐎𝐍𝐆
They invest heavily in Layer 1 (identity and access) and ignore Layers 3 and 5 (prompt security and output validation). 
The result is a system that authenticates users perfectly but lets prompt injections and hallucinated outputs through unchecked.

THE PRINCIPLE:
- AI security is a stack, not a tool. 
- Six layers, each protecting a different attack surface. 
- Defence in depth across each layer for every agent access.
- Predictive and prompt threat measuring or assessing.
- Miss one and the others can not compensate.

𝐇𝐨𝐰 𝐦𝐚𝐧𝐲 𝐨𝐟 𝐭𝐡𝐞𝐬𝐞 𝐬𝐢𝐱 𝐥𝐚𝐲𝐞𝐫𝐬 𝐝𝐨𝐞𝐬 𝐲𝐨𝐮𝐫 𝐀𝐈 𝐬𝐲𝐬𝐭𝐞𝐦 𝐜𝐮𝐫𝐫𝐞𝐧𝐭𝐥𝐲 𝐜𝐨𝐯𝐞𝐫?

```
---

__*Disclaimer*__: All opinions are based on my analysis and thoughts regarding the new AI Policy and strict adoption before giving access to AI Infrastructure or AI Domain of RAN node or Core network. Each layer of stack needs to be hardening and a proper sanitization before allowing full and/or partial access.

# `agent_shield` – reference implementation (Python)

A reusable runtime security layer that sits between an AI agent and its tools. Layer design is informed by the
paper *Securing Agentic AI Systems – A Multilayer Security Framework* (`2512.18043v1.pdf`).

| Layer | Module | Protects against |
|---|---|---|
| L1 | `input_guard.py` | Prompt injection in tool args / tool results; untrusted content is wrapped in `<untrusted>` tags |
| L2 | `policy.py` | Unknown identities, tool misuse, argument abuse (allow/deny regex rules) |
| L3 | `monitor.py` | Rate bursts, runaway loops, call/cost budgets (denial-of-wallet), repeated violations, behavioural drift |
| L4 | `output_guard.py` | Secrets / PII leakage (redaction) |
| L5 | `approval.py` | Human approval gate for high-risk actions (default deny, fails closed) |
| L6 | `audit.py` | Tamper-evident hash-chained JSONL audit log (`AuditLog.verify`) |
| L7 | `killswitch.py` | Per-agent quarantine and global halt |

`shield.py` orchestrates the layers: `Shield.execute(ToolCall(...))` raises `SecurityError` when blocked.
Policies and thresholds live in `src/agent_shield/policies/default.yaml` (`limits`: `calls_per_minute`, `max_same_call_repeats`,
`max_calls_per_task`, `max_cost_per_task`, `max_denials`, `drift_min_baseline`).

```
pip install -e ".[dev]"
pytest
python examples/demo.py
```

**Limitations:** regex injection detection and frequency-based drift detection are baselines; for production add an
ML classifier, statistical anomaly detection, and sandboxed tool execution.
