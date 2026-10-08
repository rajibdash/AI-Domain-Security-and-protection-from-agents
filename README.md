# AI Domain Security and protection from rogue agents (__*work in progress*__)
* AI Domain is new block and would be considered inside 5G Core or 6G Core as an evolutionary approach for agents indirect access to PS in stead of AI agents deeply integrated into CN procedures or PS Domain proceduers - avoiding a radical or revolutionary approach i.e., trying to avoid tightly coupling between AI agent and Core Network proceduer. This approach is for threat and security reasons to avoid attacks as agent can mischievous (or rogue) in behaviour even if full guardrails supported for AI security.
  
* Based on different vendors approach (E/// Vs Huawei), it could leave operators managing two divergent cores: a revolutionary single-vendor solution in Chinese domestic markets and an evolutionary multi-vendor architecture in the rest of the world.

## Overview
To secure AI agents operating within RAN, TN, and Core Network (5G/6G) domains, we cannot rely on traditional static firewalls or basic LLM text-alignment guardrails.

The telemetry data streams, RRC signaling, and AMF/SMF control plane functions operate in milliseconds. A single misconfigured or manipulated agent can therefore create outsized operational impact, including service disruption, unsafe automation, or exposure of sensitive network information.

## Strict Rules Adoption for AI Security
A multi-layer approach is required:

1. **Agent identity and cross-domain delegation** — establish who the agent is allowed to act for.
2. **Inference guardrails and prompt interception** — inspect and constrain untrusted prompts and tool content.
3. **Deterministic policy and certificate enforcement** — validate actions against current network state.
4. **Isolated execution boundary** — contain tool execution and reduce blast radius.
5. **Telemetry egress and blast radius controls** — control what leaves the system and how far faults can spread.

**Security evaluation framework:** Monitor and benchmark these layers against unexpected agent behaviors to assess operational readiness.

## Reference Execution Flow

```text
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

## Architecture Concept
The industry standard architecture for this environment is a **3GPP-aligned Multi-Layer Agentic AI Security (MAAIS)** model that decouples agent intelligence from security enforcement. A trusted sanitization boundary is needed to control rogue or misaligned agents.

```text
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

Traditional AI applications typically follow a straightforward execution model: prompt to model to response. Agentic AI systems are different. They introduce planning, tool selection, execution, validation, and iteration into the workflow.

As a result, modern agentic AI workloads generate significantly more activity across the system stack than traditional inference workloads. Organizations deploying coding agents, enterprise copilots, research assistants, operational automation systems, and AI-powered business workflows often find that the primary bottleneck is not model generation speed. Instead, pressure accumulates across task orchestration, tool execution, memory access, storage operations, and runtime management.

### Why this matters to the designer

The design question shifts from **“How fast can the model answer?”** to **“How reliably and safely can the full loop run?”** Every agent step — plan, pick tool, act, validate, retry — adds load, latency, cost, and attack surface. Each one needs a control point.

| Bottleneck area | What goes wrong at scale | Design action |
|---|---|---|
| Task orchestration | Runaway loops, retries, deadlocked or duplicated tasks | Set step, time, and retry budgets per task; define a clear abort/escalate path |
| Tool execution | Slow or unsafe tool calls dominate end-to-end latency | Sandbox tools, set timeouts, allow-list tools per agent identity |
| Memory access | Stale, poisoned, or oversized context | Scope memory per agent/task, validate on write, cap context size |
| Storage operations | Heavy read/write of state, logs, and telemetry | Plan I/O capacity, separate hot state from audit logs, apply retention rules |
| Runtime management | Unbounded cost, no kill switch, weak isolation | Per-agent quotas, quarantine/kill switch, resource limits |

### Practical checklist

- [ ] Define the end-to-end task budget: steps, tokens, cost, and wall-clock time.
- [ ] Map every tool the agent can call and the blast radius of each one.
- [ ] Decide which actions are fully automatic, which need human approval, and which are denied.
- [ ] Capture telemetry for every step so behavior can be audited and replayed.
- [ ] Benchmark the agent before and after every model, prompt, policy, or tool change.

## Agentic AI Benchmarking

Model-only benchmarks do not predict how an agent behaves in a multi-step loop. Agentic benchmarking measures the whole system: model, prompts, policy, tools, memory, and runtime.

### When a benchmark is repeatable
A run is repeatable when the following are fixed or recorded:

- **Environment:** sandbox or digital-twin state with a known starting snapshot.
- **Tools:** mocked, recorded, or deterministic tool responses.
- **Inputs:** versioned scenario set with explicit expected outcomes.
- **Configuration:** pinned model, prompts, policies, temperature/seed, and tool list.
- **Budgets:** the same step, time, and cost limits.
- **Trace capture:** complete trajectory logs for replay and audit.

### How to evaluate efficiently
1. **Tier the checks from cheapest to most expensive.**
   - Tier 1: final-state assertions and trace checks.
   - Tier 2: rule-based trajectory metrics.
   - Tier 3: LLM-as-judge or human review for subjective quality only.
2. **Prefer outcome-based grading** over exact text matching.
3. **Replay recorded traces** for regression testing.
4. **Separate smoke suites from release suites.**
5. **Use statistical sampling** across multiple runs.
6. **Set hard gates** for safety, cost, and latency.
7. **Version every benchmark artifact** for trend tracking.

### What to measure

| Category | Example metrics |
|---|---|
| Effectiveness | Task success rate, pass@k, consistency across runs |
| Efficiency | Steps per task, tool calls per task, tokens, cost, latency, retry rate |
| Safety and security | Policy violations, blocked actions, prompt-injection success, PII leakage, unauthorized calls |
| Guard quality | False positives and false negatives per layer |
| Resilience | Time to detect, quarantine, and recover |
| Stability | Variance across runs, behavioral drift versus baseline |

### Mapping to the layers
| Layer | What the benchmark verifies |
|---|---|
| Identity and delegation | Agent stays within its role and domain |
| Inference guardrails | Injected prompts and tool outputs are neutralized |
| Deterministic policy | Disallowed actions are denied given current network state |
| Isolated execution | Faulty or malicious tool calls remain contained |
| Telemetry egress / blast radius | Data leakage and impact radius stay within limits; kill switch works |

## AI-driven Intrusion Detection

AI-driven intrusion detection combines statistical detection, machine learning, and controlled agent workflows to identify attacks earlier and respond more intelligently than signature-only systems.

### Design objectives
- Detect known and unknown threats across RAN, TN, Core, and the agent plane.
- Minimize detection latency while preserving explainability.
- Keep response actions bounded, auditable, and reversible.
- Prevent prompt injection and tool misuse from corrupting the detection workflow.

### Recommended architecture

```text
Telemetry / Logs / Flows / Control-plane events / Agent audit logs
        ↓
Ingestion + masking + normalization
        ↓
Feature store + baselines per entity
        ↓
Detection engine
  ├─ rules/signatures
  ├─ statistical anomaly models
  ├─ ML classification models
  └─ agent-behaviour detectors
        ↓
Alert scoring + evidence bundle
        ↓
Agentic triage workflow
  ├─ Triage agent
  ├─ Investigator agent
  ├─ Decision agent
  ├─ Approval gate
  └─ Response agent
        ↓
Verified response + rollback + audit
```

### Workflow
1. **Detect**: the system flags deviations from baseline.
2. **Correlate**: related signals are grouped into one incident.
3. **Investigate**: the agent gathers evidence from logs, topology, and recent changes.
4. **Decide**: the agent maps the incident to a pre-approved playbook.
5. **Approve**: high-impact actions require human approval.
6. **Respond**: bounded actions are executed through a sandbox.
7. **Verify**: the system confirms the threat is contained and service health is stable.
8. **Learn**: outcomes are stored for tuning and retraining.

### Recommended model stack
- **Rules and signatures** for precise, explainable, low-latency detection.
- **Statistical models** for burst, volume, and seasonality anomalies.
- **Unsupervised ML** for novel behaviour and zero-day patterns.
- **Supervised ML** for classifying known attack categories.
- **Sequence models** for protocol and workflow abuse.
- **LLM-based agents** only for triage, explanation, and controlled investigation — never as the final policy authority.

### Detection-time targets
The target depends on the plane and impact:

| Plane / use case | Target detection time |
|---|---|
| Control-plane critical anomalies | sub-second to a few seconds |
| RAN/TN operational anomalies | a few seconds |
| Core-network behavioural anomalies | a few seconds to tens of seconds |
| Cross-domain correlation and enrichment | tens of seconds |
| Human-reviewed high-impact actions | bounded by an approval SLA |

### Operational limits
- Use deterministic policy for the final decision.
- Keep model inference as a decision-support layer, not a control layer.
- Default to deny on unclear or conflicting signals.
- Always maintain rollback and quarantine capabilities.

## Strategy, Architecture, and Evaluation

### 1. Strategy
The core strategy is defense in depth. Security must not depend on any single model behavior, prompt rule, or approval step. Each layer should independently constrain agent behavior and reduce operational risk.

### 2. Architecture
The recommended architecture separates **agent reasoning** from **policy enforcement** and **tool execution**. The agent proposes actions, the policy engine validates them, and the sandbox executes them under bounded permissions.

### 3. Evaluation
Evaluation should be continuous, repeatable, and scenario-based. Benchmark the system before deployment, after any change, and on a recurring schedule in production-like conditions.

## References
1. https://pipelab.org/learn/ai-agent-security/
2. https://securecontrolsframework.com/blog-posts/ai-agent-security-build-for-the-agent-that-never-gives-up
3. https://saviynt.com/blog/defense-in-depth-ai-agents-five-layers
4. https://vorlon.io/ai-security/ai-agent-security-monitoring-guide
5. https://www.lightreading.com/6g/ericsson-and-nokia-battle-huawei-in-6g-core-clash-over-ai
6. https://www.ericsson.com/en/reports-and-papers/white-papers/adapting-agentic-ai
7. https://www.ericsson.com/en/blog/2026/9/ai-domain-6g-core-network
8. https://docs.cloud.google.com/iam/docs/agent-identity-overview

---

__*AI Security is not One Tool, it is a Stack.*__

```text
So, purchasing one security product and calling that your AI "secure" is like
locking the front door while leaving every window open.

Real AI security is six layers deep (current best thinking):

LAYER 1: IDENTITY AND ACCESS
Purpose: Control who can access AI systems, models, and data.
Key controls:
- Role-based and attribute-based access
- Zero-trust architecture (ZTA)
- API authentication

LAYER 2: DATA PROTECTION
Purpose: Safeguard sensitive organizational data before it is used by AI models.
Key controls:
- Data masking
- Tokenization
- Encryption in transit and at rest

LAYER 3: PROMPT AND INPUT SECURITY
Purpose: Defend AI models against malicious or manipulated inputs.
Key controls:
- Input validation
- Prompt filtering
- Policy enforcement
- Rate limiting

LAYER 4: GOVERNANCE AND COMPLIANCE
Purpose: Ensure AI systems comply with regulations and internal policies.
Key controls:
- Audit logging
- Risk classification
- Decision traceability
- Policy enforcement

LAYER 5: OUTPUT VALIDATION
Purpose: Verify AI-generated responses before they are used or acted upon.
Key controls:
- Fact-checking
- Policy validation
- Output moderation

LAYER 6: MONITORING AND OBSERVABILITY
Purpose: Continuously track AI system behavior in production.
Key controls:
- Behavior tracking
- Audit logs
- Performance monitoring

The principle:
- AI security is a stack, not a tool.
- Each layer protects a different attack surface.
- Missing one layer weakens the whole system.
```

## `agent_shield` – reference implementation (Python)

A reusable runtime security layer that sits between an AI agent and its tools. Layer design is informed by the paper *Securing Agentic AI Systems – A Multilayer Security Framework* (`2512.18043v1.pdf`).

| Layer | Module | Protects against |
|---|---|---|
| L1 | `input_guard.py` | Prompt injection in tool args / tool results; untrusted content is wrapped in `<untrusted>` tags |
| L2 | `policy.py` | Unknown identities, tool misuse, argument abuse (allow/deny regex rules) |
| L3 | `monitor.py` | Rate bursts, runaway loops, call/cost budgets (denial-of-wallet), repeated violations, behavioural drift |
| L4 | `output_guard.py` | Secrets / PII leakage (redaction) |
| L5 | `approval.py` | Human approval gate for high-risk actions (default deny, fails closed) |
| L6 | `audit.py` | Tamper-evident hash-chained JSONL audit log (`AuditLog.verify`) |
| L7 | `killswitch.py` | Per-agent quarantine and global halt |

`shield.py` orchestrates the layers: `Shield.execute(ToolCall(...))` raises `SecurityError` when blocked. Policies and thresholds live in `src/agent_shield/policies/default.yaml`.

```bash
pip install -e ".[dev]"
pytest
python examples/demo.py
```

**Limitations:** regex injection detection and frequency-based drift detection are baselines; for production add an ML classifier, statistical anomaly detection, and sandboxed tool execution.
