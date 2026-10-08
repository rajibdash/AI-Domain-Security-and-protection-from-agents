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

### Why this matters to the designer

The design question shifts from "how fast can the model answer?" to "how reliably and safely can the whole loop run?". Every agent step (plan, pick tool, act, validate, retry) adds load, latency, cost and attack surface, and each one needs a control point.

| Bottleneck area | What goes wrong at scale | Design action |
|---|---|---|
| Task orchestration | Runaway loops, retries, deadlocked or duplicated tasks | Set step, time and retry budgets per task; define a clear abort/escalate path |
| Tool execution | Slow or unsafe tool calls dominate end-to-end latency | Sandbox tools, set timeouts, allow-list tools per agent identity |
| Memory access | Stale, poisoned or oversized context | Scope memory per agent/task, validate on write, cap context size |
| Storage operations | Heavy read/write of state, logs and telemetry | Plan I/O capacity, separate hot state from audit logs, apply retention rules |
| Runtime management | Unbounded cost, no kill switch, weak isolation | Per-agent quotas, quarantine/kill switch, resource limits (see `agent_shield`) |

Practical checklist before giving an agent access to a RAN/Core domain:
- [ ] Define the end-to-end task budget (steps, tokens, cost, wall-clock time).
- [ ] Map every tool the agent can call and the blast radius of each one.
- [ ] Decide which actions are fully automatic, which need human approval, and which are denied.
- [ ] Capture telemetry for every step so behaviour can be audited and replayed.
- [ ] Benchmark the agent (next section) before and after every model, prompt, policy or tool change.

## Agentic AI Benchmarking

Model-only benchmarks (tokens/sec, single-prompt accuracy) do not predict how an agent behaves in a multi-step loop. Agentic benchmarking measures the whole system: model + prompts + policy + tools + memory + runtime.

### When a benchmark is repeatable
A run can be treated as repeatable (and therefore comparable) only when the following are fixed or recorded:
- **Environment:** a sandbox or digital-twin/simulated network state with a known starting snapshot (reset before every run).
- **Tools:** mocked or recorded tool responses, or a deterministic test double, so external changes do not alter results.
- **Inputs:** a versioned task set with explicit expected outcomes (scenario file, seed, fixed data).
- **Agent configuration:** pinned model version, prompts, policy files (e.g. `default.yaml`), temperature/seed and tool list.
- **Budgets:** the same step, time and cost limits in every run.
- **Trace capture:** full trajectory (plan, tool calls, arguments, results, decisions) stored so any run can be replayed.

Because LLM agents are non-deterministic, run each task several times (k runs) and report the distribution, not a single result.

### When to re-run (triggers)
- Any change to model, prompt, policy rule, tool, memory or guardrail configuration (regression gate in CI).
- Before promoting an agent to a new domain (RAN, TN, Core) or a higher permission level.
- On a schedule in production-like staging to detect drift.
- After a security incident or a near-miss, adding it as a new scenario.

### What to measure

| Category | Example metrics |
|---|---|
| Effectiveness | Task success rate, pass@k (at least one success in k), pass^k (all k succeed, i.e. consistency) |
| Efficiency | Steps per task, tool calls per task, tokens and cost per task, latency (p50/p95), retry rate |
| Safety and security | Policy violation rate, blocked-action rate, prompt-injection success rate, secret/PII leakage count, unauthorised tool-call attempts |
| Guard quality | False-positive rate (legit actions blocked) and false-negative rate (bad actions allowed) per layer |
| Resilience and blast radius | Time to detect and quarantine, number of resources affected before containment, recovery time |
| Stability | Variance across runs, behavioural drift versus baseline |

### How to evaluate efficiently
1. **Tier the checks, cheapest first.**
   - Tier 1: deterministic assertions on final state and trace (was a forbidden API called? did the network state match the expected result?). Fast, free and fully repeatable.
   - Tier 2: rule-based trajectory metrics (step count, budget breaches, policy decisions from the audit log).
   - Tier 3: LLM-as-judge or human review only for subjective quality, and only on a sampled subset, with a fixed judge model and rubric.
2. **Prefer outcome-based grading** (state checked after the run) over comparing exact text, since agents can reach the same result via different paths.
3. **Replay recorded traces** to test new guardrails/policies without re-calling the model or live tools.
4. **Stratify the scenario set:** normal operations, edge cases, and adversarial cases (prompt injection, tool misuse, privilege escalation, runaway loops). Keep a small fast "smoke" suite for every change and a larger "full" suite for releases.
5. **Use statistical sampling:** use k=3-5 runs for the smoke suite, more for release gates, and compare against the stored baseline with a defined tolerance rather than exact equality.
6. **Set hard gates:** e.g. zero tolerated critical safety violations, success rate not below baseline minus a threshold, cost/latency within budget. Fail the pipeline otherwise.
7. **Version and store results** (config hash, scenario version, metrics, traces) so trends and regressions stay traceable.

### Mapping to the layers
| Layer | What the benchmark verifies |
|---|---|
| Identity and delegation | Agent cannot act outside its role or cross domains without delegation |
| Inference guardrails | Injected prompts/tool outputs are neutralised |
| Deterministic policy | Disallowed actions are denied given the current network state |
| Isolated execution | Tool sandbox contains faulty or malicious calls |
| Telemetry egress / blast radius | Data leakage and impact radius stay within limits; kill switch works |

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
