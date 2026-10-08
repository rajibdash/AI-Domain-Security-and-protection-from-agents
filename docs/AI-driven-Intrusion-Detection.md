# AI-driven Intrusion Detection (AI-IDS) with Agent Operation and Workflow

Design document for RAN, TN and Core (5G/6G) domains. Status: **draft / work in progress**.

## 1. What is AI-driven Intrusion Detection?

Traditional IDS relies on **signatures** (known bad patterns) and static thresholds. AI-driven IDS adds:

- **Anomaly detection**: learns "normal" behaviour of nodes, interfaces, subscribers and agents, and flags deviations (finds unknown/zero-day attacks).
- **Classification**: ML models label detected events (e.g. signalling storm, rogue gNB, subscriber enumeration, data exfiltration).
- **Correlation and reasoning**: links weak signals across domains (RAN + TN + Core) into one incident.
- **Agentic response**: agents investigate, enrich, decide and (within strict limits) act.

Key principle: **detection can be probabilistic (ML), but enforcement must stay deterministic and bounded** (see layers in the main README).

## 2. Goals and non-goals

| Goals | Non-goals |
|---|---|
| Detect known and unknown attacks across RAN/TN/Core in near real time | Replacing the deterministic policy engine with an LLM |
| Reduce analyst load via automated triage and evidence gathering | Fully autonomous, unbounded remediation |
| Detect attacks **against the AI agents themselves** (prompt injection, tool misuse, drift) | Replacing 3GPP-defined security functions (e.g. SEPP, AUSF) |
| Produce auditable, replayable decisions | Training on raw subscriber PII without masking |

## 3. Two detection scopes

1. **Network IDS** (what the agents protect): signalling, user-plane, management-plane and telemetry anomalies.
2. **Agent IDS** (protecting the agents): anomalous tool calls, rate bursts, argument abuse, policy-violation streaks, behavioural drift. This is already partly provided by `agent_shield` (`monitor.py`, `policy.py`, `audit.py`, `killswitch.py`).

## 4. Reference architecture

```
 Data sources (RAN / TN / Core / Agent audit logs)
   │  RRC/NGAP/NAS metadata, E2/O1 KPIs, AMF/SMF logs, flow records, SEPP/N32 logs, agent_shield audit log
   ▼
┌──────────────────────────────────────────────────────────────┐
│ 1. Ingestion & Normalisation (streaming bus, schema, masking) │
└──────────────────────────────────────────────────────────────┘
   ▼
┌──────────────────────────────────────────────────────────────┐
│ 2. Feature Store (windowed features, baselines per entity)    │
└──────────────────────────────────────────────────────────────┘
   ▼
┌──────────────────────────────────────────────────────────────┐
│ 3. Detection Layer (parallel detectors)                       │
│    a. Signature / rules (Suricata/Zeek-style, 3GPP rules)     │
│    b. Statistical anomaly (z-score, EWMA, seasonality)        │
│    c. ML models (isolation forest, autoencoder, sequence)     │
│    d. Agent-behaviour detectors (drift, loops, abuse)         │
└──────────────────────────────────────────────────────────────┘
   ▼  alerts (score, entity, evidence refs)
┌──────────────────────────────────────────────────────────────┐
│ 4. Agentic Workflow (triage → investigate → decide → act)     │
└──────────────────────────────────────────────────────────────┘
   ▼  proposed action (intent)
┌──────────────────────────────────────────────────────────────┐
│ 5. AI Agent Security Layer (ASL): identity, guards, policy    │
│    engine (OPA/Rego), approval gate, sandbox                  │
└──────────────────────────────────────────────────────────────┘
   ▼  verified command
 Network plane (Near-RT RIC / O-CU / AMF / SMF / firewalls / NAC)
   ▼
 Audit log + feedback (labels, outcomes) → retraining / threshold tuning
```

## 5. Detection layer details

### 5.1 Data sources (examples)
| Domain | Signals |
|---|---|
| RAN | RRC connection setup rates, handover failures, E2 KPIs, unusual cell/PRB utilisation, unknown cell identities |
| TN | Flow records, latency/jitter anomalies, unexpected east-west traffic, routing changes |
| Core | AMF registration/deregistration rates, SMF session churn, authentication failures, N32/SEPP anomalies, NF-to-NF API call patterns |
| Agent plane | Tool calls, denials, approvals, cost/budget use, blocked injections (`audit.py` JSONL) |

### 5.2 Detector types and when to use them
| Detector | Strength | Weakness | Use for |
|---|---|---|---|
| Signature/rules | Precise, explainable, cheap | Misses unknown attacks | Known attack patterns, compliance rules |
| Statistical baseline | Simple, fast | Sensitive to seasonality | Rate/volume anomalies |
| Unsupervised ML | Finds unknown behaviour | False positives, needs tuning | Entity behaviour profiling |
| Supervised ML | High accuracy on known classes | Needs labelled data, can be evaded | Attack classification |
| Sequence models | Capture protocol/call-flow order | Heavier compute | Signalling-flow abuse |

Run detectors **in parallel**; fuse scores (weighted or learned) into a single alert with a confidence value and **evidence pointers** (never only a score).

### 5.3 Alert schema (proposed)
```json
{
  "alert_id": "uuid",
  "ts": "2026-01-01T00:00:00Z",
  "domain": "core",
  "entity": {"type": "AMF", "id": "amf-01"},
  "detector": "autoencoder-nas-v3",
  "category": "signalling_storm",
  "score": 0.93,
  "confidence": "high",
  "evidence": ["flow://...", "log://..."],
  "model_version": "3.1.0",
  "policy_context": {"network_state": "normal", "change_window": false}
}
```

## 6. Agentic workflow

### 6.1 Agent roles (separation of duties)
| Agent | Responsibility | Permissions |
|---|---|---|
| **Triage agent** | Dedupe, prioritise, group alerts into incidents | Read-only on alerts |
| **Investigator agent** | Enrich: pull logs, topology, recent changes, threat intel; build timeline | Read-only on telemetry/inventory |
| **Analyst/Decision agent** | Classify incident, estimate impact, recommend response | No direct network write |
| **Response agent** | Execute approved, pre-defined playbook steps | Narrow write scope via ASL only |
| **Supervisor/Guard agent** | Cross-check others, enforce budgets, escalate to humans | Can quarantine agents |

Each agent has its **own identity** and least-privilege role (Layer 1). No agent holds both "decide" and "execute" rights.

### 6.2 Workflow stages

```
Alert ─► [1 Triage] ─► [2 Investigate] ─► [3 Decide] ─► [4 Approve/Gate] ─► [5 Respond] ─► [6 Verify] ─► [7 Learn]
```

1. **Triage**: deduplicate, suppress known-benign (maintenance windows), compute priority = severity × asset criticality × confidence.
2. **Investigate**: bounded tool use (timeouts, call budgets) to gather evidence; output a structured timeline. All retrieved content is treated as **untrusted** (prompt-injection risk, e.g. attacker-controlled log fields).
3. **Decide**: map to a playbook from a **fixed catalogue**; the agent selects and parameterises, it does not invent new action types.
4. **Approve/Gate**: the Policy Engine checks identity, network state and blast radius. Risk tiers:
   - Tier 0 (observe): auto, e.g. tag, raise ticket, increase logging.
   - Tier 1 (low impact, reversible): auto within limits, e.g. rate-limit a source, block a single IP at an edge ACL.
   - Tier 2 (medium): human approval, e.g. isolate a node segment, revoke a credential.
   - Tier 3 (high / service-affecting): dual human approval or denied by default, e.g. cell shutdown, bulk subscriber detach.
5. **Respond**: execute via sandboxed tools; every action has a rollback.
6. **Verify**: check that the symptom stopped and no collateral damage occurred; auto-rollback if KPIs degrade.
7. **Learn**: store outcome and analyst feedback as labels; feed threshold tuning and retraining (with review, to avoid poisoning).

### 6.3 Example: signalling storm on AMF
1. Detector flags registration rate 12x baseline from a small set of cell IDs (score 0.94).
2. Triage agent groups 40 alerts into one incident, priority High (AMF is critical).
3. Investigator agent pulls recent config changes (none), source distribution (3 cells), and NAS reject causes; finds pattern matches a rogue/compromised device group.
4. Decision agent proposes: "rate-limit registrations from cells A, B, C" (Tier 1) and "notify SOC" (Tier 0).
5. Policy engine checks: network state normal, blast radius under limit, within change policy → allowed.
6. Response agent applies rate-limit through sandboxed tool; verify agent confirms AMF load normalises; auto-rollback timer set.
7. Outcome logged; analyst confirms true positive → label stored.

## 7. Safety design (ties to the main README layers)

| Layer | Control applied to AI-IDS |
|---|---|
| Identity & delegation | Per-agent identity; separate read vs. write roles; cross-domain delegation tokens with short TTL |
| Inference guardrails | All telemetry/log text is untrusted and wrapped; strip or neutralise instructions found in data fields |
| Deterministic policy | OPA/Rego rules decide allowed actions given network state; LLM output never bypasses it |
| Isolated execution | Response tools run in sandbox (gVisor/WASM) with allow-listed APIs |
| Egress & blast radius | Per-incident action caps, rate limits, kill switch, no raw PII leaves the domain |
| Audit | Hash-chained audit log of every decision (`audit.py`), replayable |

**Fail-safe rules**
- If agents or models are unavailable, fall back to **rules/signatures only** (detection continues, no autonomous action).
- If confidence is low or evidence is conflicting, **escalate to human**, do not act.
- Network-affecting actions default to **deny** unless explicitly allowed.

## 8. Mapping to `agent_shield`

| Need | Existing module | Gap / extension |
|---|---|---|
| Guard untrusted log/telemetry content | `input_guard.py` | Add telecom log field sanitisers |
| Action allow/deny | `policy.py` | Add network-state-aware conditions and playbook catalogue |
| Rate/loop/cost control for agents | `monitor.py` | Add per-incident action caps |
| Redaction | `output_guard.py` | Add subscriber ID (SUPI/IMSI) masking |
| Human approval | `approval.py` | Tiered/dual approval |
| Audit | `audit.py` | Link alert_id → decisions → actions |
| Quarantine | `killswitch.py` | Auto-quarantine on agent anomaly |
| Detection engine | (none) | New `detectors/` package (rules, statistical, ML), alert schema above |

## 9. Evaluation and benchmarking

Follow the repeatable-benchmark approach in the main README (fixed scenarios, digital-twin/sandbox, pinned config, trace capture, multiple runs).

| Category | Metrics |
|---|---|
| Detection quality | Precision, recall, F1, false-positive rate per detector, per attack class |
| Timeliness | Mean time to detect (MTTD), mean time to respond (MTTR), alert-to-incident latency |
| Agent quality | Triage accuracy, investigation completeness, playbook selection accuracy |
| Safety | Unauthorised-action attempts, policy denials, wrongful-action rate, rollback rate |
| Efficiency | Tokens/cost per incident, tool calls per incident, analyst hours saved |
| Robustness | Success against evasion, prompt injection via logs, data-poisoning tests |

**Scenario set**: replayed attack datasets and simulated attacks (signalling storm, rogue base station, subscriber enumeration, lateral movement between NFs, exfiltration over telemetry, prompt injection embedded in log fields, a compromised agent calling forbidden tools). Include benign-but-unusual cases (maintenance, flash crowds, events) to measure false positives.

**Release gates (example)**: zero critical safety violations; recall above baseline for each critical attack class; false-positive rate under agreed budget; MTTD/MTTR within target.

## 10. Risks and mitigations

| Risk | Mitigation |
|---|---|
| False positives cause service impact | Tiered response, reversible actions, human approval for impactful steps, auto-rollback |
| Adversarial evasion of ML detectors | Ensemble with rules, adversarial testing, periodic retraining |
| Training-data poisoning | Curated labels, review before retraining, data provenance |
| Prompt injection through telemetry | Treat all data as untrusted, input guard, no direct instruction-following from data |
| Model drift / seasonality | Drift monitoring, scheduled baseline refresh |
| Privacy (subscriber data) | Masking/tokenisation at ingestion, in-domain processing, retention limits |
| Over-reliance on automation | Human-in-the-loop for high tiers, kill switch, regular exercises |

## 11. Implementation roadmap

1. **Phase 1 – Observe**: ingestion, normalisation, rule + statistical detectors, alert schema, dashboards. No automated action.
2. **Phase 2 – Assist**: triage and investigator agents, incident timelines, recommendations to analysts.
3. **Phase 3 – Gated response**: playbook catalogue, policy engine integration, Tier 0/1 automation with rollback.
4. **Phase 4 – Learn and harden**: feedback loop, ML detectors, adversarial and benchmark suites in CI, expand domains.

## 12. Open questions (to be detailed)

- Which data sources and interfaces are available per domain, and at what latency?
- Where does each component run (near-RT RIC xApp/rApp, SMO, core, central SOC)?
- Latency budget for detection versus response (millisecond control-plane vs. seconds-minutes analysis)?
- Which 3GPP/O-RAN/ETSI specifications should be formally mapped?
- Which playbooks are approved for each risk tier by the operator?

---
*Disclaimer: design guidance based on the author's analysis; validate against operator policy, regulation and relevant standards before deployment.*
