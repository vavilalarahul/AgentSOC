# AgentSOC: Comprehensive System Architecture & Layer 2 Deep Dive

> **Reference Implementation & Technical Guide**
> Grounded in the IEEE ICAIC 2026 Research Paper: *"AgentSOC: A Multi-Layer Agentic AI Framework for Security Operations Automation"*

---

## Table of Contents
1. [Executive Summary & Core Philosophy](#1-executive-summary--core-philosophy)
2. [Complete Directory & File-by-File Blueprint](#2-complete-directory--file-by-file-blueprint)
3. [Layer 1: Perception Layer — Ingestion, Clustering & Enrichment](#3-layer-1-perception-layer--ingestion-clustering--enrichment)
4. [Internal Knowledge Store & Topology Graph Engine](#4-internal-knowledge-store--topology-graph-engine)
5. [Layer 2: Agentic Reasoning Layer (The Brain)](#5-layer-2-agentic-reasoning-layer-the-brain)
   * [5.1 Narrative Counterfactual Engine (NCE)](#51-narrative-counterfactual-engine-nce)
   * [5.2 Structural Simulation Engine (SSE)](#52-structural-simulation-engine-sse)
   * [5.3 Risk Scoring & Evaluation Module (RSEM)](#53-risk-scoring--evaluation-module-rsem)
6. [Mathematical Formulations & Scoring Algorithms](#6-mathematical-formulations--scoring-algorithms)
7. [Comprehensive Case Studies](#7-comprehensive-case-studies)
   * [Case Study A: INC-0001 (Unauthenticated Routine Access — Safe Containment)](#case-study-a-inc-0001-unauthenticated-routine-access--safe-containment)
   * [Case Study B: Golden Scenario INC-POC-001 (Active Lateral Movement — Threat Neutralization)](#case-study-b-golden-scenario-inc-poc-001-active-lateral-movement--threat-neutralization)
8. [Comparative Analysis: AgentSOC vs SIEM vs SOAR vs LLM Copilots](#8-comparative-analysis-agentsoc-vs-siem-vs-soar-vs-llm-copilots)
9. [REST API Reference & Data Contracts](#9-rest-api-reference--data-contracts)
10. [Extensibility & Developer Operations](#10-extensibility--developer-operations)

---

## 1. Executive Summary & Core Philosophy

Modern Security Operations Centers (SOCs) face an alert fatigue crisis: over 100,000 alerts per day with nearly 70% left uninvestigated. Traditional SIEMs create rigid rule-based alerts, SOAR platforms execute blind static playbooks, and modern "LLM Copilots" act merely as chat advisors that frequently hallucinate impossible attack paths or recommend disruptive responses.

**AgentSOC** solves this by uniting:
1. **Streaming Perception**: Normalizing and clustering raw authentication telemetry into enriched context objects.
2. **Generative Anticipatory Reasoning**: Using LLMs grounded in MITRE ATT&CK tactics to forecast prospective attack trajectories while strictly requiring a benign counterfactual explanation.
3. **Graph-Constrained Structural Grounding**: Simulating attack paths on a real enterprise topology graph to filter hallucinated or impossible moves.
4. **Risk-Aware Decision Optimization**: Applying quantitative multi-objective scoring that balances threat containment against business disruption.

```
+----------------------------------------------------------------------------------------------------+
|                                      AGENTSOC OPERATIONAL LOOP                                     |
|                                                                                                    |
|  [ Raw Telemetry ] ──► [ Layer 1: Perception ] ──► [ Enriched Incident Object (EIO) ]             |
|                                                                 │                                  |
|                                                                 ▼                                  |
|  [ RSEM: Optimal Action ] ◄── [ SSE: Graph Feasibility ] ◄── [ NCE: Multi-Hypothesis LLM ]        |
|            │                                                                                       |
|            ▼                                                                                       |
|  [ Action Execution / Analyst Dashboard ] ──► [ Real-Time Closed-Loop Feedback ]                  |
+----------------------------------------------------------------------------------------------------+
```

---

## 2. Complete Directory & File-by-File Blueprint

```text
agentsoc/
│
├── api/
│   └── main.py                     # Flask HTTP API & static server hosting the dashboard & reasoning endpoints
│
├── data/
│   ├── knowledge_store/
│   │   ├── curated_entities.json   # Ground-truth CMDB assets, IAM privilege tiers, groups, and network edges
│   │   └── .gitkeep
│   └── raw/
│       ├── auth_sample.txt         # 5,000-event offline LANL authentication slice for testing
│       └── .gitkeep
│
├── frontend/
│   └── index.html                  # Single-page web dashboard (SOC Analyst Console for Layer 1 & Layer 2)
│
├── knowledge_store/
│   ├── __init__.py
│   ├── graph.py                    # NetworkX enterprise topology graph (shortest-path & ACL validation)
│   └── store.py                    # Static & dynamic context lookup engine for users and hosts
│
├── perception/                      # [LAYER 1: PERCEPTION LAYER]
│   ├── __init__.py
│   ├── cluster.py                  # Sliding-window event clustering & noise reduction
│   ├── enrich.py                   # IAM / CMDB contextual enrichment engine
│   ├── flags.py                    # Heuristic security flag engine (cross-tier, brute-force, rare events)
│   ├── lanl_pipeline.py            # Streaming LANL log parser & active session manager
│   ├── normalize.py                # Raw auth record normalization into unified schema
│   ├── pipeline.py                 # Perception layer batch processor
│   └── schema.py                   # Perception Layer data contracts & EIO schema definitions
│
├── reasoning/                       # [LAYER 2: AGENTIC REASONING LAYER]
│   ├── __init__.py
│   ├── llm_client.py               # Provider-agnostic HTTP LLM client (Groq / OpenRouter) with retry logic
│   ├── nce.py                      # Narrative Counterfactual Engine (LLM prompt synthesis & parsing)
│   ├── pipeline.py                 # Layer 2 orchestrator (coordinates NCE → SSE → RSEM)
│   ├── rsem.py                     # Risk Scoring & Evaluation Module (mathematical action ranking)
│   ├── schema.py                   # Layer 2 Pydantic schemas (Hypothesis, Feasibility, RankedAction)
│   └── sse.py                      # Structural Simulation Engine (topology feasibility validator)
│
├── tests/
│   ├── test_perception.py          # Unit & regression tests for Perception ingestion & clustering
│   └── test_reasoning.py           # Verification tests for Layer 2 golden replication and live LLM calls
│
├── output/
│   └── eio_output.json             # Serialized Enriched Incident Objects generated from perception runs
│
├── .env.example                    # Template for LLM API configuration (Groq / OpenRouter)
├── .env                            # Untracked environment secrets file (holds real API keys)
└── requirements.txt                # Project dependencies (Flask, NetworkX, Requests, Pydantic, Dotenv)
```

---

## 3. Layer 1: Perception Layer — Ingestion, Clustering & Enrichment

The **Perception Layer** functions as the sensory organ of AgentSOC. Its responsibility is to ingest massive, heterogeneous authentication events (such as the Los Alamos National Laboratory Cyber1 dataset) and condense them into high-fidelity **Enriched Incident Objects (EIOs)**.

```
  [ Raw Auth Lines ]
         │
         ▼
  [ normalize.py ]  ──► Normalizes timestamps, actors, targets, protocols, orientations
         │
         ▼
  [ cluster.py ]    ──► Sliding-window temporal aggregation by (Actor, Destination)
         │
         ▼
  [ enrich.py ]     ──► Queries CMDB / IAM (Privilege Tiers 1-5, Asset Criticality 1-10)
         │
         ▼
  [ flags.py ]      ──► Calculates behavioral flags (cross_tier_access, brute_force)
         │
         ▼
  [ Enriched Incident Object (EIO Schema v2.0) ]
```

### Key Modules & Implementation Details:

1. **`perception/normalize.py`**:
   * Extracts raw log tokens: `Time, SourceUser@Domain, DestUser@Domain, SourceHost, DestHost, AuthType, AuthOrientation, Result`.
   * Standardizes orientation (`LogOn`, `LogOff`, `TGS`, `TGT`) and outcome (`Success`, `Fail`).

2. **`perception/enrich.py`**:
   * Attaches identity attributes from the Knowledge Store:
     * **Privilege Tier**: Tier 1 (Domain Admin), Tier 2 (Finance/Sensitive), Tier 3 (Standard Staff), Tier 5 (Unauthenticated/Anonymous).
     * **Asset Criticality**: Workstation ($1-3$), App Server ($4-6$), Production Database ($7-9$), Domain Controller ($10$).
     * **Historical Baseline**: Checks if this `(Actor, DestHost)` pair has ever interacted before in historical traces.

3. **`perception/flags.py`**:
   * Evaluates deviation heuristics:
     * `cross_tier_access`: Triggered when an actor with Privilege Tier $\ge 3$ or Tier 5 accesses a machine with Criticality $\ge 7$.
     * `brute_force_pattern`: Detects multiple failed `LogOn` attempts within the observation window immediately succeeded by a `LogOn Success`.
     * `rare_event_for_actor`: Triggered when historical baseline shows zero previous interactions.

4. **`perception/lanl_pipeline.py`**:
   * Manages streaming ingestion via chunked HTTP reading (with browser-grade `User-Agent` headers) or local `.txt` / `.gz` files.
   * Tracks session state, timeline progression, and ground-truth redteam labels.

---

## 4. Internal Knowledge Store & Topology Graph Engine

A key innovation of AgentSOC is grounding AI decisions in environmental truth. The Internal Knowledge Store provides both static structural boundaries and dynamic execution context.

### Graph Architecture (`knowledge_store/graph.py` & `curated_entities.json`)

The enterprise environment is modeled as a **Directed Multigraph (DiGraph)** using `NetworkX`:

* **Nodes**:
  * **Hosts**: Workstations (`ws-fin-27`), Database Servers (`srv-fin-03`, `C586`), Domain Controllers (`dc-01`). Attributes include `criticality`, `zone`, `os`, and `allowed_protocols`.
  * **Users & Groups**: `user123`, `Finance-Admins`, `ANONYMOUS LOGON`. Attributes include `privilege_tier`, `department`, and `delegation_rights`.
* **Edges**:
  * **Network Adjacency**: Directed communication paths between physical/virtual subnets (e.g., `ws-fin-27` $\xrightarrow{\text{SMB, RPC}}$ `srv-fin-03`).
  * **Group Membership**: User-to-Group assignment (e.g., `user123` $\in$ `Finance-Admins`).
  * **Access Control Entries (ACLs)**: Group-to-Host administrative permissions.

```python
# Traversal API exposed by knowledge_store/graph.py
graph.is_reachable(source_host, target_host)       # Returns True if directed physical route exists
graph.get_allowed_protocols(src, tgt)               # Returns list of permitted ports (e.g. ['SMB', 'Kerberos'])
graph.check_group_permission(user, target_host)     # Evaluates active directory privilege mapping
```

---

## 5. Layer 2: Agentic Reasoning Layer (The Brain)

The **Agentic Reasoning Layer** bridges the gap between raw detection and response planning. It contains three sequential engines:

```
┌────────────────────────────────────────────────────────────────────────────┐
│                    AGENTIC REASONING LAYER (reasoning/)                    │
│                                                                            │
│   ┌──────────────────────────────────────────────────────────────────┐     │
│   │ 1. NARRATIVE COUNTERFACTUAL ENGINE (nce.py)                      │     │
│   │    • Calls Groq / OpenRouter LLM                                 │     │
│   │    • Generates H1..H2 Attack Hypotheses (MITRE T1078, T1110)     │     │
│   │    • Enforces H3 Benign Explanation                              │     │
│   └────────────────────────────────┬─────────────────────────────────┘     │
│                                    │ Hypotheses (JSON)                     │
│                                    ▼                                       │
│   ┌──────────────────────────────────────────────────────────────────┐     │
│   │ 2. STRUCTURAL SIMULATION ENGINE (sse.py)                         │     │
│   │    • Traverses NetworkX Topology Graph                           │     │
│   │    • Tests Network Reachability, Port Rules & AD Groups          │     │
│   │    • Classifies: FEASIBLE | CONDITIONAL | INFEASIBLE             │     │
│   └────────────────────────────────┬─────────────────────────────────┘     │
│                                    │ Feasible Hypotheses Only              │
│                                    ▼                                       │
│   ┌──────────────────────────────────────────────────────────────────┐     │
│   │ 3. RISK SCORING & EVALUATION MODULE (rsem.py)                    │     │
│   │    • Composite Score = (0.7 × Containment) - (0.3 × Biz Impact)  │     │
│   │    • Ranks Action Catalog: ISOLATE, REVOKE, RESTRICT, MONITOR    │     │
│   │    • Recommends Top Defensive Action                             │     │
│   └──────────────────────────────────────────────────────────────────┘     │
└────────────────────────────────────────────────────────────────────────────┘
```

---

### 5.1 Narrative Counterfactual Engine (NCE)

* **File**: [`reasoning/nce.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/reasoning/nce.py)
* **LLM Client**: [`reasoning/llm_client.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/reasoning/llm_client.py)
* **Function**: Generates 2 to 4 predictive attack trajectories grounded in the MITRE ATT&CK framework.

#### The Counterfactual Requirement:
A critical flaw of standard LLM security prompts is confirmation bias: if given an alert, the model assumes an advanced persistent threat (APT) is in progress. NCE's system prompt strictly requires **at least one benign explanation** whenever evidence is ambiguous:

```text
System Prompt Excerpt:
"You are an expert SOC threat-hypothesis generator grounded in MITRE ATT&CK.
Analyze the provided Enriched Incident Object (EIO) details and propose 2 to 4 plausible attack-progression hypotheses.
At least one hypothesis must be a lower-confidence benign explanation when the evidence is ambiguous.
Return ONLY a raw JSON array matching this exact shape:
[
  {
    "id": "H1",
    "description": "short description",
    "mitre_techniques": ["T1078.002"],
    "confidence": 0.75,
    "evidence": "short rationale"
  }
]"
```

#### Deterministic Fallback Engine:
If the LLM provider experiences network downtime, API rate limits, or auth timeouts, `nce.py` automatically activates its internal rule-based builder (`generate_fallback_hypotheses`), marking each item with `fallback_used=True` to ensure the SOC pipeline never stalls.

---

### 5.2 Structural Simulation Engine (SSE)

* **File**: [`reasoning/sse.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/reasoning/sse.py)
* **Function**: Validates whether the attack trajectories proposed by the LLM can physically happen in the real enterprise network.

#### Three-Tier Feasibility Taxonomy:
1. **`FEASIBLE`**: Direct physical route exists, protocol matches network firewall rules, and user Active Directory group permissions allow the action.
2. **`CONDITIONAL`**: Physical path exists, but requires lateral privilege escalation or unverified cached credentials on the target host.
3. **`INFEASIBLE`**: Network route is physically isolated, required protocol is blocked, or actor has no registered service/task on the target host.

> **Operational Impact**: All hypotheses classified as `INFEASIBLE` are **dropped from defensive response escalation**, completely eliminating false-positive host isolations caused by LLM hallucinations.

---

### 5.3 Risk Scoring & Evaluation Module (RSEM)

* **File**: [`reasoning/rsem.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/reasoning/rsem.py)
* **Function**: Evaluates the catalog of defensive mitigations and selects the action that maximizes threat neutralization while minimizing service interruption.

#### Defensive Action Catalog:
* `ISOLATE_HOST`: Network quarantine of the compromised workstation (Inherent strength: $0.95$, Base disruption: $0.60$).
* `REVOKE_SESSION`: Immediate termination of user tokens and Kerberos tickets (Inherent strength: $0.85$, Base disruption: $0.30$).
* `RESTRICT_PRIVILEGES`: Temporary downgrade of user IAM role to read-only (Inherent strength: $0.75$, Base disruption: $0.25$).
* `ENABLE_MFA`: Step-up authentication challenge on next logon (Inherent strength: $0.60$, Base disruption: $0.10$).
* `QUARANTINE_ACCESS`: Block specific IP/port firewall tuple (Inherent strength: $0.70$, Base disruption: $0.20$).
* `MONITOR_ONLY`: Passive telemetry logging without active intervention (Inherent strength: $0.15$, Base disruption: $0.01$).

---

## 6. Mathematical Formulations & Scoring Algorithms

The RSEM module uses a multi-attribute optimization equation defined in Section III-B of the paper:

### 1. Composite Optimization Function

$$\text{Composite Score}(a) = \alpha \cdot \text{Containment}(a) - \beta \cdot \text{Business Impact}(a)$$

Where:
* $\alpha = 0.7$: Weight placed on threat containment efficacy.
* $\beta = 0.3$: Weight placed on preventing business disruption.

---

### 2. Containment Formulation

The containment efficacy $\text{Containment}(a)$ measures how effectively action $a$ neutralizes the surviving hypotheses:

$$\text{Containment}(a) = \text{InherentStrength}(a) \cdot \max_{H \in \mathcal{H}_{\text{surviving}}} \Big( \text{Confidence}(H) \cdot w_{\text{feasibility}}(H) \Big)$$

Where:
* $\text{InherentStrength}(a) \in [0.15, 0.95]$: Inherent effectiveness of the security control.
* $\text{Confidence}(H) \in [0.0, 1.0]$: NCE confidence score for hypothesis $H$.
* $w_{\text{feasibility}}(H)$:
  $$w_{\text{feasibility}}(H) = \begin{cases} 1.0 & \text{if } H \text{ is } \mathbf{FEASIBLE} \\ 0.7 & \text{if } H \text{ is } \mathbf{CONDITIONAL} \\ 0.0 & \text{if } H \text{ is } \mathbf{INFEASIBLE} \end{cases}$$

---

### 3. Business Impact Formulation

The business impact $\text{Business Impact}(a)$ quantifies operational disruption and downtime cost:

$$\text{Business Impact}(a) = \text{DisruptionWeight}(a) \cdot \left( \frac{\text{Criticality}(\text{Target})}{10.0} \right)$$

Where:
* $\text{DisruptionWeight}(a) \in [0.01, 0.60]$: Base operational cost of the action.
* $\text{Criticality}(\text{Target}) \in [1, 10]$: CMDB asset importance (Workstation = $2$, Core DB = $9$).

---

## 7. Comprehensive Case Studies

---

### Case Study A: INC-0001 (Unauthenticated Routine Access — Safe Containment)

* **Source Telemetry**: `ANONYMOUS LOGON` from `C1250` accessing Server `C586` (148 successful logins).
* **Perception Flag**: `cross_tier_access` (Tier 5 accessing server).

#### 1. NCE Generates Hypotheses:
* `H1`: Lateral movement via stolen domain credentials ($\text{Conf} = 0.78$, MITRE `T1078.002`).
* `H2`: Null-session service misconfiguration exploitation ($\text{Conf} = 0.62$, MITRE `T1078.002`).
* `H3`: Routine benign administrative health check ($\text{Conf} = 0.34$, MITRE `T1078.001`).

#### 2. SSE Graph Feasibility Check:
* `H1`: **`INFEASIBLE`** — *No task/service associated with ANONYMOUS LOGON*.
* `H2`: **`INFEASIBLE`** — *Uncurated actor / no domain delegation rights*.
* `H3`: **`INFEASIBLE`** — *Uncurated node in enterprise graph*.

#### 3. RSEM Mathematical Resolution:
Because all attack paths are structurally infeasible ($w_{\text{feasibility}} = 0.0$), the maximum containment demand drops to base monitoring levels:
* Action: `MONITOR_ONLY on C586`
* $\text{Containment} = 0.15$
* $\text{Business Impact} = 0.01 \times (1.0) = 0.01$
* $\text{Composite Score} = (0.7 \times 0.15) - (0.3 \times 0.01) = 0.105 - 0.003 = \mathbf{0.102}$

```text
Decision: MONITOR_ONLY on C586
Result: The system refuses to isolate the server C586, saving the enterprise from false-positive downtime!
```

---

### Case Study B: Golden Scenario INC-POC-001 (Active Lateral Movement — Threat Neutralization)

* **Source Telemetry**: `user123` (Privilege Tier 2, Finance) on `ws-fin-27` accessing `srv-fin-03` (Finance DB, Criticality 9/10).
* **Perception Flags**: `cross_tier_access`, `unusual_tgt_request`.

#### 1. NCE Generates Hypotheses:
* `H1`: Credential misuse $\rightarrow$ lateral movement ($\text{Conf} = 0.74$, MITRE `T1078.002`).
* `H2`: Kerberos ticket abuse $\rightarrow$ privilege escalation ($\text{Conf} = 0.52$).
* `H3`: Benign misconfiguration ($\text{Conf} = 0.21$).

#### 2. SSE Graph Feasibility Check:
* `H1`: **`FEASIBLE`** — *Network path exists between ws-fin-27 and srv-fin-03; Active Directory group allows SMB pivot*.
* `H2`: **`CONDITIONAL`** — *Feasible if Tier-1 credentials exist on target*.
* `H3`: **`INFEASIBLE`** — *No scheduled service/task for user123 on database srv-fin-03*.

#### 3. RSEM Mathematical Resolution:
Surviving threat: `H1` ($\text{Conf} = 0.74, w = 1.0$).

Evaluating Actions:
1. **`ISOLATE_HOST ws-fin-27`**:
   * Target is workstation ($\text{Criticality} = 2.5$).
   * $\text{Containment} = 0.95 \times 0.74 \times 1.0 = 0.92$
   * $\text{Business Impact} = 0.60 \times (2.5 / 10.0) = 0.15$
   * $\text{Composite Score} = (0.7 \times 0.92) - (0.3 \times 0.15) = 0.644 - 0.045 = \mathbf{0.599}$

2. **`REVOKE_SESSION user123`**:
   * $\text{Containment} = 0.85 \times 0.74 = 0.84$
   * $\text{Business Impact} = 0.30 \times (10.0 / 10.0) = 0.30$ (Finance user lockout cost)
   * $\text{Composite Score} = (0.7 \times 0.84) - (0.3 \times 0.30) = 0.588 - 0.090 = \mathbf{0.498}$

3. **`MONITOR_ONLY`**:
   * $\text{Composite Score} = (0.7 \times 0.15) - (0.3 \times 0.00) = \mathbf{0.105}$

```text
Decision: ISOLATE_HOST ws-fin-27 (Score: 0.599)
Result: Workstation ws-fin-27 is isolated, cutting off attacker lateral movement while preserving database availability!
```

---

## 8. Comparative Analysis: AgentSOC vs SIEM vs SOAR vs LLM Copilots

| Feature Dimension | Traditional SIEM | SOAR Playbooks | LLM Copilots (e.g. MS Copilot) | **AgentSOC Framework** |
| :--- | :--- | :--- | :--- | :--- |
| **Alert Synthesis** | Manual correlation | Fixed regex matching | Natural language summary | **Autonomous Graph Enrichment (EIO)** |
| **Attack Path Reasoning** | Static rules | Hardcoded branch logic | Natural language inference (unverified) | **Multi-Hypothesis Counterfactual (NCE)** |
| **Environmental Grounding** | None | None | None (blind to topology) | **Graph Structural Feasibility (SSE)** |
| **Response Selection** | Analyst discretion | Rigid static playbooks | Advisory suggestions | **Risk-Optimized Multi-Objective Scoring (RSEM)** |
| **Business Disruption Protection**| Zero awareness | Hardcoded thresholds | Policy-unaware suggestions | **Real-Time Criticality Parameter Integration** |
| **Operational Loop** | Manual | Automated (Static) | Human-in-the-loop advisory | **Autonomous Closed-Loop Sense-Reason-Act** |

---

## 9. REST API Reference & Data Contracts

The Flask backend in `api/main.py` provides three primary REST endpoints:

### 1. `POST /api/start`
Initializes a new ingestion session with the selected authentication source and time slice.

* **Request Body**:
  ```json
  {
    "auth_source": "data/raw/auth_sample.txt",
    "time_slice": 500
  }
  ```
* **Response (200 OK)**:
  ```json
  {
    "status": "started",
    "time_range": { "start": 0, "end": 500 }
  }
  ```

---

### 2. `POST /api/load_slice`
Executes Layer 1 Perception over the current time window, producing raw event records and clustered EIOs.

* **Response (200 OK)**:
  ```json
  {
    "counts": {
      "events_this_slice": 5000,
      "total_events": 5000,
      "eios_this_slice": 2487,
      "total_eios": 2487
    },
    "raw_events": [ ... ],
    "generated_eios": [ ... ]
  }
  ```

---

### 3. `GET /api/reason/<incident_id>`
Executes Layer 2 Agentic Reasoning on the specified incident and returns the full `ReasoningOutput` schema.

* **Example Call**: `GET /api/reason/INC-0001`
* **Response (200 OK)**:
  ```json
  {
    "incident_id": "INC-0001",
    "hypotheses": [
      {
        "id": "H1",
        "description": "Lateral movement using stolen credentials",
        "mitre_techniques": ["T1078.002"],
        "confidence": 0.78,
        "evidence": "Cross-tier access detected from unauthenticated actor",
        "fallback_used": false
      },
      {
        "id": "H2",
        "description": "Exploitation of misconfigured null-session service",
        "mitre_techniques": ["T1078.002"],
        "confidence": 0.62,
        "evidence": "High frequency repeated connections",
        "fallback_used": false
      },
      {
        "id": "H3",
        "description": "Legitimate system health-check process",
        "mitre_techniques": ["T1078.001"],
        "confidence": 0.34,
        "evidence": "Zero failed attempts during observation",
        "fallback_used": false
      }
    ],
    "structural_validation": [
      {
        "hypothesis_id": "H1",
        "feasible": "infeasible",
        "reason": "No service/task associated with ANONYMOUS LOGON"
      },
      {
        "hypothesis_id": "H2",
        "feasible": "infeasible",
        "reason": "No service/task associated with ANONYMOUS LOGON"
      },
      {
        "hypothesis_id": "H3",
        "feasible": "infeasible",
        "reason": "No service/task associated with ANONYMOUS LOGON"
      }
    ],
    "ranked_actions": [
      {
        "action": "MONITOR_ONLY",
        "target": "C586",
        "containment": 0.15,
        "business_impact": 0.01,
        "composite_score": 0.102
      }
    ],
    "recommendation": "MONITOR_ONLY on C586",
    "timing_ms": {
      "nce_ms": 1656.31,
      "sse_ms": 30.29,
      "rsem_ms": 0.01,
      "total_ms": 1686.61
    }
  }
  ```

---

## 10. Extensibility & Developer Operations

### Running Tests
To verify all Layer 1 and Layer 2 components:
```powershell
pytest tests/ -v
```

### Adding New MITRE ATT&CK Techniques
1. Open [`reasoning/schema.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/reasoning/schema.py).
2. Validate new technique IDs (e.g. `T1059.001` for PowerShell execution).
3. Update [`reasoning/nce.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/reasoning/nce.py) prompt guidelines.

### Extending Enterprise Topology Nodes
1. Open [`data/knowledge_store/curated_entities.json`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/data/knowledge_store/curated_entities.json).
2. Add new hosts under `"hosts"` with appropriate `"criticality"` and `"network_zone"`.
3. Add valid network edges under `"network_edges"` specifying source, destination, and permitted protocols.
4. The graph builder in [`knowledge_store/graph.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/knowledge_store/graph.py) will automatically reload and include them in SSE simulations.
