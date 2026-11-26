# AgentSOC — Autonomous Multi-Agent Security Operations Center

[![Python Version](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![Architecture](https://img.shields.io/badge/Architecture-AgentRouter--First%20Multi--Agent-success.svg)](https://agent-router.org)
[![Protocol](https://img.shields.io/badge/Integration-Model%20Context%20Protocol%20(MCP)-orange.svg)](https://modelcontextprotocol.io)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**AgentSOC** is an autonomous, agentic Security Operations Center (SOC) investigation platform. It ingests live enterprise and endpoint security telemetry, correlates anomalies against historical baselines, and orchestrates multi-agent specialist investigations to evaluate threat feasibility and recommend proportional mitigation actions.

AgentSOC operates on an **AgentRouter-First Architecture**, replacing single monolithic LLM provider dependencies with dynamic delegation to specialized external AI agents over the **Model Context Protocol (MCP)**.

---

## Architecture Overview

```mermaid
flowchart TD
    subgraph L1["Layer 1: Perception & Telemetry Detection"]
        W1[Windows Security Event Log / Stream] --> N1[Normalization & Feature Extraction]
        N1 --> C1[Event Clustering]
        C1 --> S1[Mathematical Deviation Scoring]
        S1 --> EIO[Enriched Incident Object - EIO]
    end

    subgraph AR["AgentRouter Multi-Agent Orchestration Layer"]
        ARC["AgentRouter MCP Gateway (Streamable HTTP / JSON-RPC 2.0)"]
        EIO -->|Compact Incident Data| ARC
        ARC -->|Threat Research| A1["PG1 Sovereign Threat Intel (A2A)"]
        ARC -->|First-Principles Reasoning| A2["FirstPrinciplesAnalyst / ReasoningLow"]
        ARC -->|Code & Process Analysis| A3["SoftwareEngineeringExpert"]
        ARC -->|Hypothesis Validation| A4["ConstructiveCritic"]
        A1 & A2 & A3 & A4 -->|Specialist Responses| ARC
    end

    subgraph L2["Layer 2: Agentic Reasoning & Evaluation"]
        ARC --> NCE["Narrative Counterfactual Engine (NCE)"]
        NCE -->|MITRE ATT&CK Hypotheses| SSE["Structural Simulation Engine (SSE)"]
        SSE -->|Graph-Constrained Reachability| RSEM["Risk Scoring & Evaluation Module (RSEM)"]
        RSEM --> RO["Validated ReasoningOutput & Advisory Recommendation"]
    end

    subgraph L3["Layer 3: Action & Verification"]
        RO --> PB[Adaptive Playbook Generation]
        PB --> GR[Guardrails & Safety Approvals]
        GR --> ACT["Simulation & Read-Only Advisory Monitoring"]
    end
```

### The Three Operational Layers:
1. **Layer 1: Perception Layer (Deterministic)**
   - Ingests raw telemetry from Windows Event Logs (Event IDs: `4624`, `4625`, `4634`, `4672`, `4688`, `4697`, `7045`, `5156`, `5158`) or simulated LANL authentication flows.
   - Normalizes, clusters, and mathematically derives anomaly deviation scores ($S_{\text{perception}}$) based on asset criticality, brute-force patterns, and privilege boundary crossings.
2. **Layer 2: Agentic Reasoning Layer (AgentRouter MCP + Graph Constraint)**
   - **Narrative Counterfactual Engine (NCE)**: Dispatches incident context to AgentRouter specialists to generate competing MITRE ATT&CK attack hypotheses and structured What/Why/How incident narratives.
   - **Structural Simulation Engine (SSE)**: Simulates enterprise topology graphs deterministically to verify physical zone reachability and access feasibility (`feasible`, `conditional`, `infeasible`).
   - **Risk Scoring and Evaluation Module (RSEM)**: Mathematically ranks mitigation actions using composite scoring ($\alpha \times \text{containment} - \beta \times \text{business\_disruption}$).
3. **Layer 3: Action Layer (Recommendation-Only Posture)**
   - Generates adaptive defense playbooks (`ISOLATE_HOST`, `ENABLE_MFA`, `REVOKE_SESSION`, `RESTRICT_PRIVILEGES`, `MONITOR_ONLY`).
   - Strictly enforces read-only boundaries: all live endpoint recommendations are advisory and simulation-only.

---

## AgentRouter Specialist Integration

AgentSOC does not make direct calls to monolithic LLM providers (Groq, xAI, OpenAI, Gemini, Anthropic). All AI tasks are orchestrated through **AgentRouter** over standard Streamable HTTP MCP (`https://www.agent-router.org/mcp`).

| Specialist Capability | AgentRouter Specialist Agent | Role in AgentSOC |
| :--- | :--- | :--- |
| **Security Reasoning** | `firstprinciplesanalyst` / `reasoningdelegationlow` | Deconstructs telemetry signatures, identifies attack progressions, and grounds hypotheses in MITRE ATT&CK. |
| **Process & Code Analysis** | `softwareengineeringexpert` | Analyzes script execution, command line parameters, and service installations. |
| **Threat Intelligence** | `PG1 Sovereign Threat Intel` (via `a2a_call_agent`) | Synchronously queries reputation for external IPs, C2 domains, and hashes. |
| **Validation & False Positives** | `constructivecritic` | Challenges attack hypotheses against routine administrative baselines. |
| **Task Polling** | `wait_for_task` | Polls asynchronous cloud tasks if deep multi-step specialist analysis exceeds inline thresholds. |

---

## Key Features

- **Exclusive AgentRouter Gateway**: Centralized, secure JSON-RPC 2.0 client with automated retry handling and HTTP 429 circuit breakers.
- **Resilient Offline Fallback**: If AgentRouter is unreachable or times out, AgentSOC automatically activates its deterministic grounding engine. Detection, scoring, and action ranking never break.
- **Prompt Injection Defense**: All untrusted telemetry strings are sanitized, truncated, and wrapped in strict `<telemetry_field>` delimiter tags with contamination detection.
- **Live Windows Telemetry Ingestion**: Native read-only Windows Security Event Log integration via modern Windows Event APIs (`pywin32`).
- **Real-Time Interactive Dashboard**: Built-in Flask API and web UI with real-time incident tracking, live LLM/AgentRouter connection monitoring, and formula breakdown modals.

---

## Quick Start

### 1. Prerequisites
- **Python**: 3.10, 3.11, 3.12, or 3.13
- **Operating System**: Windows (for live Windows Event Log monitoring) or Linux/macOS (for simulation & benchmark mode)
- **AgentRouter API Key**: Obtain a key from [agent-router.org](https://agent-router.org)

### 2. Installation
```powershell
# Clone the repository
git clone https://github.com/your-username/AgentSOC.git
cd AgentSOC/AgentSOC_Windows_Live_STABLE

# Create and activate virtual environment (optional)
python -m venv .venv
.venv\Scripts\activate   # On Windows
# source .venv/bin/activate  # On Linux/macOS

# Install dependencies
pip install -r requirements.txt
```

### 3. Configure Environment Variables
Copy `.env.example` to `.env`:
```powershell
cp .env.example .env
```
Edit `.env` with your settings:
```env
# AgentRouter Exclusive AI Orchestration
LLM_PROVIDER=agentrouter
AGENTROUTER_URL=https://www.agent-router.org/mcp
AGENTROUTER_API_KEY=your_agentrouter_api_key_here

# Windows Live Detection Policy
AGENTSOC_FAILED_LOGIN_THRESHOLD=3
AGENTSOC_FAILED_LOGIN_TIME_WINDOW=300
AGENTSOC_SUSPICIOUS_PROCESS_THRESHOLD=1
AGENTSOC_NETWORK_ANOMALY_THRESHOLD=1
```

### 4. Running the Dashboard
```powershell
# Windows Launcher (Elevated for Security Event Log access)
START_AGENTSOC_WINDOWS.bat

# Or run directly via Python:
python api/main.py
```
Open your browser at `http://127.0.0.1:5000` (or the dynamically assigned port displayed in the console).

---

## Running Tests

AgentSOC includes a comprehensive test suite covering all modules:

```powershell
# Run the dedicated AgentRouter-First integration test suite
python -m pytest tests/test_agentrouter.py -v

# Run the complete test suite
python -m pytest tests/
```

### Test Coverage Highlights:
- **`tests/test_agentrouter.py`**: Validates live backend MCP connection, specialist tool invocation, Pydantic response parsing, async polling, timeout resilience, 429 circuit breaking, prompt injection protection, and asserts that zero direct LLM provider APIs are called.
- **`tests/test_reasoning.py`**: Tests golden paper reproduction, Bayesian NCE formula calculation, and live reasoning paths.
- **`tests/test_action.py`**: Tests continuous Sense-Reason-Act loop and sub-second closed-loop verification.
- **`tests/test_windows_live.py`**: Tests live Windows Security Event Log normalization and authentication correlation state machines.

---

## Directory Structure

```text
AgentSOC/
├── .agents/                          # Antigravity workspace customizations & plugin
│   ├── plugins/agent-router/         # AgentRouter MCP plugin bundle
│   └── mcp_config.json               # Workspace MCP configuration
├── mcp_config.json                   # Root MCP configuration definition
├── .gitignore                        # Global Git ignore rules (protects .env)
└── AgentSOC_Windows_Live_STABLE/     # Core AgentSOC Application
    ├── api/                          # Flask REST API & Web Dashboard
    │   └── main.py                   # API routes and WebSocket handlers
    ├── perception/                   # Layer 1: Ingestion, Normalization, Clustering
    │   ├── cluster.py                # Telemetry clustering
    │   ├── enrich.py                 # Contextual asset and identity enrichment
    │   └── flags.py                  # Anomaly deviation flag detection
    ├── reasoning/                    # Layer 2: AgentRouter-First Reasoning Engine
    │   ├── agentrouter_client.py     # Centralized AgentRouter MCP client
    │   ├── llm_client.py             # AgentRouter routing bridge & status monitor
    │   ├── nce.py                    # Narrative Counterfactual Engine
    │   ├── sse.py                    # Structural Simulation Engine
    │   ├── rsem.py                   # Risk Scoring and Evaluation Module
    │   ├── pipeline.py               # Layer 2 orchestrator
    │   └── schema.py                 # Strict Pydantic data contracts
    ├── action/                       # Layer 3: Playbooks & Guardrails
    │   ├── playbook.py               # Adaptive playbook generator
    │   ├── guardrails.py             # Safety policies and execution barriers
    │   └── pipeline.py               # Sense-Reason-Act closed-loop driver
    ├── realtime/                     # Live Telemetry Sources
    │   ├── windows_eventlog.py       # Native Windows Event Log reader
    │   └── stream.py                 # Streaming queue
    ├── knowledge_store/              # Enterprise Topology Graph & CMDB
    ├── frontend/                     # Interactive HTML5/JS SOC Dashboard
    ├── tests/                        # Pytest Test Suites
    ├── config.py                     # Centralized detection & runtime thresholds
    ├── requirements.txt              # Python package dependencies
    └── START_AGENTSOC_WINDOWS.bat    # Windows one-click administrator launcher
```

---

## Security & Privacy Notice

- **Zero Secret Exposure**: API keys and tokens are read exclusively from environment variables and are never emitted in logs, terminal outputs, or client responses.
- **Recommendation-Only Posture**: AgentSOC is built with safety-critical containment boundaries. It does not execute destructive actions on host machines; all output recommendations are advisory for security analysts.
- **Input Sanitization**: All endpoint telemetry is treated as untrusted input to defend against prompt injection.

---

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
