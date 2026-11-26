# AgentSOC Layer 2 Completion Report

This report documents the implementation of the Layer 2 (Agentic Reasoning Layer) of AgentSOC. 

---

## 1. File Inventory — Every File Touched, with the Real Reason

### Git Diff Statistics
The following is the verbatim output of `git diff --stat`:
```text
 README.md                                  | 293 +++++++++++++++++++++++
 api/main.py                                | 361 +++++++++++++++++++++++++++++
 data/knowledge_store/curated_entities.json |  19 +-
 knowledge_store/graph.py                   | 168 ++++++++++++++
 knowledge_store/store.py                   |  16 +-
 perception/cluster.py                      | 203 ++++++++++++----
 perception/enrich.py                       | 182 +++++++++++++++
 perception/flags.py                        | 239 +++++++++++++++++++
 perception/normalize.py                    |   6 +
 perception/pipeline.py                     | 177 ++++++++++++++
 requirements.txt                           |   4 +-
 tests/test_perception.py                   | 173 ++++++++++++++
 12 files changed, 1791 insertions(+), 50 deletions(-)
```
> [!NOTE]
> The modified state of files under `perception/` and other pre-existing modules reflects the dirty git state of the workspace prior to starting this task. The Agent did not modify any files inside the `perception/`, `frontend/`, `output/`, or `data/raw/` directories during this implementation.

### Inventory Table
| File | Status | Purpose |
| :--- | :--- | :--- |
| [`data/knowledge_store/curated_entities.json`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/data/knowledge_store/curated_entities.json) | modified | Added `network_edges` and `group_memberships` structures, and added three paper POC entities (`user123`, `ws-fin-27`, `srv-fin-03`). |
| [`knowledge_store/graph.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/knowledge_store/graph.py) | modified | Populated the empty graph file with networkx graph construction, caching, network reachability, and capability APIs. |
| [`reasoning/schema.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/reasoning/schema.py) | new | Defines Pydantic v2 schemas (`Feasibility`, `ActionType`, `AttackHypothesis`, `StructuralValidation`, `RankedAction`, `ReasoningOutput`). |
| [`reasoning/llm_client.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/reasoning/llm_client.py) | new | Provider-agnostic chat completions client supporting Groq and OpenRouter via raw `requests`. |
| [`reasoning/nce.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/reasoning/nce.py) | new | Narrative Counterfactual Engine, formats prompts, handles response cleanup/parsing, and hosts the rule-based fallback generator. |
| [`reasoning/sse.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/reasoning/sse.py) | new | Structural Simulation Engine, validates NCE hypotheses against curated graph reachability, protocols, and privileges. |
| [`reasoning/rsem.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/reasoning/rsem.py) | new | Risk Scoring and Evaluation Module, computes composite score and prioritizes action mitigations. |
| [`reasoning/pipeline.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/reasoning/pipeline.py) | new | Orchestrates NCE -> SSE -> RSEM execution, records per-stage timing metrics, and provides a CLI entrypoint. |
| [`tests/test_reasoning.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/tests/test_reasoning.py) | new | Acceptance test suite verifying fallback behaviors, action rankings, and live paths. |
| [`api/main.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/api/main.py) | modified | Registered the reasoning pipeline import and added the new `GET /api/reason/<incident_id>` endpoint. |
| [`requirements.txt`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/requirements.txt) | modified | Added `python-dotenv` and `flask` to the list of project dependencies. |
| [`.env.example`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/.env.example) | new | Template file exposing configuration variables for the LLM providers. |

---

## 2. Structure Check

Verbatim repository file listing (excluding `.git` and `__pycache__` directories):
```text
.\.env.example
.\.gitignore
.\README.md
.\requirements.txt
.\.pytest_cache\.gitignore
.\.pytest_cache\CACHEDIR.TAG
.\.pytest_cache\README.md
.\.pytest_cache\v\cache\lastfailed
.\.pytest_cache\v\cache\nodeids
.\api\main.py
.\data\knowledge_store\.gitkeep
.\data\knowledge_store\curated_entities.json
.\data\raw\.gitkeep
.\data\raw\auth_sample.txt
.\frontend\index.html
.\knowledge_store\graph.py
.\knowledge_store\store.py
.\output\eio_output.json
.\perception\cluster.py
.\perception\enrich.py
.\perception\flags.py
.\perception\lanl_pipeline.py
.\perception\normalize.py
.\perception\pipeline.py
.\perception\schema.py
.\reasoning\llm_client.py
.\reasoning\nce.py
.\reasoning\pipeline.py
.\reasoning\rsem.py
.\reasoning\schema.py
.\reasoning\sse.py
.\tests\test_perception.py
.\tests\test_reasoning.py
```

### Structuring Constraints Verified:
- No new top-level folders were created.
- No existing files were renamed or moved.
- No stray scratch/debug/duplicate files were left in the workspace (only standard `__pycache__` and `.pytest_cache` exist in local directories, both ignored in `.gitignore`).

---

## 3. What Each Layer 2 Component Does, in Plain Language

### Narrative Counterfactual Engine (NCE)
Takes a single Enriched Incident Object (EIO) and proposes 2 to 4 threat hypotheses. It combines risk indicators, deviation flags, and attack hints, formatting them into a compact text payload. Under live operation, this is processed by an LLM which outputs hypotheses grounded in MITRE ATT&CK techniques, along with a confidence rating and an evidentiary justification. It always includes at least one benign explanation. Under fallback mode, it runs a deterministic rule-based builder.

### Structural Simulation Engine (SSE)
Takes the list of hypotheses generated by the NCE and tests their physical validity against the enterprise network topology graph. It verifies whether a valid directed communication path exists from the source host to the destination host, checks whether the protocol of the incident matches the network rules, and checks whether user credentials or privilege groups permit the action. It classifies each hypothesis as `feasible` (direct match), `conditional` (requires assumed credentials), or `infeasible` (violates graph boundaries or involves uncurated assets). Infeasible hypotheses are dropped from risk scoring.

### Risk Scoring and Evaluation Module (RSEM)
Evaluates a catalog of mitigation actions (`ISOLATE_HOST`, `REVOKE_SESSION`, `RESTRICT_PRIVILEGES`, `ENABLE_MFA`, `QUARANTINE_ACCESS`, `MONITOR_ONLY`) for the surviving hypotheses. It rates containment (how effectively it neutralizes the threat) and business impact (cost/disruption of the mitigation based on target criticality). It ranks the actions using a weighted subtraction equation:
$$\text{composite\_score} = \alpha \times \text{containment} - \beta \times \text{business\_impact}$$
The top action becomes the final analyst recommendation.

### Constants in Use:
- `ALPHA = 0.7` and `BETA = 0.3` (operationally, raising $\alpha$ prioritizes aggressive threat isolation, whereas raising $\beta$ prioritizes avoiding business disruption) — defined in [`reasoning/rsem.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/reasoning/rsem.py).
- `CRITICAL_ASSET_THRESHOLD = 7` (identifies high-importance target assets) — defined in [`perception/flags.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/perception/flags.py).
- `INHERENT_STRENGTHS` (action effectiveness scores from `0.15` to `0.95`) — defined in [`reasoning/rsem.py`](file:///c:/Users/vavil/Downloads/agentsoc%20(2)/agentsoc/reasoning/rsem.py).

---

## 4. LLM Integration Specifics

### Models & Provider Selection:
- **Default settings**: `LLM_PROVIDER` defaults to `"groq"`.
- **Groq API**: Hits `https://api.groq.com/openai/v1/chat/completions` resolving to the `"openai/gpt-oss-120b"` model ID.
- **OpenRouter API**: Hits `https://openrouter.ai/api/v1/chat/completions` resolving to the `"meta-llama/llama-3.3-70b-instruct:free"` model ID.

### Offline Fallback Walkthrough:
If no API key is present:
1. `run_nce` calls the client, which returns `(None, "Groq API key (GROQ_API_KEY) is not set in environment.")`.
2. `run_nce` prints a warning and executes `generate_fallback_hypotheses`.
3. If `brute_force_pattern` is flagged, NCE creates a brute-force hypothesis (`id="H1"`, confidence `0.75`).
4. If `cross_tier_access` is flagged, NCE creates a cross-tier lateral movement hypothesis (`id="H2"`, confidence `0.70`).
5. If neither is flagged but other flags are active, it issues an anomalous authentication hypothesis (confidence `0.45`).
6. It appends a low-confidence benign hypothesis (confidence `0.20`) and marks all generated objects with `fallback_used=True`.

### Secret Key Check:
A regex search for hardcoded secrets (`sk-`, `gsk_`, `Bearer ` followed by a key) was performed across the workspace. **Zero hardcoded secrets were found.**

---

## 5. Test Results — Actual Output

The following is the verbatim terminal output of running `python -m pytest tests/test_reasoning.py -v`:
```text
============================= test session starts =============================
platform win32 -- Python 3.13.2, pytest-9.0.3, pluggy-1.6.0 -- C:\PYTHON\python.exe
cachedir: .pytest_cache
rootdir: C:\Users\vavil\Downloads\agentsoc (2)\agentsoc
plugins: anyio-4.11.0
collecting ... collected 2 items

tests/test_reasoning.py::test_offline_golden_pipeline_reproduction PASSED [ 50%]
tests/test_reasoning.py::test_live_llm_pipeline_path SKIPPED (Live L...) [100%]

============================== warnings summary ===============================
reasoning\schema.py:64
  C:\Users\vavil\Downloads\agentsoc (2)\agentsoc\reasoning\schema.py:64: PydanticDeprecatedSince20: Support for class-based `config` is deprecated, use ConfigDict instead. Deprecated in Pydantic V2.0 to be removed in V3.0. See Pydantic V2 Migration Guide at https://errors.pydantic.dev/2.12/migration/
    class ReasoningOutput(BaseModel):

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
=================== 1 passed, 1 skipped, 1 warning in 0.98s ===================
```
- **`test_offline_golden_pipeline_reproduction`**: Ran successfully in offline/fallback mode verifying the complete network, group, and risk matrices.
- **`test_live_llm_pipeline_path`**: Skipped automatically since no API keys are loaded.

---

## 6. How to Run and Verify This Yourself

### 1. Copy local configuration
Initialize the environment file:
```powershell
copy .env.example .env
```

### 2. Standalone Reasoning Execution
To verify the reasoning CLI pipeline standalone on a specific EIO from the default output cache:
```powershell
python -m reasoning.pipeline INC-0001
```

### 3. Verification Via Flask API
Start the Flask application server:
```powershell
python api/main.py
```
From another shell, send requests sequentially to start the session, load the log slice, and analyze the reasoning:
```powershell
# Initialize Session
curl -X POST -H "Content-Type: application/json" -d '{"auth_source": "data/raw/auth_sample.txt", "time_slice": 500}' http://127.0.0.1:5000/api/start

# Run Perception Ingestion (Generates INC-0001)
curl -X POST http://127.0.0.1:5000/api/load_slice

# Call Reasoning Layer API
curl http://127.0.0.1:5000/api/reason/INC-0001
```

### Healthy vs. Error Response Identifiers:
- **Healthy response**: A HTTP 200 payload containing the reasoning JSON:
  ```json
  {
    "incident_id": "INC-0001",
    "hypotheses": [...],
    "structural_validation": [...],
    "ranked_actions": [...],
    "recommendation": "MONITOR_ONLY on C586",
    "timing_ms": { "nce_ms": 0.09, "rsem_ms": 0.0, "sse_ms": 0.53, "total_ms": 0.62 }
  }
  ```
- **Session error response**: Returns HTTP 400 with `{"error": "No active session."}`.
- **Incident lookup error response**: Returns HTTP 404 with `{"error": "EIO not found."}`.

---

## 7. Known Limitations / Things Deliberately Left Out of Scope

- **Frontend**: The React/HTML frontend layouts were left completely untouched (out of scope for Layer 2 implementation).
- **Curated-Only Graph**: The topology graph in `graph.py` links curated assets only. Fallback/unknown hosts are excluded and will fail feasibility simulation (resulting in an `infeasible` classification), which is a deliberate architectural security guard to prevent making false validation assumptions.
- **Mock Flags**: Geolocation anomalies and off-hours calculations are hardcoded to `False` in the perception layer due to lack of source timeframes/geolocation parameters in the LANL auth logs.

## Windows Live stable build: authentication sequence fix
- Added live Windows authentication history by user over five minutes.
- Three or more 4625 failures followed by 4624 success explicitly trigger `brute-force-then-success` and T1110 for Windows Live.
- SSE permits this Windows-live threat hypothesis as `CONDITIONAL` when enterprise CMDB/topology records are unavailable, instead of dropping it to `MONITOR_ONLY`.
- NCE retains a deterministic T1110 floor only for Windows Live so an external LLM cannot erase an explicitly detected sequence.
- Response execution remains disabled in Windows Live.

## Windows Live Project hardening — 2026-09-26

- Preserved the existing Windows Event Log -> Perception -> NCE -> SSE -> RSEM architecture.
- Added configurable failed-login threshold/time window configuration.
- Corrected authentication statistics so 4672/4688/7045/5156 are not counted as successful password logins.
- Implemented a stateful Windows authentication correlation episode keyed by user/source/target.
- Cleared the pending failed-login sequence after a successful authentication to prevent later-login contamination.
- Added context-aware RSEM selection for Windows process, service, network and privileged activity.
- Added explicit recommendation reason, severity, confidence and simulation-only metadata to reasoning output.
- Added native Event ID and EventRecordID separation in the database.
- Added live authentication context persistence and recommendation metadata to event/incident/cycle records.
- Added per-event recommendation persistence so historical timeline entries retain the recommendation that was current when each event arrived.
- Added System-channel observation alongside Security in Windows Live to support 7045 service-installation telemetry without changing endpoint audit settings.
- Added live dashboard current-event panel and chronological event timeline with recommendation/reason.
- Added deterministic Windows Live regression tests.

### Safety boundary

Windows Live remains recommendation-only. No endpoint isolation, process termination, network blocking, account modification, file deletion, or other host remediation is performed.
