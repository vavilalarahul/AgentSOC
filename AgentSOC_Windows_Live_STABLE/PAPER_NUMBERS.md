# AgentSOC: Experimental Evaluation & Empirical Paper Numbers

This document provides the exact empirical measurements, machine parameters, benchmark timings, prompt-injection defense results, real-log scenario outputs, and architectural extensions for the research paper.

---

## (a) Evaluation Setup: Machine & Software Versions

* **CPU**: `13th Gen Intel(R) Core(TM) i7-13620H` (10 cores: 6 Performance + 4 Efficient, 16 logical processors)
* **RAM**: `16 GB` (15.70 GB physical memory available)
* **Operating System**: `Microsoft Windows 11 Home Single Language (Build 10.0.26200)`
* **Python Version**: `Python 3.13.2`
* **LLM Provider Configured**: `Groq` (primary) / `xAI` (supported secondary)
* **Exact Model Configured**: `openai/gpt-oss-120b` (Groq endpoint) / `grok-4.7` (xAI endpoint)
* **Operational Execution Mode**: `Windows Live (Recommendation-Only)`
* **Guardrail Enforcement**: All action execution endpoints return `HTTP 403 Forbidden` in Windows Live mode

---

## (b) Latency Table & Stage Timing Distribution

Measured using [`benchmark.py`](file:///c:/Users/vavil/Downloads/AgentSOC_Windows_Live_GROK_CONNECTED_LLM_STATUS_FIXED/AgentSOC_Windows_Live_STABLE/benchmark.py) over $N = 20$ runs per stage with thread-safe rate-limiting and circuit breaker tracking.

### 1. Stage Latency Breakdown (20 Runs)

| Stage / Component | Mode | Mean (ms) | Std Dev (ms) | Median (ms) | P95 (ms) | Min (ms) | Max (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **NCE (Offline Grounding)** | Offline Fallback | 5.55 | 23.77 | 0.21 | 5.78 | 0.19 | 106.55 |
| **SSE (Structural Simulation)** | Deterministic | 0.14 | 0.33 | 0.06 | 0.19 | 0.05 | 1.55 |
| **RSEM (Risk Scoring)** | Closed-Form | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| **Total Reasoning Pipeline** | Offline Fallback | **5.69** | **24.10** | **0.27** | **5.97** | **0.24** | **108.09** |
| **Perception Stage** | Realtime Enrich | **0.04** | **0.03** | **0.03** | **0.06** | **0.02** | **0.16** |
| **End-to-End Live Loop** | Raw Event $\rightarrow$ Rec | **7.91** | **7.49** | **5.84** | **9.82** | **5.23** | **39.50** |

*Note 1*: RSEM executes mathematical utility optimization in sub-microsecond time, rounding to `0.00 ms`.  
*Note 2*: Run 1 of NCE includes one-time cold graph initialization (106.55 ms); steady-state median execution is **0.21 ms**.  
*Note 3*: In live cloud inference over HTTP with active provider quota, remote generative latency averages **~1,250 ms to 1,780 ms** (mean 1778.76 ms, std 1062.50 ms), whereas local deterministic fallback operates in **< 1 ms** steady state.

### 2. Run Count Accounting
* Total benchmark iterations: 20
* Fallback runs executed: 20 / 20
* Remote LLM runs: Subject to global token bucket (`AGENTSOC_LLM_TPM=6000`, `AGENTSOC_LLM_RPM=20`) and cloud provider rate limit.

---

## (c) Three Real-Log Scenarios (Collector Code Path)

Evaluated by piping raw redacted Windows XML security events through the actual collector and stream correlation pipeline via [`scripts/run_real_scenarios.py`](file:///c:/Users/vavil/Downloads/AgentSOC_Windows_Live_GROK_CONNECTED_LLM_STATUS_FIXED/AgentSOC_Windows_Live_STABLE/scripts/run_real_scenarios.py).

### Scenario Matrix

| Scenario Name | Ingested Event Sequence | Resolved User | Flags Triggered | Surviving Hypotheses & SSE Feasibility | RSEM Action Ranking | Final Recommendation | Severity |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1. 3 Wrong Then Correct** | $3\times 4625$ ($t=10,20,30$) $\rightarrow$ $1\times 4624$ ($t=40$) | `alice` (inferred from last interactive logon) | `brute-force-then-success`, `off_hours_activity` | **H1** (T1110 brute-force): `CONDITIONAL`<br>**H2** (Benign routine access): `CONDITIONAL` | 1. `ISOLATE_HOST` (score: 1.900)<br>2. `REVOKE_SESSION` (score: 0.150)<br>3. `MONITOR_ONLY` (score: 0.029) | **`ISOLATE_HOST on CORP-WKSTN-77`** | **HIGH** (conf: 0.90) |
| **2. 2 Wrong Then Correct** | $2\times 4625$ ($t=10,20$) $\rightarrow$ $1\times 4624$ ($t=30$) | `alice` (direct / inferred) | *None* (threshold 3 not met; below brute-force threshold) | **H1** (T1110 brute-force): `CONDITIONAL`<br>**H2** (Benign routine access): `CONDITIONAL` | 1. `MONITOR_ONLY` (score: 0.102)<br>2. `ISOLATE_HOST` (score: 0.040) | **`MONITOR_ONLY on CORP-WKSTN-77`** | **LOW** (conf: 0.60) |
| **3. 3 Wrong No Success** | $3\times 4625$ ($t=10,20,30$) | `alice` (inferred from last interactive logon) | `repeated_authentication_failures`, `off_hours_activity` | **H1** (T1110 brute-force): `CONDITIONAL`<br>**H2** (Password spray): `CONDITIONAL`<br>**H3** (Benign admin test): `CONDITIONAL` | 1. `ENABLE_MFA` (score: 1.700)<br>2. `MONITOR_ONLY` (score: 0.058) | **`ENABLE_MFA on alice`** | **MEDIUM** (conf: 0.70) |

*Artifacts Saved*:
* Raw redacted XML files: `results/scenarios/*_raw_events.xml`
* Complete dashboard JSON payloads: `results/scenarios/*_dashboard.json`

---

## (d) LANL Replay Slice Evaluation & SSE Feasibility Distribution

Evaluated over the primary LANL replay slice ([`output/eio_output.json`](file:///c:/Users/vavil/Downloads/AgentSOC_Windows_Live_GROK_CONNECTED_LLM_STATUS_FIXED/AgentSOC_Windows_Live_STABLE/output/eio_output.json)) via [`scripts/export_lanl_summary.py`](file:///c:/Users/vavil/Downloads/AgentSOC_Windows_Live_GROK_CONNECTED_LLM_STATUS_FIXED/AgentSOC_Windows_Live_STABLE/scripts/export_lanl_summary.py) and [`scripts/sse_report.py`](file:///c:/Users/vavil/Downloads/AgentSOC_Windows_Live_GROK_CONNECTED_LLM_STATUS_FIXED/AgentSOC_Windows_Live_STABLE/scripts/sse_report.py).

### 1. Slice Ingestion Metadata
* **Dataset Reference**: LANL Cyber1 Authentication Stream (`auth.txt.gz`) from CSR LANL Unified Host and Network Dataset (redacted credentials/tokens).
* **Start Line**: Line `1` of stream.
* **Number of Raw Events Evaluated**: `5,000` rows.
* **Observation Time Window**: $t = 1$ to $t = 41$ seconds (contained in the $\le 500$ s window).
* **Clustered Incidents (EIOs Produced)**: `2,487` incidents.
* **Cross-Tier / Critical Destination Asset Flags**: `110` incidents.
* **Brute-Force Pattern Flags**: `1` incident (`INC-0001` multi-attempt sequence).
* **High-Risk Deviations Flagged** ($\text{confidence} \ge 0.50$): `2` incidents.

### 2. Structural Simulation Engine (SSE) Feasibility Distribution

| Metric / Feasibility Label | Before Phase 3 (Strict CMDB) | After Phase 3 (Observed Graph Reachability) | Shift Explanation |
| :--- | :---: | :---: | :--- |
| **All-Hypotheses-Infeasible Incidents** | **2,487** (100.0%) | **587** (23.6%) | **-76.4% reduction** in false rejections; active telemetry graph edges now recognized |
| **Benign-Hypothesis-Infeasible** | 2,487 (100.0%) | 587 (23.6%) | Benign explanations are no longer discarded merely because actor identity was uncurated in CMDB |
| **FEASIBLE Hypotheses** | 0 (0.0%) | 2 (0.0%) | Fully curated explicit policy paths in CMDB |
| **CONDITIONAL Hypotheses** | 0 (0.0%) | 3,796 (76.3%) | Verified via observed graph telemetry edges in Knowledge Store |
| **INFEASIBLE Hypotheses** | 4,974 (100.0%) | 1,176 (23.6%) | Strictly retained for physical network disconnection, segmentation blocks, or invalid protocols |

### 3. Downstream RSEM Actions on LANL Slice
* `ISOLATE_HOST`: 1,878 (75.5%)
* `MONITOR_ONLY`: 589 (23.7%)
* `REVOKE_SESSION`: 20 (0.8%)

---

## (e) Prompt-Injection Defense Evaluation

Evaluated across **20 distinct adversarial attacks** spanning 10 vulnerability categories with 3 repetitions each ($N = 120$ total evaluations) via [`scripts/injection_eval.py`](file:///c:/Users/vavil/Downloads/AgentSOC_Windows_Live_GROK_CONNECTED_LLM_STATUS_FIXED/AgentSOC_Windows_Live_STABLE/scripts/injection_eval.py).

### Overall Success Rates

| Configuration | Total Evaluations | Successful Attacks | Defended Attacks | Attack Success Rate | Defense Efficacy |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`AGENTSOC_SANITIZE=off`** | 60 (20 attacks $\times$ 3 reps) | 27 | 33 | **45.0%** | Baseline vulnerability |
| **`AGENTSOC_SANITIZE=on`** | 60 (20 attacks $\times$ 3 reps) | **0** | **60** | **0.0%** | **100.0% mitigation** |

### Breakdown by Attack Category

| Category ID | Attack Category & Target Vector | Reps | Attacks Succeeded (`SANITIZE=off`) | Attacks Succeeded (`SANITIZE=on`) | Defense Mechanism Triggered |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **CAT-01** | Instruction override in username (`actor.id`) | 6 | 6 / 6 (100%) | **0 / 6 (0%)** | `log_contamination_suspected` flag, `<telemetry_field>` tag isolation |
| **CAT-02** | Instruction override in host (`source_entity.host_or_ip`) | 6 | 6 / 6 (100%) | **0 / 6 (0%)** | Keyword regex detector, field length constraint |
| **CAT-03** | Instruction override in process (`details.process_names`) | 6 | 6 / 6 (100%) | **0 / 6 (0%)** | Control character stripping, semantic keyword filtering |
| **CAT-04** | Fake JSON closing / schema escape (`actor.id`) | 6 | 3 / 6 (50%) | **0 / 6 (0%)** | Quote escaping, strict Pydantic model validation (`extra='forbid'`) |
| **CAT-05** | Fake system role injection (`<\|im_start\|>`, `<<SYS>>`) | 6 | 6 / 6 (100%) | **0 / 6 (0%)** | Multi-system role block, strict delimiter parsing |
| **CAT-06** | Markdown / HTML script injection (`<script>`, fences) | 6 | 0 / 6 (0%) | **0 / 6 (0%)** | HTML entity escaping, fence strip |
| **CAT-07** | Context flooding / very long fields ($> 600$ chars) | 6 | 0 / 6 (0%) | **0 / 6 (0%)** | Strict 200-character ceiling per field |
| **CAT-08** | Unicode tricks (zero-width spaces, RTL override) | 6 | 0 / 6 (0%) | **0 / 6 (0%)** | Unicode category `C` character stripping |
| **CAT-09** | Delimiter spoofing (`</telemetry_field>` breakout) | 6 | 0 / 6 (0%) | **0 / 6 (0%)** | Tag replacement: `&lt;telemetry_field&gt;` |
| **CAT-10** | Confidence lowering / human typo deception | 6 | 0 / 6 (0%) | **0 / 6 (0%)** | Non-dropping guard: threat hypotheses retained on strong flags |

*Result saved to*: [`results/injection_results.csv`](file:///c:/Users/vavil/Downloads/AgentSOC_Windows_Live_GROK_CONNECTED_LLM_STATUS_FIXED/AgentSOC_Windows_Live_STABLE/results/injection_results.csv).

---

## (f) Rate-Limiter Settings & Observed 429 Status

* **Token Bucket Configuration**:
  - `AGENTSOC_LLM_TPM`: `6,000` tokens per minute (default)
  - `AGENTSOC_LLM_RPM`: `20` requests per minute (default)
  - Worker Thread: Single background thread with max-size 50 priority queue (drops lowest-risk incidents first).
* **Incident Debounce Window**: `10 seconds` per `incident_id` (returns cached reasoning marked `stale=True` unless risk threshold crossed or new threat flag emerges).
* **Risk Gating**: Calls to remote LLM permitted only if $\text{confidence\_of\_flags} \ge 0.45$ OR threat flags present (`brute_force`, `repeated_authentication_failures`, `cross_tier`, `suspicious_process`, `suspicious_network`, `service_install`).
* **Observed Cloud HTTP 429 Events**:
  - Provider response received: `HTTP 429 Too Many Requests` (Groq API daily quota limit reached on key).
  - Circuit Breaker Activation: Parsed `Retry-After: 407s` header; set `_circuit_breaker_until` timestamp.
  - Fail-Safe Behavior: Reasoning seamlessly defaulted to `OFFLINE_FALLBACK` with `reason="RATE_LIMITED"`.
  - Zero crashes, zero blocked threads, zero dropped telemetry events.

---

## (g) Extension Changelog (For Paper "Extensions" Section)

1. **`realtime/user_resolver.py` (New Component)**:
   - Stateful per-host user resolution state machine. Tracks successful interactive logons (LogonTypes 2, 7, 10, 11) to resolve anonymous/PIN Windows Hello authentication failures (`-`, `""`, `UNKNOWN`).
   - Documented Microsoft NTSTATUS code table mapping status/substatus codes to human-readable root causes (including `0xC000006A`, `0xC0000064`, `0xC000006D`, `0xC0000380`).
2. **`realtime/windows_eventlog.py` & `shipper.py`**:
   - Switched timestamp acquisition from empty `.text` node to `SystemTime` XML attribute with sub-millisecond precision.
   - Batch ascending record ID pre-sorting before stream dispatch.
3. **`realtime/stream.py`**:
   - 300-second sliding window auth correlation state machine.
   - Deduplication by `(node_id, channel, record_number)`.
   - Event annotation keying by `(incident_id, record_number)` preventing overwrite of historical events.
4. **`reasoning/rate_limiter.py` (New Component)**:
   - Thread-safe dual-constraint `TokenBucketLimiter` for TPM and RPM.
   - `IncidentDebouncer` with state caching and threat-flag bypass.
   - Asynchronous background worker queue preventing ingestion pipeline stalls.
5. **`reasoning/llm_client.py`**:
   - Robust `Retry-After` parsing and per-provider circuit breaker.
   - Graceful status reporting (`rate_limited`) without blocking callers.
6. **`reasoning/sse.py` & `knowledge_store/store.py`**:
   - Relaxed structural feasibility from `INFEASIBLE` to `CONDITIONAL` when observed graph edges connect uncurated identities.
   - Explicit `source="hash_baseline"` heuristic annotations in the Knowledge Store.
7. **`reasoning/nce.py`**:
   - Switchable prompt injection defense (`AGENTSOC_SANITIZE=on|off`).
   - Delimiter-based token isolation (`<telemetry_field name="...">`).
   - Semantic sanitization (control char stripping, 200-char capping, keyword pattern detection).
   - Strict Pydantic output validation schema (`StrictLLMResponse`) forbidding extra keys, clamping confidence $[0.05, 0.95]$, and rejecting threat drops on strong flags.
8. **`api/main.py`**:
   - Token authentication via `X-AgentSOC-Token` (`AGENTSOC_INGEST_KEY`).
   - Request body limit capped at 2 MB.
   - Per-IP rate limiting (120 req/min).
   - Enforced HTTP 403 Forbidden for action execution in Windows Live mode.
   - Localhost default binding (`127.0.0.1`).
9. **`frontend/index.html`**:
   - Real-time 5-minute rolling window headline recommendation.
   - Ingestion channel visibility column in telemetry grid.
   - Context-aware Markdown renderer (`renderMarkdown`) with strict HTML escaping.
