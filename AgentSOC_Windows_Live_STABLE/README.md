# AgentSOC — Windows Live Demo Build

This build adds a genuine local Windows Event Log source to the existing AgentSOC perception and reasoning pipeline.

```text
Windows Event Log
      ↓
WindowsEventSource (pywin32 / modern EvtQuery)
      ↓
Normalize + Cluster + Enrich + Flags + EIO
      ↓
NCE → SSE → RSEM
      ↓
RECOMMENDATION ONLY
```

The dashboard does not execute endpoint-response actions in Windows Live mode.

## Start

Double-click `START_AGENTSOC_WINDOWS.bat`.

The launcher requests Administrator elevation because the Windows Security event channel is privileged on many Windows configurations. It starts a fresh server on a free port in 5001–5010 and opens the correct URL automatically.

Do not use an older AgentSOC tab on port 5000 for the Windows Live demonstration.


### Windows live authentication correlation (v2)

For the demo, Windows Security events are correlated by user over a five-minute window. Three or more 4625 failed logons followed by a 4624 successful logon are treated as a brute-force-then-success sequence. The system then carries a T1110 hypothesis into NCE/SSE/RSEM and produces a recommendation. Response execution remains disabled.

## Windows Live project behavior (2026-09-26)

The Windows Live implementation is a genuine read-only endpoint telemetry path, not a fake event generator. It observes Windows Event Log activity, correlates recent events, runs AgentSOC Perception -> NCE -> SSE -> RSEM, and displays an advisory recommendation.

Authentication policy is configurable with `AGENTSOC_FAILED_LOGIN_THRESHOLD` and `AGENTSOC_FAILED_LOGIN_TIME_WINDOW`. A normal 4624 remains `MONITOR_ONLY`; repeated failures can trigger `ENABLE_MFA`; repeated failures followed by a successful 4624 trigger `ISOLATE_HOST` recommendation.

Other correlated Windows signals can result in the existing AgentSOC recommendations `REVOKE_SESSION`, `RESTRICT_PRIVILEGES`, `QUARANTINE_ACCESS`, `ENABLE_MFA`, `ISOLATE_HOST`, or `MONITOR_ONLY`.

All Windows Live responses are `SIMULATION_ONLY`. No response action is executed on the endpoint.
## AgentRouter MCP Configuration

AgentSOC uses AgentRouter for all reasoning, counterfactual evaluation, and threat intelligence tasks via the Model Context Protocol (MCP).

1. Copy `.env.example` to `.env`.
2. Configure your AgentRouter credentials:
   ```env
   LLM_PROVIDER=agentrouter
   AGENTROUTER_URL=https://www.agent-router.org/mcp
   AGENTROUTER_API_KEY=your_key_here
   ```
3. Start AgentSOC normally.

The API key is kept in `.env` and excluded from git tracking. If AgentRouter is unreachable or unconfigured, AgentSOC automatically uses its deterministic offline reasoning engine.

