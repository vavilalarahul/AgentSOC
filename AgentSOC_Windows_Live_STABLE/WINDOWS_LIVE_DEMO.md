# AgentSOC Windows Live Demo

## What this build does
- Reads genuine local Windows Security Event Log telemetry.
- Windows event IDs are preserved and shown as event evidence.
- Lock/unlock: 4800/4801.
- Authentication: 4625 failed logon, 4624 successful logon.
- Logoff: 4634/4647.
- Privileged logon: 4672.
- Process creation: 4688.
- Service installation: 4697/7045.

## Recommendation-only safety
Windows Live mode only reads telemetry and produces AgentSOC recommendations. It does NOT execute endpoint actions. A recommendation such as `ISOLATE_HOST` is display-only.

## Demo sequence
1. Start with `START_AGENTSOC_WINDOWS.bat` and approve the Windows UAC prompt.
2. Open the URL printed by the launcher.
3. Click `Windows Security Live (Read-Only)` once.
4. Use `Win + L` and unlock to generate 4800/4801 telemetry.
5. For the authentication demo, enter the wrong Windows password three times, then the correct password once.
6. The live collector correlates 3+ `4625` failures followed by a `4624` success for the same user within five minutes.
7. The EIO is marked with `brute-force-then-success` and MITRE `T1110`.
8. NCE -> SSE -> RSEM produces a recommendation. In the controlled local-endpoint demo, the brute-force sequence normally produces `ISOLATE_HOST` as the top recommendation; no action is executed.

## Why the earlier build could stay MONITOR_ONLY
The earlier live path depended on the ordinary enterprise-curated SSE path and could lose the Windows-specific sequence when local Windows identities/hosts were not present in the enterprise Knowledge Store. This build adds a Windows-live authentication correlation layer and treats the resulting T1110 hypothesis as conditional when enterprise CMDB/topology data is unavailable.
