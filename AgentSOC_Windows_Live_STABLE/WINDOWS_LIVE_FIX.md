# Windows Live Project Changes

This build extends the existing AgentSOC Windows Live implementation without replacing its Perception -> NCE -> SSE -> RSEM architecture.

## Read-only boundary

Windows Live reads Windows Event Log telemetry only. Recommended actions are advisory/simulation-only. The Windows Live API blocks action execution and closed-loop remediation endpoints.

## Authentication correlation

Configurable through environment variables:

- `AGENTSOC_FAILED_LOGIN_THRESHOLD` (default `3`)
- `AGENTSOC_FAILED_LOGIN_TIME_WINDOW` (default `300` seconds)

Behavior:

- one successful 4624 -> `MONITOR_ONLY`
- one/two 4625 failures -> `MONITOR_ONLY`
- threshold failures without success -> `ENABLE_MFA`
- threshold failures followed by 4624 -> `ISOLATE_HOST`
- a later normal 4624 starts a fresh authentication episode and is not contaminated by the previous incident

The correlation key is user + source host + target host. The pending failure state is cleared after a successful authentication.

## Other Windows security situations

RSEM uses correlated context to recommend different existing AgentSOC actions:

- privileged activity + suspicious process -> `REVOKE_SESSION`
- privileged activity + service installation -> `RESTRICT_PRIVILEGES`
- suspicious process/network/service activity -> `QUARANTINE_ACCESS`
- repeated authentication failures -> `ENABLE_MFA`
- confirmed brute-force-then-success -> `ISOLATE_HOST`
- normal/low-risk authentication and endpoint telemetry -> `MONITOR_ONLY`

No action is executed against the endpoint.

## Database changes

SQLite persistence now records:

- native Windows Event ID and EventRecordID separately
- per-event severity/recommendation/reason
- execution mode (`SIMULATION_ONLY`)
- incident-level recommendation metadata
- selected RSEM action vs candidate actions
- recommendation cycles
- persistent live authentication context snapshots
- correct incident-to-event references using Windows EventRecordID

The schema is migrated automatically for an existing SQLite database.
