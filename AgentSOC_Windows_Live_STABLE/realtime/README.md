# AgentSOC Real-Time Ingestion

AgentSOC supports both reproducible LANL replay and a genuine local Windows Event Log source.

## 1. Genuine Windows live telemetry

On Windows, choose **Windows Security Live** in the dashboard. The collector reads newly arriving events from the local **Windows Security Event Log** using `pywin32`.

```text
Windows Security Event Log
        ↓
WindowsEventSource
        ↓
Normalize + incremental clustering
        ↓
Context enrichment + flags
        ↓
EIO
        ↓
NCE → SSE → RSEM
        ↓
RECOMMENDED ACTION ONLY
```

Supported Security Event IDs include 4624, 4625, 4672, 4688, 4697 and 7045. Events are deduplicated using Windows `RecordNumber`.

Install dependencies:

```cmd
pip install -r requirements.txt
```

The requirements file includes `pywin32`. Windows Security normally requires an elevated token. The API now detects this and requests UAC Administrator permission automatically when started; no separate manual elevation step is required unless the UAC request is cancelled.

### Recommendation-only safety boundary

Windows Live mode **does not execute defensive actions**. It only displays recommendations such as:

- `MONITOR_ONLY`
- `REVOKE_SESSION`
- `RESTRICT_PRIVILEGES`
- `ISOLATE_HOST`
- `QUARANTINE_ACCESS`
- `ENABLE_MFA`

The `/api/action/execute` endpoint is explicitly blocked while Windows Live mode is active.

## 2. LANL replay

LANL Cyber1 is historical data. REPLAY mode feeds those records incrementally as a streaming simulation; it is not a claim that LANL is live.

## 3. FOLLOW mode

FOLLOW mode tails one local uncompressed appendable log file.

## Demo

Start the API:

```cmd
python api/main.py
```

Open:

```text
http://127.0.0.1:5000
```

Then click **Windows Security Live**.

For a visible authentication signal during a demo, a failed Windows sign-in followed by a successful sign-in can produce Security events such as 4625 and 4624. The system observes those events and recommends an action; it does not change the account, host, session, or network.
