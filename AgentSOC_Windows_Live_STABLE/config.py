"""AgentSOC runtime configuration.

Windows Live thresholds are centralized here so detection policy is configurable
without scattering magic numbers across the collector/reasoning code.
"""
from __future__ import annotations

import os


def _int_env(name: str, default: int) -> int:
    try:
        return max(1, int(os.getenv(name, str(default))))
    except (TypeError, ValueError):
        return default


FAILED_LOGIN_THRESHOLD = _int_env("AGENTSOC_FAILED_LOGIN_THRESHOLD", 3)
FAILED_LOGIN_TIME_WINDOW = _int_env("AGENTSOC_FAILED_LOGIN_TIME_WINDOW", 300)
SUSPICIOUS_PROCESS_THRESHOLD = _int_env("AGENTSOC_SUSPICIOUS_PROCESS_THRESHOLD", 1)
NETWORK_ANOMALY_THRESHOLD = _int_env("AGENTSOC_NETWORK_ANOMALY_THRESHOLD", 1)

# AgentRouter Orchestration Configuration
AGENTROUTER_URL = os.getenv("AGENTROUTER_URL", "https://www.agent-router.org/mcp")
AGENTROUTER_TIMEOUT = float(os.getenv("AGENTROUTER_TIMEOUT", "65.0"))

# Windows Event IDs collected by the read-only Security Event Log source.
WINDOWS_EVENT_IDS = {
    4624, 4625, 4634, 4647, 4672, 4688, 4697, 7045,
    4800, 4801, 5156, 5158,
}

# Commonly security-relevant process/service/network indicators. These are
# signals, not proof of maliciousness; context is required before a stronger
# recommendation is produced.
SUSPICIOUS_PROCESS_NAMES = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
}
SUSPICIOUS_NETWORK_PORTS = {135, 139, 445, 3389, 5985, 5986, 4444}
