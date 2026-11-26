"""
realtime/user_resolver.py

User resolution for Windows authentication telemetry (Event IDs 4624/4625)
and mapping of documented NTSTATUS codes to human-readable failure reasons.
"""
from __future__ import annotations

import getpass
import os
from typing import Dict, Tuple

# Documented Microsoft 4625 Status and SubStatus NTSTATUS codes
FAILURE_REASONS: dict[str, str] = {
    "0xc000006a": "Incorrect password / Bad password",
    "0xc0000064": "User name does not exist / Unknown user",
    "0xc000006d": "Generic logon failure / Bad credentials",
    "0xc000006e": "Account restriction prevented logon",
    "0xc000006f": "Logon outside authorized hours",
    "0xc0000070": "Logon from unauthorized workstation",
    "0xc0000071": "Password expired",
    "0xc0000072": "Account currently disabled",
    "0xc0000193": "Account expired",
    "0xc0000234": "Account locked out",
    "0xc0000022": "Access denied",
    "0xc0000133": "Clock difference too large between client and DC",
    "0xc0000380": "Incorrect PIN / Smart Card / Windows Hello PIN failure (STATUS_SMARTCARD_WRONG_PIN)",
    "0xc0000381": "Smart card PIN blocked",
    "0xc000005e": "No logon servers available",
    "0xc00000dc": "Invalid server state for logon",
}


class UserResolver:
    """Maintains per-host last interactive account and resolves ambiguous usernames."""

    def __init__(self) -> None:
        self._last_interactive_account: dict[str, str] = {}

    def get_failure_reason(self, status: str, sub_status: str) -> str:
        s_norm = (status or "").strip().lower()
        sub_norm = (sub_status or "").strip().lower()
        if sub_norm in FAILURE_REASONS:
            return FAILURE_REASONS[sub_norm]
        if s_norm in FAILURE_REASONS:
            return FAILURE_REASONS[s_norm]
        if sub_norm and sub_norm != "0x0":
            return f"Logon failure (SubStatus {sub_status})"
        if s_norm and s_norm != "0x0":
            return f"Logon failure (Status {status})"
        return "Unknown authentication failure"

    def record_interactive_logon(self, host: str, user: str, logon_type: str | int) -> None:
        raw = (user or "").strip()
        if not raw or raw in {"-", "", "UNKNOWN"}:
            return
        lt_str = str(logon_type).strip()
        if lt_str in {"2", "7", "10", "11"}:
            u_lower = raw.lower()
            if not raw.endswith("$") and not any(
                u_lower.startswith(prefix)
                for prefix in ("system", "local service", "network service", "dwm-", "umfd-")
            ):
                self._last_interactive_account[(host or "LOCALHOST").strip().upper()] = raw

    def get_last_interactive_account(self, host: str) -> str | None:
        return self._last_interactive_account.get((host or "LOCALHOST").strip().upper())

    def resolve_user(
        self,
        event_id: int,
        raw_target_user: str,
        subject_user: str,
        host: str,
        logon_type: str | int = "",
    ) -> tuple[str, str]:
        """
        Returns (resolved_user, user_resolution) where user_resolution is 'direct' or 'inferred'.
        """
        host_key = (host or "LOCALHOST").strip().upper()
        raw = (raw_target_user or "").strip()
        is_missing = not raw or raw in {"-", "", "UNKNOWN"}

        if event_id == 4624 and not is_missing:
            self.record_interactive_logon(host_key, raw, logon_type)

        if not is_missing:
            return raw, "direct"

        # 1. Per-host last interactive account
        if host_key in self._last_interactive_account:
            return self._last_interactive_account[host_key], "inferred"

        # 2. SubjectUserName if not machine ($) and not SYSTEM
        subj = (subject_user or "").strip()
        subj_lower = subj.lower()
        if (
            subj
            and subj not in {"-", "", "UNKNOWN"}
            and not subj.endswith("$")
            and not any(
                subj_lower.startswith(p)
                for p in ("system", "local service", "network service", "dwm-", "umfd-")
            )
        ):
            return subj, "inferred"

        # 3. Current console user
        try:
            console_user = os.getenv("USERNAME") or getpass.getuser()
        except Exception:
            console_user = "SYSTEM"
        if console_user and console_user not in {"-", ""}:
            return console_user, "inferred"

        return "UNKNOWN", "inferred"


global_user_resolver = UserResolver()


def resolve_failure_reason(status: str, sub_status: str) -> str:
    return global_user_resolver.get_failure_reason(status, sub_status)


def resolve_user(
    event_id: int,
    raw_target_user: str,
    subject_user: str,
    host: str,
    logon_type: str | int = "",
) -> tuple[str, str]:
    return global_user_resolver.resolve_user(event_id, raw_target_user, subject_user, host, logon_type)
