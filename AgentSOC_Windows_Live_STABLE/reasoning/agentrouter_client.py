"""
reasoning/agentrouter_client.py

AgentRouter MCP client and specialist orchestration layer for AgentSOC.
Provides direct integration between the AgentSOC backend and AgentRouter
over standard Streamable HTTP MCP (JSON-RPC 2.0).

Replaces direct LLM provider calls (Groq, xAI, OpenAI, OpenRouter) with
delegation to AgentRouter's specialist agent pool.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from typing import Any, Optional
import requests
from dotenv import load_dotenv

logger = logging.getLogger("agentsoc.agentrouter")

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
load_dotenv(os.path.join(PROJECT_ROOT, ".env"))

# Canonical Streamable HTTP MCP endpoint for AgentRouter
DEFAULT_AGENTROUTER_URL = "https://www.agent-router.org/mcp"
DEFAULT_TIMEOUT = 65.0

# Circuit breaker state
_circuit_breaker_until: float = 0.0
_circuit_breaker_reason: str = ""

# Threat intelligence cache (IP/domain -> result) to minimize redundant calls
_threat_intel_cache: dict[str, dict] = {}

# Last known connection status for the AgentSOC UI dashboard
_last_status = {
    "state": "disconnected",
    "provider": "agentrouter",
    "model": "AgentRouter Specialist Pool (27 tools)",
    "detail": "AgentRouter has not been contacted yet.",
    "last_call": None,
    "tools_count": 0,
}


def reset_circuit_breaker() -> None:
    """Reset circuit breaker state."""
    global _circuit_breaker_until, _circuit_breaker_reason
    _circuit_breaker_until = 0.0
    _circuit_breaker_reason = ""


def _set_status(state: str, detail: str, tools_count: int = 0) -> None:
    global _last_status
    _last_status = {
        "state": state,
        "provider": "agentrouter",
        "model": "AgentRouter Specialist Pool",
        "detail": detail,
        "last_call": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "tools_count": tools_count or _last_status.get("tools_count", 0),
    }


def get_agentrouter_status() -> dict:
    """Return safe connection status without exposing credentials."""
    api_key = os.getenv("AGENTROUTER_API_KEY", "").strip()
    status = dict(_last_status)
    if not api_key:
        status["state"] = "disconnected"
        status["detail"] = "AGENTROUTER_API_KEY is not configured in environment."
    return status


def probe_agentrouter_connection() -> dict:
    """Verify live connectivity and authentication with AgentRouter MCP server."""
    api_key = os.getenv("AGENTROUTER_API_KEY", "").strip()
    url = os.getenv("AGENTROUTER_URL", DEFAULT_AGENTROUTER_URL).strip()

    if not api_key:
        _set_status("disconnected", "AGENTROUTER_API_KEY is not configured.")
        return get_agentrouter_status()

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {},
    }

    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=10.0)
        if resp.status_code == 200:
            data = resp.json()
            tools = data.get("result", {}).get("tools", [])
            _set_status(
                "connected",
                f"AgentRouter MCP connected successfully ({len(tools)} specialist tools available).",
                tools_count=len(tools),
            )
        elif resp.status_code == 401 or resp.status_code == 403:
            _set_status("disconnected", f"Authentication failed: HTTP {resp.status_code}.")
        elif resp.status_code == 429:
            _set_status("rate_limited", "Rate limit exceeded on AgentRouter endpoint.")
        else:
            _set_status("disconnected", f"Endpoint returned HTTP {resp.status_code}.")
    except Exception as exc:
        _set_status("disconnected", f"Connection error: {exc}")

    return get_agentrouter_status()


class AgentRouterClient:
    """
    Centralized client for invoking AgentRouter MCP tools and orchestrating
    investigations across specialist agents.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
    ):
        self.api_key = api_key or os.getenv("AGENTROUTER_API_KEY", "").strip()
        self.base_url = base_url or os.getenv("AGENTROUTER_URL", DEFAULT_AGENTROUTER_URL).strip()
        self.timeout = timeout
        self._request_id = 0

    def _next_id(self) -> int:
        self._request_id += 1
        return self._request_id

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        timeout: Optional[float] = None,
    ) -> tuple[dict | None, str | None]:
        """
        Invokes an MCP tool on AgentRouter via JSON-RPC 2.0 tools/call.
        Returns:
            (result_dict, None) on success
            (None, error_message) on failure or circuit breaker trip
        """
        global _circuit_breaker_until, _circuit_breaker_reason

        if not self.api_key:
            return None, "AGENTROUTER_API_KEY is not configured in environment."

        now = time.time()
        if now < _circuit_breaker_until:
            wait_left = _circuit_breaker_until - now
            return None, f"RATE_LIMITED: AgentRouter circuit breaker active ({_circuit_breaker_reason}). Retry in {wait_left:.1f}s."

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        payload = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments,
            },
        }

        req_timeout = timeout or self.timeout
        try:
            resp = requests.post(
                self.base_url,
                headers=headers,
                json=payload,
                timeout=req_timeout,
            )

            if resp.status_code == 200:
                data = resp.json()
                if "error" in data:
                    err = data["error"]
                    err_msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
                    return None, f"AgentRouter JSON-RPC error: {err_msg}"

                result = data.get("result", {})
                _set_status("connected", "Tool call succeeded.")
                return result, None

            if resp.status_code == 429:
                _circuit_breaker_until = time.time() + 15.0
                _circuit_breaker_reason = "HTTP 429 Rate Limited"
                _set_status("rate_limited", "AgentRouter rate limit exceeded.")
                return None, "RATE_LIMITED: AgentRouter HTTP 429 rate limit exceeded."

            return None, f"AgentRouter returned HTTP {resp.status_code}: {resp.text[:200]}"

        except requests.exceptions.Timeout:
            return None, f"Timeout after {req_timeout}s contacting AgentRouter tool '{tool_name}'."
        except requests.exceptions.RequestException as exc:
            return None, f"Connection failed to AgentRouter: {exc}"

    def poll_task(
        self,
        task_id: str,
        max_wait_seconds: float = 30.0,
        interval: float = 5.0,
    ) -> tuple[str | None, str | None]:
        """
        Polls an asynchronous platform agent task using wait_for_task.
        Returns:
            (completed_text, None) if finished
            (None, status_or_error) if still running or failed
        """
        start = time.time()
        while time.time() - start < max_wait_seconds:
            res, err = self.call_tool(
                "wait_for_task",
                {"task_id": task_id, "max_wait_seconds": interval},
                timeout=interval + 5.0,
            )
            if err:
                return None, err

            if res:
                content = res.get("content", [])
                text = content[0].get("text", "") if content else ""
                if bool(res.get("isError")):
                    return None, text.strip() or "wait_for_task returned an error."
                if "TIMEOUT:" not in text and "STATUS: RUNNING" not in text:
                    return text, None

            time.sleep(1.0)

        return None, f"Task {task_id} still running after {max_wait_seconds}s timeout."

    def check_threat_intel(self, indicator: str) -> Optional[str]:
        """
        Queries threat intelligence specialist (PG1 via a2a_call_agent) for an IP or domain.
        Caches results to avoid duplicate lookups.
        """
        if not indicator or indicator in _threat_intel_cache:
            return _threat_intel_cache.get(indicator, {}).get("summary")

        # Skip private/internal hosts
        if any(indicator.startswith(p) for p in ["10.", "192.168.", "172.16.", "127.", "ws-", "srv-", "dc-", "localhost"]):
            return None

        args = {
            "agent_url": "https://pg1-ai-agent.vercel.app/api/a2a",
            "message": f"check_hostname_reputation for {indicator}",
            "timeout_seconds": 12,
        }
        res, err = self.call_tool("a2a_call_agent", args, timeout=15.0)
        if res:
            content = res.get("content", [])
            text = content[0].get("text", "") if content else ""
            summary = text.strip()[:300]
            _threat_intel_cache[indicator] = {"summary": summary, "timestamp": time.time()}
            return summary
        return None

    def delegate_reasoning(
        self,
        serialized_incident: str,
        system_prompt: str,
        preferred_agent: str = "reasoningdelegationlow",
    ) -> tuple[str | None, str | None]:
        """
        Delegates security reasoning and hypothesis generation to an AgentRouter specialist agent.
        Tries preferred specialist agent, falls back to alternative if unavailable.
        """
        task_prompt = f"{system_prompt}\n\nINCIDENT TELEMETRY DATA:\n{serialized_incident}"

        # Schema mappings for specialist agents
        agent_args: dict[str, dict[str, Any]] = {
            "reasoningdelegationlow": {"payload": {"task": task_prompt}},
            "firstprinciplesanalyst": {"payload": {"task_description": task_prompt}},
            "softwareengineeringexpert": {"payload": {"task_desciption": task_prompt}},
            "constructivecritic": {"payload": {"approache/strategie": task_prompt}},
        }

        # Failover chain so a single slow/unavailable agent does not force immediate fallback
        failover_map = {
            "reasoningdelegationlow": ["reasoningdelegationlow", "firstprinciplesanalyst"],
            "firstprinciplesanalyst": ["firstprinciplesanalyst", "reasoningdelegationlow"],
            "softwareengineeringexpert": ["softwareengineeringexpert", "firstprinciplesanalyst"],
        }
        candidates = failover_map.get(preferred_agent, [preferred_agent, "reasoningdelegationlow"])
        call_timeout = max(self.timeout, 65.0)
        last_err = None

        for agent_name in candidates:
            payload = agent_args.get(agent_name, {"payload": {"task": task_prompt}})
            res, err = self.call_tool(agent_name, payload, timeout=call_timeout)

            if err:
                last_err = err
                if "RATE_LIMITED" in err or "not configured" in err:
                    break
                continue

            if res:
                content = res.get("content", [])
                text = content[0].get("text", "") if content else ""
                is_err = bool(res.get("isError")) or text.lstrip().startswith("Error starting task:")
                if is_err:
                    last_err = text.strip() or f"AgentRouter tool '{agent_name}' returned an error."
                    _set_status("disconnected", last_err)
                    if "deactivated" in last_err.lower() or "unauthorized" in last_err.lower() or "invalid api key" in last_err.lower():
                        break
                    continue

                # Check if platform returned an async task ID
                m = re.search(r"TASK_ID:\s*([a-f0-9\-]+)", text)
                if m and "STATUS: RUNNING" in text:
                    task_id = m.group(1)
                    # Poll task with sufficient window for container agents
                    completed_text, poll_err = self.poll_task(task_id, max_wait_seconds=90.0, interval=20.0)
                    if completed_text:
                        return completed_text, None
                    last_err = f"AgentRouter specialist '{agent_name}' queued async task {task_id} ({poll_err or 'still processing'})."
                    continue

                if text:
                    return text, None

        return None, last_err or f"AgentRouter specialist '{preferred_agent}' returned empty response."


# Global singleton instance
agentrouter_client = AgentRouterClient()
