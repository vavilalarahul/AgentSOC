"""
reasoning/llm_client.py

AgentRouter-first AI orchestration client for AgentSOC.
Direct provider integrations (Groq, xAI, OpenAI, OpenRouter) are deprecated and disabled.
All AI-based reasoning, hypothesis generation, and investigation tasks are routed
exclusively through AgentRouter's specialist agent pool.
"""

from __future__ import annotations

import logging
import os
import time
from dotenv import load_dotenv

from reasoning.agentrouter_client import (
    agentrouter_client,
    get_agentrouter_status,
    probe_agentrouter_connection,
    reset_circuit_breaker as reset_ar_circuit_breaker,
)

logger = logging.getLogger("agentsoc.llm_client")

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
load_dotenv(os.path.join(PROJECT_ROOT, ".env"))

TIMEOUT_SEC = 25.0
MAX_TOKENS = 600
TEMPERATURE = 0.2

# Maintain local status dictionary for tracking
_last_llm_status = {
    "state": "disconnected",
    "provider": "agentrouter",
    "model": "AgentRouter Specialist Pool (27 tools)",
    "detail": "AgentRouter has not been contacted yet.",
    "last_call": None,
}


def reset_circuit_breaker(provider: str | None = None) -> None:
    """Reset the circuit breaker for testing or after wait expiry."""
    reset_ar_circuit_breaker()


def _set_llm_status(state: str, provider: str, model: str, detail: str) -> None:
    global _last_llm_status
    _last_llm_status = {
        "state": state,
        "provider": provider,
        "model": model,
        "detail": detail,
        "last_call": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }


def mark_llm_fallback(detail: str) -> None:
    """Mark the last reasoning attempt as using the deterministic fallback path."""
    state = "rate_limited" if "RATE_LIMITED" in str(detail).upper() else "fallback"
    _set_llm_status(
        state=state,
        provider="agentrouter",
        model="AgentRouter Specialist Pool",
        detail=str(detail),
    )


def get_llm_status() -> dict:
    """Return safe, UI-facing AgentRouter state without exposing credentials."""
    status = get_agentrouter_status()
    # Merge with local status detail if available
    local_state = _last_llm_status.get("state")
    if local_state in {"fallback", "rate_limited"}:
        status["state"] = local_state
        status["detail"] = _last_llm_status.get("detail", status["detail"])
    return status


def probe_llm_connection() -> dict:
    """Check AgentRouter authentication/connectivity without generating a full investigation."""
    status = probe_agentrouter_connection()
    _set_llm_status(
        state=status.get("state", "disconnected"),
        provider="agentrouter",
        model=status.get("model", "AgentRouter Specialist Pool"),
        detail=status.get("detail", ""),
    )
    return status


def send_chat_completion(
    messages: list[dict[str, str]],
    temperature: float = TEMPERATURE,
    max_tokens: int = MAX_TOKENS,
    preferred_agent: str = "firstprinciplesanalyst",
) -> tuple[str | None, str | None]:
    """
    Routes chat completion / reasoning requests through AgentRouter's specialist agent pool.
    Direct LLM providers (Groq, xAI, OpenAI, OpenRouter) are strictly disabled.

    Returns:
        (response_text, None) if successful.
        (None, error_reason) if it failed, is rate limited, or is unconfigured.
    """
    api_key = os.getenv("AGENTROUTER_API_KEY", "").strip()
    if not api_key:
        err = "AGENTROUTER_API_KEY is not configured in environment. Direct LLMs are disabled."
        mark_llm_fallback(err)
        return None, err

    system_prompt = ""
    user_content = ""
    for msg in messages:
        role = msg.get("role")
        content = msg.get("content", "")
        if role == "system":
            system_prompt += f"{content}\n"
        elif role == "user":
            user_content += f"{content}\n"

    try:
        response_text, err = agentrouter_client.delegate_reasoning(
            serialized_incident=user_content,
            system_prompt=system_prompt,
            preferred_agent=preferred_agent,
        )

        if response_text:
            _set_llm_status(
                state="connected",
                provider="agentrouter",
                model=f"AgentRouter ({preferred_agent})",
                detail="Specialist agent reasoning received successfully.",
            )
            return response_text, None

        mark_llm_fallback(f"AgentRouter specialist delegation failed: {err}")
        return None, err or "AgentRouter specialist returned empty response."

    except Exception as exc:
        err = f"AgentRouter delegation exception: {exc}"
        mark_llm_fallback(err)
        return None, err


if __name__ == "__main__":
    print("AgentRouter LLM Client status:", get_llm_status())
    print("Probing connection...")
    print("Probe result:", probe_llm_connection())
