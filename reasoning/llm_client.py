"""
reasoning/llm_client.py

Provider-agnostic HTTP LLM client for Groq and OpenRouter.
Reads environment variables (LLM_PROVIDER, GROQ_API_KEY, OPENROUTER_API_KEY)
and performs OpenAI-compatible chat completion requests.

Design decisions:
- Plain requests are used to keep dependencies light and swappable.
- Exponential backoff retry once on any connection failure or non-2xx response.
- Suppresses raising errors; instead, returns (None, error_reason) to allow the
  Narrative Counterfactual Engine to fall back to deterministic offline rules gracefully.
"""

from __future__ import annotations

import os
import time
import requests
from dotenv import load_dotenv

# Ensure environment variables are loaded
load_dotenv()

# Default settings matching requirement constraints
TIMEOUT_SEC = 15.0
MAX_TOKENS = 2048
TEMPERATURE = 0.2


def send_chat_completion(
    messages: list[dict[str, str]],
    temperature: float = TEMPERATURE,
    max_tokens: int = MAX_TOKENS
) -> tuple[str | None, str | None]:
    """
    Sends a chat completion request to the configured LLM provider.
    Returns:
        (response_text, None) if successful.
        (None, error_reason) if it failed or is unconfigured.
    """
    # 1. Read provider configuration fresh from the environment
    llm_provider = os.getenv("LLM_PROVIDER", "groq").lower()
    groq_api_key = os.getenv("GROQ_API_KEY", "")
    openrouter_api_key = os.getenv("OPENROUTER_API_KEY", "")

    if llm_provider == "openrouter":
        url = "https://openrouter.ai/api/v1/chat/completions"
        model = "meta-llama/llama-3.3-70b-instruct"
        api_key = openrouter_api_key
        if not api_key:
            return None, "OpenRouter API key (OPENROUTER_API_KEY) is not set in environment."
    else:
        # Default to Groq
        url = "https://api.groq.com/openai/v1/chat/completions"
        model = "openai/gpt-oss-120b"
        api_key = groq_api_key
        if not api_key:
            return None, "Groq API key (GROQ_API_KEY) is not set in environment."

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json"
    }

    # If OpenRouter is used, recommended headers include HTTP-Referer and X-Title
    if llm_provider == "openrouter":
        headers["HTTP-Referer"] = "https://github.com/google/agentsoc"
        headers["X-Title"] = "AgentSOC"

    payload = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens
    }

    # 2. Execute request with retry policy
    # Retry once with exponential backoff (1s delay)
    attempts = 2
    last_error = "Unknown error"

    for attempt in range(1, attempts + 1):
        try:
            response = requests.post(
                url,
                headers=headers,
                json=payload,
                timeout=TIMEOUT_SEC
            )

            if response.status_code == 200:
                data = response.json()
                choices = data.get("choices", [])
                if choices:
                    content = choices[0].get("message", {}).get("content", "")
                    return content, None
                else:
                    last_error = f"Response carried no choices: {response.text}"
            else:
                last_error = f"HTTP {response.status_code}: {response.text}"

        except requests.exceptions.RequestException as e:
            last_error = f"Network/Request Exception: {str(e)}"

        if attempt < attempts:
            # Backoff for 1.0 second before retrying
            time.sleep(1.0)

    return None, f"LLM request failed after {attempts} attempts. Last error: {last_error}"


if __name__ == "__main__":
    # Small test module
    current_provider = os.getenv("LLM_PROVIDER", "groq").lower()
    current_groq_key = os.getenv("GROQ_API_KEY", "")
    current_openrouter_key = os.getenv("OPENROUTER_API_KEY", "")

    print(f"Configured LLM_PROVIDER: {current_provider}")
    print(f"GROQ_API_KEY presence: {bool(current_groq_key)}")
    print(f"OPENROUTER_API_KEY presence: {bool(current_openrouter_key)}")

    if current_groq_key or current_openrouter_key:
        print("Testing live chat completion...")
        test_messages = [
            {"role": "system", "content": "You are a helpful assistant."},
            {"role": "user", "content": "Respond with the word 'ACK'."}
        ]
        res, err = send_chat_completion(test_messages)
        if err:
            print(f"Failed: {err}")
        else:
            print(f"Success response: '{res}'")
    else:
        print("No API keys found. Live test skipped.")
