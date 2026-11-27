"""
reasoning/rate_limiter.py

Global thread-safe rate limiter and background queue worker for AgentSOC LLM integration.
Enforces TPM/RPM limits, prevents UI/ingestion blocking, and implements debouncing.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import os
import time
import threading
from typing import Callable, Any, Optional

DEFAULT_TPM = 6000.0
DEFAULT_RPM = 20.0
DEFAULT_DEBOUNCE_SEC = 30.0
DEFAULT_WORKERS = 4


class TokenBucketLimiter:
    """Thread-safe token bucket rate limiter for TPM (tokens/min) and RPM (requests/min)."""

    def __init__(self, tpm: float | None = None, rpm: float | None = None) -> None:
        self.tpm = float(os.getenv("AGENTSOC_LLM_TPM", str(tpm or DEFAULT_TPM)))
        self.rpm = float(os.getenv("AGENTSOC_LLM_RPM", str(rpm or DEFAULT_RPM)))
        self.tokens = self.tpm
        self.requests = self.rpm
        self.last_update = time.time()
        self.lock = threading.Lock()

    def _replenish(self, now: float) -> None:
        elapsed = now - self.last_update
        if elapsed <= 0:
            return
        self.tokens = min(self.tpm, self.tokens + elapsed * (self.tpm / 60.0))
        self.requests = min(self.rpm, self.requests + elapsed * (self.rpm / 60.0))
        self.last_update = now

    def acquire(self, estimated_tokens: int) -> bool:
        """Non-blocking attempt to acquire rate limit budget."""
        with self.lock:
            now = time.time()
            self._replenish(now)
            if self.requests >= 1.0 and self.tokens >= estimated_tokens:
                self.requests -= 1.0
                self.tokens -= estimated_tokens
                return True
            return False

    def wait_and_acquire(self, estimated_tokens: int, timeout: float = 15.0) -> bool:
        """Blocking wait until budget is available or timeout expires."""
        start = time.time()
        while time.time() - start < timeout:
            with self.lock:
                now = time.time()
                self._replenish(now)
                if self.requests >= 1.0 and self.tokens >= estimated_tokens:
                    self.requests -= 1.0
                    self.tokens -= estimated_tokens
                    return True
                req_wait = (1.0 - self.requests) / (self.rpm / 60.0) if self.requests < 1.0 else 0
                tok_wait = (estimated_tokens - self.tokens) / (self.tpm / 60.0) if self.tokens < estimated_tokens else 0
                wait_sec = max(req_wait, tok_wait, 0.1)
            time.sleep(min(wait_sec, 0.5))
        return False


class IncidentDebouncer:
    """Debounces repeated LLM calls for the same incident within 10s."""

    def __init__(self, window_seconds: float = DEFAULT_DEBOUNCE_SEC) -> None:
        self.window = window_seconds
        self.lock = threading.Lock()
        # iid -> dict(time: float, count: int, flags: set[str], reasoning: Any)
        self._cache: dict[str, dict] = {}

    def should_call_llm(self, iid: str, event_count: int, flags: list[str]) -> tuple[bool, Optional[dict]]:
        """
        Returns (allow_call, last_reasoning_if_debounced).
        Bypasses debounce if event count crosses threshold (e.g. multiple of 5) or new flag appears.
        """
        with self.lock:
            entry = self._cache.get(iid)
            now = time.time()
            if not entry:
                return True, None

            last_time = entry["time"]
            last_count = entry["count"]
            last_flags = entry["flags"]
            last_reasoning = entry["reasoning"]

            new_flags = set(flags) - last_flags
            count_crossed = (event_count >= 3 and last_count < 3) or (event_count >= 5 and last_count < 5)

            if new_flags or count_crossed or (now - last_time >= self.window):
                return True, None

            # Debounced: return cached reasoning marked stale
            stale_copy = dict(last_reasoning) if isinstance(last_reasoning, dict) else last_reasoning
            if isinstance(stale_copy, dict):
                stale_copy["stale"] = True
            return False, stale_copy

    def record_llm_call(self, iid: str, event_count: int, flags: list[str], reasoning: Any) -> None:
        with self.lock:
            self._cache[iid] = {
                "time": time.time(),
                "count": event_count,
                "flags": set(flags),
                "reasoning": reasoning,
            }


class LLMBackgroundWorker:
    """Multi-worker background dispatcher with priority queue (max size 200, drop lowest risk first)."""

    def __init__(
        self,
        limiter: TokenBucketLimiter,
        max_queue: int = 200,
        max_workers: int | None = None,
    ) -> None:
        self.limiter = limiter
        self.max_queue = max_queue
        self.max_workers = max(1, int(os.getenv("AGENTSOC_LLM_WORKERS", str(max_workers or DEFAULT_WORKERS))))
        self.queue: list[dict] = []
        self.lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._slots = threading.Semaphore(self.max_workers)
        self._executor: Optional[ThreadPoolExecutor] = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._slots = threading.Semaphore(self.max_workers)
        self._executor = ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="agentsoc-llm")
        self._thread = threading.Thread(target=self._run, daemon=True, name="agentsoc-llm-worker")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = None

    def submit(self, eio: dict, callback: Callable[[Any], None]) -> None:
        """Submit an EIO for asynchronous LLM reasoning. Drops lowest risk item if full."""
        risk = float(eio.get("risk_indicators", {}).get("confidence_of_flags") or 0.0)
        with self.lock:
            if len(self.queue) >= self.max_queue:
                # Drop lowest risk item
                self.queue.sort(key=lambda x: x["priority"])
                self.queue.pop(0)
            self.queue.append({"priority": risk, "eio": eio, "callback": callback})
            # Highest risk first
            self.queue.sort(key=lambda x: x["priority"], reverse=True)

    def _process_item(self, item: dict) -> None:
        from reasoning.pipeline import run_reasoning, run_deterministic_reasoning
        from reasoning.nce import serialize_eio_for_llm

        try:
            eio = item["eio"]
            cb = item["callback"]
            prompt_str = serialize_eio_for_llm(eio)
            est_tokens = int(len(prompt_str) / 4 + 600)

            acquired = self.limiter.wait_and_acquire(est_tokens, timeout=5.0)
            try:
                if acquired:
                    reasoning = run_reasoning(eio)
                else:
                    reasoning = run_deterministic_reasoning(eio, reason="RATE_LIMITED")
                if cb:
                    cb(reasoning)
            except Exception:
                try:
                    reasoning = run_deterministic_reasoning(eio, reason="RATE_LIMITED")
                    if cb:
                        cb(reasoning)
                except Exception:
                    pass
        finally:
            self._slots.release()

    def _run(self) -> None:
        while not self._stop.is_set():
            if not self._slots.acquire(timeout=0.15):
                continue

            item = None
            with self.lock:
                if self.queue:
                    item = self.queue.pop(0)

            if item is None:
                self._slots.release()
                time.sleep(0.1)
                continue

            if self._executor is not None and not self._stop.is_set():
                self._executor.submit(self._process_item, item)
            else:
                self._slots.release()


global_limiter = TokenBucketLimiter()
global_debouncer = IncidentDebouncer()
global_llm_worker = LLMBackgroundWorker(global_limiter)
