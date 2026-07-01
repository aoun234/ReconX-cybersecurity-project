"""
ReconX - Async Worker & Thread Pool
"""
from __future__ import annotations
import asyncio
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Coroutine, Optional

from core.logger import get_logger

logger = get_logger("worker")


class AsyncWorker(threading.Thread):
    """Runs an asyncio event loop in a background thread for GUI integration."""

    def __init__(self, max_workers: int = 50):
        super().__init__(daemon=True, name="ReconX-AsyncWorker")
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._ready = threading.Event()
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="reconx-pool")
        self.start()
        self._ready.wait(timeout=5)

    def run(self) -> None:
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        self._loop.set_default_executor(self._executor)
        self._ready.set()
        logger.debug("Async event loop started")
        self._loop.run_forever()

    def submit(self, coro: Coroutine) -> asyncio.Future:
        """Submit a coroutine to the background loop. Returns a Future."""
        if self._loop is None or not self._loop.is_running():
            raise RuntimeError("Async worker loop is not running")
        return asyncio.run_coroutine_threadsafe(coro, self._loop)

    def stop(self) -> None:
        if self._loop and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)
        self._executor.shutdown(wait=False)
        logger.debug("Async worker stopped")


class RateLimiter:
    """Token-bucket rate limiter for async operations."""

    def __init__(self, rate: float = 10.0, burst: int = 20):
        self._rate = rate
        self._burst = burst
        self._tokens = float(burst)
        self._last = asyncio.get_event_loop().time() if self._is_loop_running() else 0.0
        self._lock = asyncio.Lock()

    @staticmethod
    def _is_loop_running() -> bool:
        try:
            return asyncio.get_event_loop().is_running()
        except RuntimeError:
            return False

    async def acquire(self) -> None:
        async with self._lock:
            now = asyncio.get_event_loop().time()
            elapsed = now - self._last
            self._last = now
            self._tokens = min(self._burst, self._tokens + elapsed * self._rate)
            if self._tokens < 1:
                sleep_time = (1 - self._tokens) / self._rate
                await asyncio.sleep(sleep_time)
                self._tokens = 0
            else:
                self._tokens -= 1


class ScanCancelledException(Exception):
    """Raised when a scan is cancelled."""
    pass


class ProgressTracker:
    """Thread-safe progress tracking."""

    def __init__(self, total: int):
        self._total = max(1, total)
        self._done = 0
        self._lock = threading.Lock()

    def increment(self, n: int = 1) -> float:
        with self._lock:
            self._done = min(self._done + n, self._total)
            return self._done / self._total * 100

    @property
    def percent(self) -> float:
        with self._lock:
            return self._done / self._total * 100

    @property
    def done(self) -> int:
        with self._lock:
            return self._done
