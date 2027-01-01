"""Per-provider circuit breaker: closed -> open -> half-open -> closed/open.

Failures are consecutive provider outages (timeouts, network errors, 5xx, invalid
responses). Authentication, validation and rate-limit results do not trip the breaker.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Callable


class CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass
class BreakerDecision:
    allowed: bool
    state: str
    retry_after_seconds: float = 0.0


@dataclass
class _Circuit:
    state: CircuitState = CircuitState.CLOSED
    consecutive_failures: int = 0
    opened_at: float | None = None
    half_open_started_at: float | None = None
    half_open_in_flight: int = 0
    total_failures: int = 0
    total_successes: int = 0
    total_opens: int = 0


class CircuitBreaker:
    """In-memory breaker keyed by provider key (one shared instance per process)."""

    def __init__(
        self,
        failure_threshold: int = 5,
        cooldown_seconds: float = 60.0,
        half_open_max_calls: int = 1,
        clock: Callable[[], float] | None = None,
        on_state_change: Callable[[str, str, str], None] | None = None,
    ) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.cooldown_seconds = max(0.0, float(cooldown_seconds))
        self.half_open_max_calls = max(1, int(half_open_max_calls))
        self._clock = clock or time.monotonic
        self._circuits: dict[str, _Circuit] = {}
        self._lock = threading.Lock()
        self._on_state_change = on_state_change

    def _get(self, key: str) -> _Circuit:
        circuit = self._circuits.get(key)
        if circuit is None:
            circuit = _Circuit()
            self._circuits[key] = circuit
        return circuit

    def _transition(self, key: str, circuit: _Circuit, new_state: CircuitState) -> None:
        old = circuit.state
        circuit.state = new_state
        if new_state == CircuitState.OPEN:
            circuit.total_opens += 1
            circuit.opened_at = self._clock()
            circuit.half_open_in_flight = 0
        elif new_state == CircuitState.CLOSED:
            circuit.opened_at = None
            circuit.half_open_in_flight = 0
            circuit.half_open_started_at = None
        elif new_state == CircuitState.HALF_OPEN:
            circuit.half_open_in_flight = 0
            circuit.half_open_started_at = self._clock()
        if old != new_state and self._on_state_change is not None:
            try:
                self._on_state_change(key, old.value, new_state.value)
            except Exception:  # noqa: BLE001 - observers must not break lookups
                pass

    def allow(self, key: str) -> BreakerDecision:
        with self._lock:
            circuit = self._get(key)
            now = self._clock()
            if circuit.state == CircuitState.CLOSED:
                return BreakerDecision(True, circuit.state.value)
            if circuit.state == CircuitState.OPEN:
                opened_at = circuit.opened_at if circuit.opened_at is not None else now
                elapsed = now - opened_at
                if elapsed < self.cooldown_seconds:
                    return BreakerDecision(
                        False,
                        circuit.state.value,
                        retry_after_seconds=round(self.cooldown_seconds - elapsed, 3),
                    )
                self._transition(key, circuit, CircuitState.HALF_OPEN)
            # half-open
            half_open_started_at = circuit.half_open_started_at if circuit.half_open_started_at is not None else now
            elapsed_half = now - half_open_started_at
            if elapsed_half >= self.cooldown_seconds and circuit.half_open_in_flight == 0:
                circuit.half_open_started_at = now
            if circuit.half_open_in_flight < self.half_open_max_calls:
                circuit.half_open_in_flight += 1
                return BreakerDecision(True, circuit.state.value)
            return BreakerDecision(False, circuit.state.value, retry_after_seconds=1.0)

    def record_success(self, key: str) -> None:
        with self._lock:
            circuit = self._get(key)
            circuit.total_successes += 1
            circuit.consecutive_failures = 0
            if circuit.state == CircuitState.HALF_OPEN:
                circuit.half_open_in_flight = max(0, circuit.half_open_in_flight - 1)
                self._transition(key, circuit, CircuitState.CLOSED)
            # closed: stay closed; open with a late success is ignored (probe gates recovery)

    def record_failure(self, key: str) -> None:
        with self._lock:
            circuit = self._get(key)
            circuit.total_failures += 1
            circuit.consecutive_failures += 1
            if circuit.state == CircuitState.HALF_OPEN:
                circuit.half_open_in_flight = max(0, circuit.half_open_in_flight - 1)
                self._transition(key, circuit, CircuitState.OPEN)
                return
            if circuit.state == CircuitState.CLOSED:
                if circuit.consecutive_failures >= self.failure_threshold:
                    self._transition(key, circuit, CircuitState.OPEN)

    def state(self, key: str) -> str:
        with self._lock:
            circuit = self._circuits.get(key)
            return circuit.state.value if circuit is not None else CircuitState.CLOSED.value

    def consecutive_failures(self, key: str) -> int:
        with self._lock:
            circuit = self._circuits.get(key)
            return circuit.consecutive_failures if circuit is not None else 0

    def snapshot(self) -> dict[str, dict[str, object]]:
        with self._lock:
            return {
                key: {
                    "state": circuit.state.value,
                    "consecutive_failures": circuit.consecutive_failures,
                    "total_failures": circuit.total_failures,
                    "total_successes": circuit.total_successes,
                    "total_opens": circuit.total_opens,
                }
                for key, circuit in self._circuits.items()
            }

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._circuits.clear()
            else:
                self._circuits.pop(key, None)


__all__ = ["BreakerDecision", "CircuitBreaker", "CircuitState"]
