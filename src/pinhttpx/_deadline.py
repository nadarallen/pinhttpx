"""Wall-clock request deadline and context-variable propagation."""

from __future__ import annotations

import time
from collections.abc import Iterator, MutableMapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from pinhttpx._errors import TotalTimeoutError
from pinhttpx._policy import Policy

__all__ = [
    "DEADLINE_EXTENSION",
    "Deadline",
    "current_deadline",
    "resolve_deadline",
    "use_deadline",
]

DEADLINE_EXTENSION = "pinhttpx.deadline"

_CURRENT_DEADLINE: ContextVar[Deadline | None] = ContextVar("pinhttpx_deadline", default=None)


@dataclass(frozen=True, slots=True)
class Deadline:
    """Monotonic wall-clock deadline shared across a logical request and its redirects."""

    expires_at: float | None
    timeout: float | None

    @classmethod
    def start(cls, timeout: float | None) -> Deadline:
        """Start a deadline expiring after ``timeout`` seconds, or unbounded when ``None``."""
        if timeout is None:
            return cls(expires_at=None, timeout=None)
        return cls(expires_at=time.monotonic() + timeout, timeout=float(timeout))

    def remaining(self) -> float | None:
        """Return remaining seconds (clamped to ``>= 0.0``), or ``None`` if unbounded."""
        if self.expires_at is None:
            return None
        return max(0.0, self.expires_at - time.monotonic())

    def expired(self) -> bool:
        """Return ``True`` once the monotonic clock reaches or passes ``expires_at``."""
        return self.expires_at is not None and time.monotonic() >= self.expires_at

    def clamp(self, timeout: float | None) -> float | None:
        """Return ``min(timeout, remaining())``, treating ``None`` on either side as unbounded."""
        rem = self.remaining()
        if rem is None:
            return timeout
        if timeout is None:
            return rem
        return min(timeout, rem)

    def check(self) -> None:
        """Raise ``TotalTimeoutError`` if this deadline has expired."""
        if self.expired():
            raise TotalTimeoutError(
                f"total_timeout of {self.timeout}s exceeded",
                timeout=self.timeout,
            )


def current_deadline() -> Deadline | None:
    """Return the active ``Deadline`` from the current context, or ``None``."""
    return _CURRENT_DEADLINE.get()


@contextmanager
def use_deadline(d: Deadline | None) -> Iterator[None]:
    """Bind ``d`` as the active deadline for the duration of the ``with`` block."""
    token = _CURRENT_DEADLINE.set(d)
    try:
        yield
    finally:
        _CURRENT_DEADLINE.reset(token)


def resolve_deadline(policy: Policy, extensions: MutableMapping[str, Any]) -> Deadline:
    """Return the active context deadline, else ``extensions`` entry, else start and store one."""
    active = current_deadline()
    if active is not None:
        return active
    existing = extensions.get(DEADLINE_EXTENSION)
    if isinstance(existing, Deadline):
        return existing
    deadline = Deadline.start(policy.total_timeout)
    extensions[DEADLINE_EXTENSION] = deadline
    return deadline
