from __future__ import annotations

import threading
import time
from dataclasses import dataclass

import anyio
import pytest

from pinhttpx import Policy, TotalTimeoutError
from pinhttpx._deadline import (
    DEADLINE_EXTENSION,
    Deadline,
    current_deadline,
    resolve_deadline,
    use_deadline,
)


@dataclass
class FakeClock:
    """Deterministic monotonic clock controlled manually in tests."""

    now: float = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def fake_clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    """Replace ``time.monotonic`` with a deterministic ``FakeClock``."""
    clock = FakeClock()
    monkeypatch.setattr(time, "monotonic", clock)
    return clock


def test_unbounded(fake_clock: FakeClock) -> None:
    """FR-17"""
    d = Deadline.start(None)
    assert d.remaining() is None
    assert d.expired() is False
    assert d.clamp(5.0) == 5.0
    assert d.clamp(None) is None
    d.check()
    fake_clock.advance(10_000.0)
    assert d.remaining() is None
    assert d.expired() is False


def test_remaining_counts_down(fake_clock: FakeClock) -> None:
    """FR-17"""
    d = Deadline.start(10)
    fake_clock.advance(3.0)
    assert d.remaining() == 7.0
    assert d.expired() is False


def test_remaining_never_negative(fake_clock: FakeClock) -> None:
    """FR-17"""
    d = Deadline.start(10)
    fake_clock.advance(20.0)
    assert d.remaining() == 0.0
    assert d.expired() is True


@pytest.mark.parametrize(
    ("timeout", "expected"),
    [
        pytest.param(None, 7.0, id="none-uses-remaining"),
        pytest.param(2.0, 2.0, id="smaller-than-remaining"),
        pytest.param(9.0, 7.0, id="larger-than-remaining"),
    ],
)
def test_clamp(fake_clock: FakeClock, timeout: float | None, expected: float) -> None:
    """FR-17"""
    d = Deadline.start(10)
    fake_clock.advance(3.0)
    assert d.clamp(timeout) == expected


def test_check_raises_total_timeout(fake_clock: FakeClock) -> None:
    """FR-17 / M3"""
    d = Deadline.start(10)
    d.check()
    fake_clock.advance(10.0)
    with pytest.raises(TotalTimeoutError) as exc_info:
        d.check()
    assert exc_info.value.timeout == 10.0
    assert "10.0s" in str(exc_info.value)


def test_use_deadline_sets_and_resets(fake_clock: FakeClock) -> None:
    """FR-17 / M3"""
    assert current_deadline() is None
    outer = Deadline.start(10)
    inner = Deadline.start(2)
    with use_deadline(outer):
        assert current_deadline() is outer
        with use_deadline(inner):
            assert current_deadline() is inner
        assert current_deadline() is outer
    assert current_deadline() is None


def test_use_deadline_isolated_between_threads(fake_clock: FakeClock) -> None:
    """FR-17 / M3"""
    seen_in_thread: list[Deadline | None] = []

    def _worker() -> None:
        seen_in_thread.append(current_deadline())

    d = Deadline.start(10)
    with use_deadline(d):
        assert current_deadline() is d
        thread = threading.Thread(target=_worker)
        thread.start()
        thread.join()

    assert seen_in_thread == [None]


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_use_deadline_isolated_between_tasks(fake_clock: FakeClock, backend: str) -> None:
    """FR-17 / M3"""
    d1 = Deadline.start(5)
    d2 = Deadline.start(15)
    observed: dict[str, list[Deadline | None]] = {"t1": [], "t2": []}

    async def _main() -> None:
        t1_entered = anyio.Event()
        t2_entered = anyio.Event()

        async def _task(
            name: str, deadline: Deadline, own_event: anyio.Event, peer_event: anyio.Event
        ) -> None:
            with use_deadline(deadline):
                observed[name].append(current_deadline())
                own_event.set()
                await peer_event.wait()
                observed[name].append(current_deadline())

        async with anyio.create_task_group() as tg:
            tg.start_soon(_task, "t1", d1, t1_entered, t2_entered)
            tg.start_soon(_task, "t2", d2, t2_entered, t1_entered)

    anyio.run(_main, backend=backend)
    assert observed["t1"] == [d1, d1]
    assert observed["t2"] == [d2, d2]
    assert current_deadline() is None


def test_resolve_deadline_prefers_context(fake_clock: FakeClock) -> None:
    """FR-17 / M3"""
    policy = Policy(total_timeout=30.0)
    ctx_deadline = Deadline.start(5.0)
    ext_deadline = Deadline.start(15.0)
    extensions: dict[str, object] = {DEADLINE_EXTENSION: ext_deadline}

    with use_deadline(ctx_deadline):
        resolved = resolve_deadline(policy, extensions)

    assert resolved is ctx_deadline
    assert extensions[DEADLINE_EXTENSION] is ext_deadline


def test_resolve_deadline_uses_extension(fake_clock: FakeClock) -> None:
    """FR-17 / M3"""
    policy = Policy(total_timeout=30.0)
    ext_deadline = Deadline.start(15.0)
    extensions: dict[str, object] = {DEADLINE_EXTENSION: ext_deadline}

    resolved = resolve_deadline(policy, extensions)
    assert resolved is ext_deadline


def test_resolve_deadline_creates_and_stores(fake_clock: FakeClock) -> None:
    """FR-17 / M3"""
    policy = Policy(total_timeout=12.0)
    extensions: dict[str, object] = {}

    resolved = resolve_deadline(policy, extensions)
    assert resolved.timeout == 12.0
    assert resolved.remaining() == 12.0
    assert extensions[DEADLINE_EXTENSION] is resolved
