from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

import pytest

from pinhttpx import Policy, SSRFError
from tests._fakes import (
    AsyncRecordingBackend,
    AsyncScriptedBackend,
    RecordingBackend,
    ScriptedBackend,
)
from tests.conftest import run


@dataclass(frozen=True)
class _ParityCase:
    url: str
    policy: Policy = field(default_factory=Policy)
    resolver_table: Mapping[str, Sequence[str]] | None = None
    scripted_location: str | None = None
    follow_redirects: bool = False


_TRANSITION_ALLOW_POLICY = Policy(
    allow_networks=["64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32"]
)


def _redirect_302(location: str) -> bytes:
    return f"HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n".encode(
        "ascii"
    )


_PARITY_CASES = [
    # A: IPv4 literals
    pytest.param(_ParityCase("http://127.0.0.1/"), id="a-loopback"),
    pytest.param(_ParityCase("http://169.254.169.254/latest/meta-data/"), id="a-metadata"),
    pytest.param(_ParityCase("http://2130706433/"), id="a-decimal"),
    pytest.param(_ParityCase("http://0x7f.1/"), id="a-hex-short"),
    pytest.param(_ParityCase("http://017700000001/"), id="a-octal"),
    pytest.param(_ParityCase("http://4294967296/"), id="a-overflow"),
    pytest.param(_ParityCase("http://127\u30020\u30020\u30021/"), id="a-ideographic-dots"),
    # C: IPv4-mapped, compatible, SIIT
    pytest.param(_ParityCase("http://[::ffff:127.0.0.1]/"), id="c-mapped-dotted"),
    pytest.param(_ParityCase("http://[::ffff:169.254.169.254]/"), id="c-mapped-meta"),
    pytest.param(_ParityCase("http://[::127.0.0.1]/"), id="c-compat-loopback"),
    pytest.param(_ParityCase("http://[::ffff:0:127.0.0.1]/"), id="c-siit-loopback"),
    # E: Transition addresses with prefix allowed
    pytest.param(
        _ParityCase("http://[64:ff9b::a9fe:a9fe]/", policy=_TRANSITION_ALLOW_POLICY),
        id="e-nat64-metadata",
    ),
    pytest.param(
        _ParityCase("http://[2002:7f00:1::]/", policy=_TRANSITION_ALLOW_POLICY),
        id="e-6to4-loopback",
    ),
    pytest.param(
        _ParityCase("http://[2001:0:808:808:0:0:80ff:fffe]/", policy=_TRANSITION_ALLOW_POLICY),
        id="e-teredo-client-loopback",
    ),
    # F: Names resolving to bad answers
    pytest.param(
        _ParityCase(
            "http://victim.test/", resolver_table={"victim.test": ["93.184.216.34", "127.0.0.1"]}
        ),
        id="f-split",
    ),
    pytest.param(
        _ParityCase("http://victim.test/", resolver_table={"victim.test": ["not-an-ip"]}),
        id="f-garbage",
    ),
    # H: IDNA host lists
    pytest.param(
        _ParityCase(
            "http://b\u00fccher.example/",
            policy=Policy(blocked_hosts=["xn--bcher-kva.example"]),
            resolver_table={"xn--bcher-kva.example": ["93.184.216.34"]},
        ),
        id="h-blocked-puny-vs-unicode",
    ),
    pytest.param(
        _ParityCase(
            "http://www.xn--bcher-kva.example/",
            policy=Policy(blocked_hosts=["*.b\u00fccher.example"]),
            resolver_table={"www.xn--bcher-kva.example": ["93.184.216.34"]},
        ),
        id="h-blocked-wildcard-puny-url",
    ),
    # J: Redirects
    pytest.param(
        _ParityCase(
            "http://public.test/",
            resolver_table={"public.test": ["93.184.216.34"]},
            scripted_location="http://127.0.0.1/",
            follow_redirects=True,
        ),
        id="j-redirect-loopback",
    ),
    pytest.param(
        _ParityCase(
            "http://public.test/",
            resolver_table={"public.test": ["93.184.216.34"], "rebind.test": ["10.0.0.1"]},
            scripted_location="http://rebind.test/",
            follow_redirects=True,
        ),
        id="j-redirect-rebind-name",
    ),
]


@pytest.mark.parametrize("case", _PARITY_CASES)
def test_sync_async_same_outcome(case: _ParityCase) -> None:
    """FR-11 / ARCHITECTURE 3"""
    outcomes: list[tuple[type[Exception], str | None, list[str]]] = []

    for mode in ("sync", "asyncio", "trio"):
        if case.scripted_location is not None:
            payload = _redirect_302(case.scripted_location)
            inner: (
                RecordingBackend | AsyncRecordingBackend | ScriptedBackend | AsyncScriptedBackend
            ) = (
                ScriptedBackend({("93.184.216.34", 80): payload})
                if mode == "sync"
                else AsyncScriptedBackend({("93.184.216.34", 80): payload})
            )
        else:
            inner = RecordingBackend() if mode == "sync" else AsyncRecordingBackend()

        with pytest.raises(SSRFError) as exc_info:
            run(
                mode,
                case.policy,
                "GET",
                case.url,
                resolver_table=case.resolver_table,
                inner=inner,
                follow_redirects=case.follow_redirects,
            )

        exc = exc_info.value
        reason = getattr(exc, "reason", None)
        dials = [d[0] for d in inner.dials]
        outcomes.append((type(exc), reason, dials))

    assert outcomes[0] == outcomes[1] == outcomes[2]
