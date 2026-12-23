from __future__ import annotations

import ast
import importlib.metadata
import importlib.resources
import inspect
import re
import sys
from pathlib import Path

from packaging.version import Version

SRC_PACKAGE_DIR = Path(__file__).resolve().parent.parent / "src" / "pinhttpx"
_PRIVATE_HTTPX_RE = re.compile(r"^(httpx|httpcore)\._")
_REQ_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*")


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def test_package_imports() -> None:
    """NFR-01"""
    import pinhttpx

    assert isinstance(pinhttpx.__version__, str)
    assert pinhttpx.__version__ != ""


def test_version_matches_metadata() -> None:
    """ARCHITECTURE 3.6"""
    import pinhttpx

    assert pinhttpx.__version__ == importlib.metadata.version("pinhttpx")


def test_version_is_pep440() -> None:
    """T11.1"""
    import pinhttpx

    parsed = Version(pinhttpx.__version__)
    assert parsed.release


def test_py_typed_present() -> None:
    """NFR-01"""
    py_typed = importlib.resources.files("pinhttpx") / "py.typed"
    assert py_typed.is_file()


def test_no_private_httpx_imports() -> None:
    """NFR-06"""
    violations: list[str] = []
    for path in sorted(SRC_PACKAGE_DIR.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        aliases: set[str] = {"httpx", "httpcore"}

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if _PRIVATE_HTTPX_RE.match(alias.name):
                        violations.append(f"{path.name}:{node.lineno}: import {alias.name}")
                    if alias.name in {"httpx", "httpcore"} and alias.asname:
                        aliases.add(alias.asname)
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if _PRIVATE_HTTPX_RE.match(module):
                    violations.append(f"{path.name}:{node.lineno}: from {module}")
                elif module in {"httpx", "httpcore"}:
                    for alias in node.names:
                        if alias.name.startswith("_"):
                            violations.append(
                                f"{path.name}:{node.lineno}: from {module} import {alias.name}"
                            )
            elif (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id in aliases
                and node.attr.startswith("_")
            ):
                violations.append(f"{path.name}:{node.lineno}: {node.value.id}.{node.attr}")

    assert violations == []


def test_declared_dependencies_cover_imports() -> None:
    """m4 / NFR-05"""
    imported: set[str] = set()
    for path in sorted(SRC_PACKAGE_DIR.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    imported.add(top)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module is not None:
                top = node.module.split(".", 1)[0]
                imported.add(top)

    third_party = {
        _normalize_dist_name(name)
        for name in imported
        if name not in sys.stdlib_module_names and name != "pinhttpx"
    }

    requires = importlib.metadata.requires("pinhttpx") or []
    declared: set[str] = set()
    for req in requires:
        if "extra ==" in req:
            continue
        match = _REQ_NAME_RE.match(req)
        if match is not None:
            declared.add(_normalize_dist_name(match.group(0)))

    missing = third_party - declared
    assert missing == set()


def test_all_is_sorted_and_exported() -> None:
    """ARCHITECTURE 3"""
    import pinhttpx

    assert pinhttpx.__all__ == sorted(set(pinhttpx.__all__))
    for name in pinhttpx.__all__:
        assert hasattr(pinhttpx, name)


def test_public_names_exact() -> None:
    """ARCHITECTURE 3"""
    import pinhttpx

    expected = {
        "AsyncResolver",
        "BlockedAddressError",
        "BlockedHostError",
        "BlockedPortError",
        "BlockedRequestError",
        "BlockedSchemeError",
        "Policy",
        "Resolver",
        "ResponseTooLargeError",
        "SSRFError",
        "SafeAsyncClient",
        "SafeAsyncNetworkBackend",
        "SafeAsyncTransport",
        "SafeClient",
        "SafeNetworkBackend",
        "SafeTransport",
        "TotalTimeoutError",
        "UnsupportedContentEncodingError",
        "__version__",
        "ip_block_reason",
        "is_public_ip",
        "safe_client_kwargs",
    }
    assert set(pinhttpx.__all__) == expected


def test_signatures_match_contract() -> None:
    """ARCHITECTURE 3.1 / 3.4 / 3.5"""
    import pinhttpx

    policy_params = [
        (p.name, p.kind) for p in inspect.signature(pinhttpx.Policy.__init__).parameters.values()
    ]
    assert policy_params == [
        ("self", inspect.Parameter.POSITIONAL_OR_KEYWORD),
        ("allowed_schemes", inspect.Parameter.KEYWORD_ONLY),
        ("allowed_ports", inspect.Parameter.KEYWORD_ONLY),
        ("allowed_hosts", inspect.Parameter.KEYWORD_ONLY),
        ("blocked_hosts", inspect.Parameter.KEYWORD_ONLY),
        ("allow_networks", inspect.Parameter.KEYWORD_ONLY),
        ("block_networks", inspect.Parameter.KEYWORD_ONLY),
        ("max_response_bytes", inspect.Parameter.KEYWORD_ONLY),
        ("max_redirects", inspect.Parameter.KEYWORD_ONLY),
        ("total_timeout", inspect.Parameter.KEYWORD_ONLY),
        ("reject_content_encoding", inspect.Parameter.KEYWORD_ONLY),
        ("allow_unsafe_extensions", inspect.Parameter.KEYWORD_ONLY),
    ]

    for client_cls in (pinhttpx.SafeClient, pinhttpx.SafeAsyncClient):
        client_params = [
            (p.name, p.kind) for p in inspect.signature(client_cls.__init__).parameters.values()
        ]
        assert client_params == [
            ("self", inspect.Parameter.POSITIONAL_OR_KEYWORD),
            ("policy", inspect.Parameter.POSITIONAL_OR_KEYWORD),
            ("resolver", inspect.Parameter.KEYWORD_ONLY),
            ("verify", inspect.Parameter.KEYWORD_ONLY),
            ("limits", inspect.Parameter.KEYWORD_ONLY),
            ("kwargs", inspect.Parameter.VAR_KEYWORD),
        ]

    for transport_cls in (pinhttpx.SafeTransport, pinhttpx.SafeAsyncTransport):
        transport_params = [
            (p.name, p.kind) for p in inspect.signature(transport_cls.__init__).parameters.values()
        ]
        assert transport_params == [
            ("self", inspect.Parameter.POSITIONAL_OR_KEYWORD),
            ("policy", inspect.Parameter.POSITIONAL_OR_KEYWORD),
            ("verify", inspect.Parameter.KEYWORD_ONLY),
            ("limits", inspect.Parameter.KEYWORD_ONLY),
            ("resolver", inspect.Parameter.KEYWORD_ONLY),
            ("network_backend", inspect.Parameter.KEYWORD_ONLY),
        ]
