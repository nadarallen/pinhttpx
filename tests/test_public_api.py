from __future__ import annotations

import ast
import importlib.metadata
import importlib.resources
import re
import sys
from pathlib import Path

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
