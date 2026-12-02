"""Layer rules, enforced with an AST import scan (docs alone let violations creep back)."""

from __future__ import annotations

import ast
from collections.abc import Iterable
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "app"

# Composition roots may wire DB sessions (sqlalchemy.ext.asyncio only).
COMPOSITION_ROOTS = {
    APP / "main.py",
    APP / "entrypoints" / "api" / "dependencies.py",
    APP / "entrypoints" / "api" / "oidc" / "dependencies.py",
    APP / "entrypoints" / "api" / "health.py",
    APP / "entrypoints" / "cli" / "main.py",
}


def imported(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            names |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            names |= {node.module, *(f"{node.module}.{a.name}" for a in node.names)}
    return names


def offenders(files: Iterable[Path], *forbidden: str) -> list[str]:
    files = list(files)
    assert files  # an empty glob must not pass silently
    return [
        f"{p.relative_to(ROOT)}: {n}"
        for p in files
        for n in imported(p)
        if any(n == f or n.startswith(f + ".") or f in n for f in forbidden)
    ]


def test_domain_is_framework_free() -> None:
    assert (
        offenders(
            APP.joinpath("domain").rglob("*.py"),
            "fastapi",
            "starlette",
            "app.entrypoints",
        )
        == []
    )


def test_services_see_only_schemas() -> None:
    files = APP.joinpath("domain").glob("*/services/**/*.py")
    assert offenders(files, "sqlalchemy", ".repositories.models") == []


def test_endpoints_do_not_touch_the_database() -> None:
    files = [
        p
        for p in APP.joinpath("entrypoints").rglob("*.py")
        if p not in COMPOSITION_ROOTS
    ]
    assert offenders(files, "sqlalchemy", ".repositories.models") == []


def test_composition_roots_use_only_sqlalchemy_asyncio() -> None:
    roots = [p for p in COMPOSITION_ROOTS if p.exists()]
    bad = [
        o
        for o in offenders(roots, "sqlalchemy")
        if not o.split(": ")[1].startswith(
            ("sqlalchemy.ext.asyncio", "sqlalchemy.text")
        )
        and o.split(": ")[1] != "sqlalchemy"
    ]
    assert bad == []


def test_orm_models_stay_in_repositories() -> None:
    model_files = list(APP.joinpath("domain").glob("*/repositories/models/*.py"))
    assert model_files
    outside = [
        p
        for p in APP.rglob("*.py")
        if "repositories" not in p.parts and p.name != "orm_registry.py"
    ]
    assert offenders(outside, ".repositories.models") == []
