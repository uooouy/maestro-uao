"""F811-equivalent guard: no name may be defined twice in one scope.

A manual union merge once left three identical ``_reject_constant``
definitions in ``src/uao/distributed/http.py`` (review cycle 7); the
configured linter did not flag it, pyflakes did. This stdlib-only check
runs in the normal test jobs, so no extra dependency or workflow change
is needed. It mirrors pyflakes F811 for function/class definitions:
the same name defined twice in the same body (module, class or function)
without an intervening use is dead code from a bad merge.
"""
from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCANNED = ("src", "tests", "tools", "benchmarks")


def _redefinitions(tree: ast.AST, path: Path) -> list[str]:
    problems: list[str] = []

    def check_body(body: list[ast.stmt]) -> None:
        seen: dict[str, int] = {}
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if node.name in seen:
                    problems.append(
                        f"{path.relative_to(ROOT)}:{node.lineno}: redefinition of "
                        f"'{node.name}' from line {seen[node.name]}"
                    )
                seen[node.name] = node.lineno
            elif isinstance(node, ast.Name):
                seen.pop(node.id, None)

    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if isinstance(body, list) and body and isinstance(body[0], ast.stmt):
            check_body(body)
    return problems


def test_no_redefined_names_in_one_scope() -> None:
    problems: list[str] = []
    for top in SCANNED:
        for path in sorted((ROOT / top).rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            problems.extend(_redefinitions(tree, path))
    assert not problems, "redefined names (F811):\n" + "\n".join(problems)
