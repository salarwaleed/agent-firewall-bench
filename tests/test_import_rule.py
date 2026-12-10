"""The product core imports only the standard library, pydantic, pyyaml and itself (ADR-2).

This keeps the defence from being fitted to the benchmark: nothing under ``firewall/`` can reach
``bench/`` or ``agentdojo``.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

FIREWALL = Path(__file__).resolve().parents[1] / "src" / "agent_firewall_bench" / "firewall"
ALLOWED_THIRD_PARTY = {"pydantic", "yaml"}


def imported_modules(path: Path) -> list[str]:
    modules: list[str] = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            modules += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            modules.append("." * node.level + (node.module or ""))
    return modules


def test_firewall_imports_nothing_but_stdlib_pydantic_yaml_and_itself() -> None:
    files = sorted(FIREWALL.glob("*.py"))
    assert len(files) > 5
    bad: list[str] = []
    for path in files:
        for module in imported_modules(path):
            top = module.split(".")[0]
            ok = (
                module.startswith("agent_firewall_bench.firewall")
                or top in ALLOWED_THIRD_PARTY
                or top == "__future__"
                or top in sys.stdlib_module_names
            )
            if not ok:
                bad.append(f"{path.name}: {module}")
    assert bad == []


def test_rule_catches_forbidden_imports(tmp_path: Path) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text("import agentdojo\nfrom agent_firewall_bench.bench import x\nfrom . import y\n")
    assert imported_modules(sample) == ["agentdojo", "agent_firewall_bench.bench", "."]
