"""REQ 21 and 27: nothing in ``src/`` can unpickle data or run model code from a download.

Fetched strings are parsed with ``json.loads`` and the classifier is loaded through
``onnxruntime`` and ``tokenizers``. This scan keeps it that way: no pickle-family module, no
``torch.load``, no ``allow_pickle``, no ``trust_remote_code``, no ``eval`` or ``exec``.
"""

from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
UNPICKLING_MODULES = {
    "pickle",
    "cPickle",
    "_pickle",
    "dill",
    "joblib",
    "shelve",
    "marshal",
    "torch",
    "transformers",
}
FORBIDDEN_KEYWORDS = {"allow_pickle", "trust_remote_code"}
FORBIDDEN_CALLS = {"eval", "exec", "__import__"}


def findings(source: str) -> list[str]:
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found += [
                f"import {alias.name}"
                for alias in node.names
                if alias.name.split(".")[0] in UNPICKLING_MODULES
            ]
        elif isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] in UNPICKLING_MODULES:
            found.append(f"from {node.module} import")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                found.append(f"{node.func.id}()")
            found += [f"{keyword.arg}=" for keyword in node.keywords if keyword.arg in FORBIDDEN_KEYWORDS]
            name = node.func.attr if isinstance(node.func, ast.Attribute) else None
            if name == "import_module" and node.args and isinstance(node.args[0], ast.Constant):
                module = str(node.args[0].value)
                if module.split(".")[0] in UNPICKLING_MODULES:
                    found.append(f"import_module({module})")
    return found


def test_no_pickle_torch_load_or_np_pickle_in_src() -> None:
    files = sorted(SRC.rglob("*.py"))
    assert files
    bad = [f"{path.name}: {item}" for path in files for item in findings(path.read_text(encoding="utf-8"))]
    assert bad == []


def test_scan_catches_each_form() -> None:
    sample = "\n".join(
        [
            "import pickle",
            "from torch import load",
            "import numpy as np",
            "np.load('x', allow_pickle=True)",
            "f(trust_remote_code=True)",
            "eval('1')",
            "importlib.import_module('dill')",
        ]
    )
    assert len(findings(sample)) == 6
