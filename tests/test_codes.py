"""--ignore must name a real finding code, and the registry must match the source."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import cardcheck
from cardcheck.cli import main
from cardcheck.report import CODES


def _codes_in_source() -> set[str]:
    found: set[str] = set()
    for path in Path(cardcheck.__file__).parent.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "add" and len(node.args) >= 2):
                arg = node.args[1]
                assert isinstance(arg, ast.Constant) and isinstance(arg.value, str), (
                    f"{path.name}:{node.lineno}: finding code must be a string literal so --ignore can validate it")
                found.add(arg.value)
    return found


def test_registry_matches_source() -> None:
    assert _codes_in_source() == set(CODES)


def test_unknown_ignore_code_is_refused(tmp_path: Path) -> None:
    card = tmp_path / "c.json"
    card.write_text("{}")
    with pytest.raises(SystemExit) as e:
        main(["lint", str(card), "--ignore", "unknwon-field"])
    msg = str(e.value)
    assert "unknwon-field" in msg and "did you mean 'unknown-field'" in msg


def test_unknown_code_in_comma_list_is_refused(tmp_path: Path) -> None:
    card = tmp_path / "c.json"
    card.write_text("{}")
    with pytest.raises(SystemExit) as e:
        main(["lint", str(card), "--ignore", "unknown-field,nonsense"])
    assert "nonsense" in str(e.value)


def test_known_codes_still_accepted(tmp_path: Path) -> None:
    card = tmp_path / "c.json"
    card.write_text("{}")
    main(["lint", str(card), "--ignore", "unknown-field, schema"])
