"""`add --write` edits a file the user owns (.mcp.json): keep its mode, symlink, text and formatting."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from cardcheck.cli import main
from cardcheck.install import InstallError, merge_into, plan, render
from conftest import good

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes and symlinks")


def _doc() -> dict[str, Any]:
    doc, _ = render(plan(good()), "claude")
    assert isinstance(doc, dict)
    return doc


@posix_only
def test_private_mode_survives(tmp_path: Path) -> None:
    f = tmp_path / ".mcp.json"
    f.write_text('{"mcpServers": {"x": {"url": "https://a.example"}}}\n')
    f.chmod(0o600)
    merge_into(f, _doc())
    assert f.stat().st_mode & 0o777 == 0o600
    assert not list(tmp_path.glob("*.tmp"))


@posix_only
def test_symlinked_config_stays_a_link(tmp_path: Path) -> None:
    real = tmp_path / "dotfiles" / "mcp.json"
    real.parent.mkdir()
    real.write_text("{}\n")
    link = tmp_path / ".mcp.json"
    link.symlink_to(real)
    merge_into(link, _doc())
    assert link.is_symlink()
    assert "weather" in json.loads(real.read_text())["mcpServers"]


def test_non_ascii_kept_as_text(tmp_path: Path) -> None:
    f = tmp_path / ".mcp.json"
    f.write_text('{"mcpServers": {"café": {"url": "https://a.example/é"}}}\n', "utf-8")
    merge_into(f, _doc())
    assert "café" in f.read_text("utf-8")
    assert "\\u00e9" not in f.read_text("utf-8")


def test_unchanged_leaves_the_file_alone(tmp_path: Path) -> None:
    f = tmp_path / ".mcp.json"
    merge_into(f, _doc())
    f.write_text(json.dumps(json.loads(f.read_text()), indent=4) + "\n")  # the user's own formatting
    before = (f.read_text(), f.stat().st_mtime_ns)
    assert merge_into(f, _doc()) == "unchanged"
    assert (f.read_text(), f.stat().st_mtime_ns) == before


def test_non_utf8_file_is_an_error_not_a_traceback(tmp_path: Path) -> None:
    f = tmp_path / ".mcp.json"
    f.write_bytes(b'{"a": "\xe9"}')
    with pytest.raises(InstallError, match="UTF-8"):
        merge_into(f, _doc())
    assert f.read_bytes() == b'{"a": "\xe9"}'


@posix_only
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root ignores directory modes")
def test_unwritable_directory_is_one_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = tmp_path / "ro"
    d.mkdir()
    d.chmod(0o555)
    try:
        os.chdir(d)
        card = tmp_path / "card.json"
        card.write_text(json.dumps(good()))
        assert main(["add", str(card), "--client", "claude", "--write"]) == 1
    finally:
        os.chdir(tmp_path)
        d.chmod(0o755)
    err = capsys.readouterr().err
    assert "cannot write" in err and "Traceback" not in err
