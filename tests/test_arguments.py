"""Awkward command-line values must be refused up front, in one line, and never read as a server problem."""

from __future__ import annotations

from pathlib import Path

import pytest

from cardcheck.cli import main
from cardcheck.devserver import DevServer
from cardcheck.lint import classify


def refused(argv: list[str], capsys: pytest.CaptureFixture[str], fragment: str) -> None:
    with pytest.raises(SystemExit) as e:
        main(argv)
    assert e.value.code not in (0, None)
    # argparse prints and exits 2; our own checks exit with the message as the SystemExit code
    err = capsys.readouterr().err + str(e.value.code)
    assert fragment in err and "Traceback" not in err


@pytest.mark.parametrize("bad", ["0", "-5", "nan", "inf", "-inf", "1e999", "3601", "abc", ""])
def test_timeout_must_be_a_sane_positive_number(bad: str, capsys: pytest.CaptureFixture[str]) -> None:
    refused(["lint", "x.json", "--timeout", bad], capsys, "--timeout")


@pytest.mark.parametrize("ok", ["0.5", "15", "3600"])
def test_timeout_accepts_real_values(ok: str, tmp_path: Path) -> None:
    p = tmp_path / "c.json"
    p.write_text("{}")
    assert main(["lint", str(p), "--timeout", ok]) == 1  # the empty card fails, the flag does not


@pytest.mark.parametrize("bad", ["-1", "65536", "99999", "x", "1.5"])
def test_dev_server_port_range(bad: str, capsys: pytest.CaptureFixture[str]) -> None:
    refused(["dev-server", "--port", bad], capsys, "--port")


@pytest.mark.parametrize("cmd", [["lint"], ["discover"], ["add", "--client", "claude"]])
def test_empty_target(cmd: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    refused([cmd[0], "", *cmd[1:]], capsys, "target is empty")
    refused([cmd[0], "   ", *cmd[1:]], capsys, "target is empty")


@pytest.mark.parametrize("header", ["Bad Name: x", "X-A\nB: c", "Na(me): v", "X: a\nInjected: 1", "X: a\r\nb: c", "X: a\x00b"])
def test_malformed_header_is_refused_before_any_connection(header: str, capsys: pytest.CaptureFixture[str]) -> None:
    with DevServer() as srv:
        refused(["lint", srv.base + "/mcp", "--live", "--header", header], capsys, "--header")


def test_valid_headers_still_work(capsys: pytest.CaptureFixture[str]) -> None:
    with DevServer() as srv:
        assert main(["lint", srv.base + "/mcp", "--live", "--header", "X-Api-Key: abc 123",
                     "--header", "Authorization:Bearer t\tx"]) == 0
    assert "live-unreachable" not in capsys.readouterr().out


@pytest.mark.parametrize("target", ["./missing.json", "missing.json", "../up/missing.json", "/no/such/card.json",
                                    "dir\\missing.json", "MISSING.JSON"])
def test_mistyped_file_is_a_file_not_a_domain(target: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert classify(target)[0] == "file"
    assert main(["lint", target]) == 1
    out = capsys.readouterr().out
    assert "cannot read" in out and "ai-catalog" not in out and "Name or service" not in out


def test_real_domains_are_still_domains() -> None:
    for t in ("huggingface.co", "example.com/", "mcp.example.com:8443"):
        assert classify(t)[0] == "catalog"
