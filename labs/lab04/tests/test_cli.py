"""Integration tests for CLI output, exit codes and offline execution."""

import json
from unittest.mock import Mock

import pytest

from labs.lab04 import main

CVE = "CVE-2099-10001"


def test_offline(monkeypatch, tmp_path, capsys, payload):
    path = tmp_path / "sample.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    fake_fetch = Mock(side_effect=AssertionError("Network must not be used"))
    monkeypatch.setattr(main.api_client, "fetch_response", fake_fetch)
    monkeypatch.setattr(main, "VARIANT_NUMBER", 14)
    assert main.main(["--cve", CVE, "--input", str(path)]) == 0
    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert result["decision"] == "other"
    assert result["variant"] == 14
    assert result["score"] == 9.8
    assert captured.err == ""
    fake_fetch.assert_not_called()


@pytest.mark.parametrize("mode", ["missing", "json", "structure"])
def test_bad_file(tmp_path, capsys, mode):
    path = tmp_path / "bad.json"
    if mode != "missing":
        path.write_text("{" if mode == "json" else "{}", encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Error:" in captured.err


@pytest.mark.parametrize(
    "args", [[], ["--cve", "cve-2099-10001"], ["--cve", "CVE-2099-123"]]
)
def test_bad_args(capsys, args):
    with pytest.raises(SystemExit) as error:
        main.main(args)
    assert error.value.code == 2
    assert capsys.readouterr().err


@pytest.mark.parametrize("variant", [True, 0, 16, "14"])
def test_bad_variant(monkeypatch, variant):
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    with pytest.raises(SystemExit) as error:
        main.main(["--cve", CVE])
    assert error.value.code == 2


def test_online_mock(monkeypatch, capsys):
    monkeypatch.setattr(
        main.api_client, "fetch_response", Mock(return_value={"vulnerabilities": []})
    )
    assert main.main(["--cve", CVE]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"
