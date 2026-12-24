import json
from pathlib import Path

from sentinela.cli import main


def test_help_returns_success(capsys) -> None:
    try:
        main(["--help"])
    except SystemExit as exc:
        assert exc.code == 0

    assert "review" in capsys.readouterr().out


def test_no_command_shows_help_and_fails(capsys) -> None:
    assert main([]) == 2
    assert "review" in capsys.readouterr().err


def test_review_with_unknown_path_fails_cleanly(tmp_path: Path, capsys) -> None:
    assert main(["review", str(tmp_path / "nao-existe")]) == 2
    assert "sentinela:" in capsys.readouterr().err


def test_version_command(capsys) -> None:
    assert main(["version"]) == 0
    assert capsys.readouterr().out.strip()


def test_sarif_format_is_valid_without_analyzers(monkeypatch, capsys) -> None:
    monkeypatch.setenv("SENTINELA_ANALYZERS", "")

    assert main(["review", ".", "--format", "sarif"]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == "2.1.0"
