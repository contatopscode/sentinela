import json
from pathlib import Path

import pytest

from sentinela.cli import main
from sentinela.collector import collect_context
from sentinela.models import CoverageStatus
from sentinela.orchestrator import review


def test_typescript_without_optional_checks_declares_limits_in_all_formats(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "index.ts").write_text("export const name = 'example';\n", encoding="utf-8")
    assert main(["review", str(tmp_path), "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    states = {entry["area"]: entry["status"] for entry in data["coverage"]}
    assert states == {
        "Segurança": "partial",
        "Dependências": "not_verified",
        "Qualidade e testes": "partial",
        "Arquitetura": "not_verified",
        "Performance": "partial",
    }

    assert main(["review", str(tmp_path), "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["runs"][0]["properties"]["coverage"] == data["coverage"]

    assert main(["review", str(tmp_path)]) == 0
    markdown = capsys.readouterr().out
    assert "Cobertura da revisão" in markdown
    assert "Nenhum achado reportado nas verificações executadas" in markdown
    assert "Nenhum achado que exija ação" not in markdown


def test_successful_audit_without_findings_is_verified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "requirements.txt").write_text("sample-distribution==1.2.3\n", encoding="utf-8")
    monkeypatch.setattr(
        "sentinela.orchestrator.run_command", lambda *_: (0, '{"dependencies": []}', "")
    )
    report = review(collect_context(tmp_path, allow_network_audit=True))
    coverage = next(item for item in report.coverage if item.area == "Dependências")
    assert coverage.status == CoverageStatus.VERIFIED
    assert report.findings == ()


def test_failed_security_tool_and_audit_never_claim_complete_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("sample-distribution==1.2.3\n", encoding="utf-8")
    monkeypatch.setattr("sentinela.orchestrator.run_command", lambda *_: (2, "", ""))
    report = review(collect_context(tmp_path, allow_network_audit=True))

    results = {entry.area: entry.status for entry in report.coverage}
    assert results["Segurança"] == CoverageStatus.PARTIAL
    assert results["Dependências"] == CoverageStatus.NOT_VERIFIED
    assert "Bandit não concluiu a análise." in report.warnings
