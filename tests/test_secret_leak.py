"""Nenhum segredo pode chegar ao relatório, em nenhum formato de saída."""

from __future__ import annotations

import json
from pathlib import Path

from sentinela.analyzers.security import SecurityAnalyzer
from sentinela.collector import AnalysisContext
from sentinela.models import Analyzer, Decision, Report, Severity
from sentinela.report import json_out, markdown, sarif

SEGREDO = "sup3rs3cr3tvalue"
SECREDO_AWS = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"


def _contexto(tmp_path: Path, source: Path) -> AnalysisContext:
    return AnalysisContext(root=tmp_path, python_files=(source,))


def _runner_com_bandit(payload: dict[str, object] | None = None):
    """Runner fixo: o Bandit responde sempre o mesmo JSON, sem tocar a rede."""

    def runner(command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
        return 0, json.dumps(payload or {"results": []}), ""

    return runner


def test_evidencia_nao_carrega_segredo_que_mora_na_mesma_linha(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text(
        'CFG = {"api_key": "AKIAIOSFODNN7EXAMPLE", "AWS_SECRET_ACCESS_KEY": "'
        + SECREDO_AWS
        + '"}\n',
        encoding="utf-8",
    )

    (finding,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(_contexto(tmp_path, source))

    assert finding.rule == "aws-access-key"
    assert SECREDO_AWS not in finding.evidence
    assert "[SEGREDO" in finding.evidence


def test_titulo_do_bandit_nao_carrega_o_valor(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text('DB_PASSWORD = "' + SEGREDO + '"\n', encoding="utf-8")
    payload = {
        "results": [
            {
                "test_id": "B105",
                "issue_text": f"Possible hardcoded password: '{SEGREDO}'",
                "issue_severity": "LOW",
                "filename": str(source),
                "line_number": 1,
            }
        ],
    }

    findings = SecurityAnalyzer(runner=_runner_com_bandit(payload)).run(_contexto(tmp_path, source))
    finding = next(item for item in findings if item.rule == "B105")

    assert finding.rule == "B105"
    assert SEGREDO not in finding.title
    assert "[SEGREDO" in finding.title


def test_nenhum_formato_de_relatorio_exibe_o_segredo(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text('DB_PASSWORD = "' + SEGREDO + '"\n', encoding="utf-8")
    payload = {
        "results": [
            {
                "test_id": "B105",
                "issue_text": f"Possible hardcoded password: '{SEGREDO}'",
                "issue_severity": "LOW",
                "filename": str(source),
                "line_number": 1,
            }
        ],
    }
    findings = SecurityAnalyzer(runner=_runner_com_bandit(payload)).run(_contexto(tmp_path, source))
    report = Report(
        summary="Revisão concluída",
        findings=tuple(findings),
        decisions=tuple(
            Decision(finding_id=item.id, severity=item.raw_severity, confidence=1.0)
            for item in findings
        ),
    )

    saidas = {
        "markdown": markdown.render(report, show_false_positives=True),
        "json": json_out.render(report),
        "sarif": sarif.render(report),
    }

    for formato, saida in saidas.items():
        assert SEGREDO not in saida, f"o segredo vazou no formato {formato}"


def test_segredo_no_titulo_nao_vaza_tampouco_pelo_sarif(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text('DB_PASSWORD = "' + SEGREDO + '"\n', encoding="utf-8")
    payload = {
        "results": [
            {
                "test_id": "B105",
                "issue_text": f"Possible hardcoded password: '{SEGREDO}'",
                "issue_severity": "LOW",
                "filename": str(source),
                "line_number": 1,
            }
        ],
    }
    findings = SecurityAnalyzer(runner=_runner_com_bandit(payload)).run(_contexto(tmp_path, source))
    report = Report(summary="Revisão concluída", findings=tuple(findings))

    assert SEGREDO not in sarif.render(report)


def test_achado_de_segredo_continua_sendo_reportado(tmp_path: Path) -> None:
    """Mascarar não pode transformar um achado real em ausência de achado."""
    source = tmp_path / "app.py"
    source.write_text('API_KEY = "' + SEGREDO + '"\n', encoding="utf-8")

    (finding,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(_contexto(tmp_path, source))

    assert finding.analyzer is Analyzer.SECURITY
    assert finding.raw_severity is Severity.HIGH
    assert finding.file == "app.py"
