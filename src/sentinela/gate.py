"""Fronteira entre a revisão e o código de saída: gate de bloqueio e baseline."""

from __future__ import annotations

import json
from pathlib import Path

from sentinela.guardrails import AVISO_TRUNCAMENTO, ORDEM_SEVERIDADE
from sentinela.models import Finding, Report, Severity

_VERSAO_BASELINE = 1


def actionable_findings(report: Report) -> list[tuple[Finding, Severity]]:
    """Achados que exigem ação, com a severidade final de cada um."""
    decisions = {decision.finding_id: decision for decision in report.decisions}
    actionable: list[tuple[Finding, Severity]] = []
    for finding in report.findings:
        decision = decisions.get(finding.id)
        if decision is None:
            actionable.append((finding, finding.raw_severity))
        elif not decision.false_positive:
            actionable.append((finding, decision.severity))
    return actionable


def snapshot(report: Report) -> list[dict[str, object]]:
    """Entradas do baseline, sem título nem evidência: o arquivo não carrega texto de achado."""
    entries: dict[str, dict[str, object]] = {
        finding.id: {
            "id": finding.id,
            "analyzer": finding.analyzer.value,
            "rule": finding.rule,
            "file": finding.file,
            "line": finding.line,
        }
        for finding, _ in actionable_findings(report)
    }
    return [entries[identifier] for identifier in sorted(entries)]


def is_truncated(report: Report) -> bool:
    """O relatório perdeu achados no teto? Sem a lista completa o gate não aprova."""
    return any(warning.startswith(AVISO_TRUNCAMENTO) for warning in report.warnings)


def blocking_findings(
    report: Report, baseline_ids: frozenset[str], threshold: Severity
) -> list[Finding]:
    """Achados acionáveis fora do baseline com severidade igual ou acima do limiar."""
    limit = ORDEM_SEVERIDADE[threshold]
    return [
        finding
        for finding, severity in actionable_findings(report)
        if finding.id not in baseline_ids and ORDEM_SEVERIDADE[severity] <= limit
    ]


def load_baseline(path: Path, *, max_bytes: int) -> frozenset[str]:
    """Lê os ids conhecidos; conteúdo inválido vira ValueError e falha de abertura, OSError."""
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"o arquivo passa do limite de {max_bytes} bytes")
    try:
        document = json.loads(data.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise ValueError("o arquivo não está em UTF-8") from exc
    except (ValueError, RecursionError) as exc:
        raise ValueError("o conteúdo não é JSON válido") from exc
    if not isinstance(document, dict):
        raise ValueError("o conteúdo precisa ser um objeto JSON")  # noqa: TRY004
    version = document.get("version")
    # `True == 1` em Python: só o inteiro de verdade vale como versão.
    if type(version) is not int or version != _VERSAO_BASELINE:
        raise ValueError(f"o campo version precisa ser o inteiro {_VERSAO_BASELINE}")
    findings = document.get("findings")
    if not isinstance(findings, list):
        raise ValueError("o campo findings precisa ser uma lista")  # noqa: TRY004
    identifiers: set[str] = set()
    for entry in findings:
        identifier = entry.get("id") if isinstance(entry, dict) else None
        if not isinstance(identifier, str) or not identifier:
            raise ValueError("cada item de findings precisa ser um objeto com id preenchido")
        identifiers.add(identifier)
    return frozenset(identifiers)


def write_baseline(path: Path, report: Report) -> None:
    """Grava o baseline dos achados acionáveis atuais; não cria diretórios."""
    document = {"version": _VERSAO_BASELINE, "findings": snapshot(report)}
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
