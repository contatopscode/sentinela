"""Fronteira entre a revisão e o código de saída: gate de bloqueio e baseline."""

from __future__ import annotations

import json
from pathlib import Path

from sentinela.fingerprint import content_fingerprint
from sentinela.guardrails import (
    AVISO_ARQUIVO_OMITIDO,
    AVISO_DIRETORIO_OMITIDO,
    AVISO_TRUNCAMENTO,
    ORDEM_SEVERIDADE,
)
from sentinela.models import Finding, Report, Severity

_VERSAO_BASELINE = 1
BaselineKey = tuple[str, str]
_ENTRADA_INVALIDA = (
    "cada item de findings precisa de um objeto com id preenchido e fingerprint em texto"
)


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


def finding_key(finding: Finding) -> BaselineKey:
    """Identidade do achado no baseline: id mais impressão digital do conteúdo.

    A impressão digital vem do analisador quando há texto bruto (segredos, Bandit,
    SARIF); sem ela, é derivada dos campos visíveis. O id sozinho não distingue,
    por exemplo, dois segredos diferentes na mesma linha.
    """
    fingerprint = finding.fingerprint or content_fingerprint(
        f"{finding.id}\x00{finding.title}\x00{finding.evidence}"
    )
    return (finding.id, fingerprint)


def baseline_keys(report: Report) -> frozenset[BaselineKey]:
    """Chaves que a revisão atual produziria no baseline."""
    return frozenset(finding_key(finding) for finding, _ in actionable_findings(report))


def snapshot(report: Report) -> list[dict[str, object]]:
    """Entradas do baseline, sem título nem evidência: o arquivo não carrega texto de achado."""
    entries: dict[BaselineKey, dict[str, object]] = {}
    for finding, _ in actionable_findings(report):
        key = finding_key(finding)
        entries[key] = {
            "id": key[0],
            "fingerprint": key[1],
            "analyzer": finding.analyzer.value,
            "rule": finding.rule,
            "file": finding.file,
            "line": finding.line,
        }
    return [entries[key] for key in sorted(entries)]


def is_truncated(report: Report) -> bool:
    """O relatório perdeu achados no teto? Sem a lista completa o gate não aprova."""
    return any(warning.startswith(AVISO_TRUNCAMENTO) for warning in report.warnings)


def has_omitted_files(report: Report) -> bool:
    """Algum arquivo de texto ficou fora da varredura? Varredura incompleta não aprova."""
    return any(
        warning.startswith((AVISO_ARQUIVO_OMITIDO, AVISO_DIRETORIO_OMITIDO))
        for warning in report.warnings
    )


def blocking_findings(
    report: Report, baseline: frozenset[BaselineKey], threshold: Severity
) -> list[Finding]:
    """Achados acionáveis fora do baseline com severidade igual ou acima do limiar."""
    limit = ORDEM_SEVERIDADE[threshold]
    return [
        finding
        for finding, severity in actionable_findings(report)
        if finding_key(finding) not in baseline and ORDEM_SEVERIDADE[severity] <= limit
    ]


def load_baseline(path: Path, *, max_bytes: int) -> frozenset[BaselineKey]:
    """Lê as chaves conhecidas; conteúdo inválido vira ValueError e falha de abertura, OSError.

    Entrada sem fingerprint carrega impressão digital vazia: não casa com achados
    novos e por isso só bloqueia (fail-closed), nunca aprova por engano.
    """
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
    keys: set[BaselineKey] = set()
    for entry in findings:
        if not isinstance(entry, dict):
            raise ValueError(_ENTRADA_INVALIDA)  # noqa: TRY004
        identifier = entry.get("id")
        fingerprint = entry.get("fingerprint", "")
        if not isinstance(identifier, str) or not identifier or not isinstance(fingerprint, str):
            raise ValueError(_ENTRADA_INVALIDA)
        keys.add((identifier, fingerprint))
    return frozenset(keys)


def write_baseline(path: Path, report: Report) -> None:
    """Grava o baseline dos achados acionáveis atuais; não cria diretórios."""
    document = {"version": _VERSAO_BASELINE, "findings": snapshot(report)}
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
