"""Renderização de relatório em Markdown."""

from __future__ import annotations

from collections import Counter

from sentinela.masking import mask_text
from sentinela.models import CoverageStatus, Decision, Finding, Report, Severity

_ORDER = {severity: index for index, severity in enumerate(Severity)}


def render(
    report: Report,
    *,
    max_chars: int = 50000,
    show_false_positives: bool = False,
    include_findings: bool = True,
) -> str:
    decisions = {decision.finding_id: decision for decision in report.decisions}
    actionable: list[tuple[Finding, Decision | None]] = []
    suppressed: list[tuple[Finding, Decision]] = []
    for finding in report.findings:
        decision = decisions.get(finding.id)
        if decision is not None and decision.false_positive:
            suppressed.append((finding, decision))
        else:
            actionable.append((finding, decision))
    actionable.sort(key=lambda item: (_ORDER[_severity(*item)], item[0].file, item[0].line or 0))

    lines = ["# Relatório Sentinela", "", report.summary]
    if report.revision:
        lines.extend(["", f"Revisão: {report.revision}"])
    if report.changes:
        changes = report.changes
        lines.extend(
            [
                "",
                "## Comparação",
                "",
                f"Anterior: {changes.previous_revision}",
                (
                    f"{changes.new} nova(s), {changes.persistent} persistente(s), "
                    f"{changes.resolved} resolvida(s), {changes.unverified} não verificável(is)."
                ),
            ]
        )
        lines.extend(f"- Resolvida: {item}" for item in changes.resolved_items)
        lines.extend(f"- Não verificável: {item}" for item in changes.unverified_items)
    if report.coverage:
        lines.extend(["", "## Cobertura da revisão", ""])
        for entry in report.coverage:
            details = " ".join(entry.details)
            lines.append(f"- **{entry.area} — {entry.status.label}.** {details}")
        lines.extend(["", "Estados descrevem as verificações nativas executadas no perfil."])
    if report.checks:
        lines.extend(["", "## Comandos da revisão", ""])
        lines.extend(["| Comando | Origem | Situação | Detalhe |", "|---|---|---|---|"])
        lines.extend(
            f"| {_cell(item.command)} | {_cell(item.file) or '—'} | {item.status.label} "
            f"| {_cell(item.detail)} |"
            for item in report.checks
        )
    if report.profile:
        profile = report.profile
        lines.extend(
            [
                "",
                "## Perfil da revisão",
                "",
                f"- Sentinela: {profile.sentinela_version}. Classificador: {profile.classifier}.",
                f"- Linguagens: {', '.join(profile.languages) or 'nenhuma detectada'}.",
                f"- Analisadores: {', '.join(profile.analyzers) or 'nenhum'}.",
                f"- Fontes externas recebidas: {', '.join(profile.sources_received) or 'nenhuma'}.",
                (
                    f"- Testes autorizados: {'sim' if profile.run_tests else 'não'}. "
                    f"Auditoria de dependências autorizada: {'sim' if profile.network_audit else 'não'}."
                ),
            ]
        )
    if report.priorities:
        lines.extend(["", "## Plano de ação"])
        for item in report.priorities:
            state = report.changes.states.get(item.key) if report.changes else None
            label = {"new": " · nova", "persistent": " · persistente"}.get(state or "", "")
            lines.extend(
                [
                    "",
                    f"### [{item.severity.value.upper()}] {item.title}{label}",
                    f"- Área: {item.area}. Confiança: {item.confidence}.",
                    f"- Justificativa da prioridade: {item.rationale}",
                    f"- Impacto: {item.impact}",
                    f"- Correção: {item.correction}",
                    f"- Validação: {item.verification}",
                ]
            )
            for evidence in item.evidence:
                location = evidence.file + (f":{evidence.line}" if evidence.line else "")
                lines.append(
                    f"- Evidência: `{location}` · `{evidence.source}` · `{evidence.rule}` · {evidence.detail}"
                )
    if include_findings:
        if actionable:
            counts = Counter(_severity(*item) for item in actionable)
            lines.extend(["", "| Severidade | Achados |", "|---|---|"])
            lines.extend(
                f"| {severity.value} | {counts[severity]} |"
                for severity in Severity
                if counts[severity]
            )
        lines.extend(["", "## Achados"])
        if not actionable:
            incomplete = any(entry.status != CoverageStatus.VERIFIED for entry in report.coverage)
            message = (
                "Nenhum achado reportado nas verificações executadas. Consulte a cobertura acima."
                if incomplete
                else "Nenhum achado que exija ação."
            )
            lines.extend(["", message])
        for finding, decision in actionable:
            lines.extend(_finding_lines(finding, decision))

        if suppressed:
            lines.extend(["", f"## Prováveis falsos positivos ({len(suppressed)})"])
            if show_false_positives:
                for finding, decision in suppressed:
                    lines.extend(_finding_lines(finding, decision))
            else:
                groups = Counter(
                    (finding.analyzer.value, finding.rule) for finding, _ in suppressed
                )
                lines.append("")
                lines.extend(
                    f"- `{rule}` ({analyzer}): {count} ocorrência(s)"
                    for (analyzer, rule), count in sorted(groups.items())
                )
                lines.extend(
                    [
                        "",
                        (
                            "_Cada ocorrência aparece nos formatos JSON e SARIF, ou no Markdown com "
                            "`--show-false-positives`._"
                        ),
                    ]
                )

    if report.suggestions:
        lines.extend(["", "## Sugestões", ""])
        lines.extend(f"- {suggestion}" for suggestion in report.suggestions)

    if report.warnings:
        lines.extend(["", "## Avisos", ""])
        lines.extend(f"- {warning}" for warning in report.warnings)
    output = "\n".join(lines) + "\n"
    if len(output) <= max_chars:
        return output
    marker = "\n\n_[Relatório truncado pelo limite configurado.]_\n"
    return output[: max(0, max_chars - len(marker))] + marker


def _cell(text: str) -> str:
    return mask_text(text).replace("|", "\\|").replace("\n", " ")


def _severity(finding: Finding, decision: Decision | None) -> Severity:
    return decision.severity if decision else finding.raw_severity


def _finding_lines(finding: Finding, decision: Decision | None) -> list[str]:
    lines = [
        "",
        f"### [{_severity(finding, decision).value.upper()}] {finding.title}",
        f"- Analisador: {finding.analyzer.value} (`{finding.rule}`)",
        f"- Local: `{finding.file}`" + (f":{finding.line}" if finding.line else ""),
    ]
    if finding.evidence:
        lines.append(f"- Evidência: {finding.evidence}")
    if decision and decision.false_positive:
        lines.append(
            f"- Classificação: possível falso positivo (confiança {decision.confidence:.2f})"
        )
    elif decision and not decision.classified:
        lines.append("- Classificação: não validada; severidade original mantida")
    return lines
