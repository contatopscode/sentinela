"""Limites locais aplicados antes de classificar e renderizar achados."""

from __future__ import annotations

from sentinela.models import Finding, Severity

# A ordem do enumSeverity vai de CRITICAL a INFO; o índice serve para ordenar do
# mais grave para o menos grave sem depender da ordem de chegada dos analisadores.
ORDEM_SEVERIDADE = {severity: index for index, severity in enumerate(Severity)}
AVISO_TRUNCAMENTO = "Achados limitados a "
AVISO_ARQUIVO_OMITIDO = "Arquivo não lido: "
AVISO_DIRETORIO_OMITIDO = "Diretório não lido: "


def cap_findings(findings: list[Finding], limit: int) -> tuple[list[Finding], str | None]:
    """Mantém os achados mais graves quando o teto é menor que a quantidade encontrada."""
    if len(findings) <= limit:
        return findings, None
    omitted = len(findings) - limit
    # Truncar pela posição guardaria o que chegou primeiro (o analisador mais rápido),
    # jogando fora justamente os achados graves. A ordenação é estável: dentro da
    # mesma severidade a ordem de chegada é preservada.
    ordered = sorted(findings, key=lambda item: ORDEM_SEVERIDADE[item.raw_severity])
    return (
        ordered[:limit],
        f"{AVISO_TRUNCAMENTO}{limit}; {omitted} foram omitidos (os mais graves foram mantidos).",
    )
