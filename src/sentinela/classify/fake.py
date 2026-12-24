"""Classificador local determinístico, sem rede ou credenciais."""

from __future__ import annotations

from sentinela.models import Decision, Finding


class FakeClassifier:
    name = "fake"

    def classify(self, findings: list[Finding]) -> list[Decision]:
        """Mantém a severidade original e marca os achados como classificados."""
        return [
            Decision(
                finding_id=finding.id,
                severity=finding.raw_severity,
                false_positive=_is_known_false_positive(finding),
                confidence=1.0,
                classified=True,
            )
            for finding in findings
        ]


def _is_known_false_positive(finding: Finding) -> bool:
    """Separa material de demonstração de código de produção.

    A marcação de exemplo precisa vir do caminho do arquivo. Procurar a palavra
    no texto da evidência suprime achados reais: basta um comentário com a
    palavra, ou um valor de segredo que a contenha, para o classificador
    descartar um segredo de verdade.
    """
    path = finding.file.lower()
    return (
        finding.rule in {"B101", "B404"}
        or path.startswith(("tests/", "test_"))
        or "example" in path
    )
