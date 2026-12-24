"""Registro de ferramentas externas que emitem SARIF.

As ferramentas são opt-in: várias baixam regras ou bases de vulnerabilidades da
rede, e o Sentinela precisa continuar rodando e testando sem chave e sem rede.
A seleção vem de `SENTINELA_TOOLS` ou da flag `--tool`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from sentinela.adapters.sarif import parse
from sentinela.collector import AnalysisContext
from sentinela.models import Analyzer, Finding

CommandRunner = Callable[[list[str], AnalysisContext], tuple[int, str, str]]


@dataclass(frozen=True, slots=True)
class ToolAdapter:
    """Ferramenta externa que produz SARIF na saída padrão."""

    name: str
    executable: str
    analyzer: Analyzer
    args: tuple[str, ...] = ()
    languages: tuple[str, ...] = ()

    def command(self, root: Path) -> list[str]:
        return [self.executable, *(arg.replace("{root}", str(root)) for arg in self.args)]

    def applies_to(self, languages: tuple[str, ...]) -> bool:
        """Sem linguagens declaradas a ferramenta serve para qualquer repositório."""
        return not self.languages or any(language in self.languages for language in languages)


# Somente ferramentas confirmadas na documentação oficial. Cada comando usa a
# flag de SARIF documentada pela própria ferramenta.
ADAPTERS: dict[str, ToolAdapter] = {
    "semgrep": ToolAdapter(
        name="semgrep",
        executable="semgrep",
        analyzer=Analyzer.SECURITY,
        # `--sarif` imprime SARIF; `--config auto` é o conjunto de regras padrão.
        args=("scan", "--config", "auto", "--sarif", "{root}"),
    ),
    "trivy": ToolAdapter(
        name="trivy",
        executable="trivy",
        analyzer=Analyzer.SECURITY,
        # `fs` varre o sistema de arquivos; `--format sarif` é um dos formatos aceitos.
        args=("fs", "--format", "sarif", "{root}"),
    ),
}


def run_adapter(
    adapter: ToolAdapter,
    context: AnalysisContext,
    runner: CommandRunner,
) -> list[Finding]:
    """Roda a ferramenta e converte a saída SARIF em achados."""
    code, stdout, stderr = runner(adapter.command(context.root), context)
    if not stdout.strip():
        detail = stderr.strip().splitlines()[-1:] or [""]
        raise RuntimeError(f"{adapter.name} não produziu SARIF (código {code}): {detail[0][:200]}")
    return parse(stdout, analyzer=adapter.analyzer, root=context.root, tool=adapter.name)
