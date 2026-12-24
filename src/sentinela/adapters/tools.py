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
from sentinela.collector import AnalysisContext, is_excluded
from sentinela.models import Analyzer, Finding

CommandRunner = Callable[[list[str], AnalysisContext], tuple[int, str, str]]
ExcludeArgs = Callable[[tuple[str, ...]], list[str]]

# O coletor compara as exclusões literalmente. Como glob, `[id]` excluiria a pasta
# `i` e esconderia achados, então essas entradas ficam só no filtro dos achados.
# A vírgula separa valores nas flags de lista do Trivy.
_NOT_LITERAL = frozenset("*?[{\\,")


def _literal_excludes(excludes: tuple[str, ...]) -> list[str]:
    cleaned = (entry.strip("/") for entry in excludes)
    return [
        entry
        for entry in cleaned
        if entry and not entry.startswith("!") and not _NOT_LITERAL.intersection(entry)
    ]


def _semgrep_excludes(excludes: tuple[str, ...]) -> list[str]:
    """Sintaxe do gitignore: nome simples vale em qualquer nível, "/a/b" é ancorado."""
    return [
        f"--exclude=/{entry}" if "/" in entry else f"--exclude={entry}"
        for entry in _literal_excludes(excludes)
    ]


def _trivy_excludes(excludes: tuple[str, ...]) -> list[str]:
    """Globs relativos à raiz; nome simples precisa também de "**/" para os demais níveis."""
    options: list[str] = []
    for entry in _literal_excludes(excludes):
        patterns = (entry,) if "/" in entry else (entry, f"**/{entry}")
        for pattern in patterns:
            options.extend((f"--skip-dirs={pattern}", f"--skip-files={pattern}"))
    return options


@dataclass(frozen=True, slots=True)
class ToolAdapter:
    """Ferramenta externa que produz SARIF na saída padrão."""

    name: str
    executable: str
    analyzer: Analyzer
    args: tuple[str, ...] = ()
    languages: tuple[str, ...] = ()
    exclude_args: ExcludeArgs | None = None
    # Somente códigos documentados como execução bem-sucedida.
    ok_codes: tuple[int, ...] = (0,)

    def command(self, root: Path, excludes: tuple[str, ...] = ()) -> list[str]:
        options = self.exclude_args(excludes) if self.exclude_args else []
        return [self.executable, *self.args, *options, str(root)]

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
        # Sem `--error`, a saída é 0 mesmo com achados.
        args=("scan", "--config", "auto", "--sarif"),
        exclude_args=_semgrep_excludes,
    ),
    "trivy": ToolAdapter(
        name="trivy",
        executable="trivy",
        analyzer=Analyzer.SECURITY,
        # `fs` varre o sistema de arquivos; `--format sarif` é um dos formatos aceitos.
        # Sem `--exit-code`, a saída é 0 mesmo com achados.
        args=("fs", "--format", "sarif"),
        exclude_args=_trivy_excludes,
    ),
}


def run_adapter(
    adapter: ToolAdapter,
    context: AnalysisContext,
    runner: CommandRunner,
) -> list[Finding]:
    """Roda a ferramenta e converte a saída SARIF em achados."""
    command = adapter.command(context.root, context.excludes)
    code, stdout, stderr = runner(command, context)
    # Com código de falha o SARIF pode estar incompleto: nada dele é aproveitado.
    if code not in adapter.ok_codes or not stdout.strip():
        detail = stderr.strip().splitlines()[-1:] or [""]
        raise RuntimeError(f"{adapter.name} não produziu SARIF (código {code}): {detail[0][:200]}")
    findings = parse(stdout, analyzer=adapter.analyzer, root=context.root, tool=adapter.name)
    # As ferramentas têm regras próprias de ancoragem (o Semgrep usa a raiz do
    # projeto Git); o filtro garante a mesma semântica do coletor.
    return [item for item in findings if not is_excluded(Path(item.file), context.excludes)]
