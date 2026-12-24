"""Registro de ferramentas externas que emitem SARIF.

As ferramentas são opt-in: várias baixam regras ou bases de vulnerabilidades da
rede, e o Sentinela precisa continuar rodando e testando sem chave e sem rede.
A seleção vem de `SENTINELA_TOOLS` ou da flag `--tool`.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from sentinela.adapters.sarif import parse
from sentinela.collector import AnalysisContext, is_excluded
from sentinela.models import Analyzer, Finding

CommandRunner = Callable[[list[str], AnalysisContext], tuple[int, str, str]]
# Flags que excluem literalmente uma entrada, ou None se não houver forma segura.
ExcludeArgs = Callable[[str], list[str] | None]

# O coletor compara as exclusões literalmente: o que é especial para o glob da
# ferramenta leva "\", escape previsto no gitignore (Semgrep), no doublestar (Trivy)
# e no glob do Ruff.
_SEMGREP_SPECIAL = re.compile(r"[*?\\]|^[!#]")
_TRIVY_SPECIAL = re.compile(r"[*?\[\]{}\\]")
_RUFF_SPECIAL = re.compile(r"[*?\[\]{}\\]")
# O Semgrep não suporta padrões com colchetes e os descarta sem erro.
_SEMGREP_UNSAFE = frozenset("[\r\n")
# As flags de lista do Trivy leem o valor como CSV.
_TRIVY_UNSAFE = frozenset(',"\r\n')
# O Ruff divide o valor nas vírgulas: "a,b" excluiria "a" e "b".
_RUFF_UNSAFE = frozenset(",\r\n")
# No Windows o Trivy converte "\" em "/", o que desfaz o escape; no Ruff ele não foi verificado.
_WINDOWS = os.name == "nt"


def _semgrep_excludes(entry: str) -> list[str] | None:
    """Sintaxe do gitignore: nome simples vale em qualquer nível, "/a/b" é ancorado."""
    if _SEMGREP_UNSAFE.intersection(entry):
        return None
    pattern = _SEMGREP_SPECIAL.sub(r"\\\g<0>", entry)
    return [f"--exclude=/{pattern}" if "/" in entry else f"--exclude={pattern}"]


def _trivy_excludes(entry: str) -> list[str] | None:
    """Globs relativos à raiz; nome simples precisa também de "**/" para os demais níveis."""
    if _TRIVY_UNSAFE.intersection(entry):
        return None
    pattern = _TRIVY_SPECIAL.sub(r"\\\g<0>", entry)
    if _WINDOWS and pattern != entry:
        return None
    patterns = (pattern,) if "/" in entry else (pattern, f"**/{pattern}")
    return [f"{flag}={item}" for item in patterns for flag in ("--skip-dirs", "--skip-files")]


def _ruff_excludes(entry: str) -> list[str] | None:
    """Glob relativo à raiz: nome simples vale em qualquer nível, "a/b" é ancorado."""
    if _RUFF_UNSAFE.intersection(entry):
        return None
    pattern = _RUFF_SPECIAL.sub(r"\\\g<0>", entry)
    if _WINDOWS and pattern != entry:
        return None
    return [f"--extend-exclude={pattern}"]


def _entries(excludes: tuple[str, ...]) -> list[str]:
    return [entry for entry in (item.strip("/") for item in excludes) if entry]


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
        options = [
            option for entry in _entries(excludes) for option in self._exclude_options(entry) or ()
        ]
        return [self.executable, *self.args, *options, str(root)]

    def unforwarded_excludes(self, excludes: tuple[str, ...]) -> list[str]:
        """Entradas que ficam fora do comando: a ferramenta pode ler esses caminhos."""
        return [entry for entry in _entries(excludes) if self._exclude_options(entry) is None]

    def _exclude_options(self, entry: str) -> list[str] | None:
        return self.exclude_args(entry) if self.exclude_args else None

    def applies_to(self, languages: tuple[str, ...]) -> bool:
        """Diz se a ferramenta serve para as linguagens detectadas.

        Sem linguagens declaradas ela serve para qualquer repositório. Sem linguagens
        detectadas não dá para decidir (a detecção por extensão é heurística), e a
        ferramenta pedida roda mesmo assim.
        """
        if not self.languages or not languages:
            return True
        return any(language in self.languages for language in languages)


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
    "ruff": ToolAdapter(
        name="ruff",
        executable="ruff",
        analyzer=Analyzer.QA,
        languages=("python",),
        # O alvo não pode ser escrito: `--no-cache` evita o `.ruff_cache`, e `--no-fix`
        # com `--no-fix-only` anulam `fix`/`fix-only` da configuração dele.
        # `--exit-zero` mantém 0 com achados; `--force-exclude` vale para a raiz explícita.
        args=(
            "check",
            "--no-cache",
            "--no-fix",
            "--no-fix-only",
            "--exit-zero",
            "--output-format",
            "sarif",
            "--force-exclude",
        ),
        exclude_args=_ruff_excludes,
    ),
}


def tool_suggestions(languages: tuple[str, ...], enabled: tuple[str, ...] = ()) -> tuple[str, ...]:
    """Sugere ferramentas compatíveis com as linguagens detectadas e ainda não habilitadas."""
    # Sem linguagens detectadas `applies_to` aceita tudo, mas não há o que sugerir.
    if not languages:
        return ()
    suggestions: list[str] = []
    for name in sorted(ADAPTERS):
        adapter = ADAPTERS[name]
        if not adapter.languages or name in enabled or not adapter.applies_to(languages):
            continue
        matched = ", ".join(item for item in languages if item in adapter.languages)
        suggestions.append(
            f"Ferramenta externa sugerida para {matched}: {name} (ative com --tool {name})."
        )
    return tuple(suggestions)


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
