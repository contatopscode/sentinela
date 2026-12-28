"""Coleta metadados locais sem modificar o repositório analisado."""

from __future__ import annotations

import os
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from sentinela.manifests import manifest_kind

# Diretórios que nunca contêm código do projeto: ambientes, caches e artefatos de build.
DEFAULT_EXCLUDES: tuple[str, ...] = (
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "site-packages",
    "node_modules",
    ".tox",
    ".nox",
    ".eggs",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    ".claude/worktrees",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
)

# Fontes JavaScript e TypeScript; por ora só a varredura de segredos as lê.
SCRIPT_SUFFIXES: frozenset[str] = frozenset(
    {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
)

# Linguagem por extensão. Serve para relatar o que há no repositório e para
# escolher quais ferramentas externas fazem sentido; não é uma lista de
# linguagens suportadas pelo Sentinela, que trabalha com qualquer arquivo de texto.
LANGUAGE_BY_SUFFIX: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".vue": "vue",
    ".svelte": "svelte",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".swift": "swift",
    ".m": "objc",
    ".mm": "objc",
    ".scala": "scala",
    ".pl": "perl",
    ".lua": "lua",
    ".r": "r",
    ".dart": "dart",
    ".ex": "elixir",
    ".exs": "elixir",
    ".erl": "erlang",
    ".hs": "haskell",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ps1": "powershell",
    ".sql": "sql",
    ".html": "html",
    ".htm": "html",
    ".css": "css",
    ".scss": "css",
    ".sass": "css",
    ".less": "css",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
    ".ini": "ini",
    ".xml": "xml",
    ".tf": "terraform",
    ".md": "markdown",
    ".mdx": "markdown",
    ".rst": "markdown",
    ".txt": "text",
}

# Teto padrão de tamanho para um arquivo ser lido como texto.
DEFAULT_ANALYZERS = ("qa", "security", "performance", "architecture")
DEFAULT_MAX_FILE_BYTES = 1_000_000

# Verificações de JavaScript e TypeScript que executam ferramentas do projeto.
CHECKS = ("typecheck", "lint", "coverage")

_BINARY_ISSUE = "binário"


def is_script_source(path: Path) -> bool:
    """Declarações de tipo e bundles minificados não são código escrito no projeto."""
    name = path.name
    if name.endswith((".d.ts", ".d.mts", ".d.cts")) or ".min." in name:
        return False
    return path.suffix in SCRIPT_SUFFIXES


_BINARY_PROBE_BYTES = 8192


def _text_file_issue(path: Path, *, max_bytes: int) -> str | None:
    """Motivo para o arquivo não ser lido como texto; None quando é texto legível.

    Binário (`_BINARY_ISSUE`) é política de sempre; os demais motivos (limite de
    tamanho e erro de leitura) deixam a varredura incompleta e são registrados.
    Em arquivo acima do limite, a amostra de byte nulo vai até o limite de leitura,
    em vez dos primeiros 8192 bytes, para não confundir binário grande com texto.
    """
    try:
        size = path.stat().st_size
        probe = max_bytes if size > max_bytes else _BINARY_PROBE_BYTES
        with path.open("rb") as handle:
            chunk = handle.read(probe)
    except OSError as exc:
        return f"erro de leitura ({type(exc).__name__})"
    if b"\x00" in chunk:
        return _BINARY_ISSUE
    if size > max_bytes:
        return f"acima do limite de {max_bytes} bytes"
    return None


def is_text_file(path: Path, *, max_bytes: int = DEFAULT_MAX_FILE_BYTES) -> bool:
    """Heurística de conteúdo: binário tem byte nulo e arquivo grande demais fica de fora.

    Não depende de extensão, para que qualquer linguagem seja coberta sem manter
    uma lista de sufixos que sempre fica desatualizada.
    """
    return _text_file_issue(path, max_bytes=max_bytes) is None


def detect_languages(files: Iterable[Path]) -> tuple[str, ...]:
    """Linguagens presentes, da mais frequente para a menos frequente."""
    counts: Counter[str] = Counter()
    for path in files:
        language = LANGUAGE_BY_SUFFIX.get(path.suffix.lower())
        if language is not None:
            counts[language] += 1
    return tuple(name for name, _ in sorted(counts.items(), key=lambda item: (-item[1], item[0])))


@dataclass(frozen=True, slots=True)
class AnalysisContext:
    root: Path
    python_files: tuple[Path, ...]
    script_files: tuple[Path, ...] = ()
    text_files: tuple[Path, ...] | None = None
    # Arquivos de texto que ficaram fora da leitura (tamanho ou erro de leitura).
    omitted_files: tuple[str, ...] = ()
    # Diretórios que o percurso não conseguiu ler (permissão ou falha do sistema).
    omitted_directories: tuple[str, ...] = ()
    languages: tuple[str, ...] = ()
    run_tests: bool = False
    allow_network_audit: bool = False
    enabled_analyzers: tuple[str, ...] = DEFAULT_ANALYZERS
    enabled_tools: tuple[str, ...] = ()
    enabled_checks: tuple[str, ...] = ()
    sarif_inputs: tuple[str, ...] = ()
    coverage_file: Path | None = None
    max_findings: int = 200
    max_evidence_chars: int = 1000
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    timeout_seconds: int = 120
    test_durations: tuple[tuple[str, float], ...] = ()
    passthrough_env: tuple[str, ...] = ()
    excludes: tuple[str, ...] = DEFAULT_EXCLUDES
    dependency_files: tuple[Path, ...] = ()
    package_json_files: tuple[Path, ...] = ()
    # Raiz analisada: continua valendo quando uma ferramenta roda em outro diretório.
    project_root: Path | None = None


def is_excluded(relative: Path, excludes: tuple[str, ...]) -> bool:
    """Compara só o caminho relativo à raiz; nomes simples valem em qualquer nível.

    Um nome simples casa com qualquer parte do caminho, inclusive o nome do
    próprio arquivo: excluir "setup.py" precisa tirar o arquivo, e não só a
    pasta que o contém. Um caminho com "/" é ancorado na raiz.
    """
    parts = relative.parts
    for entry in excludes:
        wanted = tuple(part for part in entry.strip("/").split("/") if part)
        if not wanted:
            continue
        size = len(wanted)
        if size == 1:
            if wanted[0] in parts:
                return True
        elif parts[:size] == wanted:
            return True
    return False


def collect_context(
    root: str | Path,
    *,
    run_tests: bool = False,
    allow_network_audit: bool = False,
    enabled_analyzers: tuple[str, ...] = DEFAULT_ANALYZERS,
    enabled_tools: tuple[str, ...] = (),
    enabled_checks: tuple[str, ...] = (),
    sarif_inputs: tuple[str, ...] = (),
    max_findings: int = 200,
    max_evidence_chars: int = 1000,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    timeout_seconds: int = 120,
    passthrough_env: tuple[str, ...] = (),
    extra_excludes: tuple[str, ...] = (),
) -> AnalysisContext:
    """Valida o diretório e lista as fontes sem seguir symlinks e sem escrever nada."""
    try:
        resolved = Path(root).expanduser().resolve(strict=True)
    except FileNotFoundError as exc:
        raise ValueError(f"O caminho não existe: {root}") from exc
    if not resolved.is_dir():
        raise ValueError(f"O caminho não é um diretório: {resolved}")
    excludes = DEFAULT_EXCLUDES + tuple(extra_excludes)
    python_files: list[Path] = []
    script_files: list[Path] = []
    text_files: list[Path] = []
    omitted_files: list[str] = []
    omitted_directories: list[str] = []

    def on_walk_error(error: OSError) -> None:
        raw = error.filename if error.filename is not None else os.fspath(resolved)
        path = Path(os.fsdecode(raw))
        try:
            relative = path.relative_to(resolved).as_posix()
        except ValueError:
            relative = path.name
        omitted_directories.append(f"{relative}: erro ao percorrer ({type(error).__name__})")

    # Todo caminho não excluído conta para a detecção de linguagem, inclusive
    # arquivo grande ou binário: os limites de leitura não escondem a linguagem.
    language_files: list[Path] = []
    # Manifestos também ignoram os limites de leitura: quem os lê é o auditor.
    dependency_files: list[Path] = []
    package_json_files: list[Path] = []
    for directory, dirnames, filenames in os.walk(resolved, onerror=on_walk_error):
        base = Path(directory)
        relative_dir = base.relative_to(resolved)
        # Poda diretórios excluídos antes de descer (node_modules pode ter milhares de arquivos).
        dirnames[:] = sorted(
            name
            for name in dirnames
            if not (base / name).is_symlink()
            and not is_excluded(relative_dir / name / "_", excludes)
        )
        for filename in filenames:
            path = base / filename
            if path.is_symlink() or not path.is_file():
                continue
            relative = path.relative_to(resolved)
            if is_excluded(relative, excludes):
                continue
            language_files.append(path)
            if manifest_kind(filename) is not None:
                dependency_files.append(path)
            if filename == "package.json":
                package_json_files.append(path)
            is_python = path.suffix == ".py"
            is_script = is_script_source(path)
            if is_python:
                python_files.append(path)
            elif is_script:
                script_files.append(path)
            # Declarações de tipo e bundles minificados não são código escrito no
            # projeto, então ficam fora também da varredura de texto.
            generated = path.suffix in SCRIPT_SUFFIXES and not is_script
            if not generated:
                issue = _text_file_issue(path, max_bytes=max_file_bytes)
                if issue is None:
                    text_files.append(path)
                elif issue != _BINARY_ISSUE:
                    omitted_files.append(f"{relative.as_posix()}: {issue}")
    ordered_text = tuple(sorted(text_files))
    return AnalysisContext(
        root=resolved,
        project_root=resolved,
        python_files=tuple(sorted(python_files)),
        script_files=tuple(sorted(script_files)),
        text_files=ordered_text,
        omitted_files=tuple(sorted(omitted_files)),
        omitted_directories=tuple(sorted(omitted_directories)),
        languages=detect_languages(language_files),
        run_tests=run_tests,
        allow_network_audit=allow_network_audit,
        enabled_analyzers=enabled_analyzers,
        enabled_tools=enabled_tools,
        enabled_checks=enabled_checks,
        sarif_inputs=sarif_inputs,
        max_findings=max_findings,
        max_evidence_chars=max_evidence_chars,
        max_file_bytes=max_file_bytes,
        timeout_seconds=timeout_seconds,
        passthrough_env=passthrough_env,
        excludes=excludes,
        dependency_files=tuple(sorted(dependency_files)),
        package_json_files=tuple(sorted(package_json_files)),
    )
