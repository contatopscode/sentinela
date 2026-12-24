"""Detecta as suítes de teste declaradas pelo projeto, sem executar nada."""

from __future__ import annotations

import configparser
import json
import tomllib
from dataclasses import dataclass
from pathlib import Path

from sentinela.collector import AnalysisContext


@dataclass(frozen=True, slots=True)
class Suite:
    tool: str
    # Parte estável do id dos achados: distingue as suítes de um mesmo repositório.
    key: str
    label: str
    file: str | None = None
    directory: Path | None = None


PYTEST_SUITE = Suite(tool="pytest", key="pytest", label="pytest")


def detect_suites(context: AnalysisContext) -> tuple[Suite, ...]:
    """pytest primeiro; depois uma suíte npm por package.json, ordenadas pelo caminho."""
    python = (PYTEST_SUITE,) if _uses_pytest(context) else ()
    return python + _npm_suites(context)


def _uses_pytest(context: AnalysisContext) -> bool:
    return any(map(_is_test_file, context.python_files)) or _has_pytest_config(context)


def _is_test_file(path: Path) -> bool:
    """Padrões padrão do pytest, conferidos só pelo nome."""
    name = path.name
    return name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py"))


def _has_pytest_config(context: AnalysisContext) -> bool:
    limit = context.max_file_bytes
    if _is_regular_file(context.root / "pytest.ini"):
        return True
    pyproject = _read_text(context.root / "pyproject.toml", limit)
    if pyproject is not None and _has_toml_options(pyproject):
        return True
    for name in ("setup.cfg", "tox.ini"):
        text = _read_text(context.root / name, limit)
        if text is not None and _has_ini_section(text):
            return True
    return False


def _has_toml_options(text: str) -> bool:
    try:
        tool = tomllib.loads(text).get("tool")
    except (ValueError, RecursionError):
        return False
    pytest = tool.get("pytest") if isinstance(tool, dict) else None
    return isinstance(pytest, dict) and "ini_options" in pytest


def _has_ini_section(text: str) -> bool:
    parser = configparser.RawConfigParser(strict=False)
    try:
        parser.read_string(text)
    except configparser.Error:
        return False
    return parser.has_section("pytest") or parser.has_section("tool:pytest")


def _npm_suites(context: AnalysisContext) -> tuple[Suite, ...]:
    declaring = sorted(
        (
            path
            for path in context.package_json_files
            if _declares_test_script(path, context.max_file_bytes)
        ),
        key=lambda item: item.relative_to(context.root).as_posix(),
    )
    covered = {path.parent for path in declaring}
    suites: list[Suite] = []
    for path in declaring:
        # O script do pacote ancestral responde pelos pacotes abaixo dele.
        if covered.intersection(path.parent.parents):
            continue
        directory = path.parent.relative_to(context.root).as_posix()
        at_root = directory == "."
        suites.append(
            Suite(
                tool="npm",
                key="npm" if at_root else f"npm:{directory}",
                label="npm test" if at_root else f"npm test em {directory}",
                file=path.relative_to(context.root).as_posix(),
                directory=path.parent.absolute(),
            )
        )
    return tuple(suites)


def _declares_test_script(path: Path, max_bytes: int) -> bool:
    text = _read_text(path, max_bytes)
    if text is None:
        return False
    try:
        manifest = json.loads(text)
    except (ValueError, RecursionError):
        return False
    scripts = manifest.get("scripts") if isinstance(manifest, dict) else None
    script = scripts.get("test") if isinstance(scripts, dict) else None
    return isinstance(script, str) and bool(script.strip())


def _is_regular_file(path: Path) -> bool:
    try:
        return not path.is_symlink() and path.is_file()
    except OSError:
        return False


def _read_text(path: Path, max_bytes: int) -> str | None:
    """Conteúdo do arquivo, ou None se ausente, ilegível ou acima do limite de leitura."""
    if not _is_regular_file(path):
        return None
    try:
        with path.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
        return raw.decode("utf-8-sig") if len(raw) <= max_bytes else None
    except (OSError, UnicodeDecodeError):
        return None
