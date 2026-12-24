"""Reconhecimento de manifestos de dependências pelo nome do arquivo."""

from __future__ import annotations

from enum import StrEnum


class ManifestKind(StrEnum):
    REQUIREMENTS = "requirements"
    PYPROJECT = "pyproject"
    PACKAGE_LOCK = "package-lock"


def manifest_kind(filename: str) -> ManifestKind | None:
    """Fonte única usada pelo coletor e pela auditoria de dependências."""
    lowered = filename.lower()
    if lowered.startswith("requirements") and lowered.endswith(".txt"):
        return ManifestKind.REQUIREMENTS
    if filename == "pyproject.toml":
        return ManifestKind.PYPROJECT
    if filename == "package-lock.json":
        return ManifestKind.PACKAGE_LOCK
    return None
