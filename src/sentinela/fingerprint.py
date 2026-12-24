"""Impressão digital de conteúdo para a identidade dos achados."""

from __future__ import annotations

import hashlib

_TAMANHO = 16


def content_fingerprint(text: str) -> str:
    """Hash curto e estável do texto: distingue conteúdos sem guardar o original."""
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:_TAMANHO]
