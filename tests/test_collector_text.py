"""Coleta agnóstica de linguagem: qualquer arquivo de texto entra na varredura."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinela.analyzers.security import SecurityAnalyzer
from sentinela.collector import (
    AnalysisContext,
    collect_context,
    detect_languages,
    is_text_file,
)


def _write(root: Path, relative: str, content: str = "conteudo\n") -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_text_files_cover_any_extension(tmp_path: Path) -> None:
    for relative in ("app.py", "web/app.ts", "db/001.sql", "README.md", "config.yaml"):
        _write(tmp_path, relative)

    context = collect_context(tmp_path)

    found = {path.relative_to(tmp_path).as_posix() for path in context.text_files}
    assert found == {"app.py", "web/app.ts", "db/001.sql", "README.md", "config.yaml"}


def test_binary_and_oversized_files_stay_out(tmp_path: Path) -> None:
    _write(tmp_path, "ok.txt", "texto\n")
    (tmp_path / "imagem.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00")
    (tmp_path / "grande.sql").write_text("x" * 4096, encoding="utf-8")

    context = collect_context(tmp_path, max_file_bytes=1024)

    found = {path.name for path in context.text_files}
    assert found == {"ok.txt"}
    assert context.omitted_files == ("grande.sql: acima do limite de 1024 bytes",)
    assert not is_text_file(tmp_path / "imagem.png")
    assert not is_text_file(tmp_path / "grande.sql", max_bytes=1024)


def test_unreadable_file_is_recorded_as_omitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, "ok.txt")
    ilegivel = _write(tmp_path, "ilegivel.txt")
    original = Path.open

    def open_falha(self: Path, *args, **kwargs):
        if self == ilegivel:
            raise PermissionError("sem permissao")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", open_falha)

    context = collect_context(tmp_path)

    assert [path.name for path in context.text_files] == ["ok.txt"]
    assert context.omitted_files == ("ilegivel.txt: erro de leitura (PermissionError)",)


def test_oversized_binary_is_not_recorded_as_omitted(tmp_path: Path) -> None:
    _write(tmp_path, "ok.txt", "texto\n")
    (tmp_path / "grande.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00" + b"x" * 4096)

    context = collect_context(tmp_path, max_file_bytes=1024)

    assert {path.name for path in context.text_files} == {"ok.txt"}
    assert context.omitted_files == ()


def test_oversized_binary_with_late_nul_is_not_omitted(tmp_path: Path) -> None:
    _write(tmp_path, "ok.txt", "texto\n")
    # Byte nulo depois dos primeiros 8192 bytes, mas dentro do limite de leitura.
    (tmp_path / "grande.bin").write_bytes(b"a" * 9000 + b"\x00" + b"b" * 2000)

    context = collect_context(tmp_path, max_file_bytes=10_000)

    assert {path.name for path in context.text_files} == {"ok.txt"}
    assert context.omitted_files == ()


def test_oversized_file_without_nul_in_read_limit_counts_as_omitted(tmp_path: Path) -> None:
    _write(tmp_path, "ok.txt", "texto\n")
    # O byte nulo fica além do limite de leitura: o arquivo é tratado como texto
    # omitido (fail-closed) até o próximo limite configurado.
    (tmp_path / "grande.bin").write_bytes(b"a" * 1030 + b"\x00" + b"b" * 1000)

    context = collect_context(tmp_path, max_file_bytes=1024)

    assert {path.name for path in context.text_files} == {"ok.txt"}
    assert context.omitted_files == ("grande.bin: acima do limite de 1024 bytes",)


def test_unreadable_directory_is_recorded_as_omitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bloqueado = tmp_path / "bloqueado"

    def walk_falho(top: str | Path, *, onerror=None, **kwargs):
        erro = PermissionError("sem permissao")
        erro.filename = str(bloqueado)
        if onerror is not None:
            onerror(erro)
        yield str(top), [], ["ok.txt"]

    _write(tmp_path, "ok.txt")
    monkeypatch.setattr("sentinela.collector.os.walk", walk_falho)

    context = collect_context(tmp_path)

    assert [path.name for path in context.text_files] == ["ok.txt"]
    assert context.omitted_directories == ("bloqueado: erro ao percorrer (PermissionError)",)


def test_declarations_and_minified_bundles_are_not_project_code(tmp_path: Path) -> None:
    _write(tmp_path, "types/env.d.ts", 'declare const password: "exemplo-de-declaracao";\n')
    _write(tmp_path, "public/vendor.min.js", 'var e={password:"valor-de-bundle"};\n')
    _write(tmp_path, "src/index.ts", "export const ok = 1;\n")

    context = collect_context(tmp_path)

    found = {path.relative_to(tmp_path).as_posix() for path in context.text_files}
    assert found == {"src/index.ts"}


def test_languages_are_detected_by_frequency(tmp_path: Path) -> None:
    for index in range(3):
        _write(tmp_path, f"src/mod{index}.ts", "export const x = 1;\n")
    _write(tmp_path, "app.py", "x = 1\n")
    _write(tmp_path, "notas.md", "# notas\n")

    context = collect_context(tmp_path)

    assert context.languages[0] == "typescript"
    assert set(context.languages) == {"typescript", "python", "markdown"}
    assert detect_languages([]) == ()


@pytest.mark.parametrize(
    ("name", "content", "max_bytes"),
    [
        ("app.py", b"import os\n", 8),
        ("blob.py", b"\x00import os\n", 1_000_000),
    ],
)
def test_languages_do_not_depend_on_text_limits(
    tmp_path: Path, name: str, content: bytes, max_bytes: int
) -> None:
    (tmp_path / name).write_bytes(content)
    # Conteúdo curto o bastante para caber no limite mesmo com CRLF do Windows.
    _write(tmp_path, "notas.md", "# n\n")

    context = collect_context(tmp_path, max_file_bytes=max_bytes)

    assert {path.name for path in context.text_files} == {"notas.md"}
    assert set(context.languages) == {"python", "markdown"}


def test_secret_scan_reaches_files_outside_python_and_javascript(tmp_path: Path) -> None:
    _write(tmp_path, "db/002.sql", "SET password = 'senha-de-producao-123';\n")

    context = collect_context(tmp_path)
    findings = SecurityAnalyzer(runner=lambda *_: (127, "", "")).run(context)

    assert [finding.file for finding in findings] == ["db/002.sql"]
    assert "senha-de-producao-123" not in findings[0].evidence


@pytest.mark.parametrize(
    ("name", "content", "max_bytes"),
    [
        ("large.py", b"password = 'valor-ficticio-123'\n", 1),
        ("blob.py", b"\x00password = 'valor-ficticio-123'\n", 1_000_000),
    ],
)
def test_repository_without_eligible_text_is_not_scanned(
    tmp_path: Path, name: str, content: bytes, max_bytes: int
) -> None:
    (tmp_path / name).write_bytes(content)
    context = collect_context(tmp_path, max_file_bytes=max_bytes)

    assert context.text_files == ()
    assert SecurityAnalyzer()._scan_secrets(context) == []


def test_hand_built_context_still_scans_python_files(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text("password = 'valor-ficticio-123'\n", encoding="utf-8")
    context = AnalysisContext(root=tmp_path, python_files=(source,))

    assert [item.file for item in SecurityAnalyzer()._scan_secrets(context)] == ["app.py"]
