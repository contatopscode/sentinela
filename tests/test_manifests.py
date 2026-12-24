from pathlib import Path

from sentinela.collector import AnalysisContext, collect_context


def _write(root: Path, name: str, content: str = "") -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_collector_lists_manifests_regardless_of_read_limits(tmp_path: Path) -> None:
    big = _write(tmp_path, "package-lock.json", "x" * 100)
    binary = _write(tmp_path, "requirements-dev.txt", "a\x00b")
    upper = _write(tmp_path, "sub/Requirements.TXT")
    project = _write(tmp_path, "pyproject.toml")
    for ignored in ("node_modules/x/package-lock.json", ".venv/requirements.txt", "notas.txt"):
        _write(tmp_path, ignored)
    _write(tmp_path, "vendor/requirements.txt")

    context = collect_context(tmp_path, max_file_bytes=10, extra_excludes=("vendor",))

    assert context.dependency_files == tuple(
        sorted(path.resolve() for path in (big, binary, upper, project))
    )
    assert AnalysisContext(root=tmp_path, python_files=()).dependency_files == ()


def test_collector_lists_package_json_outside_exclusions(tmp_path: Path) -> None:
    _write(tmp_path, "package.json", "{}")
    _write(tmp_path, "web/package.json", "{}")
    _write(tmp_path, "node_modules/lib/package.json", "{}")
    _write(tmp_path, "vendor/package.json", "{}")
    _write(tmp_path, "package.json.bak", "{}")

    context = collect_context(tmp_path, extra_excludes=("vendor",))

    assert [path.relative_to(context.root).as_posix() for path in context.package_json_files] == [
        "package.json",
        "web/package.json",
    ]
    assert AnalysisContext(root=tmp_path, python_files=()).package_json_files == ()
