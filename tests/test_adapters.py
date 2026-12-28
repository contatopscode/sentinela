"""Ferramentas externas que emitem SARIF e a ligação com o orquestrador."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinela.adapters.tools import ADAPTERS, ToolAdapter, run_adapter, tool_suggestions
from sentinela.analyzers.commands import find_executable, run_command
from sentinela.collector import DEFAULT_EXCLUDES, AnalysisContext, collect_context
from sentinela.config import load_settings
from sentinela.models import Analyzer
from sentinela.orchestrator import review

RUFF_SUGGESTION = "Ferramenta externa sugerida para python: ruff (ative com --tool ruff)."


def _sarif(rule_id: str = "js/no-eval") -> str:
    return json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "Semgrep", "rules": []}},
                    "results": [
                        {
                            "ruleId": rule_id,
                            "level": "warning",
                            "message": {"text": "achado externo"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/app.ts"},
                                        "region": {"startLine": 2},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        }
    )


def _context(tmp_path: Path, **overrides: object) -> AnalysisContext:
    base: dict[str, object] = {
        "root": tmp_path,
        "python_files": (),
        "enabled_analyzers": (),
    }
    base.update(overrides)
    return AnalysisContext(**base)  # type: ignore[arg-type]


def test_registry_only_has_verified_sarif_flags(tmp_path: Path) -> None:
    assert set(ADAPTERS) == {"semgrep", "trivy", "ruff"}
    assert "--sarif" in ADAPTERS["semgrep"].command(tmp_path)
    assert "--config" in ADAPTERS["semgrep"].args
    assert ADAPTERS["trivy"].command(tmp_path)[1:3] == ["fs", "--format"]
    assert str(tmp_path) in ADAPTERS["trivy"].command(tmp_path)


def test_adapter_applies_to_any_repository_by_default() -> None:
    adapter = ToolAdapter(name="x", executable="x", analyzer=Analyzer.SECURITY)
    assert adapter.applies_to(())
    assert adapter.applies_to(("typescript",))
    scoped = ToolAdapter(name="y", executable="y", analyzer=Analyzer.SECURITY, languages=("go",))
    assert scoped.applies_to(("go", "python"))
    assert not scoped.applies_to(("python",))


def test_ruff_adapter_is_registered_for_python() -> None:
    adapter = ADAPTERS["ruff"]

    assert adapter.args == (
        "check",
        "--no-cache",
        "--no-fix",
        "--no-fix-only",
        "--exit-zero",
        "--output-format",
        "sarif",
        "--force-exclude",
    )
    assert adapter.languages == ("python",)
    assert adapter.analyzer is Analyzer.QA


@pytest.mark.parametrize(
    ("languages", "expected"),
    [((), True), (("python",), True), (("javascript", "typescript"), False)],
)
def test_scoped_adapter_only_refuses_known_other_languages(
    languages: tuple[str, ...], expected: bool
) -> None:
    assert ADAPTERS["ruff"].applies_to(languages) is expected


@pytest.mark.parametrize(
    ("languages", "enabled", "expected"),
    [
        (("python",), (), (RUFF_SUGGESTION,)),
        (("python", "javascript"), (), (RUFF_SUGGESTION,)),
        (("javascript",), (), ()),
        ((), (), ()),
        (("python",), ("ruff",), ()),
    ],
)
def test_tool_suggestions(
    languages: tuple[str, ...], enabled: tuple[str, ...], expected: tuple[str, ...]
) -> None:
    assert tool_suggestions(languages, enabled) == expected


def test_tool_suggestions_are_ordered_by_name(monkeypatch: pytest.MonkeyPatch) -> None:
    extra = ToolAdapter(name="aaa", executable="aaa", analyzer=Analyzer.QA, languages=("python",))
    monkeypatch.setitem(ADAPTERS, "aaa", extra)

    assert tool_suggestions(("python",)) == (
        "Ferramenta externa sugerida para python: aaa (ative com --tool aaa).",
        RUFF_SUGGESTION,
    )


def test_ruff_receives_the_exclusions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sentinela.adapters.tools._WINDOWS", False)
    adapter = ADAPTERS["ruff"]
    excludes = ("node_modules", "src/gerado/", "*.log", "a?b", "app/[id]", "{c}", "x\ny", "d,e")

    command = adapter.command(tmp_path, excludes)

    assert [item for item in command if item.startswith("--extend-exclude=")] == [
        "--extend-exclude=node_modules",
        "--extend-exclude=src/gerado",
        r"--extend-exclude=\*.log",
        r"--extend-exclude=a\?b",
        r"--extend-exclude=app/\[id\]",
        r"--extend-exclude=\{c\}",
    ]
    assert adapter.unforwarded_excludes(excludes) == ["x\ny", "d,e"]
    assert command[-1] == str(tmp_path)


def test_ruff_does_not_rely_on_escapes_on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sentinela.adapters.tools._WINDOWS", True)
    excludes = ("app/[id]", "docs")

    assert ADAPTERS["ruff"].unforwarded_excludes(excludes) == ["app/[id]"]
    assert "--extend-exclude=docs" in ADAPTERS["ruff"].command(Path("."), excludes)


def test_run_adapter_converts_the_tool_output(tmp_path: Path) -> None:
    adapter = ADAPTERS["semgrep"]
    calls: list[list[str]] = []

    def runner(command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
        calls.append(command)
        return 0, _sarif(), ""

    findings = run_adapter(adapter, _context(tmp_path), runner)

    assert calls and calls[0][0] == "semgrep"
    assert [item.rule for item in findings] == ["js/no-eval"]
    assert findings[0].analyzer is Analyzer.SECURITY


def test_run_adapter_reports_empty_output(tmp_path: Path) -> None:
    def runner(command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
        return 2, "", "erro de configuracao"

    with pytest.raises(RuntimeError, match="não produziu SARIF"):
        run_adapter(ADAPTERS["trivy"], _context(tmp_path), runner)


def test_sarif_input_file_is_aggregated(tmp_path: Path) -> None:
    sarif = tmp_path / "externo.sarif"
    sarif.write_text(_sarif("segredo-no-bundle"), encoding="utf-8")

    report = review(_context(tmp_path, sarif_inputs=(str(sarif),)))

    assert [item.rule for item in report.findings] == ["segredo-no-bundle"]
    assert "fonte(s) externa(s)" in report.summary
    assert report.warnings == ()


def test_unreadable_sarif_input_becomes_a_warning(tmp_path: Path) -> None:
    report = review(_context(tmp_path, sarif_inputs=(str(tmp_path / "nao-existe.sarif"),)))

    assert report.findings == ()
    assert any("nao-existe.sarif" in warning for warning in report.warnings)


def test_unknown_tool_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Ferramenta desconhecida"):
        review(_context(tmp_path, enabled_tools=("nao-existe",)))


def test_missing_tool_becomes_a_warning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sentinela.orchestrator.find_executable", lambda *_: None)

    report = review(_context(tmp_path, enabled_tools=("semgrep",)))

    assert report.findings == ()
    assert any("semgrep" in warning for warning in report.warnings)


def test_tools_are_opt_in_and_validated(monkeypatch: pytest.MonkeyPatch) -> None:
    assert load_settings().tools == ()
    monkeypatch.setenv("SENTINELA_TOOLS", " semgrep , trivy ")
    assert load_settings().tools == ("semgrep", "trivy")
    monkeypatch.setenv("SENTINELA_TOOLS", "nao-existe")
    with pytest.raises(ValueError, match="ferramentas desconhecidas"):
        load_settings()


def test_semgrep_receives_the_exclusions(tmp_path: Path) -> None:
    command = ADAPTERS["semgrep"].command(tmp_path, ("node_modules", "src/gerado/"))

    assert "--exclude=node_modules" in command
    assert "--exclude=/src/gerado" in command
    assert command[-1] == str(tmp_path)


def test_trivy_receives_the_exclusions(tmp_path: Path) -> None:
    command = ADAPTERS["trivy"].command(tmp_path, ("node_modules", "src/gerado/"))

    for flag in ("--skip-dirs", "--skip-files"):
        assert f"{flag}=node_modules" in command
        assert f"{flag}=**/node_modules" in command
        assert f"{flag}=src/gerado" in command
        assert f"{flag}=**/src/gerado" not in command
    assert command[-1] == str(tmp_path)


def test_semgrep_escapes_special_characters() -> None:
    adapter = ADAPTERS["semgrep"]
    excludes = ("*.log", "a?b", "!x", "#y", "a,b", "{c}", "app/[id]")

    command = adapter.command(Path("."), excludes)

    assert [item for item in command if item.startswith("--exclude=")] == [
        r"--exclude=\*.log",
        r"--exclude=a\?b",
        r"--exclude=\!x",
        r"--exclude=\#y",
        "--exclude=a,b",
        "--exclude={c}",
    ]
    assert adapter.unforwarded_excludes(excludes) == ["app/[id]"]


def test_trivy_escapes_special_characters(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sentinela.adapters.tools._WINDOWS", False)
    adapter = ADAPTERS["trivy"]
    excludes = ("app/[id]", "*.log", "a,b", 'a"b')

    command = adapter.command(Path("."), excludes)

    assert r"--skip-dirs=app/\[id\]" in command
    assert r"--skip-files=**/\*.log" in command
    assert not any("a,b" in item or 'a"b' in item for item in command)
    assert adapter.unforwarded_excludes(excludes) == ["a,b", 'a"b']


def test_trivy_does_not_rely_on_escapes_on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sentinela.adapters.tools._WINDOWS", True)
    excludes = ("private[id]", "docs")

    assert ADAPTERS["trivy"].unforwarded_excludes(excludes) == ["private[id]"]
    assert "--skip-dirs=docs" in ADAPTERS["trivy"].command(Path("."), excludes)


@pytest.mark.parametrize(
    ("name", "entry"),
    [("semgrep", "private[id]"), ("trivy", "a,b")],
)
def test_unforwarded_exclusion_warns_and_still_filters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, entry: str
) -> None:
    monkeypatch.setattr("sentinela.orchestrator.find_executable", lambda tool, *_: tool)
    sarif = _sarif().replace("src/app.ts", f"{entry}/app.ts")
    monkeypatch.setattr(
        "sentinela.orchestrator.run_command", lambda command, context: (0, sarif, "")
    )

    report = review(_context(tmp_path, enabled_tools=(name,), excludes=(entry, "docs")))

    assert report.findings == ()
    warning = (
        f'Exclusão "{entry}" não repassada ao {name}: a ferramenta pode ler '
        "esse caminho (os achados dele continuam fora do relatório)."
    )
    assert report.warnings == (warning,)


@pytest.mark.parametrize("name", ["semgrep", "trivy"])
def test_simple_exclusions_do_not_warn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    calls: list[list[str]] = []

    def runner(command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
        calls.append(command)
        return 0, _sarif(), ""

    monkeypatch.setattr("sentinela.orchestrator.find_executable", lambda tool, *_: tool)
    monkeypatch.setattr("sentinela.orchestrator.run_command", runner)
    excludes = (*DEFAULT_EXCLUDES, "docs", "utils/legado")

    report = review(_context(tmp_path, enabled_tools=(name,), excludes=excludes))

    assert report.warnings == ()
    assert any(item.endswith("=docs") for item in calls[0])
    assert any(item.endswith("utils/legado") for item in calls[0])


def test_run_adapter_passes_and_enforces_the_exclusions(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def runner(command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
        calls.append(command)
        return 0, _sarif(), ""

    for entry in ("src", "app.ts", "src/app.ts"):
        assert run_adapter(ADAPTERS["semgrep"], _context(tmp_path, excludes=(entry,)), runner) == []
    assert "--exclude=src" in calls[0]
    kept = run_adapter(ADAPTERS["semgrep"], _context(tmp_path, excludes=("lib/app.ts",)), runner)
    assert [item.file for item in kept] == ["src/app.ts"]


@pytest.mark.parametrize("name", ["semgrep", "trivy"])
@pytest.mark.parametrize("code", [1, 2])
def test_undocumented_exit_code_discards_valid_sarif(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, code: int
) -> None:
    monkeypatch.setattr("sentinela.orchestrator.find_executable", lambda tool, *_: tool)
    monkeypatch.setattr(
        "sentinela.orchestrator.run_command", lambda command, context: (code, _sarif(), "falha")
    )

    report = review(_context(tmp_path, enabled_tools=(name,)))

    assert report.findings == ()
    assert report.warnings == (f"Ferramenta {name} falhou: RuntimeError",)


def test_review_suggests_tools_for_the_detected_language(tmp_path: Path) -> None:
    report = review(_context(tmp_path, languages=("python",)))

    assert report.suggestions == (RUFF_SUGGESTION,)
    assert report.warnings == ()


@pytest.mark.parametrize("languages", [("python",), ()])
def test_enabled_scoped_tool_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, languages: tuple[str, ...]
) -> None:
    calls: list[list[str]] = []

    def runner(command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
        calls.append(command)
        return 0, _sarif("F401"), ""

    monkeypatch.setattr("sentinela.orchestrator.find_executable", lambda tool, *_: tool)
    monkeypatch.setattr("sentinela.orchestrator.run_command", runner)

    report = review(_context(tmp_path, languages=languages, enabled_tools=("ruff",)))

    assert [item.rule for item in report.findings] == ["F401"]
    assert report.suggestions == ()
    assert report.warnings == ()
    assert calls[0][calls[0].index("--output-format") + 1] == "sarif"


def test_tool_for_another_language_is_skipped_with_a_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def runner(command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
        pytest.fail("a ferramenta não deveria rodar")

    monkeypatch.setattr("sentinela.orchestrator.find_executable", lambda tool, *_: tool)
    monkeypatch.setattr("sentinela.orchestrator.run_command", runner)

    report = review(
        _context(tmp_path, languages=("javascript", "typescript"), enabled_tools=("ruff",))
    )

    assert report.suggestions == ()
    assert report.warnings == (
        "Ferramenta ruff ignorada: o repositório não tem arquivos de python.",
    )


needs_ruff = pytest.mark.skipif(find_executable("ruff") is None, reason="ruff não instalado")


@needs_ruff
def test_real_ruff_reports_findings_without_writing_cache(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import os\n", encoding="utf-8")
    (tmp_path / "excluido").mkdir()
    (tmp_path / "excluido" / "gen.py").write_text("import sys\n", encoding="utf-8")
    context = _context(
        tmp_path,
        languages=("python",),
        enabled_tools=("ruff",),
        excludes=(*DEFAULT_EXCLUDES, "excluido"),
    )

    report = review(context)
    _, raw, _ = run_command(ADAPTERS["ruff"].command(tmp_path, context.excludes), context)

    assert [(item.rule, item.file) for item in report.findings] == [("F401", "app.py")]
    assert report.findings[0].analyzer is Analyzer.QA
    assert report.warnings == ()
    # O relatório também filtra excluídos; a saída crua prova que o Ruff nem os leu.
    assert "gen.py" not in raw
    assert not (tmp_path / ".ruff_cache").exists()


@needs_ruff
def test_oversized_python_file_still_counts_as_python(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import os\n\n" + "x = 1\n" * 64, encoding="utf-8")
    (tmp_path / "README.md").write_text("# projeto\n", encoding="utf-8")

    context = collect_context(
        tmp_path,
        enabled_analyzers=(),
        enabled_tools=("ruff",),
        max_file_bytes=64,
    )
    report = review(context)

    assert {path.name for path in context.text_files} == {"README.md"}
    assert set(context.languages) == {"python", "markdown"}
    assert [(item.rule, item.file) for item in report.findings] == [("F401", "app.py")]
    assert not any("ignorada" in warning for warning in report.warnings)


@needs_ruff
@pytest.mark.parametrize("setting", ["fix = true", "fix-only = true"])
def test_real_ruff_never_rewrites_the_target(tmp_path: Path, setting: str) -> None:
    (tmp_path / "pyproject.toml").write_text(f"[tool.ruff]\n{setting}\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("import os\n", encoding="utf-8")

    report = review(_context(tmp_path, languages=("python",), enabled_tools=("ruff",)))

    assert (tmp_path / "app.py").read_text(encoding="utf-8") == "import os\n"
    assert [item.rule for item in report.findings] == ["F401"]
