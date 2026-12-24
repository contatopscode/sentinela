"""Ferramentas externas que emitem SARIF e a ligação com o orquestrador."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinela.adapters.tools import ADAPTERS, ToolAdapter, run_adapter
from sentinela.collector import DEFAULT_EXCLUDES, AnalysisContext
from sentinela.config import load_settings
from sentinela.models import Analyzer
from sentinela.orchestrator import review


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
    assert set(ADAPTERS) == {"semgrep", "trivy"}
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
    monkeypatch.setattr("sentinela.orchestrator.find_executable", lambda name: None)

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
    monkeypatch.setattr("sentinela.orchestrator.find_executable", lambda tool: tool)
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

    monkeypatch.setattr("sentinela.orchestrator.find_executable", lambda tool: tool)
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
    monkeypatch.setattr("sentinela.orchestrator.find_executable", lambda tool: tool)
    monkeypatch.setattr(
        "sentinela.orchestrator.run_command", lambda command, context: (code, _sarif(), "falha")
    )

    report = review(_context(tmp_path, enabled_tools=(name,)))

    assert report.findings == ()
    assert report.warnings == (f"Ferramenta {name} falhou: RuntimeError",)
