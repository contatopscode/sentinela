"""Ferramentas externas que emitem SARIF e a ligação com o orquestrador."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinela.adapters.tools import ADAPTERS, ToolAdapter, run_adapter
from sentinela.collector import AnalysisContext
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
