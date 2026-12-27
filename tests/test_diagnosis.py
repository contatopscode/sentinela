import json
from pathlib import Path

import pytest

from sentinela.cli import main
from sentinela.collector import collect_context
from sentinela.gate import actionable_findings
from sentinela.models import Analyzer, Finding, Report, Severity
from sentinela.orchestrator import review
from sentinela.review_history import comparison, snapshot


def test_integrates_architecture_advice_without_changing_gate(tmp_path: Path) -> None:
    (tmp_path / "src.ts").write_text(
        "import fastify from 'fastify';\nconst app = fastify();\n"
        "app.post('/orders', async request => save(request.body));\n",
        encoding="utf-8",
    )

    report = review(collect_context(tmp_path), revision="synthetic-revision")

    (item,) = report.priorities
    assert item.area == "Arquitetura"
    assert item.confidence == "Revisão manual"
    assert item.impact and item.correction and item.verification
    assert [evidence.line for evidence in item.evidence] == [3, 3]
    assert report.revision == "synthetic-revision"
    assert not actionable_findings(report)


def test_report_comparison_cli_preserves_keys_when_line_moves(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = tmp_path / "source"
    project.mkdir()
    target = project / "app.ts"
    state = tmp_path / "history.json"
    # Literal sintético, sem credencial de provedor.
    dummy = "abcDEF987" + "987321"
    target.write_text(f'export const password = "{dummy}";\n', encoding="utf-8")
    args = ["review", str(project), "--format", "json"]
    assert main([*args, "--save-review", str(state)]) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["priorities"]
    assert dummy not in json.dumps(first["priorities"])
    assert dummy not in state.read_text(encoding="utf-8")

    target.write_text("\n" + target.read_text(encoding="utf-8"), encoding="utf-8")
    assert main([*args, "--compare-review", str(state)]) == 0
    moved = json.loads(capsys.readouterr().out)
    assert moved["changes"]["persistent"] == len(first["priorities"])
    assert moved["changes"]["new"] == 0

    target.write_text("export const configured = true;\n", encoding="utf-8")
    assert main([*args, "--compare-review", str(state)]) == 0
    fixed = json.loads(capsys.readouterr().out)
    assert fixed["changes"]["resolved"] == len(first["priorities"])
    assert fixed["changes"]["unverified"] == 0


def test_incomplete_review_preserves_items_for_later_revalidation(tmp_path: Path) -> None:
    (tmp_path / "api.ts").write_text(
        "import fastify from 'fastify';\nconst app = fastify();\n"
        "app.post('/orders', async request => save(request.body));\n",
        encoding="utf-8",
    )
    original = review(collect_context(tmp_path))
    prior = snapshot(original, "same-profile")
    incomplete = Report(summary="Verificação indisponível")
    changes, deferred = comparison(incomplete, snapshot(incomplete, "same-profile"), prior)
    assert changes.resolved == 0
    assert changes.unverified == 1
    assert deferred.priorities == prior.priorities

    verified = Report(summary="Verificação concluída", completed_checks=("architecture",))
    changes, next_review = comparison(verified, snapshot(verified, "same-profile"), deferred)
    assert changes.resolved == 1
    assert changes.unverified == 0
    assert next_review.priorities == {}


def test_external_evidence_is_prioritized_without_certainty(monkeypatch, tmp_path: Path) -> None:
    finding = Finding(
        id="foreign:lint:0",
        analyzer=Analyzer.QA,
        source="external",
        title="Resultado externo",
        rule="sample-rule",
        file="app.ts",
        raw_severity=Severity.HIGH,
    )
    monkeypatch.setattr(
        "sentinela.orchestrator._external_findings", lambda *_: ([finding], ["SARIF importado"])
    )
    report = review(collect_context(tmp_path))
    (priority,) = report.priorities
    assert priority.evidence[0].source == "external"
    assert priority.severity == Severity.HIGH
    assert priority.correction and priority.verification
    assert "external" not in report.completed_checks
