import json
from pathlib import Path

import pytest

from sentinela.cli import main
from sentinela.collector import collect_context
from sentinela.gate import actionable_findings
from sentinela.models import Analyzer, Finding, Report, Severity
from sentinela.orchestrator import review
from sentinela.projects import ProjectRegistry
from sentinela.review_history import comparison, snapshot


def test_manual_triage_persists_and_is_limited_to_profile(tmp_path: Path) -> None:
    (tmp_path / "app.ts").write_text("eval(input);", encoding="utf-8")
    report = review(collect_context(tmp_path))
    registry = ProjectRegistry(tmp_path / "registry.sqlite")
    registry.record_review(report, snapshot(report, "profile"))
    key = report.priorities[0].key
    registry.set_false_positive("profile", key, True)
    assert ProjectRegistry(tmp_path / "registry.sqlite").triaged("profile") == {key}
    with pytest.raises(ValueError):
        registry.set_false_positive("other", key, True)
    registry.set_false_positive("profile", key, False)
    assert not registry.triaged("profile")


def test_prioritizes_localized_evidence_within_same_severity() -> None:
    from sentinela.diagnosis import build_priorities

    findings = tuple(
        Finding(
            id=str(line),
            analyzer=Analyzer.SECURITY,
            title=title,
            rule="sample",
            file="app.ts",
            line=line,
            raw_severity=Severity.HIGH,
        )
        for line, title in [(None, "A"), (12, "Z")]
    )
    priorities = build_priorities(Report(summary="", findings=findings), None)
    assert [item.evidence[0].line for item in priorities] == [12, None]
    assert "localização com linha disponível" in priorities[0].rationale


def test_direct_condition_precedes_contextual_signal_only_at_same_severity() -> None:
    from sentinela.diagnosis import build_priorities

    findings = (
        Finding(
            id="a",
            analyzer=Analyzer.SECURITY,
            title="Contexto",
            rule="unsafe-html",
            file="app.ts",
            line=1,
            raw_severity=Severity.HIGH,
        ),
        Finding(
            id="b",
            analyzer=Analyzer.SECURITY,
            title="TLS",
            rule="tls-verification-disabled",
            file="app.ts",
            line=2,
            raw_severity=Severity.HIGH,
        ),
        Finding(
            id="c",
            analyzer=Analyzer.SECURITY,
            title="Crítico",
            rule="unsafe-html",
            file="app.ts",
            line=3,
            raw_severity=Severity.CRITICAL,
        ),
    )
    priorities = build_priorities(Report(summary="", findings=findings), None)
    assert [item.title for item in priorities] == ["Crítico", "TLS", "Contexto"]
    assert "configuração direta" in priorities[1].rationale


def test_integrates_architecture_advice_without_changing_gate(tmp_path: Path) -> None:
    (tmp_path / "src.ts").write_text(
        "import fastify from 'fastify';\nconst app = fastify();\n"
        "app.post('/orders', async request => save(request.body));\n",
        encoding="utf-8",
    )

    report = review(collect_context(tmp_path), revision="synthetic-revision")

    item, access = report.priorities
    assert access.evidence[0].rule == "fastify-missing-access-control"
    assert access.severity == Severity.INFO
    assert item.area == "Arquitetura"
    assert item.confidence == "Revisão manual"
    assert item.impact and item.correction and item.verification
    assert [evidence.line for evidence in item.evidence] == [3, 3]
    assert report.revision == "synthetic-revision"
    assert not actionable_findings(report)


def test_unrelated_route_hook_does_not_prove_body_validation(tmp_path: Path) -> None:
    (tmp_path / "app.ts").write_text(
        "import fastify from 'fastify';\nconst app = fastify();\n"
        "app.post('/x', {preHandler: authenticate}, async req => save(req.body));\n",
        encoding="utf-8",
    )
    report = review(collect_context(tmp_path))
    assert any(item.evidence[0].rule == "fastify-body-contract" for item in report.priorities)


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
    assert changes.unverified == len(prior.priorities) == 2
    assert deferred.priorities == prior.priorities

    verified = Report(summary="Verificação concluída", completed_checks=("architecture",))
    changes, next_review = comparison(verified, snapshot(verified, "same-profile"), deferred)
    assert changes.resolved == 2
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
        "sentinela.orchestrator._external_findings", lambda *_: ([finding], ["SARIF importado"], [])
    )
    report = review(collect_context(tmp_path))
    (priority,) = report.priorities
    assert priority.evidence[0].source == "external"
    assert priority.severity == Severity.HIGH
    assert priority.correction and priority.verification
    assert "external" not in report.completed_checks
