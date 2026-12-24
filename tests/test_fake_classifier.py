from sentinela.classify.fake import FakeClassifier
from sentinela.models import Analyzer, Finding, Severity


def test_fake_classifier_preserves_input_order_and_severity() -> None:
    findings = [
        Finding(
            id="finding-1",
            analyzer=Analyzer.SECURITY,
            rule="example",
            title="Achado de exemplo",
            file="app.py",
            raw_severity=Severity.HIGH,
        ),
        Finding(
            id="finding-2",
            analyzer=Analyzer.QA,
            rule="example-test",
            title="Falha de teste",
            file="test_app.py",
            line=12,
            raw_severity=Severity.MEDIUM,
        ),
    ]

    decisions = FakeClassifier().classify(findings)

    assert [decision.finding_id for decision in decisions] == ["finding-1", "finding-2"]
    assert [decision.severity for decision in decisions] == [Severity.HIGH, Severity.MEDIUM]
    assert all(decision.confidence == 1 for decision in decisions)
    assert [decision.false_positive for decision in decisions] == [False, True]


def test_fake_classifier_accepts_empty_batch() -> None:
    assert FakeClassifier().classify([]) == []


def test_fake_classifier_does_not_suppress_a_real_secret_because_of_its_text() -> None:
    """A palavra 'example' na evidência não pode descartar um segredo de verdade."""
    finding = Finding(
        id="finding-1",
        analyzer=Analyzer.SECURITY,
        rule="generic-assignment",
        title="Possível segredo embutido no código",
        file="app.py",
        evidence='api_key = "[SEGREDO:mascarado]"  # example of usage',
        raw_severity=Severity.HIGH,
    )

    (decision,) = FakeClassifier().classify([finding])

    assert decision.false_positive is False


def test_fake_classifier_still_marks_example_files_as_false_positive() -> None:
    """O caminho do arquivo continua sendo o sinal confiável de material de exemplo."""
    finding = Finding(
        id="finding-1",
        analyzer=Analyzer.SECURITY,
        rule="generic-assignment",
        title="Possível segredo embutido no código",
        file="examples/config.py",
        evidence='api_key = "[SEGREDO:mascarado]"',
        raw_severity=Severity.HIGH,
    )

    (decision,) = FakeClassifier().classify([finding])

    assert decision.false_positive is True
