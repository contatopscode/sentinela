import hashlib
import json
from collections.abc import Callable
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import pytest

from sentinela.classify.cache import CachingClassifier
from sentinela.classify.openai_classifier import DecisionBatch, OpenAIClassifier
from sentinela.classify.router import BudgetedClassifier
from sentinela.collector import AnalysisContext, collect_context
from sentinela.guardrails import cap_findings
from sentinela.masking import mask_finding, mask_free_text, mask_text
from sentinela.models import Analyzer, Decision, Finding, Report, Severity
from sentinela.orchestrator import review
from sentinela.report.json_out import render as render_json
from sentinela.report.markdown import render as render_markdown
from sentinela.report.sarif import render as render_sarif


def _finding(identifier: str = "finding-1", evidence: str = "") -> Finding:
    return Finding(
        id=identifier,
        analyzer=Analyzer.SECURITY,
        rule="example-rule",
        title="Finding title",
        file="sample.py",
        line=3,
        evidence=evidence,
        raw_severity=Severity.HIGH,
    )


class FakeResponses:
    def __init__(self, responses: list[object]) -> None:
        self.responses = responses
        self.calls: list[dict[str, object]] = []

    def parse(self, **kwargs: object) -> object:
        self.calls.append(kwargs)
        return self.responses.pop(0)


def test_openai_classifier_masks_before_request_and_validates_response() -> None:
    secret_text = "password='local-demo-value-123'"
    safe_id = f"finding-0-{hashlib.sha256(b'finding-1').hexdigest()[:16]}"
    decision = Decision(finding_id=safe_id, severity=Severity.MEDIUM, confidence=0.8)
    parsed = DecisionBatch(decisions=[decision])
    response = SimpleNamespace(
        output_parsed=parsed,
        usage=SimpleNamespace(input_tokens=21, output_tokens=8),
    )
    responses = FakeResponses([response])
    classifier = OpenAIClassifier(
        model="configured-model",
        client=SimpleNamespace(responses=responses),
    )

    decisions = classifier.classify([_finding(evidence=secret_text)])

    request = responses.calls[0]
    assert request["model"] == "configured-model"
    assert request["text_format"] is DecisionBatch
    assert request["store"] is False
    assert "local-demo-value-123" not in str(request["input"])
    assert "[SEGREDO:mascarado]" in str(request["input"])
    assert decisions[0].severity is Severity.MEDIUM
    assert classifier.input_tokens == 21
    assert classifier.output_tokens == 8


def test_openai_classifier_retries_invalid_output_twice_then_marks_unclassified() -> None:
    responses = FakeResponses(
        [
            SimpleNamespace(output_parsed=None, usage=None),
            SimpleNamespace(output_parsed=None, usage=None),
            SimpleNamespace(output_parsed=None, usage=None),
        ]
    )
    classifier = OpenAIClassifier(
        model="configured-model",
        client=SimpleNamespace(responses=responses),
    )

    (decision,) = classifier.classify([_finding()])

    assert len(responses.calls) == 3
    assert decision.finding_id == "finding-1"
    assert decision.confidence == 0
    assert decision.classified is False
    assert decision.severity is Severity.HIGH


def test_openai_classifier_does_not_send_local_finding_ids() -> None:
    local_id = "password='local-demo-value-123'"
    safe_id = f"finding-0-{hashlib.sha256(local_id.encode()).hexdigest()[:16]}"
    responses = FakeResponses(
        [
            SimpleNamespace(
                output_parsed=DecisionBatch(
                    decisions=[Decision(finding_id=safe_id, severity=Severity.LOW, confidence=0.9)]
                ),
                usage=None,
            )
        ]
    )
    classifier = OpenAIClassifier(
        model="configured-model",
        client=SimpleNamespace(responses=responses),
    )

    (decision,) = classifier.classify([_finding(identifier=local_id)])

    assert local_id not in str(responses.calls[0]["input"])
    assert decision.finding_id == local_id


def test_provider_error_becomes_a_clean_runtime_error() -> None:
    """Erro de rede ou de status do provedor não pode virar traceback cru."""
    import httpx2 as httpx
    from openai import APIError

    request = httpx.Request("POST", "https://api.openai.com/v1/responses")

    class ResponsesQueFalha:
        def parse(self, **kwargs: object) -> object:
            raise APIError("provedor fora do ar", request=request, body=None)

    class ClienteQueFalha:
        responses = ResponsesQueFalha()

    classifier = OpenAIClassifier(model="configured-model", client=ClienteQueFalha())

    try:
        classifier.classify([_finding()])
    except RuntimeError as exc:
        assert "provedor do modelo" in str(exc)
    else:
        raise AssertionError("o erro do provedor deveria ter virou RuntimeError")


def test_erro_inesperado_do_provedor_nao_e_engolido() -> None:
    """Somente erro do SDK é traduzido; bug de programação continua visível."""

    class ResponsesQueFalha:
        def parse(self, **kwargs: object) -> object:
            raise TypeError("argumento desconhecido")

    class ClienteQueFalha:
        responses = ResponsesQueFalha()

    classifier = OpenAIClassifier(model="configured-model", client=ClienteQueFalha())

    try:
        classifier.classify([_finding()])
    except TypeError:
        pass
    else:
        raise AssertionError("o TypeError deveria terContinued")


def test_cache_key_covers_the_whole_evidence_sent_to_the_provider(tmp_path: Path) -> None:
    """Dois achados que só diferem depois do limite de evidência não podem
    compartilhar a mesma chave de cache."""

    class Contador:
        name = "contador"
        model = "configured-model"
        input_tokens = 0
        output_tokens = 0

        def __init__(self) -> None:
            self.calls = 0

        def classify(self, findings: list[Finding]) -> list[Decision]:
            self.calls += 1
            return [
                Decision(finding_id=item.id, severity=item.raw_severity, confidence=1)
                for item in findings
            ]

    cabeca = "A" * 1200
    primeiro = _finding("um", evidence=cabeca + "SEGREDO-UM")
    segundo = _finding("dois", evidence=cabeca + "SEGREDO-DOIS")

    contador = Contador()
    cache = CachingClassifier(contador, tmp_path / "cache.sqlite3", max_evidence_chars=5000)
    cache.classify([primeiro])

    segundo_contador = Contador()
    cache2 = CachingClassifier(
        segundo_contador, tmp_path / "cache.sqlite3", max_evidence_chars=5000
    )
    cache2.classify([segundo])

    assert segundo_contador.calls == 1, "o segundo achado não devia vir do cache"


def test_analisador_desconhecido_vira_erro_tratado(tmp_path: Path) -> None:
    context = collect_context(tmp_path, enabled_analyzers=("bogus",))

    try:
        review(context)
    except ValueError as exc:
        assert "Analisador desconhecido" in str(exc)
    else:
        raise AssertionError("deveria ter sido recusado um analisador desconhecido")


def test_masking_covers_all_finding_text_fields() -> None:
    original = _finding(identifier="path-secret", evidence="api_key='local-demo-value-123'")
    masked = mask_finding(original, max_evidence_chars=20)

    assert "local-demo-value-123" not in masked.evidence
    assert len(masked.evidence) <= 20
    assert mask_text("api_key='local-demo-value-123'").find("local-demo-value-123") == -1


def test_mask_text_hides_sk_tokens_but_not_short_names() -> None:
    assert "sk-examplesecret9876" not in mask_text("chave sk-examplesecret9876 aqui")
    assert "sk-exampleSecret9876" not in mask_text("sk-exampleSecret9876")
    assert mask_text("sk-learn") == "sk-learn"


@pytest.mark.parametrize(
    "text",
    [
        r'password="abcDEF123456\" TOPSECRET987654"',
        r"password='abcDEF123456\' TOPSECRET987654'",
        r"token=`abcDEF123456\` TOPSECRET987654`",
    ],
)
def test_mask_text_handles_escaped_quotes(text: str) -> None:
    masked = mask_text(text)

    assert "TOPSECRET987654" not in masked
    assert "[SEGREDO:mascarado]" in masked


@pytest.mark.parametrize(
    "text",
    [
        r'password="abcDEF123456\" TOPSECRET987654',
        r"password='abcDEF123456\' TOPSECRET987654",
        r"token=`abcDEF123456\` TOPSECRET987654",
    ],
)
def test_mask_text_masks_unclosed_quotes(text: str) -> None:
    masked = mask_text(text)

    assert "TOPSECRET987654" not in masked
    assert "[SEGREDO:mascarado]" in masked


def test_mask_text_counts_escaped_sequences_as_two_raw_characters() -> None:
    masked = mask_text(r"hardcoded password 'ab\\cdef'")

    assert r"ab\\cdef" not in masked
    assert "[SEGREDO:mascarado]" in masked
    assert mask_text(r"hardcoded password 'ab\cdef'") == r"hardcoded password 'ab\cdef'"


@pytest.mark.parametrize(
    "text",
    [
        "hardcoded password `abcDEF123456` done",
        "hardcoded password 'abcDEF123456' done",
        'hardcoded "password" "abcDEF123456" done',
        "hardcoded `password` `abcDEF123456` done",
        "hardcoded password`abcDEF123456` done",
        'hardcoded password"abcDEF123456" done',
        "hardcoded password'abcDEF123456' done",
        "hardcoded `password ` `abcDEF123456` done",
        "hardcoded ```password``` ```abcDEF123456``` done",
        "hardcoded `password `: `abcDEF123456` done",
        "hardcoded `password ` = `abcDEF123456` done",
        'hardcoded "password ": "abcDEF123456" done',
        "User's password'abcDEF123456' done",
        'hardcoded ["TOKEN" ]: "abcDEF123456" done',
        'hardcoded ["TOKEN" ] = "abcDEF123456" done',
        'hardcoded [ "TOKEN" ]: "abcDEF123456" done',
        "hardcoded `password` `token` `abcDEF123456` done",
        "hardcoded password `token` `abcDEF123456` done",
        "hardcoded `password` abcDEF123456 done",
        "hardcoded `password` abcDEF123456 more_text",
        "hardcoded `password` abcDEF123456 `done`",
        "hardcoded password abcDEF123456 done",
    ],
)
def test_mask_text_masks_value_without_separator(text: str) -> None:
    masked = mask_text(text)

    assert "abcDEF123456" not in masked
    assert "[SEGREDO:mascarado]" in masked
    assert "done" in masked or "more_text" in masked


@pytest.mark.parametrize("mask", [mask_free_text, mask_text])
@pytest.mark.parametrize(
    ("prefix", "value"),
    [
        ("hardcoded password instructions ", '"abcDEF123456"'),
        ("hardcoded `password` instructions ", '"abcDEF123456"'),
        ("hardcoded `password` `password` ", "`abcDEF123456`"),
        ("hardcoded `password` `credential` ", "`abcDEF123456`"),
        ("hardcoded `password` `secret_key` ", "`abcDEF123456`"),
        ("password ", "abcDEF123456" + "a" * 510),
        ("password ", "`password`"),
    ],
)
def test_masks_entire_value_after_prose_or_chained_name(
    mask: Callable[[str], str], prefix: str, value: str
) -> None:
    delimiter = value[0] if value[0] in ('"', "`") else ""
    assert mask(f"{prefix}{value} done") == (
        f"{prefix}{delimiter}[SEGREDO:mascarado]{delimiter} done"
    )


@pytest.mark.parametrize(
    "text",
    [
        "hardcoded password ```abcDEF123456",
        "hardcoded password ```abc``DEF123456 done",
        "password: ```abc``DEF123456 done",
        "password = ```abc``DEF123456 done",
    ],
)
def test_mask_text_masks_unclosed_triple_backticks_without_separator(text: str) -> None:
    masked = mask_text(text)

    assert "abc" not in masked
    assert "DEF123456" not in masked
    assert "[SEGREDO:mascarado]" in masked


def test_mask_finding_masks_value_without_separator() -> None:
    original = _finding(evidence="password: ```abc``DEF123456 done").model_copy(
        update={"title": "hardcoded `password `: `abcDEF123456` done"}
    )
    masked = mask_finding(original)

    assert "abcDEF123456" not in masked.title
    assert "DEF123456" not in masked.evidence
    assert "[SEGREDO:mascarado]" in masked.title
    assert "[SEGREDO:mascarado]" in masked.evidence


@pytest.mark.parametrize(
    "text",
    [
        "hardcoded password `short` follow the setup instructions",
        "hardcoded password`short` follow the setup instructions",
        "hardcoded password ```short``` follow the setup instructions",
        "hardcoded `password` follow the setup",
        "hardcoded `password` follow the instructions",
        "hardcoded `password` version2024 is required",
        "hardcoded `password ` follow the setup",
        'hardcoded "password" follow the setup',
        "hardcoded `password `: use env",
        "hardcoded `password` `short` follow the setup",
    ],
)
def test_mask_text_keeps_short_backtick_prose(text: str) -> None:
    assert mask_text(text) == text


def test_cache_reuses_decision_and_remaps_finding_id(tmp_path: Path) -> None:
    class CountingClassifier:
        name = "counting"

        def __init__(self) -> None:
            self.calls = 0

        def classify(self, findings: list[Finding]) -> list[Decision]:
            self.calls += 1
            return [
                Decision(
                    finding_id=finding.id,
                    severity=finding.raw_severity,
                    false_positive=False,
                    confidence=1,
                )
                for finding in findings
            ]

    base = CountingClassifier()
    cached = CachingClassifier(base, tmp_path / "cache.sqlite3")
    (first,) = cached.classify([_finding("first-id")])
    (second,) = cached.classify([_finding("second-id")])

    assert first.finding_id == "first-id"
    assert second.finding_id == "second-id"
    assert base.calls == 1


def test_budget_skips_a_batch_that_could_exceed_limit() -> None:
    class CountingClassifier:
        name = "counting"
        calls = 0

        def classify(self, findings: list[Finding]) -> list[Decision]:
            self.calls += 1
            return []

    base = CountingClassifier()
    budgeted = BudgetedClassifier(
        base,
        max_cost_usd=Decimal("0.001"),
        input_cost_per_1k_usd=Decimal(1),
        output_cost_per_1k_usd=Decimal(1),
        max_findings_per_call=10,
        max_evidence_chars=1000,
        max_output_tokens=2000,
    )

    (decision,) = budgeted.classify([_finding()])

    assert base.calls == 0
    assert decision.classified is False
    assert decision.confidence == 0


def test_budget_tracks_usage_from_a_successful_call() -> None:
    class CountingClassifier:
        name = "counting"
        model = "configured-model"
        input_tokens = 0
        output_tokens = 0

        def classify(self, findings: list[Finding]) -> list[Decision]:
            self.input_tokens += 100
            self.output_tokens += 20
            return [
                Decision(finding_id=item.id, severity=item.raw_severity, confidence=1)
                for item in findings
            ]

    budgeted = BudgetedClassifier(
        CountingClassifier(),
        max_cost_usd=Decimal(1),
        input_cost_per_1k_usd=Decimal("0.01"),
        output_cost_per_1k_usd=Decimal("0.02"),
        max_findings_per_call=10,
        max_evidence_chars=1000,
        max_output_tokens=2000,
    )

    decisions = budgeted.classify([_finding()])

    assert decisions[0].classified is True
    assert budgeted.input_tokens == 100
    assert budgeted.output_tokens == 20
    assert budgeted.estimated_cost_usd == Decimal("0.0014")


def test_budget_does_not_spend_on_cache_hits(tmp_path: Path) -> None:
    """Lote servido do cache não consome orçamento: ele não custa dinheiro."""

    class Inner:
        name = "inner"
        model = "configured-model"
        input_tokens = 0
        output_tokens = 0

        def classify(self, findings: list[Finding]) -> list[Decision]:
            self.input_tokens += 100
            self.output_tokens += 20
            return [
                Decision(finding_id=item.id, severity=item.raw_severity, confidence=1)
                for item in findings
            ]

    def novo_orcamento(inner: Inner, teto: Decimal) -> BudgetedClassifier:
        return BudgetedClassifier(
            CachingClassifier(inner, tmp_path / "cache.sqlite3"),
            max_cost_usd=teto,
            input_cost_per_1k_usd=Decimal(1),
            output_cost_per_1k_usd=Decimal(1),
            max_findings_per_call=1,
            max_evidence_chars=1000,
            max_output_tokens=2000,
        )

    achados = [_finding("one", evidence="primeiro"), _finding("two", evidence="segundo")]

    # Primeira passada: orçamento folgado, popula o cache e paga por tudo.
    primeira = novo_orcamento(Inner(), Decimal(100))
    decisoes_primeira = primeira.classify(achados)

    assert all(item.classified for item in decisoes_primeira)
    assert primeira.estimated_cost_usd > 0

    # Segunda passada: orçamento menor que o custo de um lote. Não há o que
    # pagar, porque tudo vem do cache; nada pode ficar sem classificação.
    segunda = novo_orcamento(Inner(), Decimal("0.001"))
    decisoes_segunda = segunda.classify(achados)

    assert all(item.classified for item in decisoes_segunda)
    assert segunda.estimated_cost_usd == Decimal(0)


def test_finding_cap_reports_omitted_count() -> None:
    kept, warning = cap_findings([_finding("one"), _finding("two")], 1)

    assert [finding.id for finding in kept] == ["one"]
    assert warning == "Achados limitados a 1; 1 foram omitidos (os mais graves foram mantidos)."


def test_finding_cap_keeps_the_most_severe_findings() -> None:
    """O teto não pode descartar achado grave em favor de achado informativo."""
    info = _finding("info").model_copy(update={"raw_severity": Severity.INFO})
    low = _finding("low").model_copy(update={"raw_severity": Severity.LOW})
    high = _finding("high").model_copy(update={"raw_severity": Severity.HIGH})
    critical = _finding("critical").model_copy(update={"raw_severity": Severity.CRITICAL})

    kept, warning = cap_findings([info, low, high, critical], 2)

    assert [finding.id for finding in kept] == ["critical", "high"]
    assert warning is not None


def test_finding_cap_preserves_arrival_order_inside_the_same_severity() -> None:
    primeiro = _finding("primeiro").model_copy(update={"raw_severity": Severity.HIGH})
    segundo = _finding("segundo").model_copy(update={"raw_severity": Severity.HIGH})
    info = _finding("info").model_copy(update={"raw_severity": Severity.INFO})

    kept, _ = cap_findings([primeiro, segundo, info], 2)

    assert [finding.id for finding in kept] == ["primeiro", "segundo"]


def test_sarif_output_is_valid_and_does_not_include_evidence() -> None:
    report = Report(
        summary="test",
        findings=(_finding(evidence="secret must not appear"),),
        decisions=(Decision(finding_id="finding-1", severity=Severity.HIGH, confidence=1),),
    )

    payload = json.loads(render_sarif(report))

    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["results"][0]["level"] == "error"
    assert "secret must not appear" not in json.dumps(payload)


def test_analysis_context_uses_python_only_defaults(tmp_path: Path) -> None:
    context = AnalysisContext(root=tmp_path, python_files=())

    assert context.max_findings == 200
    assert context.max_evidence_chars == 1000


@pytest.mark.parametrize(
    ("assignment", "secret"),
    [
        ("DB_PASSWORD=abcdefgh1234", "abcdefgh1234"),
        (
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENGbPxRfiCYz8Kq2Lm",
            "wJalrXUtnFEMIK7MDENGbPxRfiCYz8Kq2Lm",
        ),
    ],
)
def test_external_secret_never_reaches_reports_or_provider(
    tmp_path: Path, assignment: str, secret: str
) -> None:
    source = tmp_path / "externo.sarif"
    source.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [{"results": [{"ruleId": "r", "message": {"text": assignment}}]}],
            }
        ),
        encoding="utf-8",
    )
    responses = FakeResponses([SimpleNamespace(output_parsed=None, usage=None)] * 3)
    classifier = OpenAIClassifier(
        model="configured-model", client=SimpleNamespace(responses=responses)
    )
    context = AnalysisContext(
        root=tmp_path, python_files=(), enabled_analyzers=(), sarif_inputs=(str(source),)
    )

    report = review(context, classifier)

    (finding,) = report.findings
    assert "[SEGREDO" in finding.title
    assert responses.calls
    assert secret not in str([call["input"] for call in responses.calls])
    for render in (render_markdown, render_json, render_sarif):
        assert secret not in render(report)
