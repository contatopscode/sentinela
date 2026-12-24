from decimal import Decimal

import pytest

from sentinela.config import load_settings
from sentinela.models import Severity


def test_fake_is_default_without_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SENTINELA_CLASSIFIER", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("SENTINELA_JEV_API_KEY", raising=False)

    settings = load_settings()

    assert settings.classifier == "fake"
    assert settings.max_cost_usd == Decimal("0.50")


def test_rejects_unknown_classifier(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINELA_CLASSIFIER", "unknown")

    with pytest.raises(ValueError, match="SENTINELA_CLASSIFIER"):
        load_settings()


def test_rejects_negative_cost(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINELA_MAX_COST_USD", "-1")

    with pytest.raises(ValueError, match="não negativo"):
        load_settings()


def test_gate_e_baseline_desligados_por_padrao(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SENTINELA_FAIL_ON", raising=False)
    monkeypatch.delenv("SENTINELA_BASELINE", raising=False)

    settings = load_settings()

    assert settings.fail_on is None
    assert settings.baseline is None


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", None),
        ("  ", None),
        ("none", None),
        (" NONE ", None),
        ("critical", Severity.CRITICAL),
        (" High ", Severity.HIGH),
        ("medium", Severity.MEDIUM),
        ("low", Severity.LOW),
        ("info", Severity.INFO),
    ],
)
def test_le_o_limiar_do_gate(
    monkeypatch: pytest.MonkeyPatch, raw: str, expected: Severity | None
) -> None:
    monkeypatch.setenv("SENTINELA_FAIL_ON", raw)

    assert load_settings().fail_on is expected


def test_rejeita_limiar_desconhecido(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINELA_FAIL_ON", "xx")

    with pytest.raises(ValueError, match="SENTINELA_FAIL_ON.*critical, high, medium, low, info"):
        load_settings()


@pytest.mark.parametrize(
    ("raw", "expected"), [("", None), ("  ", None), ("base.json", "base.json")]
)
def test_le_o_caminho_do_baseline(
    monkeypatch: pytest.MonkeyPatch, raw: str, expected: str | None
) -> None:
    monkeypatch.setenv("SENTINELA_BASELINE", raw)

    assert load_settings().baseline == expected
