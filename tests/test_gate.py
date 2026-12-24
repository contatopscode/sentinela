import json
from pathlib import Path

import pytest

from sentinela.gate import (
    actionable_findings,
    baseline_keys,
    blocking_findings,
    finding_key,
    has_omitted_files,
    is_truncated,
    load_baseline,
    snapshot,
    write_baseline,
)
from sentinela.models import Analyzer, Decision, Finding, Report, Severity


def _achado(
    identifier: str,
    severity: Severity = Severity.HIGH,
    *,
    title: str = "Achado fictício",
    evidence: str = "",
    fingerprint: str = "",
) -> Finding:
    return Finding(
        id=identifier,
        analyzer=Analyzer.SECURITY,
        rule="regra",
        title=title,
        file="app.py",
        line=3,
        evidence=evidence,
        fingerprint=fingerprint,
        raw_severity=severity,
    )


def _decisao(identifier: str, severity: Severity, false_positive: bool = False) -> Decision:
    return Decision(
        finding_id=identifier,
        severity=severity,
        false_positive=false_positive,
        confidence=1.0,
    )


def _relatorio(*findings: Finding, decisions: tuple[Decision, ...] = ()) -> Report:
    return Report(summary="Revisão concluída", findings=findings, decisions=decisions)


def test_detecta_relatorio_truncado() -> None:
    truncado = Report(
        summary="Revisão concluída",
        warnings=("Achados limitados a 200; 2 foram omitidos (os mais graves foram mantidos).",),
    )

    assert is_truncated(truncado)
    assert not is_truncated(Report(summary="Revisão concluída"))
    assert not is_truncated(
        Report(summary="Revisão concluída", warnings=("Ferramenta opcional ausente: bandit",))
    )


def test_detecta_arquivo_omitido() -> None:
    omitido = Report(
        summary="Revisão concluída",
        warnings=("Arquivo não lido: grande.txt: acima do limite de 1024 bytes",),
    )
    diretorio = Report(
        summary="Revisão concluída",
        warnings=("Diretório não lido: privado: erro ao percorrer (PermissionError)",),
    )

    assert has_omitted_files(omitido)
    assert has_omitted_files(diretorio)
    assert not has_omitted_files(Report(summary="Revisão concluída"))
    assert not has_omitted_files(
        Report(summary="Revisão concluída", warnings=("Ferramenta opcional ausente: bandit",))
    )


def test_descarta_falso_positivo_e_usa_a_severidade_da_decisao() -> None:
    falso, rebaixado, sem_decisao = _achado("a"), _achado("b"), _achado("c", Severity.MEDIUM)
    report = _relatorio(
        falso,
        rebaixado,
        sem_decisao,
        decisions=(
            _decisao("a", Severity.CRITICAL, false_positive=True),
            _decisao("b", Severity.LOW),
        ),
    )

    assert actionable_findings(report) == [
        (rebaixado, Severity.LOW),
        (sem_decisao, Severity.MEDIUM),
    ]
    assert blocking_findings(report, frozenset(), Severity.MEDIUM) == [sem_decisao]


def test_decisao_repetida_vale_a_ultima() -> None:
    report = _relatorio(
        _achado("a"),
        decisions=(
            _decisao("a", Severity.HIGH),
            _decisao("a", Severity.HIGH, false_positive=True),
        ),
    )

    assert actionable_findings(report) == []


@pytest.mark.parametrize("threshold", list(Severity))
@pytest.mark.parametrize("severity", list(Severity))
def test_limiar_e_inclusivo(severity: Severity, threshold: Severity) -> None:
    finding = _achado("a", severity)
    order = list(Severity)
    expected = [finding] if order.index(severity) <= order.index(threshold) else []

    assert blocking_findings(_relatorio(finding), frozenset(), threshold) == expected


def test_baseline_suprime_somente_os_ids_presentes() -> None:
    conhecido, novo, menor = _achado("a"), _achado("b"), _achado("c", Severity.LOW)
    report = _relatorio(conhecido, novo, menor)
    baseline = baseline_keys(_relatorio(conhecido)) | {("sumiu", "")}

    assert blocking_findings(report, baseline, Severity.HIGH) == [novo]


def test_baseline_distingue_conteudo_no_mesmo_local() -> None:
    antigo = _achado("segredo:app.py:1", fingerprint="aaaa")
    novo = _achado("segredo:app.py:1", fingerprint="bbbb")
    baseline = baseline_keys(_relatorio(antigo))

    assert blocking_findings(_relatorio(antigo), baseline, Severity.HIGH) == []
    assert blocking_findings(_relatorio(novo), baseline, Severity.HIGH) == [novo]


def test_impressao_digital_padrao_depende_do_conteudo() -> None:
    assert finding_key(_achado("a", evidence="um")) != finding_key(_achado("a", evidence="dois"))


def test_snapshot_e_unico_ordenado_e_sem_texto_do_achado() -> None:
    marcador = "MARCADOR-QUE-NAO-PODE-SAIR"
    report = _relatorio(
        _achado("b", title=marcador, evidence=marcador),
        _achado("a", evidence=marcador),
        _achado("b", title=marcador, evidence=marcador),
        _achado("z"),
        decisions=(_decisao("z", Severity.HIGH, false_positive=True),),
    )

    entries = snapshot(report)

    assert [entry["id"] for entry in entries] == ["a", "b"]
    assert entries[0] == {
        "id": "a",
        "fingerprint": finding_key(_achado("a", evidence=marcador))[1],
        "analyzer": "security",
        "rule": "regra",
        "file": "app.py",
        "line": 3,
    }
    assert marcador not in json.dumps(entries)


def test_grava_e_le_o_baseline(tmp_path: Path) -> None:
    path = tmp_path / "base.json"
    report = _relatorio(_achado("regra:ação.py:1", evidence="MARCADOR"))

    write_baseline(path, report)

    text = path.read_text(encoding="utf-8")
    assert text.endswith("}\n")
    assert "ação" in text
    assert "MARCADOR" not in text
    assert json.loads(text) == {"version": 1, "findings": snapshot(report)}
    assert load_baseline(path, max_bytes=len(path.read_bytes())) == frozenset(
        {finding_key(report.findings[0])}
    )


def test_aceita_chaves_extras_e_ids_repetidos(tmp_path: Path) -> None:
    path = tmp_path / "base.json"
    document = {"version": 1, "futuro": True, "findings": [{"id": "a", "nota": 1}, {"id": "a"}]}
    path.write_text(json.dumps(document), encoding="utf-8")

    assert load_baseline(path, max_bytes=1000) == frozenset({("a", "")})


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"{", "JSON válido"),
        (b"[" * 100_000, "JSON válido"),
        (b"[]", "objeto JSON"),
        (b'{"findings": []}', "version"),
        (b'{"version": 0, "findings": []}', "version"),
        (b'{"version": 2, "findings": []}', "version"),
        (b'{"version": "1", "findings": []}', "version"),
        (b'{"version": true, "findings": []}', "version"),
        (b'{"version": 1.0, "findings": []}', "version"),
        (b'{"version": 1}', "lista"),
        (b'{"version": 1, "findings": {}}', "lista"),
        (b'{"version": 1, "findings": ["a"]}', "id preenchido"),
        (b'{"version": 1, "findings": [{}]}', "id preenchido"),
        (b'{"version": 1, "findings": [{"id": ""}]}', "id preenchido"),
        (b'{"version": 1, "findings": [{"id": 7}]}', "id preenchido"),
        (b'{"version": 1, "findings": [{"id": "a", "fingerprint": 7}]}', "fingerprint"),
        (b"\xff\xfe", "UTF-8"),
    ],
)
def test_rejeita_baseline_invalido(tmp_path: Path, content: bytes, message: str) -> None:
    path = tmp_path / "base.json"
    path.write_bytes(content)

    with pytest.raises(ValueError, match=message):
        load_baseline(path, max_bytes=1_000_000)


def test_rejeita_baseline_acima_do_limite(tmp_path: Path) -> None:
    path = tmp_path / "base.json"
    path.write_text('{"version": 1, "findings": []}', encoding="utf-8")

    with pytest.raises(ValueError, match="limite de 10 bytes"):
        load_baseline(path, max_bytes=10)


def test_erro_de_abertura_e_de_escrita_propagam(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        load_baseline(tmp_path / "nao-existe.json", max_bytes=10)
    with pytest.raises(OSError):
        write_baseline(tmp_path / "nao-existe" / "base.json", _relatorio())
