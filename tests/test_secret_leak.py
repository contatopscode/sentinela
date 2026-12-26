"""Nenhum segredo pode chegar ao relatório, em nenhum formato de saída."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from sentinela.analyzers.security import SecurityAnalyzer
from sentinela.classify.openai_classifier import DecisionBatch, OpenAIClassifier
from sentinela.collector import AnalysisContext
from sentinela.models import Analyzer, Decision, Finding, Report, Severity
from sentinela.report import json_out, markdown, sarif

SEGREDO = "sup3rs3cr3tvalue"
SECREDO_AWS = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"


def _contexto(tmp_path: Path, source: Path) -> AnalysisContext:
    return AnalysisContext(root=tmp_path, python_files=(source,))


def _runner_com_bandit(payload: dict[str, object] | None = None):
    """Runner fixo: o Bandit responde sempre o mesmo JSON, sem tocar a rede."""

    def runner(command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
        return 0, json.dumps(payload or {"results": []}), ""

    return runner


def test_evidencia_nao_carrega_segredo_que_mora_na_mesma_linha(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text(
        'CFG = {"api_key": "AKIAIOSFODNN7EXAMPLE", "AWS_SECRET_ACCESS_KEY": "'
        + SECREDO_AWS
        + '"}\n',
        encoding="utf-8",
    )

    (finding,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(_contexto(tmp_path, source))

    assert finding.rule == "aws-access-key"
    assert SECREDO_AWS not in finding.evidence
    assert "[SEGREDO" in finding.evidence


def test_titulo_do_bandit_nao_carrega_o_valor(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text('DB_PASSWORD = "' + SEGREDO + '"\n', encoding="utf-8")
    payload = {
        "results": [
            {
                "test_id": "B105",
                "issue_text": f"Possible hardcoded password: '{SEGREDO}'",
                "issue_severity": "LOW",
                "filename": str(source),
                "line_number": 1,
            }
        ],
    }

    findings = SecurityAnalyzer(runner=_runner_com_bandit(payload)).run(_contexto(tmp_path, source))
    finding = next(item for item in findings if item.rule == "B105")

    assert finding.rule == "B105"
    assert SEGREDO not in finding.title
    assert "[SEGREDO" in finding.title


@pytest.mark.parametrize(
    "issue_text",
    [
        "hardcoded `password` `abcDEF123456` done",
        "hardcoded password`abcDEF123456` done",
        'hardcoded password"abcDEF123456" done',
        "hardcoded password'abcDEF123456' done",
        "hardcoded `password `: `abcDEF123456` done",
        "hardcoded `password ` = `abcDEF123456` done",
        "password: ```abc``abcDEF123456",
        'hardcoded ["TOKEN" ]: "abcDEF123456" done',
        'hardcoded ["TOKEN" ] = "abcDEF123456" done',
        "hardcoded `password` `token` `abcDEF123456` done",
        "hardcoded `password` abcDEF123456 done",
    ],
)
def test_titulo_do_bandit_mascara_valor_sem_separador(tmp_path: Path, issue_text: str) -> None:
    source = tmp_path / "app.py"
    source.write_text("x = 1\n", encoding="utf-8")
    payload = {
        "results": [
            {
                "test_id": "B105",
                "issue_text": issue_text,
                "issue_severity": "LOW",
                "filename": str(source),
                "line_number": 1,
            }
        ],
    }

    findings = SecurityAnalyzer(runner=_runner_com_bandit(payload)).run(_contexto(tmp_path, source))
    finding = next(item for item in findings if item.rule == "B105")

    assert "abcDEF123456" not in finding.title
    assert "[SEGREDO:mascarado]" in finding.title


def test_nenhum_formato_de_relatorio_exibe_o_segredo(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text('DB_PASSWORD = "' + SEGREDO + '"\n', encoding="utf-8")
    payload = {
        "results": [
            {
                "test_id": "B105",
                "issue_text": f"Possible hardcoded password: '{SEGREDO}'",
                "issue_severity": "LOW",
                "filename": str(source),
                "line_number": 1,
            }
        ],
    }
    findings = SecurityAnalyzer(runner=_runner_com_bandit(payload)).run(_contexto(tmp_path, source))
    report = Report(
        summary="Revisão concluída",
        findings=tuple(findings),
        decisions=tuple(
            Decision(finding_id=item.id, severity=item.raw_severity, confidence=1.0)
            for item in findings
        ),
    )

    saidas = {
        "markdown": markdown.render(report, show_false_positives=True),
        "json": json_out.render(report),
        "sarif": sarif.render(report),
    }

    for formato, saida in saidas.items():
        assert SEGREDO not in saida, f"o segredo vazou no formato {formato}"


def test_segredo_no_titulo_nao_vaza_tampouco_pelo_sarif(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text('DB_PASSWORD = "' + SEGREDO + '"\n', encoding="utf-8")
    payload = {
        "results": [
            {
                "test_id": "B105",
                "issue_text": f"Possible hardcoded password: '{SEGREDO}'",
                "issue_severity": "LOW",
                "filename": str(source),
                "line_number": 1,
            }
        ],
    }
    findings = SecurityAnalyzer(runner=_runner_com_bandit(payload)).run(_contexto(tmp_path, source))
    report = Report(summary="Revisão concluída", findings=tuple(findings))

    assert SEGREDO not in sarif.render(report)


def test_achado_de_segredo_continua_sendo_reportado(tmp_path: Path) -> None:
    """Mascarar não pode transformar um achado real em ausência de achado."""
    source = tmp_path / "app.py"
    source.write_text('API_KEY = "' + SEGREDO + '"\n', encoding="utf-8")

    (finding,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(_contexto(tmp_path, source))

    assert finding.analyzer is Analyzer.SECURITY
    assert finding.raw_severity is Severity.HIGH
    assert finding.file == "app.py"


def _chave_mutavel(tmp_path: Path, linhas: list[str]) -> Finding:
    source = tmp_path / "chave.pem"
    source.write_text(
        "-----BEGIN RSA PRIVATE KEY-----\n" + "".join(linhas) + "-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    (finding,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    return finding


def test_chave_privada_acima_do_limite_marca_varredura_incompleta(tmp_path: Path) -> None:
    source = tmp_path / "chave.pem"
    linhas = [f"LINHA{numero:04d}\n" for numero in range(600)]
    source.write_text(
        "-----BEGIN RSA PRIVATE KEY-----\n" + "".join(linhas) + "-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    warnings: list[str] = []

    findings = SecurityAnalyzer(runner=_runner_com_bandit(), warnings=warnings).run(
        AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    )

    assert [finding.id for finding in findings] == ["private-key:chave.pem:1"]
    assert len(warnings) == 1
    assert "bloco de chave privada sem END" in warnings[0]


def test_chave_privada_sem_fechamento_marca_varredura_incompleta(tmp_path: Path) -> None:
    source = tmp_path / "aberta.pem"
    source.write_text("-----BEGIN RSA PRIVATE KEY-----\n" + "QUJD\n" * 20, encoding="utf-8")
    warnings: list[str] = []

    findings = SecurityAnalyzer(runner=_runner_com_bandit(), warnings=warnings).run(
        AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    )

    assert [finding.id for finding in findings] == ["private-key:aberta.pem:1"]
    assert len(warnings) == 1
    assert "bloco de chave privada sem END" in warnings[0]


def test_cabecalho_sem_fechamento_nao_usa_end_de_outra_chave(tmp_path: Path) -> None:
    source = tmp_path / "chaves.pem"
    segunda = "-----BEGIN RSA PRIVATE KEY-----QUJDREVGR0g=-----END RSA PRIVATE KEY-----\n"
    source.write_text("-----BEGIN RSA PRIVATE KEY-----\n" + segunda, encoding="utf-8")
    warnings: list[str] = []

    findings = SecurityAnalyzer(runner=_runner_com_bandit(), warnings=warnings).run(
        AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    )

    assert [finding.id for finding in findings] == [
        "private-key:chaves.pem:1",
        "private-key:chaves.pem:2",
    ]
    assert len(warnings) == 1
    assert "bloco de chave privada sem END" in warnings[0]


def test_conteudo_depois_do_end_nao_entra_na_impressao_digital(tmp_path: Path) -> None:
    source = tmp_path / "chave.pem"
    source.write_text(
        "---\n-----BEGIN RSA PRIVATE KEY-----QUJD-----END RSA PRIVATE KEY----- comentario\n",
        encoding="utf-8",
    )
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    (unica,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    source.write_text(
        "---\n-----BEGIN RSA PRIVATE KEY-----QUJD-----END RSA PRIVATE KEY----- outro\n",
        encoding="utf-8",
    )
    (depois,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)

    assert unica.id == depois.id == "private-key:chave.pem:2"
    assert unica.fingerprint == depois.fingerprint


def test_conteudo_depois_do_end_multilinha_nao_entra_na_impressao(tmp_path: Path) -> None:
    source = tmp_path / "chave.pem"
    cabecalho = "-----BEGIN RSA PRIVATE KEY-----\nQUJD\n"
    source.write_text(cabecalho + "-----END RSA PRIVATE KEY----- sufixo\n", encoding="utf-8")
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    (primeiro,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    source.write_text(cabecalho + "-----END RSA PRIVATE KEY----- outro\n", encoding="utf-8")
    (segundo,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)

    assert primeiro.id == segundo.id == "private-key:chave.pem:1"
    assert primeiro.fingerprint == segundo.fingerprint


def test_chave_de_uma_linha_nao_absorve_a_chave_seguinte(tmp_path: Path) -> None:
    source = tmp_path / "chaves.pem"
    primeira_linha = "-----BEGIN RSA PRIVATE KEY-----QUJDREVGR0g=-----END RSA PRIVATE KEY-----\n"
    segunda_linha = "-----BEGIN RSA PRIVATE KEY-----WFlaV1VU-----END RSA PRIVATE KEY-----\n"
    source.write_text(primeira_linha + segunda_linha, encoding="utf-8")
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    antes = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }
    source.write_text(
        primeira_linha
        + "-----BEGIN RSA PRIVATE KEY-----T1VUUkFDT1JQTw==-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    depois = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }

    assert set(antes) == {"private-key:chaves.pem:1", "private-key:chaves.pem:2"}
    assert antes["private-key:chaves.pem:1"] == depois["private-key:chaves.pem:1"]
    assert antes["private-key:chaves.pem:2"] != depois["private-key:chaves.pem:2"]


@pytest.mark.parametrize(
    "conteudo",
    [
        (
            "-----BEGIN RSA PRIVATE KEY-----QUJD"
            "-----BEGIN RSA PRIVATE KEY-----WFlaV1VU-----END RSA PRIVATE KEY-----\n"
        ),
        (
            "-----BEGIN RSA PRIVATE KEY-----QUJD"
            "-----BEGIN RSA PRIVATE KEY-----WFlaV1VU\n-----END RSA PRIVATE KEY-----\n"
        ),
    ],
)
def test_dois_inicios_na_mesma_linha_marcam_bloco_incompleto(tmp_path: Path, conteudo: str) -> None:
    source = tmp_path / "chaves.pem"
    source.write_text(conteudo, encoding="utf-8")
    warnings: list[str] = []

    findings = SecurityAnalyzer(runner=_runner_com_bandit(), warnings=warnings).run(
        AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    )

    assert [finding.id for finding in findings] == [
        "private-key:chaves.pem:1",
        "private-key:chaves.pem:1:2",
    ]
    assert len(warnings) == 1
    assert "bloco de chave privada sem END" in warnings[0]


def test_duas_chaves_completas_na_mesma_linha_geram_dois_achados(
    tmp_path: Path,
) -> None:
    source = tmp_path / "chaves.pem"
    chave1 = "-----BEGIN RSA PRIVATE KEY-----QUJDREVGR0g=-----END RSA PRIVATE KEY-----"
    chave2 = "-----BEGIN RSA PRIVATE KEY-----WFlaV1VU-----END RSA PRIVATE KEY-----"
    source.write_text(chave1 + chave2 + "\n", encoding="utf-8")
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    warnings: list[str] = []
    findings = SecurityAnalyzer(runner=_runner_com_bandit(), warnings=warnings).run(contexto)
    antes = {finding.id: finding.fingerprint for finding in findings}
    source.write_text(
        chave1 + "-----BEGIN RSA PRIVATE KEY-----T1VUUkFDT1JQTw==-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    depois = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }

    assert warnings == []
    assert list(antes) == ["private-key:chaves.pem:1", "private-key:chaves.pem:1:2"]
    assert antes["private-key:chaves.pem:1"] == depois["private-key:chaves.pem:1"]
    assert antes["private-key:chaves.pem:1:2"] != depois["private-key:chaves.pem:1:2"]


def test_inicio_depois_do_fechamento_nao_marca_bloco_anterior_incompleto(
    tmp_path: Path,
) -> None:
    source = tmp_path / "chaves.pem"
    fonte = (
        "-----BEGIN RSA PRIVATE KEY-----\nQUJD\n"
        "-----END RSA PRIVATE KEY----- -----BEGIN RSA PRIVATE KEY-----\n"
        "WFlaV1VU\n-----END RSA PRIVATE KEY-----\n"
    )
    source.write_text(fonte, encoding="utf-8")
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    warnings: list[str] = []
    findings = SecurityAnalyzer(runner=_runner_com_bandit(), warnings=warnings).run(contexto)
    antes = {finding.id: finding.fingerprint for finding in findings}
    source.write_text(fonte.replace("WFlaV1VU", "T1VUUkFDT1JQTw=="), encoding="utf-8")
    depois = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }

    assert warnings == []
    assert list(antes) == ["private-key:chaves.pem:1", "private-key:chaves.pem:3"]
    assert antes["private-key:chaves.pem:1"] == depois["private-key:chaves.pem:1"]
    assert antes["private-key:chaves.pem:3"] != depois["private-key:chaves.pem:3"]


def test_impressao_digital_nao_para_em_end_de_outra_familia(tmp_path: Path) -> None:
    linhas = ["QUJDREVGR0g=\n", "-----END EC PRIVATE KEY-----\n", "WFlaV1VU\n"]
    primeiro = _chave_mutavel(tmp_path, linhas)
    trocadas = list(linhas)
    trocadas[2] = "T1VUUkFDT1JQTw==\n"
    segundo = _chave_mutavel(tmp_path, trocadas)

    assert primeiro.id == segundo.id == "private-key:chave.pem:1"
    assert primeiro.fingerprint != segundo.fingerprint


def test_impressao_digital_cobre_corpo_de_chave_privada(tmp_path: Path) -> None:
    source = tmp_path / "chave.pem"
    cabecalho = "-----BEGIN RSA PRIVATE KEY-----\n"
    rodape = "-----END RSA PRIVATE KEY-----\n"
    source.write_text(cabecalho + "QUJDREVGR0g=\n" + rodape, encoding="utf-8")
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    (primeiro,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    source.write_text(cabecalho + "WFlaV1VU\n" + rodape, encoding="utf-8")
    (segundo,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)

    assert primeiro.id == segundo.id == "private-key:chave.pem:1"
    assert primeiro.fingerprint
    assert primeiro.fingerprint != segundo.fingerprint
    assert "QUJDREVGR0g" not in primeiro.fingerprint
    assert "WFlaV1VU" not in segundo.fingerprint


def test_impressao_digital_distingue_segredo_na_mesma_linha(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text('API_KEY = "' + SEGREDO + '"\n', encoding="utf-8")
    (primeiro,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(_contexto(tmp_path, source))
    source.write_text('API_KEY = "outro-segredo-ficticio-456"\n', encoding="utf-8")
    (segundo,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(_contexto(tmp_path, source))

    assert primeiro.id == segundo.id
    assert primeiro.fingerprint
    assert primeiro.fingerprint != segundo.fingerprint
    assert SEGREDO not in primeiro.fingerprint
    assert "outro-segredo" not in segundo.fingerprint
    # A impressão digital é só do baseline; não entra no JSON do relatório.
    assert "fingerprint" not in primeiro.model_dump_json()


def _linha_chave_com_senha(posicao: str, senha: str) -> str:
    chave = "-----BEGIN RSA PRIVATE KEY-----QUJDREVGR0g=-----END RSA PRIVATE KEY-----"
    atribuicao = f'password="{senha}"'
    if posicao == "antes":
        return atribuicao + " " + chave + "\n"
    return chave + " " + atribuicao + "\n"


@pytest.mark.parametrize("posicao", ["antes", "depois"])
def test_segredo_fora_do_bloco_na_mesma_linha_tem_achado_proprio(
    tmp_path: Path, posicao: str
) -> None:
    source = tmp_path / "app.py"
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    source.write_text(_linha_chave_com_senha(posicao, "abcDEF123456789"), encoding="utf-8")
    antes = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }
    source.write_text(_linha_chave_com_senha(posicao, "outroSegredo987654321"), encoding="utf-8")
    senha_trocada = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }
    source.write_text(
        _linha_chave_com_senha(posicao, "abcDEF123456789").replace("QUJDREVGR0g=", "WFlaV1VU"),
        encoding="utf-8",
    )
    chave_trocada = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }

    assert sorted(antes) == ["generic-assignment:app.py:1", "private-key:app.py:1"]
    assert sorted(senha_trocada) == sorted(antes)
    assert sorted(chave_trocada) == sorted(antes)
    assert antes["private-key:app.py:1"] == senha_trocada["private-key:app.py:1"]
    assert antes["generic-assignment:app.py:1"] != senha_trocada["generic-assignment:app.py:1"]
    assert antes["generic-assignment:app.py:1"] == chave_trocada["generic-assignment:app.py:1"]
    assert antes["private-key:app.py:1"] != chave_trocada["private-key:app.py:1"]


def test_segundo_valor_literal_na_mesma_linha_nao_fica_fora(tmp_path: Path) -> None:
    source = tmp_path / "prod.env"
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    source.write_text("token=changeme123456 token=abcDEF123456789\n", encoding="utf-8")
    (primeiro,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    source.write_text("token=changeme123456 token=outroValor987654321\n", encoding="utf-8")
    (segundo,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)

    assert primeiro.id == segundo.id == "credential-literal:prod.env:1"
    assert primeiro.fingerprint != segundo.fingerprint


def test_linha_so_com_placeholders_nao_gera_achado(tmp_path: Path) -> None:
    source = tmp_path / "prod.env"
    source.write_text("token=changeme123456 token=example123456789\n", encoding="utf-8")
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))

    assert SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto) == []


@pytest.mark.parametrize(
    ("segredo", "regra"),
    [
        ('password="abcDEF123456789"', "generic-assignment"),
        ("AKIAIOSFODNN7EXAMPLE", "aws-access-key"),
    ],
)
def test_segredo_antes_do_end_na_ultima_linha_tem_achado_proprio(
    tmp_path: Path, segredo: str, regra: str
) -> None:
    source = tmp_path / "chave.pem"
    source.write_text(
        "-----BEGIN RSA PRIVATE KEY-----\n" + segredo + "-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    findings = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)

    assert sorted(finding.id for finding in findings) == [
        f"{regra}:chave.pem:2",
        "private-key:chave.pem:1",
    ]


def test_dois_valores_literais_na_mesma_linha_geram_dois_achados(tmp_path: Path) -> None:
    source = tmp_path / "prod.env"
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    source.write_text("token=abcDEF123456789 token=otherXYZ987654321\n", encoding="utf-8")
    antes = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }
    source.write_text("token=abcDEF123456789 token=changedXYZ1234567\n", encoding="utf-8")
    segundo_trocado = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }
    source.write_text("token=otherXYZ987654321 token=otherXYZ987654321\n", encoding="utf-8")
    primeiro_trocado = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }

    primeiro = "credential-literal:prod.env:1"
    segundo = "credential-literal:prod.env:1:2"
    assert sorted(antes) == [primeiro, segundo]
    assert sorted(segundo_trocado) == sorted(antes)
    assert sorted(primeiro_trocado) == sorted(antes)
    assert antes[primeiro] == segundo_trocado[primeiro]
    assert antes[segundo] != segundo_trocado[segundo]
    assert antes[primeiro] != primeiro_trocado[primeiro]
    assert antes[segundo] == primeiro_trocado[segundo]


def test_regras_diferentes_na_mesma_linha_tem_achados_proprios(tmp_path: Path) -> None:
    source = tmp_path / "prod.env"
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    source.write_text("AKIAIOSFODNN7EXAMPLE token=abcDEF123456789\n", encoding="utf-8")
    antes = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }
    source.write_text("AKIAIOSFODNN7EXAMPLE token=changedXYZ1234567\n", encoding="utf-8")
    token_trocado = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }
    source.write_text("AKIAZZZZZZZZZZZZZZZZ token=abcDEF123456789\n", encoding="utf-8")
    aws_trocado = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }

    aws = "aws-access-key:prod.env:1"
    token = "credential-literal:prod.env:1"
    assert sorted(antes) == [aws, token]
    assert sorted(token_trocado) == sorted(antes)
    assert sorted(aws_trocado) == sorted(antes)
    assert antes[aws] == token_trocado[aws]
    assert antes[token] != token_trocado[token]
    assert antes[token] == aws_trocado[token]
    assert antes[aws] != aws_trocado[aws]


def test_valor_maior_sobreposto_nao_perde_o_restante_do_valor(tmp_path: Path) -> None:
    source = tmp_path / "prod.env"
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    source.write_text("token=AKIAIOSFODNN7EXAMPLE-abcDEF123456\n", encoding="utf-8")
    antes = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }
    source.write_text("token=AKIAIOSFODNN7EXAMPLE-changedXYZ123456\n", encoding="utf-8")
    sufixo_trocado = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }
    source.write_text("token=AKIAZZZZZZZZZZZZZZZZ-abcDEF123456\n", encoding="utf-8")
    chave_trocada = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }

    aws = "aws-access-key:prod.env:1"
    literal = "credential-literal:prod.env:1"
    assert sorted(antes) == [aws, literal]
    assert sorted(sufixo_trocado) == sorted(antes)
    assert sorted(chave_trocada) == sorted(antes)
    assert antes[aws] == sufixo_trocado[aws]
    assert antes[literal] != sufixo_trocado[literal]
    assert antes[literal] != chave_trocada[literal]


def test_chave_dentro_de_atribuicao_maior_mantem_valor_completo(tmp_path: Path) -> None:
    source = tmp_path / "prod.env"
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    source.write_text('password="prefix AKIAIOSFODNN7EXAMPLE suffix123"\n', encoding="utf-8")
    antes = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }
    source.write_text('password="prefix AKIAIOSFODNN7EXAMPLE suffix999"\n', encoding="utf-8")
    depois = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }

    aws = "aws-access-key:prod.env:1"
    literal = "generic-assignment:prod.env:1"
    assert sorted(antes) == [aws, literal]
    assert sorted(depois) == sorted(antes)
    assert antes[aws] == depois[aws]
    assert antes[literal] != depois[literal]


def test_mesmo_valor_reconhecido_por_duas_regras_conta_uma_vez(tmp_path: Path) -> None:
    source = tmp_path / "prod.env"
    source.write_text('password="AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    findings = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)

    assert [finding.id for finding in findings] == ["aws-access-key:prod.env:1"]


@pytest.mark.parametrize(
    ("antes", "depois"),
    [
        (
            "token=AKIAZZZZZZZZZZZZZZZZ-fakeABC123456",
            "token=AKIAZZZZZZZZZZZZZZZZ-fakeXYZ123456",
        ),
        (
            "token=example-AKIAZZZZZZZZZZZZZZZZ-abcDEF123456",
            "token=example-AKIAZZZZZZZZZZZZZZZZ-changedXYZ123456",
        ),
        (
            "token=env.AKIAZZZZZZZZZZZZZZZZ-fakeABC123456",
            "token=env.AKIAZZZZZZZZZZZZZZZZ-fakeXYZ123456",
        ),
        (
            "token=*AKIAZZZZZZZZZZZZZZZZ-fakeABC123456",
            "token=*AKIAZZZZZZZZZZZZZZZZ-fakeXYZ123456",
        ),
        (
            "token=&AKIAZZZZZZZZZZZZZZZZ-fakeABC123456",
            "token=&AKIAZZZZZZZZZZZZZZZZ-fakeXYZ123456",
        ),
        (
            'token="AKIAZZZZZZZZZZZZZZZZ fakeABC123456"',
            'token="AKIAZZZZZZZZZZZZZZZZ fakeXYZ123456"',
        ),
        (
            'token="AKIAZZZZZZZZZZZZZZZZ\\" fakeABC123456"',
            'token="AKIAZZZZZZZZZZZZZZZZ\\" fakeXYZ123456"',
        ),
    ],
)
def test_segmento_de_placeholder_nao_esconde_valor_com_chave_aws(
    tmp_path: Path, antes: str, depois: str
) -> None:
    source = tmp_path / "prod.env"
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    source.write_text(antes + "\n", encoding="utf-8")
    inicial = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }
    source.write_text(depois + "\n", encoding="utf-8")
    alterado = {
        finding.id: finding.fingerprint
        for finding in SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    }

    aws = "aws-access-key:prod.env:1"
    literal = "credential-literal:prod.env:1"
    assert sorted(inicial) == [aws, literal]
    assert sorted(alterado) == sorted(inicial)
    assert inicial[aws] == alterado[aws]
    assert inicial[literal] != alterado[literal]


def test_valores_repetidos_e_intercalados_na_mesma_linha_geram_todos_os_achados(
    tmp_path: Path,
) -> None:
    source = tmp_path / "prod.env"
    source.write_text(
        'token=abcDEF123456789 password="abcDEF123456789" ' * 2 + "\n",
        encoding="utf-8",
    )
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    findings = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)

    assert [finding.id for finding in findings] == [
        "credential-literal:prod.env:1",
        "credential-literal:prod.env:1:2",
        "generic-assignment:prod.env:1",
        "generic-assignment:prod.env:1:2",
    ]


def test_separador_continua_separando_valores_sem_token_especifico(
    tmp_path: Path,
) -> None:
    source = tmp_path / "prod.env"
    source.write_text("token=abcDEF123456789&token=otherXYZ987654321\n", encoding="utf-8")
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    findings = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)

    assert [finding.id for finding in findings] == [
        "credential-literal:prod.env:1",
        "credential-literal:prod.env:1:2",
    ]


def test_parametros_separados_em_query_nao_compõem_valor(tmp_path: Path) -> None:
    source = tmp_path / "prod.env"
    contexto = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    source.write_text(
        "token=abcDEF123456789&token=AKIAZZZZZZZZZZZZZZZZ-fakeABC123456\n",
        encoding="utf-8",
    )
    findings = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)

    assert [finding.id for finding in findings] == [
        "aws-access-key:prod.env:1",
        "credential-literal:prod.env:1",
        "credential-literal:prod.env:1:2",
    ]

    source.write_text("token=AKIAZZZZZZZZZZZZZZZZ&page=1\n", encoding="utf-8")
    (pagina1,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)
    source.write_text("token=AKIAZZZZZZZZZZZZZZZZ&page=2\n", encoding="utf-8")
    (pagina2,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(contexto)

    assert pagina1.id == pagina2.id == "aws-access-key:prod.env:1"
    assert pagina1.fingerprint == pagina2.fingerprint


@pytest.mark.parametrize(
    ("name", "line", "pieces"),
    [
        ("prod.env", "DB_PASSWORD=abcdefgh1234_xyz9876", ("abcdefgh1234", "xyz9876")),
        ("prod.env", "DB_PASSWORD=abcdefgh1234!xyz9876", ("abcdefgh1234", "xyz9876")),
        ("prod.env", "DB_PASSWORD=abcdefgh1234;xyz9876", ("abcdefgh1234", "xyz9876")),
        ("s.sql", "CREATE USER a PASSWORD 'abcdefgh1234_xyz9876';", ("abcdefgh1234", "xyz9876")),
        ("app.py", "password = 'abcdefgh1234\"xyz9876'", ("abcdefgh1234", "xyz9876")),
        ("app.py", 'password = "abcdefgh1234" + "xyz9876"', ("abcdefgh1234", "xyz9876")),
    ],
)
def test_no_piece_of_the_value_leaves_the_analyzer(
    tmp_path: Path, name: str, line: str, pieces: tuple[str, ...]
) -> None:
    source = tmp_path / name
    source.write_text(line + "\n", encoding="utf-8")
    context = AnalysisContext(root=tmp_path, python_files=(), text_files=(source,))
    (finding,) = SecurityAnalyzer(runner=_runner_com_bandit()).run(context)
    report = Report(
        summary="Revisão concluída",
        findings=(finding,),
        decisions=(Decision(finding_id=finding.id, severity=Severity.HIGH, confidence=1.0),),
    )
    safe_id = f"finding-0-{hashlib.sha256(finding.id.encode()).hexdigest()[:16]}"
    requests: list[dict[str, object]] = []

    def parse(**kwargs: object) -> object:
        requests.append(kwargs)
        decision = Decision(finding_id=safe_id, severity=Severity.HIGH, confidence=1.0)
        return SimpleNamespace(output_parsed=DecisionBatch(decisions=[decision]), usage=None)

    client = SimpleNamespace(responses=SimpleNamespace(parse=parse))
    OpenAIClassifier(model="configured-model", client=client).classify([finding])

    outputs = {
        "achado": finding.model_dump_json(),
        "markdown": markdown.render(report, show_false_positives=True),
        "json": json_out.render(report),
        "sarif": sarif.render(report),
        "classificador": str(requests[0]["input"]),
    }

    for channel, output in outputs.items():
        for piece in pieces:
            assert piece not in output, f"trecho do segredo vazou em {channel}"
