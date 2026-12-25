import json
from pathlib import Path

import pytest

from sentinela.cli import build_parser, main


def test_help_returns_success(capsys) -> None:
    try:
        main(["--help"])
    except SystemExit as exc:
        assert exc.code == 0

    assert "review" in capsys.readouterr().out


def test_no_command_shows_help_and_fails(capsys) -> None:
    assert main([]) == 2
    assert "review" in capsys.readouterr().err


def test_review_with_unknown_path_fails_cleanly(tmp_path: Path, capsys) -> None:
    assert main(["review", str(tmp_path / "nao-existe")]) == 2
    assert "sentinela:" in capsys.readouterr().err


def test_version_command(capsys) -> None:
    assert main(["version"]) == 0
    assert capsys.readouterr().out.strip()


def test_sarif_format_is_valid_without_analyzers(monkeypatch, capsys) -> None:
    monkeypatch.setenv("SENTINELA_ANALYZERS", "")

    assert main(["review", ".", "--format", "sarif"]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == "2.1.0"


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [([], False), (["--network-audit"], True), (["--network-pip-audit"], True)],
)
def test_cli_accepts_both_network_audit_flags(arguments: list[str], expected: bool) -> None:
    args = build_parser().parse_args(["review", ".", *arguments])

    assert args.network_audit is expected


# Valor inventado, só para disparar a regra de segredo (severidade HIGH).
_LINHA_COM_ACHADO = 'API_KEY = "nao-e-um-segredo-123"\n'
_ID_DO_ACHADO = "generic-assignment:app.py:1"
_MENSAGEM_DO_GATE = "sentinela: 1 achado(s) novo(s) com severidade mínima high.\n"


@pytest.fixture
def projeto(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in (
        "SENTINELA_FAIL_ON",
        "SENTINELA_BASELINE",
        "SENTINELA_CLASSIFIER",
        "SENTINELA_TOOLS",
        "SENTINELA_SARIF_INPUT",
        "SENTINELA_EXCLUDE",
        "SENTINELA_MAX_FILE_BYTES",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SENTINELA_ANALYZERS", "security")
    root = tmp_path / "projeto"
    root.mkdir()
    (root / "app.py").write_text(_LINHA_COM_ACHADO, encoding="utf-8")
    return root


def _baseline(path: Path, *identifiers: str) -> str:
    document = {"version": 1, "findings": [{"id": item} for item in identifiers]}
    path.write_text(json.dumps(document), encoding="utf-8")
    return str(path)


def _gravar_baseline(projeto: Path, destino: Path, *arguments: str) -> None:
    assert main(["review", str(projeto), "--write-baseline", str(destino), *arguments]) == 0


def test_sem_gate_o_achado_nao_muda_o_codigo_de_saida(projeto: Path, capsys) -> None:
    assert main(["review", str(projeto)]) == 0
    assert capsys.readouterr().err == ""


def test_fail_on_reprova_e_mantem_o_relatorio(projeto: Path, capsys) -> None:
    assert main(["review", str(projeto), "--fail-on", "high"]) == 1

    captured = capsys.readouterr()
    assert "# Relatório Sentinela" in captured.out
    assert captured.err == _MENSAGEM_DO_GATE


def test_fail_on_acima_da_severidade_aprova(projeto: Path, capsys) -> None:
    assert main(["review", str(projeto), "--fail-on", "critical"]) == 0
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("formato", ["json", "sarif"])
def test_reprovacao_nao_contamina_o_stdout(projeto: Path, capsys, formato: str) -> None:
    assert main(["review", str(projeto), "--fail-on", "high", "--format", formato]) == 1

    assert json.loads(capsys.readouterr().out)


def test_baseline_suprime_o_achado_conhecido(projeto: Path, tmp_path: Path, capsys) -> None:
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 0
    assert capsys.readouterr().err == ""


def test_baseline_nao_suprime_segredo_novo_na_mesma_linha(
    projeto: Path, tmp_path: Path, capsys
) -> None:
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()
    (projeto / "app.py").write_text('API_KEY = "outro-segredo-ficticio-456"\n', encoding="utf-8")

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    captured = capsys.readouterr()
    assert captured.err == _MENSAGEM_DO_GATE
    texto = destino.read_text(encoding="utf-8")
    assert "nao-e-um-segredo" not in texto
    assert "outro-segredo-ficticio" not in texto


@pytest.mark.parametrize("conteudo", [None, "{", '{"version": 2, "findings": []}'])
def test_baseline_ilegivel_e_erro_operacional(
    projeto: Path, tmp_path: Path, capsys, conteudo: str | None
) -> None:
    baseline = tmp_path / "base.json"
    if conteudo is not None:
        baseline.write_text(conteudo, encoding="utf-8")

    assert main(["review", str(projeto), "--baseline", str(baseline)]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("sentinela: baseline: ")


def test_baseline_acima_do_limite_configurado(
    projeto: Path, tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SENTINELA_MAX_FILE_BYTES", "1024")
    baseline = _baseline(tmp_path / "base.json", "x" * 2000)

    assert main(["review", str(projeto), "--baseline", baseline]) == 2
    assert "limite de 1024 bytes" in capsys.readouterr().err


@pytest.mark.parametrize("gate", [[], ["--fail-on", "high"]])
def test_write_baseline_grava_e_aprova(
    projeto: Path, tmp_path: Path, capsys, gate: list[str]
) -> None:
    destino = tmp_path / "base.json"

    assert main(["review", str(projeto), "--write-baseline", str(destino), *gate]) == 0

    document = json.loads(destino.read_text(encoding="utf-8"))
    assert document["version"] == 1
    assert _ID_DO_ACHADO in [item["id"] for item in document["findings"]]
    assert "nao-e-um-segredo" not in destino.read_text(encoding="utf-8")
    captured = capsys.readouterr()
    assert "# Relatório Sentinela" in captured.out
    assert captured.err == ""


def test_write_baseline_prevalece_sobre_o_baseline_informado(
    projeto: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Na primeira criação, a variável pode apontar para um arquivo que ainda não existe.
    destino = tmp_path / "base.json"
    monkeypatch.setenv("SENTINELA_BASELINE", str(destino))

    arguments = ["review", str(projeto), "--fail-on", "high", "--write-baseline", str(destino)]
    assert main(arguments) == 0
    assert main(["review", str(projeto), "--fail-on", "high"]) == 0


def test_write_baseline_em_diretorio_inexistente(projeto: Path, tmp_path: Path, capsys) -> None:
    destino = tmp_path / "nao-existe" / "base.json"

    assert main(["review", str(projeto), "--write-baseline", str(destino)]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("sentinela: não foi possível gravar o baseline:")


def test_variavel_liga_o_gate_e_a_opcao_desliga(
    projeto: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    monkeypatch.setenv("SENTINELA_FAIL_ON", "high")

    assert main(["review", str(projeto)]) == 1
    assert capsys.readouterr().err == _MENSAGEM_DO_GATE
    assert main(["review", str(projeto), "--fail-on", "none"]) == 0
    assert capsys.readouterr().err == ""


def test_variavel_de_gate_invalida_e_erro_de_uso(
    projeto: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    monkeypatch.setenv("SENTINELA_FAIL_ON", "xx")

    with pytest.raises(SystemExit) as exc:
        main(["review", str(projeto)])

    assert exc.value.code == 2
    assert "SENTINELA_FAIL_ON" in capsys.readouterr().err


def test_opcao_baseline_sobrescreve_a_variavel(
    projeto: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    env = tmp_path / "env.json"
    _gravar_baseline(projeto, env)
    capsys.readouterr()
    monkeypatch.setenv("SENTINELA_BASELINE", str(env))
    vazio = _baseline(tmp_path / "vazio.json")

    assert main(["review", str(projeto), "--fail-on", "high"]) == 0
    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", vazio]) == 1


def test_relatorio_truncado_reprova_o_gate(
    projeto: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    # Dois achados HIGH; o teto mantém só o primeiro, que está no baseline.
    # O segundo (novo) foi omitido: o gate precisa reprovar em vez de aprovar.
    (projeto / "app.py").write_text(_LINHA_COM_ACHADO * 2, encoding="utf-8")
    monkeypatch.setenv("SENTINELA_MAX_FINDINGS", "1")
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()

    assert main(["review", str(projeto)]) == 0
    capsys.readouterr()
    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    captured = capsys.readouterr()
    assert "# Relatório Sentinela" in captured.out
    assert "truncado" in captured.err
    assert "SENTINELA_MAX_FINDINGS" in captured.err


@pytest.mark.parametrize("modo", ["tamanho", "leitura"])
def test_arquivo_omitido_reprova_o_gate(
    projeto: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
    modo: str,
) -> None:
    extra = projeto / "extra.txt"
    extra.write_text("conteudo comum\n" * 100, encoding="utf-8")
    if modo == "tamanho":
        monkeypatch.setenv("SENTINELA_MAX_FILE_BYTES", "1024")
    else:
        original = Path.open

        def open_falha(self: Path, *args, **kwargs):
            if self == extra:
                raise PermissionError("sem permissao")
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", open_falha)
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()

    assert main(["review", str(projeto)]) == 0
    capsys.readouterr()
    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    captured = capsys.readouterr()
    assert "# Relatório Sentinela" in captured.out
    assert "Arquivo não lido: extra.txt" in captured.out
    assert "SENTINELA_MAX_FILE_BYTES" in captured.err
    if modo == "leitura":
        assert "erro de leitura" in captured.out


def test_binario_grande_nao_reprova_o_gate(
    projeto: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    # Byte nulo depois dos primeiros 8192 bytes, mas dentro do limite de leitura.
    (projeto / "grande.bin").write_bytes(b"x" * 9000 + b"\x00" + b"y" * 2000)
    monkeypatch.setenv("SENTINELA_MAX_FILE_BYTES", "10000")
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 0

    captured = capsys.readouterr()
    assert captured.err == ""
    assert "não lido" not in captured.out


def test_diretorio_omitido_reprova_o_gate(
    projeto: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()
    bloqueado = projeto / "bloqueado"

    def walk_falho(top: str | Path, *, onerror=None, **kwargs):
        erro = PermissionError("sem permissao")
        erro.filename = str(bloqueado)
        if onerror is not None:
            onerror(erro)
        yield str(top), [], ["app.py"]

    monkeypatch.setattr("sentinela.collector.os.walk", walk_falho)

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    captured = capsys.readouterr()
    assert "Diretório não lido: bloqueado" in captured.out
    assert "SENTINELA_MAX_FILE_BYTES" in captured.err


def test_baseline_nao_suprime_corpo_de_chave_privada_trocado(
    projeto: Path, tmp_path: Path, capsys
) -> None:
    cabecalho = "-----BEGIN RSA PRIVATE KEY-----\n"
    rodape = "-----END RSA PRIVATE KEY-----\n"
    (projeto / "app.py").write_text(cabecalho + "QUJDREVGR0g=\n" + rodape, encoding="utf-8")
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()
    (projeto / "app.py").write_text(cabecalho + "WFlaV1VU\n" + rodape, encoding="utf-8")

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    captured = capsys.readouterr()
    assert captured.err == _MENSAGEM_DO_GATE
    texto = destino.read_text(encoding="utf-8")
    assert "QUJDREVGR0g" not in texto
    assert "WFlaV1VU" not in texto


def test_cabecalho_repetido_sem_fechamento_reprova_o_gate(
    projeto: Path, tmp_path: Path, capsys
) -> None:
    (projeto / "app.py").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\n"
        + "-----BEGIN RSA PRIVATE KEY-----QUJDREVGR0g=-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    captured = capsys.readouterr()
    assert "Arquivo não lido: app.py: bloco de chave privada sem END" in captured.out
    assert "SENTINELA_MAX_FILE_BYTES" in captured.err


def test_duas_chaves_na_mesma_linha_reprova_o_gate(projeto: Path, tmp_path: Path, capsys) -> None:
    chave1 = "-----BEGIN RSA PRIVATE KEY-----QUJDREVGR0g=-----END RSA PRIVATE KEY-----"
    chave2 = "-----BEGIN RSA PRIVATE KEY-----WFlaV1VU-----END RSA PRIVATE KEY-----"
    (projeto / "app.py").write_text(chave1 + chave2 + "\n", encoding="utf-8")
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()
    (projeto / "app.py").write_text(
        chave1 + "-----BEGIN RSA PRIVATE KEY-----T1VUUkFDT1JQTw==-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    assert capsys.readouterr().err == _MENSAGEM_DO_GATE


def test_dois_inicios_na_mesma_linha_reprova_o_gate(projeto: Path, tmp_path: Path, capsys) -> None:
    (projeto / "app.py").write_text(
        "-----BEGIN RSA PRIVATE KEY-----QUJD"
        "-----BEGIN RSA PRIVATE KEY-----WFlaV1VU-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    captured = capsys.readouterr()
    assert "Arquivo não lido: app.py: bloco de chave privada sem END" in captured.out
    assert "SENTINELA_MAX_FILE_BYTES" in captured.err


def test_chave_privada_incompleta_reprova_o_gate(projeto: Path, tmp_path: Path, capsys) -> None:
    (projeto / "app.py").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\n" + "QUJD\n" * 600, encoding="utf-8"
    )
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()

    # Mesmo sem achado novo, o bloco não coberto marca a varredura como incompleta.
    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    captured = capsys.readouterr()
    assert "Arquivo não lido: app.py: bloco de chave privada sem END" in captured.out
    assert "SENTINELA_MAX_FILE_BYTES" in captured.err


def _linha_com_chave_e_senha(posicao: str, senha: str) -> str:
    chave = "-----BEGIN RSA PRIVATE KEY-----QUJDREVGR0g=-----END RSA PRIVATE KEY-----"
    atribuicao = f'password="{senha}"'
    if posicao == "antes":
        return atribuicao + " " + chave + "\n"
    return chave + " " + atribuicao + "\n"


@pytest.mark.parametrize("posicao", ["antes", "depois"])
def test_baseline_nao_suprime_senha_trocada_na_linha_da_chave(
    projeto: Path, tmp_path: Path, capsys, posicao: str
) -> None:
    (projeto / "app.py").write_text(
        _linha_com_chave_e_senha(posicao, "abcDEF123456789"), encoding="utf-8"
    )
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()
    (projeto / "app.py").write_text(
        _linha_com_chave_e_senha(posicao, "outroSegredo987654321"), encoding="utf-8"
    )

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    assert capsys.readouterr().err == _MENSAGEM_DO_GATE


@pytest.mark.parametrize("posicao", ["antes", "depois"])
def test_baseline_nao_suprime_chave_trocada_com_senha_na_mesma_linha(
    projeto: Path, tmp_path: Path, capsys, posicao: str
) -> None:
    (projeto / "app.py").write_text(
        _linha_com_chave_e_senha(posicao, "abcDEF123456789"), encoding="utf-8"
    )
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()
    (projeto / "app.py").write_text(
        _linha_com_chave_e_senha(posicao, "abcDEF123456789").replace("QUJDREVGR0g=", "WFlaV1VU"),
        encoding="utf-8",
    )

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    assert capsys.readouterr().err == _MENSAGEM_DO_GATE


def test_baseline_nao_suprime_segundo_valor_apos_placeholder_na_linha_da_chave(
    projeto: Path, tmp_path: Path, capsys
) -> None:
    chave = "-----BEGIN RSA PRIVATE KEY-----QUJD-----END RSA PRIVATE KEY-----"
    (projeto / "app.py").unlink()
    (projeto / "prod.env").write_text(
        f"token=changeme123456 token=abcDEF123456789 {chave}\n", encoding="utf-8"
    )
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()
    (projeto / "prod.env").write_text(
        f"token=changeme123456 token=outroValor987654321 {chave}\n", encoding="utf-8"
    )

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    assert capsys.readouterr().err == _MENSAGEM_DO_GATE


def test_baseline_nao_suprime_segredo_antes_do_end(projeto: Path, tmp_path: Path, capsys) -> None:
    (projeto / "app.py").unlink()
    (projeto / "chave.pem").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\n"
        'password="abcDEF123456789"-----END RSA PRIVATE KEY-----\n',
        encoding="utf-8",
    )
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()
    (projeto / "chave.pem").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\n"
        'password="outroSegredo987654321"-----END RSA PRIVATE KEY-----\n',
        encoding="utf-8",
    )

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    # A senha está dentro do material da chave (BEGIN..END), então muda os dois achados.
    assert capsys.readouterr().err == "sentinela: 2 achado(s) novo(s) com severidade mínima high.\n"


@pytest.mark.parametrize(
    ("antes", "depois"),
    [
        (
            "token=abcDEF123456789 token=otherXYZ987654321",
            "token=abcDEF123456789 token=changedXYZ1234567",
        ),
        (
            "token=abcDEF123456789 token=otherXYZ987654321",
            "token=otherXYZ987654321 token=otherXYZ987654321",
        ),
    ],
)
def test_baseline_nao_suprime_segundo_segredo_na_mesma_linha(
    projeto: Path, tmp_path: Path, capsys, antes: str, depois: str
) -> None:
    (projeto / "app.py").unlink()
    (projeto / "prod.env").write_text(antes + "\n", encoding="utf-8")
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()
    (projeto / "prod.env").write_text(depois + "\n", encoding="utf-8")

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    assert capsys.readouterr().err == _MENSAGEM_DO_GATE


@pytest.mark.parametrize(
    ("antes", "depois"),
    [
        (
            "AKIAIOSFODNN7EXAMPLE token=abcDEF123456789",
            "AKIAIOSFODNN7EXAMPLE token=changedXYZ1234567",
        ),
        (
            "AKIAIOSFODNN7EXAMPLE token=abcDEF123456789",
            "AKIAZZZZZZZZZZZZZZZZ token=abcDEF123456789",
        ),
    ],
)
def test_baseline_nao_suprime_segunda_regra_na_mesma_linha(
    projeto: Path, tmp_path: Path, capsys, antes: str, depois: str
) -> None:
    (projeto / "app.py").unlink()
    (projeto / "prod.env").write_text(antes + "\n", encoding="utf-8")
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()
    (projeto / "prod.env").write_text(depois + "\n", encoding="utf-8")

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    assert capsys.readouterr().err == _MENSAGEM_DO_GATE


def test_baseline_nao_suprime_sufixo_de_valor_com_chave_aws(
    projeto: Path, tmp_path: Path, capsys
) -> None:
    (projeto / "app.py").unlink()
    (projeto / "prod.env").write_text("token=AKIAIOSFODNN7EXAMPLE-abcDEF123456\n", encoding="utf-8")
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()
    (projeto / "prod.env").write_text(
        "token=AKIAIOSFODNN7EXAMPLE-changedXYZ123456\n", encoding="utf-8"
    )

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    assert capsys.readouterr().err == _MENSAGEM_DO_GATE


def test_baseline_nao_suprime_resto_de_atribuicao_com_chave_aws(
    projeto: Path, tmp_path: Path, capsys
) -> None:
    (projeto / "app.py").unlink()
    (projeto / "prod.env").write_text(
        'password="prefix AKIAIOSFODNN7EXAMPLE suffix123"\n', encoding="utf-8"
    )
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()
    (projeto / "prod.env").write_text(
        'password="prefix AKIAIOSFODNN7EXAMPLE suffix999"\n', encoding="utf-8"
    )

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    assert capsys.readouterr().err == _MENSAGEM_DO_GATE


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
def test_baseline_nao_suprime_sufixo_apos_segmento_de_placeholder(
    projeto: Path, tmp_path: Path, capsys, antes: str, depois: str
) -> None:
    (projeto / "app.py").unlink()
    (projeto / "prod.env").write_text(antes + "\n", encoding="utf-8")
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()
    (projeto / "prod.env").write_text(depois + "\n", encoding="utf-8")

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    assert capsys.readouterr().err == _MENSAGEM_DO_GATE


def test_baseline_nao_suprime_sufixo_em_segundo_parametro_com_token(
    projeto: Path, tmp_path: Path, capsys
) -> None:
    (projeto / "app.py").unlink()
    (projeto / "prod.env").write_text(
        "token=abcDEF123456789&token=AKIAZZZZZZZZZZZZZZZZ-fakeABC123456\n",
        encoding="utf-8",
    )
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()
    (projeto / "prod.env").write_text(
        "token=abcDEF123456789&token=AKIAZZZZZZZZZZZZZZZZ-fakeXYZ123456\n",
        encoding="utf-8",
    )

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 1

    assert capsys.readouterr().err == _MENSAGEM_DO_GATE


def test_baseline_aprova_mudanca_de_parametro_fora_do_token(
    projeto: Path, tmp_path: Path, capsys
) -> None:
    (projeto / "app.py").unlink()
    (projeto / "prod.env").write_text("token=AKIAZZZZZZZZZZZZZZZZ&page=1\n", encoding="utf-8")
    destino = tmp_path / "base.json"
    _gravar_baseline(projeto, destino)
    capsys.readouterr()
    (projeto / "prod.env").write_text("token=AKIAZZZZZZZZZZZZZZZZ&page=2\n", encoding="utf-8")

    assert main(["review", str(projeto), "--fail-on", "high", "--baseline", str(destino)]) == 0

    assert capsys.readouterr().err == ""


def test_falso_positivo_nao_reprova(projeto: Path, capsys) -> None:
    (projeto / "app.py").unlink()
    (projeto / "tests").mkdir()
    (projeto / "tests" / "config.py").write_text(_LINHA_COM_ACHADO, encoding="utf-8")

    assert main(["review", str(projeto), "--fail-on", "info", "--format", "json"]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"]
    assert all(item["false_positive"] for item in payload["decisions"])
