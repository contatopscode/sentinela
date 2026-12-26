"""Leitura de SARIF 2.1.0 de ferramentas externas."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from sentinela.adapters.sarif import SarifError, parse
from sentinela.models import Analyzer, Severity


def _document(results: list[dict[str, object]], *, driver: str = "Semgrep") -> str:
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": driver, "rules": []}},
                    "results": results,
                }
            ],
        }
    )


def _result(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "ruleId": "js/no-eval",
        "level": "error",
        "message": {"text": "Uso de eval"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "src/app.ts"},
                    "region": {"startLine": 12},
                }
            }
        ],
    }
    base.update(overrides)
    return base


def test_result_becomes_finding_with_tool_name_and_location(tmp_path: Path) -> None:
    (finding,) = parse(_document([_result()]), root=tmp_path)

    assert finding.rule == "js/no-eval"
    assert finding.title == "Uso de eval"
    assert finding.file == "src/app.ts"
    assert finding.line == 12
    assert finding.raw_severity is Severity.HIGH
    assert finding.id == "Semgrep:js/no-eval:src/app.ts:12"
    assert finding.evidence == ""


def test_levels_and_security_severity_map_to_the_internal_scale(tmp_path: Path) -> None:
    levels = ["error", "warning", "note", "none"]
    findings = parse(
        _document([_result(level=level, ruleId=f"r-{level}") for level in levels]),
        root=tmp_path,
    )
    assert [item.raw_severity for item in findings] == [
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]

    scored = parse(
        _document([_result(ruleId="cve", properties={"security-severity": "9.5"})]),
        root=tmp_path,
    )
    assert scored[0].raw_severity is Severity.CRITICAL


def test_absolute_and_outside_root_uris_are_normalized(tmp_path: Path) -> None:
    inside = tmp_path / "src" / "app.ts"
    inside.parent.mkdir(parents=True)
    inside.write_text("x\n", encoding="utf-8")
    document = _document(
        [
            _result(
                ruleId="dentro",
                locations=[
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": inside.as_uri()},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            ),
            _result(
                ruleId="fora",
                locations=[
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "file:///opt/outro/app.ts"},
                            "region": {"startLine": 3},
                        }
                    }
                ],
            ),
        ]
    )

    findings = parse(document, root=tmp_path)

    assert findings[0].file == "src/app.ts"
    assert findings[1].file == "app.ts"


def test_result_without_location_keeps_the_tool_as_origin(tmp_path: Path) -> None:
    (finding,) = parse(_document([_result(locations=[])]), root=tmp_path)

    assert finding.file == "<Semgrep>"
    assert finding.line is None


def test_accepted_suppressions_are_not_findings(tmp_path: Path) -> None:
    document = _document(
        [
            _result(ruleId="suprimido", suppressions=[{"kind": "external", "status": "accepted"}]),
            _result(ruleId="mantido", suppressions=[{"kind": "external", "status": "underReview"}]),
        ]
    )

    findings = parse(document, root=tmp_path)

    assert [item.rule for item in findings] == ["mantido"]


def test_message_never_carries_a_secret(tmp_path: Path) -> None:
    secret = "senha-de-producao-123"
    (finding,) = parse(
        _document([_result(message={"text": f"senha fixa: {secret}"})]),
        root=tmp_path,
    )

    assert secret not in finding.title
    assert "[SEGREDO" in finding.title


def test_short_prose_after_a_keyword_stays_readable(tmp_path: Path) -> None:
    (finding,) = parse(
        _document([_result(message={"text": "Evite password: use env"})]),
        root=tmp_path,
    )

    assert finding.title == "Evite password: use env"


def test_analyzer_comes_from_tags_when_not_declared(tmp_path: Path) -> None:
    document = _document(
        [
            _result(ruleId="seg", properties={"tags": ["security"]}),
            _result(ruleId="perf", properties={"tags": ["performance"]}),
            _result(ruleId="qual", properties={"tags": ["maintainability"]}),
            _result(ruleId="sem-tag"),
        ]
    )

    findings = parse(document, root=tmp_path)

    assert [item.analyzer for item in findings] == [
        Analyzer.SECURITY,
        Analyzer.PERFORMANCE,
        Analyzer.QA,
        Analyzer.SECURITY,
    ]
    assert parse(_document([_result()]), root=tmp_path, analyzer=Analyzer.QA)[0].analyzer is (
        Analyzer.QA
    )


def test_invalid_documents_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(SarifError):
        parse("nao é json", root=tmp_path)
    with pytest.raises(SarifError):
        parse(json.dumps({"version": "2.1.0"}), root=tmp_path)


def _at(uri: str) -> list[dict[str, object]]:
    return [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]


@pytest.mark.parametrize(
    ("uri", "expected"),
    [
        ("../fora/file.py", "file.py"),
        ("src/../../fora/file.py", "file.py"),
        ("%2E%2E/fora/file.py", "file.py"),
        ("../..", "<Semgrep>"),
        ("src/../src/app.ts", "src/app.ts"),
        ("./src/meu%20app.ts", "src/meu app.ts"),
    ],
)
def test_relative_uris_are_normalized_and_contained(
    tmp_path: Path, uri: str, expected: str
) -> None:
    (finding,) = parse(_document([_result(locations=_at(uri))]), root=tmp_path)

    assert finding.file == expected


@pytest.mark.parametrize("score", ["NaN", "inf", "-inf", "11", "-1"])
def test_invalid_security_severity_falls_back_to_level(tmp_path: Path, score: str) -> None:
    (finding,) = parse(
        _document([_result(level="error", properties={"security-severity": score})]),
        root=tmp_path,
    )

    assert finding.raw_severity is Severity.HIGH


@pytest.mark.parametrize(
    ("message", "secret"),
    [
        ("DB_PASSWORD=abcdefgh1234", "abcdefgh1234"),
        (
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENGbPxRfiCYz8Kq2Lm",
            "wJalrXUtnFEMIK7MDENGbPxRfiCYz8Kq2Lm",
        ),
        ("secret_key = fict1cio", "fict1cio"),
        ("DB_PASSWORD=abc,def;ghi", "def;ghi"),
        ("DB_PASSWORD='frase ficticia longa'", "ficticia"),
        ('{"client_secret": "valorficticio"}', "valorficticio"),
        ("senha=zq7", "zq7"),
        ("DB_PASSWORD: ab12", "ab12"),
        ("DB_PASSWORD: qwzxkj", "qwzxkj"),
        ('environ["API_TOKEN"] = valorficticio', "valorficticio"),
    ],
)
def test_composite_identifiers_and_unquoted_values_are_masked(
    tmp_path: Path, message: str, secret: str
) -> None:
    (finding,) = parse(_document([_result(message={"text": message})]), root=tmp_path)

    assert secret not in finding.title
    assert "[SEGREDO" in finding.title


@pytest.mark.parametrize(
    ("message", "secret"),
    [
        (r'password="abcDEF123456\" TOPSECRET987654"', "TOPSECRET987654"),
        (r"password='abcDEF123456\' TOPSECRET987654'", "TOPSECRET987654"),
        (r'token="abcDEF123456\" TOPSECRET987654"', "TOPSECRET987654"),
        (r"token=`abcDEF123456\` TOPSECRET987654`", "TOPSECRET987654"),
        (r"hardcoded password 'abcDEF123456\' TOPSECRET987654'", "TOPSECRET987654"),
    ],
)
def test_escaped_quotes_do_not_leak_the_value_suffix(
    tmp_path: Path, message: str, secret: str
) -> None:
    (finding,) = parse(_document([_result(message={"text": message})]), root=tmp_path)

    assert secret not in finding.title
    assert "[SEGREDO" in finding.title


@pytest.mark.parametrize(
    ("message", "secret"),
    [
        (r'password="abcDEF123456\" TOPSECRET987654', "TOPSECRET987654"),
        (r"password='abcDEF123456\' TOPSECRET987654", "TOPSECRET987654"),
        (r"token=`abcDEF123456\` TOPSECRET987654", "TOPSECRET987654"),
        (r"hardcoded password 'abcDEF123456\' TOPSECRET987654", "TOPSECRET987654"),
        (r"hardcoded password `abcDEF123456\` TOPSECRET987654", "TOPSECRET987654"),
        ("hardcoded password ```abc``DEF123456 TOPSECRET987654", "TOPSECRET987654"),
        ("password: ```abc``DEF123456 TOPSECRET987654", "TOPSECRET987654"),
    ],
)
def test_unclosed_quotes_mask_the_rest_of_the_message(
    tmp_path: Path, message: str, secret: str
) -> None:
    (finding,) = parse(_document([_result(message={"text": message})]), root=tmp_path)

    assert secret not in finding.title
    assert "[SEGREDO" in finding.title


def test_escaped_value_with_eight_raw_characters_is_masked(tmp_path: Path) -> None:
    message = r"hardcoded password 'ab\\cdef'"
    (finding,) = parse(_document([_result(message={"text": message})]), root=tmp_path)

    assert r"ab\\cdef" not in finding.title
    assert "[SEGREDO" in finding.title


def test_closed_backtick_value_without_separator_is_masked_and_keeps_context(
    tmp_path: Path,
) -> None:
    message = "hardcoded password `abcDEF123456` done"
    (finding,) = parse(_document([_result(message={"text": message})]), root=tmp_path)

    assert "abcDEF123456" not in finding.title
    assert "[SEGREDO:mascarado]" in finding.title
    assert "done" in finding.title


def test_escaped_backtick_value_without_separator_masks_the_whole_value(
    tmp_path: Path,
) -> None:
    message = r"hardcoded password `abcDEF123456\` TOPSECRET987654`"
    (finding,) = parse(_document([_result(message={"text": message})]), root=tmp_path)

    assert "abcDEF123456" not in finding.title
    assert "TOPSECRET987654" not in finding.title
    assert "[SEGREDO:mascarado]" in finding.title


def test_short_backtick_value_in_prose_is_kept(tmp_path: Path) -> None:
    message = "hardcoded password `short` follow the setup instructions"
    (finding,) = parse(_document([_result(message={"text": message})]), root=tmp_path)

    assert finding.title == message


@pytest.mark.parametrize(
    "message",
    [
        "hardcoded `password` `abcDEF123456` done",
        'hardcoded "password" "abcDEF123456" done',
        "hardcoded 'password' 'abcDEF123456' done",
        "hardcoded `password ` `abcDEF123456` done",
        "hardcoded ```password``` ```abcDEF123456``` done",
        "hardcoded `password `: `abcDEF123456` done",
        "hardcoded `password ` = `abcDEF123456` done",
        'hardcoded ["TOKEN" ]: "abcDEF123456" done',
        'hardcoded ["TOKEN" ] = "abcDEF123456" done',
        "hardcoded `password` `token` `abcDEF123456` done",
        "hardcoded `password` abcDEF123456 done",
        "hardcoded `password` abcDEF123456 more_text",
    ],
)
def test_quoted_credential_name_does_not_block_the_value_masking(
    tmp_path: Path, message: str
) -> None:
    (finding,) = parse(_document([_result(message={"text": message})]), root=tmp_path)

    assert "abcDEF123456" not in finding.title
    assert "[SEGREDO:mascarado]" in finding.title
    assert "done" in finding.title or "more_text" in finding.title


def test_quoted_credential_name_without_secret_keeps_prose(tmp_path: Path) -> None:
    for message in (
        "hardcoded `password` follow the setup",
        "hardcoded `password` follow the instructions",
        "hardcoded `password ` follow the setup",
        "hardcoded `password `: use env",
    ):
        (finding,) = parse(_document([_result(message={"text": message})]), root=tmp_path)
        assert finding.title == message


@pytest.mark.parametrize(
    "message",
    [
        "hardcoded password`abcDEF123456` done",
        'hardcoded password"abcDEF123456" done',
        "hardcoded password'abcDEF123456' done",
    ],
)
def test_immediate_quoted_value_without_separator_is_masked(tmp_path: Path, message: str) -> None:
    (finding,) = parse(_document([_result(message={"text": message})]), root=tmp_path)

    assert "abcDEF123456" not in finding.title
    assert "[SEGREDO:mascarado]" in finding.title
    assert "done" in finding.title


@pytest.mark.parametrize("unit", ["token", "password.", "secret    "])
def test_long_messages_do_not_stall_the_masking(tmp_path: Path, unit: str) -> None:
    """A mensagem vem de fora; um padrão quadrático levaria minutos aqui."""
    started = time.perf_counter()
    parse(_document([_result(message={"text": unit * 20_000})]), root=tmp_path)

    assert time.perf_counter() - started < 15
