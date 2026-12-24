"""Segredos sem aspas em .env, YAML, INI e SQL."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinela.analyzers.security import SecurityAnalyzer
from sentinela.collector import AnalysisContext
from sentinela.models import Severity


def _runner(command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
    return 0, json.dumps({"results": []}), ""


def _scan(tmp_path: Path, name: str, content: str) -> list:
    target = tmp_path / name
    target.write_text(content, encoding="utf-8")
    context = AnalysisContext(root=tmp_path, python_files=(), text_files=(target,))
    return SecurityAnalyzer(runner=_runner).run(context)


def test_dotenv_value_without_quotes_is_a_finding(tmp_path: Path) -> None:
    (finding,) = _scan(tmp_path, "prod.env", "DB_PASSWORD=supersecret123\n")

    assert finding.rule == "credential-literal"
    assert finding.line == 1
    assert finding.raw_severity is Severity.HIGH
    assert "supersecret123" not in finding.evidence
    assert "[SEGREDO" in finding.evidence


def test_yaml_value_without_quotes_is_a_finding(tmp_path: Path) -> None:
    findings = _scan(tmp_path, "config.yml", "database:\n  password: supersecret123\n")

    assert [item.rule for item in findings] == ["credential-literal"]
    assert findings[0].line == 2


def test_sql_quoted_credential_is_a_finding(tmp_path: Path) -> None:
    findings = _scan(
        tmp_path,
        "schema.sql",
        "CREATE USER app WITH PASSWORD 'supersecret123';\n",
    )

    assert [item.rule for item in findings] == ["sql-credential"]
    assert "supersecret123" not in findings[0].evidence


def test_token_key_with_quotes_is_covered(tmp_path: Path) -> None:
    findings = _scan(tmp_path, "config.yml", 'token: "abc123def456ghi"\n')

    assert [item.rule for item in findings] == ["credential-literal"]


def test_access_key_inside_a_longer_name_is_found(tmp_path: Path) -> None:
    findings = _scan(
        tmp_path,
        "prod.env",
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENGbPxRfiCYz8Kq2Lm\n",
    )

    assert [item.rule for item in findings] == ["credential-literal"]


@pytest.mark.parametrize(
    "line",
    [
        "API_KEY=${API_KEY}",
        "DB_PASSWORD=",
        "PASSWORD=changeme123",
        "TOKEN=your-token-here-123456",
        "API_KEY=MY_API_KEY_VALUE",
        "password: os.environ['DB_PASS']",
        "apiKey: string",
        "PASSWORD=curta",
        "NATIVVE_OWNER_PASSWORD=dev-owner-password",
        "POSTGRES_PASSWORD: ci-superuser-password",
        "// o agente usa (token 'outbound-with-basis') na conversa",
    ],
)
def test_references_and_placeholders_do_not_fire(tmp_path: Path, line: str) -> None:
    assert _scan(tmp_path, "app.env", line + "\n") == []
