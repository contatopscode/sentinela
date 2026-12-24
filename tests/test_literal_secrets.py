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
        "API_KEY=$API_KEY_FROM_VAULT",
        "password: ${{ secrets.DB_PASSWORD }}",
        "password: process.env.DB_PASSWORD",
        "secret: os.environ['APP_SECRET']",
        "token: settings.auth.token",
        "password: <informe-a-senha>",
        "password: {{ .Values.dbPassword }}",
        "PASSWORD=************",
        "secret: /run/secrets/app/value",
        'docker run -v "$PWD:/workspace:ro" image',
        "PASSWORD=local-development-only",
        "TOKEN=test-token-for-pipeline",
        "API_KEY=sample-key-goes-here",
        "PASSWORD=fixture-password-value",
        "PASSWORD=demo_password_value",
        "PASSWORD=dummy-password-value",
        "PASSWORD=sua-senha-aqui",
        "PASSWORD=replace-this-value",
    ],
)
def test_references_and_placeholders_do_not_fire(tmp_path: Path, line: str) -> None:
    assert _scan(tmp_path, "app.env", line + "\n") == []


@pytest.mark.parametrize(
    "line",
    [
        "DB_PASSWORD=dev-abcdefghijklmnop",
        "DB_PASSWORD=dev-abcdefgh123456",
        "DB_PASSWORD=dev-owner-password1",
        "PASSWORD=test-abcdefghijklmnop",
        "API_TOKEN=ci-abcdefghijklmnop",
        "PASSWORD=local_abcdefghijklmnop",
        "PASSWORD=demo-abcdefgh-ijklmnop9",
    ],
)
def test_environment_prefix_alone_is_not_a_placeholder(tmp_path: Path, line: str) -> None:
    findings = _scan(tmp_path, "app.env", line + "\n")

    assert [item.rule for item in findings] == ["credential-literal"]


@pytest.mark.parametrize("value", ["abcdefghijklmnop", "supersecretpassword"])
@pytest.mark.parametrize(
    ("name", "template"),
    [
        ("prod.env", "DB_PASSWORD={}\n"),
        (".env", 'DB_PASSWORD="{}"\n'),
        ("config.yml", "password: {}\n"),
        ("Dockerfile", "ENV DB_PASSWORD={}\n"),
    ],
)
def test_literal_without_digit_is_a_finding(
    tmp_path: Path, name: str, template: str, value: str
) -> None:
    findings = _scan(tmp_path, name, template.format(value))

    assert [item.rule for item in findings] == ["credential-literal"]


@pytest.mark.parametrize(
    "value",
    ["uma-senha-bem-comprida", "my_long_passphrase", "abc_defghijklmnop", "!Zq.kkmv#rtyuiop"],
)
def test_quoted_and_compound_literals_are_findings(tmp_path: Path, value: str) -> None:
    findings = _scan(tmp_path, "prod.env", f'DB_PASSWORD="{value}"\n')

    assert [item.rule for item in findings] == ["credential-literal"]


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("schema.sql", "abcdefghijklmnop"),
        ("schema.sql", "uma senha bem comprida"),
        ("migration.py", "uma-senha-bem-comprida"),
    ],
)
def test_sql_literal_without_digit_is_a_finding(tmp_path: Path, name: str, value: str) -> None:
    findings = _scan(tmp_path, name, f"CREATE USER app WITH PASSWORD '{value}';\n")

    assert [item.rule for item in findings] == ["sql-credential"]


@pytest.mark.parametrize(
    "value", ["${DB_PASSWORD}", "$DB_PASSWORD_VALUE", "<sua senha aqui>", "dev-owner-password"]
)
def test_sql_references_and_placeholders_do_not_fire(tmp_path: Path, value: str) -> None:
    assert _scan(tmp_path, "schema.sql", f"CREATE USER app PASSWORD '{value}';\n") == []


@pytest.mark.parametrize(
    ("name", "line"),
    [
        ("app.ts", "const form = { password: passwordSchema };"),
        ("app.ts", "interface Login { token: AuthenticationToken }"),
        ("app.ts", 'const grant = { token: "refresh_token" };'),
        ("app.tsx", 'const field = { token: "confirmPassword" };'),
        ("app.py", "token = cancellation_token_source"),
        ("app.py", "secret = load_secret_from_vault()"),
        ("app.py", "error = \"password 'must have twelve characters'\""),
        ("README.md", "token: preencha-este-campo-depois"),
    ],
)
def test_identifiers_and_prose_in_code_do_not_fire(tmp_path: Path, name: str, line: str) -> None:
    assert _scan(tmp_path, name, line + "\n") == []


def test_quoted_literal_without_digit_in_code_is_a_finding(tmp_path: Path) -> None:
    findings = _scan(tmp_path, "app.ts", 'const cfg = { token: "uma-senha-bem-comprida" };\n')

    assert [item.rule for item in findings] == ["credential-literal"]
