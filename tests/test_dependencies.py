import codecs
import json
from collections.abc import Callable
from hashlib import sha256
from pathlib import Path

import pytest

from sentinela.analyzers import dependencies
from sentinela.analyzers.commands import ToolUnavailableError, find_executable, run_command
from sentinela.analyzers.dependencies import (
    audit_dependencies,
    parse_npm_audit,
    parse_pip_audit,
)
from sentinela.analyzers.security import SecurityAnalyzer
from sentinela.collector import AnalysisContext, collect_context
from sentinela.models import Severity
from sentinela.orchestrator import review
from sentinela.report import sarif

Result = tuple[int, str, str]

_NO_PIP_VULNS = json.dumps({"dependencies": [], "fixes": []})
_NO_NPM_VULNS = json.dumps({"auditReportVersion": 2, "vulnerabilities": {}})


class FakeRunner:
    def __init__(self, answer: Callable[[list[str]], Result] | None = None) -> None:
        self.commands: list[list[str]] = []
        self.directories: list[Path] = []
        self.answer = answer

    def __call__(self, command: list[str], context: AnalysisContext) -> Result:
        self.commands.append(command)
        self.directories.append(context.root)
        if self.answer is not None:
            return self.answer(command)
        return 0, _NO_NPM_VULNS if command[0] == "npm" else _NO_PIP_VULNS, ""


def _write(root: Path, name: str, content: str = "") -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _hash(value: str) -> str:
    return sha256(value.encode()).hexdigest()[:12]


def _pyproject(*entries: str) -> str:
    return f"[project]\nname = 'exemplo'\ndependencies = {json.dumps(list(entries))}\n"


def _audit(root: Path, runner: FakeRunner, **options: int) -> tuple[list, list[str]]:
    context = collect_context(root, allow_network_audit=True, **options)
    warnings: list[str] = []
    return audit_dependencies(context, runner, warnings), warnings


def test_no_audit_without_network_opt_in(tmp_path: Path) -> None:
    _write(tmp_path, "requirements.txt", "pyyaml==5.3.1\n")
    _write(tmp_path, "package-lock.json", "{}")
    runner = FakeRunner()

    SecurityAnalyzer(runner=runner).run(collect_context(tmp_path))

    assert not {command[0] for command in runner.commands} & {"pip-audit", "npm"}


def test_exact_commands_run_outside_the_repository(tmp_path: Path) -> None:
    _write(tmp_path, "requirements.txt", "pyyaml==5.3.1\n")
    _write(tmp_path, "api/pyproject.toml", _pyproject("pyyaml>=5", "httpx[http2]~=0.27"))
    _write(tmp_path, "web/package-lock.json", "{}")
    runner = FakeRunner()

    findings, warnings = _audit(tmp_path, runner)

    root = tmp_path.resolve()
    assert runner.commands == [
        ["pip-audit", "--format", "json", str(root / "api")],
        [
            "pip-audit",
            "--format",
            "json",
            "--no-deps",
            "--disable-pip",
            "-r",
            str(root / "requirements.txt"),
        ],
        ["npm", "audit", "--json", "--prefix", str(root / "web")],
    ]
    assert all(not directory.is_relative_to(root) for directory in runner.directories)
    assert findings == []
    assert warnings == []


@pytest.mark.parametrize(
    "content",
    [
        "[tool.ruff]\nline-length = 100\n",
        "[project]\nname = 'x'\n",
        "[project]\ndependencies = []\n",
        "[project]\ndynamic = ['dependencies']\n",
        "[project]\ndependencies = 'pyyaml'\n",
        "isto não é toml [",
        "",
        "a = " + "[" * 5000 + "]" * 5000,
    ],
)
def test_pyproject_without_auditable_dependencies_is_silent(tmp_path: Path, content: str) -> None:
    _write(tmp_path, "pyproject.toml", content)
    runner = FakeRunner()

    findings, warnings = _audit(tmp_path, runner)

    assert (runner.commands, findings, warnings) == ([], [], [])


@pytest.mark.parametrize(
    "entry",
    [
        "pacote @ https://exemplo.invalid/pacote.tar.gz",
        "pacote @ file:///tmp/pacote",
        "./local",
        "-e ./local",
        "--index-url=https://exemplo.invalid/simple",
        "pacote --config-settings=x=y",
        "pacote\n-rrequisitos.txt",
        "pacote\n",
        "${PACOTE}",
    ],
)
def test_pyproject_entry_that_could_run_code_is_not_audited(tmp_path: Path, entry: str) -> None:
    _write(tmp_path, "pyproject.toml", _pyproject("pyyaml", entry))
    runner = FakeRunner()

    _, warnings = _audit(tmp_path, runner)

    assert runner.commands == []
    (warning,) = warnings
    assert warning.startswith("Auditoria de dependências ignorou pyproject.toml:")


def test_index_requirements_with_markers_are_accepted(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "pyproject.toml",
        _pyproject(
            "typing-extensions>=4.0,<5; python_version < '3.12'",
            "zope.interface (>=6)",
            'pywin32 == 306.* ; sys_platform == "win32"',
        ),
    )
    runner = FakeRunner()

    _, warnings = _audit(tmp_path, runner)

    assert len(runner.commands) == 1
    assert warnings == []


def test_npm_is_skipped_on_windows_when_path_has_shell_characters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, "a&b/package-lock.json", "{}")
    monkeypatch.setattr(dependencies, "_WINDOWS", True)
    runner = FakeRunner()

    _, warnings = _audit(tmp_path, runner)

    assert runner.commands == []
    assert "cmd.exe" in warnings[0]


def test_pip_audit_findings_are_parsed_and_deduplicated() -> None:
    vulnerability = {"id": "PYSEC-2021-142", "fix_versions": ["5.4"], "aliases": []}
    payload = json.dumps(
        {
            "dependencies": [
                {
                    "name": "pyyaml",
                    "version": "5.3.1",
                    "vulns": [vulnerability, vulnerability, {"id": "OUTRA", "fix_versions": []}],
                },
                {"name": "-e -", "skip_reason": "editável"},
                {"name": "url-com-credencial", "skip_reason": "sem versão"},
            ],
            "fixes": [],
        }
    )

    findings, skipped = parse_pip_audit(payload, "api/requirements.txt")

    assert skipped == 2
    first, second = findings
    assert first.id == "pip-audit:api/requirements.txt:pyyaml:PYSEC-2021-142"
    assert first.rule == "PYSEC-2021-142"
    assert first.title == "Vulnerabilidade reportada em pyyaml"
    assert first.file == "api/requirements.txt"
    assert first.line is None
    assert first.evidence == "Versão instalada: 5.3.1; corrigido em: 5.4"
    assert first.raw_severity is Severity.HIGH
    assert second.evidence == "Versão instalada: 5.3.1"


def test_skipped_dependencies_become_one_warning_without_names(tmp_path: Path) -> None:
    _write(tmp_path, "requirements.txt", "-e .\n")
    payload = json.dumps(
        {"dependencies": [{"name": "nome-sigiloso", "skip_reason": "motivo-sigiloso"}]}
    )

    findings, warnings = _audit(tmp_path, FakeRunner(lambda _: (0, payload, "")))

    assert findings == []
    assert warnings == [
        "Auditoria de dependências ignorou 1 dependência(s) sem versão fixada em requirements.txt."
    ]


def _advisory(source: int, severity: str | None, url: str = "") -> dict[str, object]:
    advisory: dict[str, object] = {"source": source, "title": f"Falha {source}", "url": url}
    if severity is not None:
        advisory["severity"] = severity
    return advisory


def test_npm_findings_are_parsed() -> None:
    secret = 'token = "valor_secreto_1234"'
    payload = json.dumps(
        {
            "auditReportVersion": 2,
            "vulnerabilities": {
                "lodash": {
                    "severity": "low",
                    "range": "<=4.17.23",
                    "via": [
                        {
                            "source": 1106913,
                            "title": f"Command Injection {secret}",
                            "url": "https://github.com/advisories/ghsa-35jh-r3h4-6jhm",
                            "severity": "critical",
                            "range": "<4.17.21",
                        },
                        "pacote-transitivo",
                        _advisory(2, "high"),
                        _advisory(3, "moderate"),
                        _advisory(4, "low"),
                        _advisory(5, "info"),
                        _advisory(6, "estranha"),
                        _advisory(7, None),
                        _advisory(7, None),
                        {"source": "texto inválido!"},
                        {"title": "sem source"},
                    ],
                },
                "transitivo": {"severity": "high", "via": ["lodash"]},
            },
        }
    )

    findings = parse_npm_audit(payload, "web/package-lock.json")

    assert [finding.rule for finding in findings] == [
        "GHSA-35JH-R3H4-6JHM",
        "npm-2",
        "npm-3",
        "npm-4",
        "npm-5",
        "npm-6",
        "npm-7",
        "~npm-advisory-" + _hash("texto inválido!"),
        "~npm-position-10",
    ]
    assert [finding.raw_severity for finding in findings] == [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
        Severity.HIGH,
        Severity.LOW,
        Severity.LOW,
        Severity.LOW,
    ]
    first = findings[0]
    assert first.id == "npm-audit:web/package-lock.json:lodash:GHSA-35JH-R3H4-6JHM"
    assert first.title.startswith("Vulnerabilidade em lodash: Command Injection")
    assert "valor_secreto_1234" not in first.title
    assert first.file == "web/package-lock.json"
    assert first.line is None
    assert first.evidence == "Pacote: lodash; faixa vulnerável: <4.17.21"
    assert findings[1].evidence == "Pacote: lodash; faixa vulnerável: <=4.17.23"


@pytest.mark.parametrize(
    ("manifest", "answer", "detail"),
    [
        ("requirements.txt", (2, _NO_PIP_VULNS, "segredo"), "pip-audit, código 2"),
        ("requirements.txt", (1, "", "segredo"), "pip-audit, código 1"),
        ("requirements.txt", (0, "segredo {", ""), "pip-audit, resposta inválida"),
        ("requirements.txt", (0, "[]", ""), "pip-audit, resposta inválida"),
        ("package-lock.json", (0, "{}", ""), "npm, resposta inválida"),
        ("package-lock.json", (1, '{"error": {"summary": "segredo"}}', ""), "npm, código 1"),
    ],
)
def test_tool_failure_becomes_warning_without_raw_output(
    tmp_path: Path, manifest: str, answer: Result, detail: str
) -> None:
    _write(tmp_path, manifest, "{}")

    findings, warnings = _audit(tmp_path, FakeRunner(lambda _: answer))

    assert findings == []
    assert warnings == [f"Auditoria de dependências falhou para {manifest} ({detail})."]


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (
            TimeoutError("segredo"),
            "Auditoria de dependências excedeu o tempo em a/requirements.txt (pip-audit).",
        ),
        (
            PermissionError("segredo"),
            "Auditoria de dependências falhou para a/requirements.txt (pip-audit, PermissionError).",
        ),
    ],
)
def test_one_failing_manifest_does_not_stop_the_others(
    tmp_path: Path, error: Exception, expected: str
) -> None:
    _write(tmp_path, "a/requirements.txt")
    _write(tmp_path, "b/package-lock.json", "{}")

    def answer(command: list[str]) -> Result:
        if command[0] == "pip-audit":
            raise error
        return 0, _NO_NPM_VULNS, ""

    runner = FakeRunner(answer)

    _, warnings = _audit(tmp_path, runner)

    assert [command[0] for command in runner.commands] == ["pip-audit", "npm"]
    assert warnings == [expected]


def test_missing_tool_is_reported_once(tmp_path: Path) -> None:
    for name in ("a/requirements.txt", "b/requirements.txt", "c/package-lock.json"):
        _write(tmp_path, name, "{}")

    def answer(command: list[str]) -> Result:
        raise ToolUnavailableError(command[0])

    runner = FakeRunner(answer)

    _, warnings = _audit(tmp_path, runner)

    assert warnings == [
        "Ferramenta opcional ausente: pip-audit",
        "Ferramenta opcional ausente: npm",
    ]
    assert len(runner.commands) == 2


def test_audit_without_manifests_warns(tmp_path: Path) -> None:
    runner = FakeRunner()

    _, warnings = _audit(tmp_path, runner)

    assert runner.commands == []
    (warning,) = warnings
    assert "nenhum manifesto reconhecido" in warning


def test_missing_auditor_reaches_report_without_affecting_other_analyzers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sentinela.analyzers.commands.find_executable", lambda _name: None)
    _write(tmp_path, "requirements.txt", "pyyaml==5.3.1\n")
    _write(tmp_path, "app.py", 'TOKEN = "' + "ghp_" + "A" * 36 + '"\n')
    offline = review(collect_context(tmp_path, enabled_analyzers=("security",)))

    report = review(
        collect_context(tmp_path, enabled_analyzers=("security",), allow_network_audit=True)
    )

    assert "Ferramenta opcional ausente: pip-audit" in report.warnings
    assert [item.id for item in report.findings] == [item.id for item in offline.findings]
    assert report.findings


_INCLUDE_WARNING = (
    "Auditoria de dependências ignorou {}: há inclusão por -r/--requirement, "
    "que o modo congelado não lê."
)

_INCLUDES = {
    "curta": b"-r base.txt\n",
    "longa": b"--requirement base.txt\n",
    "com-igual": b"--requirement=base.txt\n",
    "anexada": b"-rbase.txt\n",
    "arquivo-ausente": b"-r missing.txt\n",
    "recuada-com-comentario": b"pyyaml==5.3.1\n   -r base.txt  # base\n",
    "continuacao": b"--require\\\nment base.txt\n",
    "continuacao-antes-do-alvo": b"-r \\\nbase.txt\n",
    "apos-comentario-com-barra": b"# nota \\\n-r base.txt\n",
    "apos-outra-opcao": b"--pre -r base.txt\n",
    "bom-utf8": codecs.BOM_UTF8 + b"-r base.txt\n",
    "utf16": codecs.BOM_UTF16_LE + "-r base.txt\n".encode("utf-16-le"),
    "coding": b"# -*- coding: utf-7 -*-\n+AC0-r base.txt\n",
}


@pytest.mark.parametrize(
    "content",
    [*_INCLUDES.values(), b"# \xff\n-r base.txt\n"],
    ids=[*_INCLUDES, "byte-invalido"],
)
def test_requirements_with_include_is_not_audited(tmp_path: Path, content: bytes) -> None:
    (tmp_path / "requirements.txt").write_bytes(content)
    runner = FakeRunner()

    findings, warnings = _audit(tmp_path, runner)

    assert (runner.commands, findings) == ([], [])
    assert warnings == [_INCLUDE_WARNING.format("requirements.txt")]


def test_requirements_with_utf32_le_include_is_not_audited(tmp_path: Path) -> None:
    content = codecs.BOM_UTF32_LE + "-r base.txt\n".encode("utf-32-le")
    (tmp_path / "requirements.txt").write_bytes(content)
    runner = FakeRunner()

    findings, warnings = _audit(tmp_path, runner)

    assert (runner.commands, findings) == ([], [])
    assert warnings == [_INCLUDE_WARNING.format("requirements.txt")]


@pytest.mark.parametrize(
    "content",
    [
        "pyyaml==5.3.1\n",
        "--require-hashes\npyyaml==5.3.1 \\\n    --hash=sha256:" + "0" * 64 + "\n",
        "-c base.txt\npyyaml==5.3.1\n",
        "--constraint=base.txt\npyyaml==5.3.1\n",
        "# -r base.txt\npyyaml==5.3.1  # --requirement base.txt\n",
        "pyyaml==5.3.1 ; python_version >= '3'\n",
        "# coding: inexistente\npyyaml==5.3.1\n",
    ],
)
def test_requirements_without_include_is_audited(tmp_path: Path, content: str) -> None:
    _write(tmp_path, "requirements.txt", content)
    runner = FakeRunner()

    _, warnings = _audit(tmp_path, runner)

    assert [command[0] for command in runner.commands] == ["pip-audit"]
    assert warnings == []


def test_refused_requirements_does_not_stop_the_others(tmp_path: Path) -> None:
    _write(tmp_path, "requirements.txt", "-r base.txt\n")
    _write(tmp_path, "base.txt", "pyyaml==5.3.1\n")
    _write(tmp_path, "api/requirements.txt", "pyyaml==5.3.1\n")
    runner = FakeRunner()

    _, warnings = _audit(tmp_path, runner)

    assert len(runner.commands) == 1
    assert warnings == [_INCLUDE_WARNING.format("requirements.txt")]


@pytest.mark.parametrize("content", _INCLUDES.values(), ids=_INCLUDES)
def test_real_parser_reads_include_but_does_not_load_it(tmp_path: Path, content: bytes) -> None:
    parser = pytest.importorskip("pip_requirements_parser")
    _write(tmp_path, "base.txt", "requests==2.0.0\n")
    (tmp_path / "requirements.txt").write_bytes(content)

    parsed = parser.RequirementsFile.from_file(str(tmp_path / "requirements.txt"))

    assert any("requirements" in line.options for line in parsed.options)
    assert "requests" not in [item.name for item in parsed.requirements]


def test_include_is_refused_before_the_real_auditor_runs(tmp_path: Path) -> None:
    pytest.importorskip("pip_audit")
    assert find_executable("pip-audit") is not None
    _write(tmp_path, "base.txt", "pyyaml==5.3.1\n")
    _write(tmp_path, "requirements.txt", "-r base.txt\n")
    commands: list[list[str]] = []

    def runner(command: list[str], context: AnalysisContext) -> Result:
        commands.append(command)
        return run_command(command, context)

    warnings: list[str] = []
    context = collect_context(tmp_path, allow_network_audit=True)

    findings = audit_dependencies(context, runner, warnings)

    assert (commands, findings) == ([], [])
    assert warnings == [_INCLUDE_WARNING.format("requirements.txt")]


@pytest.mark.parametrize("name", ["requirements.txt", "pyproject.toml"])
def test_unreadable_manifest_warns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    target = _write(tmp_path, name, _pyproject("pyyaml")).resolve()
    context = collect_context(tmp_path, allow_network_audit=True)
    original = Path.open

    def deny(self: Path, *args: object, **kwargs: object) -> object:
        if self == target:
            raise PermissionError("segredo")
        return original(self, *args, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr(Path, "open", deny)
    runner = FakeRunner()
    warnings: list[str] = []

    audit_dependencies(context, runner, warnings)

    assert runner.commands == []
    assert warnings == [
        f"Auditoria de dependências falhou para {name} (pip-audit, PermissionError)."
    ]


@pytest.mark.parametrize("name", ["requirements.txt", "pyproject.toml"])
def test_manifest_above_the_read_limit_warns(tmp_path: Path, name: str) -> None:
    _write(tmp_path, name, _pyproject("pyyaml") + "# " + "x" * 2000)
    runner = FakeRunner()

    _, warnings = _audit(tmp_path, runner, max_file_bytes=1000)

    assert runner.commands == []
    assert warnings == [
        f"Auditoria de dependências falhou para {name} (pip-audit, arquivo acima do limite)."
    ]


_GITHUB_LIKE = "ghp_" + "A" * 36
_ASSIGNMENT = 'token = "valor_secreto_1234"'
_OPAQUE_SECRET = "sk-exampleSecret9876"
_LOWER_CASE_SECRET = "sk-examplesecret9876"


@pytest.mark.parametrize("secret", [_GITHUB_LIKE, _ASSIGNMENT, _OPAQUE_SECRET, _LOWER_CASE_SECRET])
def test_pip_audit_identifiers_are_sanitized(tmp_path: Path, secret: str) -> None:
    other = secret.replace("A", "B").replace("1234", "5678").replace("9876", "4321")
    payload = json.dumps(
        {
            "dependencies": [
                {
                    "name": name,
                    "version": "1.0.0",
                    "vulns": [{"id": name, "fix_versions": ["1.0.1"]}],
                }
                for name in (secret, secret, other)
            ]
        }
    )

    findings, _ = parse_pip_audit(payload, "requirements.txt")

    assert [finding.rule for finding in findings] == [
        f"~vuln-{_hash(secret)}",
        f"~vuln-{_hash(other)}",
    ]
    assert findings[0].id == (
        f"pip-audit:requirements.txt:~pkg-{_hash(secret)}:~vuln-{_hash(secret)}"
    )
    empty = review(collect_context(tmp_path, enabled_analyzers=("security",)))
    report = empty.model_copy(update={"findings": tuple(findings)})
    for finding in findings:
        assert secret not in finding.model_dump_json()
    for serialized in (report.model_dump_json(), sarif.render(report)):
        assert secret not in serialized


@pytest.mark.parametrize("secret", [_GITHUB_LIKE, _ASSIGNMENT, _OPAQUE_SECRET, _LOWER_CASE_SECRET])
def test_npm_audit_identifiers_are_sanitized(tmp_path: Path, secret: str) -> None:
    advisory = {"source": secret, "title": "falha", "range": "<1.0.0", "url": ""}
    payload = json.dumps({"vulnerabilities": {secret: {"via": [advisory, advisory]}}})
    _write(tmp_path, "package-lock.json", "{}")

    (finding,) = parse_npm_audit(payload, "package-lock.json")
    empty = review(collect_context(tmp_path, enabled_analyzers=("security",)))
    report = empty.model_copy(update={"findings": (finding,)})

    assert finding.rule == f"~npm-advisory-{_hash(secret)}"
    assert finding.id == f"npm-audit:package-lock.json:~pkg-{_hash(secret)}:{finding.rule}"
    for serialized in (finding.model_dump_json(), report.model_dump_json(), sarif.render(report)):
        assert secret not in serialized


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("PYSEC-2021-142", "PYSEC-2021-142"),
        ("cve-2020-14343", "CVE-2020-14343"),
        ("GHSA-8q59-q68h-6hv4", "GHSA-8Q59-Q68H-6HV4"),
        ("OSV-2021-1234", "OSV-2021-1234"),
        (_OPAQUE_SECRET, f"~vuln-{_hash(_OPAQUE_SECRET)}"),
    ],
)
def test_pip_audit_advisory_ids_follow_known_formats(raw: str, expected: str) -> None:
    payload = json.dumps(
        {
            "dependencies": [
                {"name": "pyyaml", "version": "5.3.1", "vulns": [{"id": raw}]},
            ]
        }
    )

    findings, _ = parse_pip_audit(payload, "requirements.txt")

    assert findings[0].rule == expected


def test_pip_audit_hash_fallback_does_not_collide_with_literal_package() -> None:
    bad = "bad name"
    literal = f"pkg-{_hash(bad)}"
    opaque_literal = f"~pkg-{_hash(bad)}"
    payload = json.dumps(
        {
            "dependencies": [
                {"name": bad, "version": "1", "vulns": [{"id": "PYSEC-2021-142"}]},
                {"name": literal, "version": "2", "vulns": [{"id": "PYSEC-2021-142"}]},
                {"name": opaque_literal, "version": "3", "vulns": [{"id": "PYSEC-2021-142"}]},
            ]
        }
    )

    findings, _ = parse_pip_audit(payload, "requirements.txt")

    assert [finding.title for finding in findings] == [
        f"Vulnerabilidade reportada em ~pkg-{_hash(bad)}",
        f"Vulnerabilidade reportada em {literal}",
        f"Vulnerabilidade reportada em ~pkg-{_hash(opaque_literal)}",
    ]
    assert len({finding.id for finding in findings}) == 3


def test_npm_audit_hash_fallback_does_not_collide_with_literal_package() -> None:
    bad = "bad name"
    literal = f"pkg-{_hash(bad)}"
    advisory = {"source": 1, "title": "falha", "url": ""}
    payload = json.dumps(
        {
            "vulnerabilities": {
                bad: {"via": [advisory]},
                literal: {"via": [advisory]},
            }
        }
    )

    findings = parse_npm_audit(payload, "package-lock.json")

    assert [finding.title for finding in findings] == [
        f"Vulnerabilidade em ~pkg-{_hash(bad)}: falha",
        f"Vulnerabilidade em {literal}: falha",
    ]
    assert len({finding.id for finding in findings}) == 2
