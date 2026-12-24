import json
from collections.abc import Callable
from pathlib import Path

import pytest

from sentinela.analyzers import dependencies
from sentinela.analyzers.commands import ToolUnavailableError
from sentinela.analyzers.dependencies import (
    audit_dependencies,
    parse_npm_audit,
    parse_pip_audit,
)
from sentinela.analyzers.security import SecurityAnalyzer
from sentinela.collector import AnalysisContext, collect_context
from sentinela.models import Severity
from sentinela.orchestrator import review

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
        _pyproject("pyyaml") + "# " + "x" * 2000,
    ],
)
def test_pyproject_without_auditable_dependencies_is_silent(tmp_path: Path, content: str) -> None:
    _write(tmp_path, "pyproject.toml", content)
    runner = FakeRunner()

    findings, warnings = _audit(tmp_path, runner, max_file_bytes=1000 if "# " in content else 10**6)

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
        "npm-advisory-9",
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
