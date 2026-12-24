"""Detecção e execução das suítes de teste declaradas pelo projeto."""

from __future__ import annotations

import json
import sys
import time
from functools import partial
from pathlib import Path

import pytest

from sentinela.analyzers import qa
from sentinela.analyzers.commands import ToolUnavailableError, run_command
from sentinela.analyzers.qa import QAAnalyzer
from sentinela.analyzers.suites import detect_suites
from sentinela.collector import AnalysisContext, collect_context
from sentinela.models import Severity
from sentinela.orchestrator import review
from sentinela.report import json_out, markdown, sarif

NO_SUITE = (
    "Nenhum comando de teste detectado "
    '(pytest para testes Python, script "test" do package.json para Node).'
)
NO_TESTS = "Nenhum teste coletado por pytest."
MISSING_PYTEST = "Ferramenta opcional ausente: pytest"
MISSING_NPM = "Ferramenta opcional ausente: npm"
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="usa script de shell")


def _write(root: Path, name: str, content: str = "") -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _package(root: Path, name: str = "package.json", test: object = "node --test") -> Path:
    return _write(root, name, json.dumps({"scripts": {"test": test}}))


def _context(root: Path, **options: int) -> AnalysisContext:
    return collect_context(root, run_tests=True, **options)


def _tools(context: AnalysisContext) -> list[str]:
    return [suite.tool for suite in detect_suites(context)]


class Runner:
    """Responde em sequência, por ferramenta, e registra cada chamada."""

    def __init__(self, **results: list[int | type[Exception]]) -> None:
        self.results = results
        self.commands: list[list[str]] = []
        self.contexts: list[AnalysisContext] = []
        self.roots_existed: list[bool] = []

    def __call__(self, command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
        self.commands.append(command)
        self.contexts.append(context)
        self.roots_existed.append(context.root.is_dir())
        result = self.results[command[0]].pop(0)
        if isinstance(result, type):
            raise result("saida-bruta-do-erro")
        return result, "saida-bruta-stdout", "saida-bruta-stderr"


@pytest.fixture(autouse=True)
def _coverage_available(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("importlib.util.find_spec", lambda _name: object())


def _run(context: AnalysisContext, runner: Runner) -> tuple[list[tuple[str, str]], list[str]]:
    warnings: list[str] = []
    findings = QAAnalyzer(runner=runner, warnings=warnings).run(context)
    return [(finding.id, finding.file) for finding in findings], warnings


@pytest.mark.parametrize("name", ["test_a.py", "tests/unit/a_test.py"])
def test_pytest_is_detected_by_test_file_name(tmp_path: Path, name: str) -> None:
    _write(tmp_path, name)

    assert _tools(_context(tmp_path)) == ["pytest"]


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("pytest.ini", ""),
        ("pyproject.toml", "[tool.pytest.ini_options]\nminversion = '8.0'\n"),
        ("setup.cfg", "[tool:pytest]\naddopts = -q\n"),
        ("setup.cfg", "[pytest]\n"),
        ("tox.ini", "[pytest]\nlog_format = %(message)s\n"),
        ("tox.ini", "[tool:pytest]\n"),
    ],
)
def test_pytest_is_detected_by_root_config(tmp_path: Path, name: str, content: str) -> None:
    _write(tmp_path, name, content)

    assert _tools(_context(tmp_path)) == ["pytest"]


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("tests.py", ""),
        ("conftest.py", ""),
        ("sub/pytest.ini", "[pytest]\n"),
        ("pyproject.toml", "[project]\nname = 'x'\n"),
        ("pyproject.toml", "tool = 1\n"),
        ("pyproject.toml", "isto não é toml ["),
        ("pyproject.toml", "a = " + "[" * 5000 + "]" * 5000),
        ("setup.cfg", "[metadata]\nname = x\n"),
        ("tox.ini", "sem cabeçalho de seção\n"),
    ],
)
def test_pytest_is_not_detected_without_test_or_config(
    tmp_path: Path, name: str, content: str
) -> None:
    _write(tmp_path, name, content)

    assert detect_suites(_context(tmp_path)) == ()


def test_oversized_or_non_utf8_config_is_ignored(tmp_path: Path) -> None:
    _write(tmp_path, "pyproject.toml", "[tool.pytest.ini_options]\n" + "#" * 200)
    (tmp_path / "tox.ini").write_bytes(b"\xff\xfe[pytest]")

    assert detect_suites(_context(tmp_path, max_file_bytes=100)) == ()


def test_npm_is_detected_by_test_script(tmp_path: Path) -> None:
    _package(tmp_path)
    _package(tmp_path / "bom")
    with_bom = tmp_path / "bom" / "package.json"
    with_bom.write_bytes(b"\xef\xbb\xbf" + with_bom.read_bytes())
    (tmp_path / "package.json").unlink()

    (suite,) = detect_suites(_context(tmp_path))

    assert (suite.key, suite.label, suite.file) == (
        "npm:bom",
        "npm test em bom",
        "bom/package.json",
    )
    assert suite.directory == tmp_path.resolve() / "bom"


@pytest.mark.parametrize(
    "content",
    [
        "{}",
        "[]",
        "isto não é json",
        '{"scripts": "npm test"}',
        '{"scripts": {"build": "tsc"}}',
        '{"scripts": {"test": ""}}',
        '{"scripts": {"test": "   "}}',
        '{"scripts": {"test": ["node"]}}',
        '{"scripts": {"test": 1}}',
        "[" * 100_000,
    ],
)
def test_package_json_without_test_script_is_silent(tmp_path: Path, content: str) -> None:
    _write(tmp_path, "package.json", content)

    assert detect_suites(_context(tmp_path)) == ()


def test_unreadable_or_oversized_package_json_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _package(tmp_path)
    assert detect_suites(_context(tmp_path, max_file_bytes=5)) == ()
    context = _context(tmp_path)

    def denied(*_args: object, **_kwargs: object) -> None:
        raise PermissionError("negado")

    monkeypatch.setattr(Path, "open", denied)

    assert detect_suites(context) == ()


def test_descendant_of_a_tested_package_is_skipped(tmp_path: Path) -> None:
    _package(tmp_path, "apps/package.json")
    _package(tmp_path, "apps/web/package.json")
    _package(tmp_path, "apps/web/deep/package.json")

    assert [suite.key for suite in detect_suites(_context(tmp_path))] == ["npm:apps"]


def test_descendant_runs_when_ancestor_declares_no_test(tmp_path: Path) -> None:
    _write(tmp_path, "package.json", '{"workspaces": ["apps/*"]}')
    _package(tmp_path, "apps/web/package.json")

    assert [suite.key for suite in detect_suites(_context(tmp_path))] == ["npm:apps/web"]


def test_suite_order_is_pytest_then_packages_by_path(tmp_path: Path) -> None:
    for name in ("zeta/package.json", "alfa/package.json", "Beta/package.json"):
        _package(tmp_path, name)
    _write(tmp_path, "test_z.py")

    assert [suite.key for suite in detect_suites(_context(tmp_path))] == [
        "pytest",
        "npm:Beta",
        "npm:alfa",
        "npm:zeta",
    ]


def test_npm_runs_with_prefix_from_a_neutral_directory(tmp_path: Path) -> None:
    _package(tmp_path, "web/package.json")
    runner = Runner(npm=[0])

    assert _run(_context(tmp_path), runner) == ([], [])

    root = tmp_path.resolve()
    assert runner.commands == [["npm", "test", "--prefix", str(root / "web")]]
    assert runner.roots_existed == [True]
    assert not runner.contexts[0].root.resolve().is_relative_to(root)
    assert runner.contexts[0].coverage_file is None


@pytest.mark.parametrize(
    ("results", "rule", "severity", "title", "evidence"),
    [
        (
            [1, 1],
            "qa-failure",
            Severity.HIGH,
            "A suíte de testes falhou",
            "npm test em apps/web retornou código 1; detalhes omitidos.",
        ),
        (
            [1, 0],
            "qa-flaky",
            Severity.MEDIUM,
            "Um ou mais testes falharam e passaram na repetição",
            "npm test em apps/web falhou e passou na repetição; detalhes omitidos.",
        ),
        (
            [TimeoutError],
            "qa-timeout",
            Severity.HIGH,
            "npm test em apps/web excedeu o limite de tempo",
            "",
        ),
        (
            [2, TimeoutError],
            "qa-failure",
            Severity.HIGH,
            "A suíte de testes falhou",
            "npm test em apps/web retornou código 2; detalhes omitidos.",
        ),
    ],
)
def test_npm_problems_are_reported_on_the_package_json(
    tmp_path: Path,
    results: list[int | type[Exception]],
    rule: str,
    severity: Severity,
    title: str,
    evidence: str,
) -> None:
    _package(tmp_path, "apps/web/package.json")

    (finding,) = QAAnalyzer(runner=Runner(npm=results)).run(_context(tmp_path))

    assert finding.id == f"{rule}:npm:apps/web"
    assert finding.rule == rule
    assert finding.raw_severity is severity
    assert finding.title == title
    assert finding.evidence == evidence
    assert finding.file == "apps/web/package.json"


def test_pytest_and_npm_findings_have_distinct_ids(tmp_path: Path) -> None:
    _write(tmp_path, "test_a.py")
    _package(tmp_path)

    found, _ = _run(_context(tmp_path), Runner(pytest=[1, 1], npm=[1, 1]))

    assert found == [
        ("qa-failure:pytest", "<execução>"),
        ("qa-failure:npm", "package.json"),
    ]


def test_npm_is_skipped_when_cmd_would_interpret_the_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _package(tmp_path, "a&b/package.json")
    monkeypatch.setattr(qa, "_WINDOWS", True)
    runner = Runner(npm=[])

    found, warnings = _run(_context(tmp_path), runner)

    assert (found, runner.commands) == ([], [])
    assert "cmd.exe" in warnings[0]


def test_no_suite_means_one_warning_and_no_execution(tmp_path: Path) -> None:
    _write(tmp_path, "app.py")
    runner = Runner()

    assert _run(_context(tmp_path), runner) == ([], [NO_SUITE])
    assert _run(collect_context(tmp_path), runner) == ([], [])
    assert runner.commands == []


def test_pytest_exit_5_is_not_a_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(tmp_path, "test_vazio.py")
    monkeypatch.setattr(qa, "_changed_python_files", lambda _context: {"test_vazio.py"})

    def runner(command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
        _coverage_report(command, {"test_vazio.py": 0})
        calls.append(command)
        return 5, "", ""

    calls: list[list[str]] = []
    warnings: list[str] = []

    findings = QAAnalyzer(runner=runner, warnings=warnings).run(_context(tmp_path))

    assert findings == []
    assert warnings == [NO_TESTS]
    assert len(calls) == 1


def test_exit_5_from_npm_is_a_failure(tmp_path: Path) -> None:
    _package(tmp_path)

    found, warnings = _run(_context(tmp_path), Runner(npm=[5, 5]))

    assert found == [("qa-failure:npm", "package.json")]
    assert warnings == []


def test_missing_npm_is_reported_once_and_keeps_pytest(tmp_path: Path) -> None:
    _write(tmp_path, "test_a.py")
    _package(tmp_path, "a/package.json")
    _package(tmp_path, "b/package.json")
    runner = Runner(pytest=[1, 1], npm=[ToolUnavailableError])

    found, warnings = _run(_context(tmp_path), runner)

    assert found == [("qa-failure:pytest", "<execução>")]
    assert warnings == [MISSING_NPM]
    assert [command[0] for command in runner.commands] == ["pytest", "pytest", "npm"]


def test_missing_pytest_keeps_npm_and_omits_coverage_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("importlib.util.find_spec", lambda _name: None)
    _write(tmp_path, "test_a.py")
    _package(tmp_path)

    found, warnings = _run(_context(tmp_path), Runner(pytest=[ToolUnavailableError], npm=[0]))

    assert (found, warnings) == ([], [MISSING_PYTEST])


def test_coverage_warning_only_when_pytest_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("importlib.util.find_spec", lambda _name: None)
    _package(tmp_path)
    assert _run(_context(tmp_path), Runner(npm=[0])) == ([], [])

    _write(tmp_path, "test_a.py")
    runner = Runner(pytest=[0], npm=[0])

    _, warnings = _run(_context(tmp_path), runner)

    assert warnings == [
        "Cobertura indisponível: instale pytest-cov para medir arquivos sem cobertura"
    ]
    assert "--cov" not in runner.commands[0]


def test_suite_that_cannot_start_keeps_the_others(tmp_path: Path) -> None:
    _write(tmp_path, "test_a.py")
    _package(tmp_path)

    found, warnings = _run(_context(tmp_path), Runner(pytest=[1, 1], npm=[PermissionError]))

    assert found == [("qa-failure:pytest", "<execução>")]
    assert warnings == ["npm test não foi executado: PermissionError"]


def _coverage_report(command: list[str], covered: dict[str, int]) -> None:
    for argument in command:
        if argument.startswith("--cov-report=json:"):
            files = {name: {"summary": {"covered_lines": n}} for name, n in covered.items()}
            Path(argument.split(":", 1)[1]).write_text(json.dumps({"files": files}), "utf-8")


def test_uncovered_files_come_only_from_pytest_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, "app.py")
    _write(tmp_path, "test_a.py")
    _package(tmp_path)
    monkeypatch.setattr(qa, "_changed_python_files", lambda _context: {"app.py"})

    def runner(command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
        _coverage_report(command, {"app.py": 0})
        return 0, "", ""

    (finding,) = QAAnalyzer(runner=runner).run(_context(tmp_path))

    assert finding.id == finding.rule == "qa-uncovered-file:app.py"
    assert finding.title == "Arquivo alterado sem linhas cobertas"


def test_node_review_does_not_require_pytest_and_hides_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _package(tmp_path, "tools/package.json")
    runner = Runner(npm=[1, 1])
    monkeypatch.setattr("sentinela.orchestrator.QAAnalyzer", partial(QAAnalyzer, runner))
    monkeypatch.setattr("sentinela.orchestrator.find_executable", lambda _name: None)
    context = collect_context(tmp_path, run_tests=True, enabled_analyzers=("qa",))

    report = review(context)

    assert [finding.id for finding in report.findings] == ["qa-failure:npm:tools"]
    assert report.warnings == ()
    for rendered in (json_out.render(report), sarif.render(report), markdown.render(report)):
        assert "saida-bruta" not in rendered
        assert "node --test" not in rendered


@posix_only
def test_npm_test_environment_has_no_proxy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = _fake_npm(tmp_path, "env")
    monkeypatch.setattr("sentinela.analyzers.commands.find_executable", lambda _name: script)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    context = AnalysisContext(root=tmp_path, python_files=())

    _, test_output, _ = run_command(["npm", "test", "--prefix", str(tmp_path)], context)
    _, audit_output, _ = run_command(["npm", "audit"], context)

    assert "HTTPS_PROXY" not in test_output
    assert "HTTPS_PROXY" in audit_output


@posix_only
def test_npm_test_timeout_also_kills_child_processes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = tmp_path / "sobreviveu"
    script = _fake_npm(tmp_path, f"(sleep 2; touch '{marker}') &\nwait")
    monkeypatch.setattr("sentinela.analyzers.commands.find_executable", lambda _name: script)
    context = AnalysisContext(root=tmp_path, python_files=(), timeout_seconds=1)

    with pytest.raises(TimeoutError):
        run_command(["npm", "test", "--prefix", str(tmp_path)], context)
    time.sleep(1.5)

    assert not marker.exists()


def _fake_npm(root: Path, body: str) -> str:
    script = _write(root, "npm-falso", f"#!/bin/sh\n{body}\n")
    script.chmod(0o755)
    return str(script)
