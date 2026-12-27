"""Tipos, lint e cobertura JS/TS: detecção, autorização, falha, timeout e ausência."""

from __future__ import annotations

import json
import sys
import time
from dataclasses import replace
from functools import partial
from pathlib import Path

import pytest

from sentinela.analyzers import project_checks
from sentinela.analyzers.commands import ToolUnavailableError, run_command
from sentinela.analyzers.project_checks import ProjectChecks, detect_checks
from sentinela.cli import main
from sentinela.collector import CHECKS, AnalysisContext, collect_context
from sentinela.config import load_settings
from sentinela.models import CheckStatus, Finding, Report, Severity
from sentinela.orchestrator import review
from sentinela.report import json_out, markdown, sarif

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="usa script de shell")
LEAK = "segredo-exemplo-123"


def _write(root: Path, name: str, content: str = "") -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _install(root: Path, *names: str) -> None:
    for name in names:
        for suffix in ("", ".cmd"):
            _write(root, f"node_modules/.bin/{name}{suffix}", "#!/bin/sh\n").chmod(0o755)


def _project(root: Path) -> None:
    _write(root, "package.json", '{"devDependencies": {"jest": "*"}}')
    _write(root, "tsconfig.json", "{}")
    _write(root, "eslint.config.js")
    _write(root, "src/a.ts", "export const a = 1;\n")
    _install(root, "tsc", "eslint", "jest")


def _context(root: Path, *checks: str) -> AnalysisContext:
    return collect_context(root, enabled_checks=checks or CHECKS)


class Runner:
    """Simula as ferramentas pelo nome do executável, gravando os arquivos de saída."""

    def __init__(self, **results: object) -> None:
        self.results = results
        self.commands: list[list[str]] = []
        self.roots: list[Path] = []

    def __call__(self, command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
        self.commands.append(command)
        self.roots.append(context.root)
        result = self.results.get(Path(command[0]).name.removesuffix(".cmd"), (0, None))
        if isinstance(result, type):
            raise result(LEAK)
        assert isinstance(result, tuple)
        code, payload = result
        if isinstance(payload, str):
            return code, payload, LEAK
        for index, argument in enumerate(command):
            if argument == "--output-file":
                target = Path(command[index + 1])
            elif "irectory=" in argument:
                target = Path(argument.split("=", 1)[1]) / "coverage-summary.json"
                target.parent.mkdir()
            else:
                continue
            if payload is not None:
                target.write_text(json.dumps(payload), encoding="utf-8")
        return code, LEAK, LEAK


def _run(context: AnalysisContext, runner: Runner) -> tuple[ProjectChecks, list[Finding]]:
    checks = ProjectChecks(runner=runner)
    return checks, checks.run(context)


def _status(checks: ProjectChecks) -> dict[str, CheckStatus]:
    return {check.kind: check.status for check in checks.checks}


COVERAGE = {"total": {"lines": {"total": 4, "covered": 3, "pct": 75}}}
CLEAN = {"tsc": (0, ""), "eslint": (0, []), "jest": (0, COVERAGE)}


def test_nothing_runs_without_authorization_but_everything_is_listed(tmp_path: Path) -> None:
    _project(tmp_path)
    runner = Runner()

    checks, findings = _run(collect_context(tmp_path), runner)

    assert (runner.commands, findings, checks.warnings) == ([], [], [])
    assert _status(checks) == dict.fromkeys(CHECKS, CheckStatus.DISABLED)


def test_success_records_every_command_and_the_measured_coverage(tmp_path: Path) -> None:
    _project(tmp_path)
    runner = Runner(**CLEAN)

    checks, findings = _run(_context(tmp_path), runner)

    assert findings == checks.warnings == []
    assert _status(checks) == dict.fromkeys(CHECKS, CheckStatus.PASSED)
    assert all(checks.completed(kind) for kind in CHECKS)
    assert "75% das linhas" in checks.checks[-1].detail
    root = tmp_path.resolve()
    assert runner.roots == [root] * 3
    for command in runner.commands:
        assert Path(command[0]).is_relative_to(root / "node_modules")
        # Resultados e registros das ferramentas ficam fora do projeto.
        assert not any(str(root) in argument for argument in command[1:] if "json" not in argument)


def test_type_errors_become_one_finding_per_file_without_the_message(tmp_path: Path) -> None:
    _project(tmp_path)
    _write(tmp_path, "app/(site)/page.tsx")
    output = (
        f"src/a.ts(9,1): error TS2322: Type '\"{LEAK}\"' is not assignable.\n"
        f"  Detalhe {LEAK}\n"
        "src/a.ts(3,5): error TS2345: x\nsrc/a.ts(4,5): error TS2322: x\n"
        "app/(site)/page.tsx(1,2): error TS1005: x\n"
        "../fora.ts(1,1): error TS1005: x\nnode_modules/p/i.ts(1,1): error TS1005: x\n"
    )

    checks, findings = _run(_context(tmp_path, "typecheck"), Runner(tsc=(2, output)))

    assert [(item.file, item.line) for item in findings] == [
        ("app/(site)/page.tsx", 1),
        ("src/a.ts", 3),
    ]
    assert findings[1].evidence == "3 ocorrência(s): TS2322 (2), TS2345 (1)."
    assert findings[1].raw_severity is Severity.MEDIUM
    assert _status(checks)["typecheck"] is CheckStatus.FAILED
    assert checks.completed("typecheck")
    assert LEAK not in repr(findings) + repr(checks.checks)


@pytest.mark.parametrize(
    ("output", "reason"),
    [
        ("error TS18003: No inputs were found.\n", "TS18003"),
        ("src/a.ts(1,1): error TS6305: Output file has not been built.\n", "sem compilação"),
        ("", "código 1"),
    ],
)
def test_type_check_without_a_verdict_is_not_reported_as_type_error(
    tmp_path: Path, output: str, reason: str
) -> None:
    _project(tmp_path)

    checks, findings = _run(_context(tmp_path, "typecheck"), Runner(tsc=(1, output)))

    assert findings == []
    assert _status(checks)["typecheck"] is CheckStatus.ERROR
    assert reason in checks.warnings[0]
    assert not checks.completed("typecheck")


def test_lint_counts_errors_by_rule_and_only_counts_warnings(tmp_path: Path) -> None:
    _project(tmp_path)
    file = str(tmp_path.resolve() / "src/a.ts")
    payload = [
        {
            "filePath": file,
            "messages": [
                {"ruleId": "no-undef", "severity": 2, "line": 7, "message": LEAK},
                {"ruleId": f"x {LEAK}\n", "severity": 2, "line": 2, "message": LEAK},
                {"ruleId": None, "severity": 2, "message": LEAK},
                {"ruleId": "semi", "severity": 1, "line": 1},
            ],
        },
        {"filePath": "/fora/b.ts", "messages": [{"ruleId": "semi", "severity": 2, "line": 1}]},
        "inesperado",
    ]

    checks, (finding,) = _run(_context(tmp_path, "lint"), Runner(eslint=(1, payload)))

    assert (finding.file, finding.line, finding.raw_severity) == ("src/a.ts", 1, Severity.LOW)
    assert finding.evidence == "3 ocorrência(s): sem regra (2), no-undef (1)."
    assert "1 alerta(s)" in checks.checks[1].detail
    assert LEAK not in repr(finding) + repr(checks.checks)


@pytest.mark.parametrize("result", [(2, None), (1, None), (0, {"a": 1})])
def test_lint_that_breaks_has_no_result(tmp_path: Path, result: tuple[int, object]) -> None:
    _project(tmp_path)

    checks, findings = _run(_context(tmp_path, "lint"), Runner(eslint=result))

    assert findings == []
    assert _status(checks)["lint"] is CheckStatus.ERROR


def test_coverage_failure_and_uncovered_changed_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _project(tmp_path)
    monkeypatch.setattr(project_checks, "changed_files", lambda *_: {"src/a.ts"})
    file = str(tmp_path.resolve() / "src/a.ts")
    payload = {**COVERAGE, file: {"lines": {"total": 3, "covered": 0}}}

    _, (finding,) = _run(_context(tmp_path, "coverage"), Runner(jest=(0, payload)))
    assert (finding.rule, finding.file) == ("uncovered-file", "src/a.ts")

    checks, (failure,) = _run(_context(tmp_path, "coverage"), Runner(jest=(1, COVERAGE)))
    assert (failure.rule, failure.file) == ("coverage-failure", "package.json")
    assert _status(checks)["coverage"] is CheckStatus.FAILED
    assert not checks.completed("coverage")

    checks, findings = _run(_context(tmp_path, "coverage"), Runner(jest=(0, None)))
    assert findings == []
    assert _status(checks)["coverage"] is CheckStatus.ERROR


@pytest.mark.parametrize(
    ("result", "status"),
    [
        (TimeoutError, CheckStatus.TIMEOUT),
        (ToolUnavailableError, CheckStatus.UNAVAILABLE),
        (PermissionError, CheckStatus.UNAVAILABLE),
        ((127, None), CheckStatus.UNAVAILABLE),
    ],
)
def test_one_tool_that_does_not_finish_keeps_the_others(
    tmp_path: Path, result: object, status: CheckStatus
) -> None:
    _project(tmp_path)

    checks, findings = _run(_context(tmp_path), Runner(**{**CLEAN, "eslint": result}))

    assert findings == []
    assert _status(checks) == {
        "typecheck": CheckStatus.PASSED,
        "lint": status,
        "coverage": CheckStatus.PASSED,
    }
    assert len(checks.warnings) == 1
    assert LEAK not in checks.warnings[0]


def test_tools_missing_from_the_project_are_unavailable(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    _project(root)
    for item in (root / "node_modules/.bin").iterdir():
        item.unlink()
    # Uma instalação acima da raiz analisada não pertence ao projeto.
    _install(tmp_path, "tsc", "eslint", "jest")
    runner = Runner()

    checks, _ = _run(_context(root), runner)

    assert runner.commands == []
    assert _status(checks) == dict.fromkeys(CHECKS, CheckStatus.UNAVAILABLE)
    assert all("Instale as dependências" in warning for warning in checks.warnings)


def test_vitest_needs_its_coverage_provider(tmp_path: Path) -> None:
    _write(tmp_path, "package.json", "{}")
    _write(tmp_path, "vitest.config.ts")
    _install(tmp_path, "vitest")
    (plan,) = detect_checks(_context(tmp_path))
    assert plan.binary is None
    assert "@vitest/coverage-v8" in plan.missing

    _write(tmp_path, "node_modules/@vitest/coverage-v8/package.json", "{}")
    (plan,) = detect_checks(_context(tmp_path))
    assert (plan.tool, plan.file, plan.binary is None) == ("vitest", "vitest.config.ts", False)


def test_solution_tsconfig_expands_to_its_references(tmp_path: Path) -> None:
    _write(tmp_path, "package.json", "{}")
    _write(
        tmp_path,
        "tsconfig.json",
        '{\n  // só referências: "tsc" não leria nada\n  "files": [], /* vazio */\n'
        '  "references": [{"path": "./tsconfig.app.json"}, {"path": "./lib"},'
        ' {"path": "../fora"}, {"path": "./ausente.json"},],\n}',
    )
    _write(tmp_path, "tsconfig.app.json", "{}")
    _write(tmp_path, "lib/tsconfig.json", "{}")

    files = [plan.file for plan in detect_checks(_context(tmp_path))]

    assert files == ["tsconfig.app.json", "lib/tsconfig.json"]


def test_workspace_uses_the_root_tools_and_skips_covered_packages(tmp_path: Path) -> None:
    _project(tmp_path)
    _write(tmp_path, "apps/web/package.json", '{"eslintConfig": {}, "dependencies": {"jest": "1"}}')
    _write(tmp_path, "apps/web/tsconfig.json", '{"comentario": "// não é comentário"}')

    plans = {(plan.kind, plan.file): plan for plan in detect_checks(_context(tmp_path))}

    assert set(plans) == {
        ("typecheck", "tsconfig.json"),
        ("typecheck", "apps/web/tsconfig.json"),
        ("lint", "eslint.config.js"),
        ("coverage", "package.json"),
    }
    nested = plans[("typecheck", "apps/web/tsconfig.json")]
    assert nested.binary is not None
    assert nested.binary.parent == tmp_path.resolve() / "node_modules/.bin"


def test_requested_check_without_configuration_warns(tmp_path: Path) -> None:
    checks, _ = _run(_context(tmp_path, "lint"), Runner())

    assert checks.checks == []
    assert checks.warnings == ["Nenhuma configuração de lint encontrada."]


def _review(root: Path, monkeypatch: pytest.MonkeyPatch, runner: Runner, *checks: str) -> Report:
    monkeypatch.setattr("sentinela.orchestrator.ProjectChecks", partial(ProjectChecks, runner))
    return review(replace(collect_context(root), enabled_checks=checks))


def test_reports_show_what_ran_failed_and_was_not_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _project(tmp_path)
    _write(tmp_path, "test_a.py")
    runner = Runner(tsc=(2, "src/a.ts(3,5): error TS2345: x\n"), eslint=TimeoutError)

    report = _review(tmp_path, monkeypatch, runner, "typecheck", "lint")

    states = {check.command: check.status.value for check in report.checks}
    assert states["tsc --noEmit"] == "failed"
    assert states["eslint ."] == "timeout"
    assert states["jest --coverage"] == "disabled"
    assert states["pytest"] == "disabled"
    assert "typecheck" in report.completed_checks
    assert "lint" not in report.completed_checks
    text = markdown.render(report)
    assert "## Comandos da revisão" in text
    assert "| tsc --noEmit | tsconfig.json | Encontrou erros |" in text
    assert "| eslint . | eslint.config.js | Tempo esgotado |" in text
    assert "| jest --coverage | package.json | Não habilitada |" in text
    assert json.loads(json_out.render(report))["checks"][0]["command"] == "pytest"
    properties = json.loads(sarif.render(report))["runs"][0]["properties"]
    assert len(properties["checks"]) == len(report.checks)
    quality = next(entry for entry in report.coverage if entry.area == "Qualidade e testes")
    assert "Tipos: 1 de 1 verificação(ões) com resultado." in quality.details
    (priority,) = [item for item in report.priorities if item.evidence[0].rule == "type-error"]
    assert "tsc" in priority.correction


def test_test_suites_and_external_tools_also_have_a_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, "app.py", "x = 1\n")
    monkeypatch.setattr("sentinela.orchestrator.find_executable", lambda _name: None)
    monkeypatch.setattr("sentinela.orchestrator.run_command", lambda *_: (2, "", ""))

    report = review(collect_context(tmp_path, enabled_tools=("ruff",)))

    states = {check.command: check.status for check in report.checks}
    assert states["ruff"] is CheckStatus.UNAVAILABLE


def test_cli_and_environment_select_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _project(tmp_path)
    seen: list[tuple[str, ...]] = []

    def capture(self: ProjectChecks, context: AnalysisContext) -> list[Finding]:
        seen.append(context.enabled_checks)
        return []

    monkeypatch.setattr(ProjectChecks, "run", capture)
    monkeypatch.setenv("SENTINELA_CHECKS", "lint")
    assert main(["review", str(tmp_path), "--check", "typecheck"]) == 0
    assert seen == [("lint", "typecheck")]
    with pytest.raises(SystemExit):
        main(["review", str(tmp_path), "--check", "outro"])
    capsys.readouterr()

    monkeypatch.setenv("SENTINELA_CHECKS", "lint,outro")
    with pytest.raises(ValueError, match="SENTINELA_CHECKS"):
        load_settings()


@posix_only
def test_project_tool_runs_isolated_and_timeout_stops_its_children(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("CHAVE_PRIVADA_DO_CI", LEAK)
    tool = _write(tmp_path, "tool", "#!/bin/sh\nenv\n")
    tool.chmod(0o755)
    context = AnalysisContext(root=tmp_path, python_files=(), timeout_seconds=1)

    _, output, _ = run_command([str(tool)], context)
    assert "CI=true" in output
    assert "HTTPS_PROXY" not in output
    assert LEAK not in output

    marker = tmp_path / "sobreviveu"
    tool.write_text(f"#!/bin/sh\n(sleep 2; touch '{marker}') &\nwait\n", encoding="utf-8")
    with pytest.raises(TimeoutError):
        run_command([str(tool)], context)
    time.sleep(1.5)
    assert not marker.exists()
