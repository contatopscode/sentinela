"""Análise de QA: suítes de teste declaradas pelo projeto, só com autorização explícita."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import os
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import replace
from pathlib import Path
from time import monotonic
from xml.parsers import expat

from sentinela.analyzers.base import CommandRunner
from sentinela.analyzers.commands import (
    ToolUnavailableError,
    find_executable,
    run_command,
    untrusted_root,
)
from sentinela.analyzers.suites import Suite, detect_suites
from sentinela.collector import AnalysisContext
from sentinela.models import Analyzer, CheckRun, CheckStatus, Finding, Severity

_NO_SUITE_WARNING = (
    "Nenhum comando de teste detectado "
    '(pytest para testes Python, script "test" do package.json para Node).'
)
_NO_COVERAGE_WARNING = (
    "Cobertura indisponível: instale pytest-cov para medir arquivos sem cobertura"
)
# pytest.ExitCode.NO_TESTS_COLLECTED
_PYTEST_NO_TESTS = 5

# No Windows o npm é um .cmd, e o cmd.exe interpreta estes caracteres no caminho.
_WINDOWS = os.name == "nt"
CMD_METACHARACTERS = frozenset('&|<>^%!"')

# As durações vêm do relatório JUnit gerado pelo pytest, nunca do texto de saída.
# O XML é lido com limite de tamanho e sem DTD, para não confiar no conteúdo.
_MAX_JUNIT_BYTES = 8 * 1024 * 1024
# Limite de casos examinados, inclusive os descartados: o XML vem do projeto
# testado e não pode virar trabalho desproporcional depois do timeout da suíte.
_MAX_JUNIT_CASES = 10_000
# O classname e o nome do teste só alimentam o hash; limitar evita trabalho
# desproporcional com um XML que passa pelo limite de tamanho.
_MAX_CASE_FIELD = 500
_MAX_CASE_PARTS = 32


class _DtdRejected(Exception):
    """O XML do pytest nunca deveria trazer DTD ou declaração de entidade."""


class _RetryInterrupted(Exception):
    """A repetição não pôde ser iniciada depois de uma falha já observada."""

    def __init__(self, finding: Finding, cause: BaseException) -> None:
        super().__init__(type(cause).__name__)
        self.finding = finding
        self.cause = cause


class QAAnalyzer:
    name = "qa"

    def __init__(
        self, runner: CommandRunner = run_command, warnings: list[str] | None = None
    ) -> None:
        self.runner = runner
        self.suites_detected = 0
        self.suites_completed = 0
        self.checks: list[CheckRun] = []
        self.warnings: list[str] = [] if warnings is None else warnings

    def run(self, context: AnalysisContext) -> list[Finding]:
        findings, _ = self.run_with_durations(context)
        return findings

    def run_with_durations(
        self, context: AnalysisContext
    ) -> tuple[list[Finding], tuple[tuple[str, float], ...]]:
        suites = detect_suites(context)
        if not context.run_tests:
            for suite in suites:
                self._record(suite, CheckStatus.DISABLED, "Detectada, mas não autorizada.")
            return [], ()
        self.suites_detected = len(suites)
        if not suites:
            self.warnings.append(_NO_SUITE_WARNING)
            return [], ()
        findings: list[Finding] = []
        durations: tuple[tuple[str, float], ...] = ()
        missing: set[str] = set()
        for suite in suites:
            if suite.tool in missing:
                self._record(suite, CheckStatus.UNAVAILABLE, "Ferramenta não instalada.")
                continue
            before = self.suites_completed
            try:
                if suite.tool == "pytest":
                    suite_findings, durations = self._run_pytest(suite, context)
                else:
                    suite_findings = self._run_npm(suite, context)
                findings.extend(suite_findings)
                self._record_result(suite, suite_findings, self.suites_completed > before)
            except _RetryInterrupted as interrupted:
                findings.append(interrupted.finding)
                self._record_result(suite, [interrupted.finding], False)
                if isinstance(interrupted.cause, ToolUnavailableError):
                    missing.add(suite.tool)
                    self.warnings.append(f"Ferramenta opcional ausente: {suite.tool}")
                else:
                    self.warnings.append(
                        f"Repetição de {suite.label} não foi executada: "
                        f"{type(interrupted.cause).__name__}"
                    )
            except ToolUnavailableError:
                missing.add(suite.tool)
                self._record(suite, CheckStatus.UNAVAILABLE, "Ferramenta não instalada.")
                self.warnings.append(f"Ferramenta opcional ausente: {suite.tool}")
            except OSError as exc:
                # Uma suíte que não inicia não pode apagar o resultado das outras.
                self._record(suite, CheckStatus.ERROR, f"Não iniciou: {type(exc).__name__}.")
                self.warnings.append(f"{suite.label} não foi executado: {type(exc).__name__}")
        return findings, durations

    def _record(self, suite: Suite, status: CheckStatus, detail: str) -> None:
        self.checks.append(
            CheckRun(
                kind="tests",
                command=suite.label,
                file=suite.file or "",
                status=status,
                detail=detail,
            )
        )

    def _record_result(self, suite: Suite, findings: list[Finding], completed: bool) -> None:
        rules = {finding.rule for finding in findings}
        if "qa-timeout" in rules:
            self._record(suite, CheckStatus.TIMEOUT, "Passou do limite de tempo.")
        elif "qa-flaky" in rules:
            self._record(suite, CheckStatus.FAILED, "Falhou e passou na repetição.")
        elif "qa-failure" in rules:
            self._record(suite, CheckStatus.FAILED, "A suíte terminou com falha.")
        elif completed:
            self._record(suite, CheckStatus.PASSED, "A suíte terminou com sucesso.")
        else:
            self._record(suite, CheckStatus.ERROR, "Terminou sem resultado de teste.")

    def _run_pytest(
        self, suite: Suite, context: AnalysisContext
    ) -> tuple[list[Finding], tuple[tuple[str, float], ...]]:
        # Testes ainda rodam mesmo sem o plugin de cobertura. A indisponibilidade
        # da cobertura não deve transformar um erro de importação em falha da suíte.
        coverage_enabled = importlib.util.find_spec("pytest_cov") is not None
        with tempfile.TemporaryDirectory(prefix="sentinela-qa-") as temp_dir:
            junit = Path(temp_dir) / "results.xml"
            coverage_json = Path(temp_dir) / "coverage.json"
            command = ["pytest", "--junitxml", str(junit), "-q"]
            if coverage_enabled:
                command.extend(["--cov", f"--cov-report=json:{coverage_json}"])
            command.extend(["-p", "no:cacheprovider"])
            command_context = replace(
                context,
                coverage_file=Path(temp_dir) / ".coverage",
            )
            findings, code = self._execute(
                suite, command, command_context, no_tests_code=_PYTEST_NO_TESTS
            )
            if not coverage_enabled:
                self.warnings.append(_NO_COVERAGE_WARNING)
            if code is None:
                return findings, ()
            if code == _PYTEST_NO_TESTS:
                self.warnings.append("Nenhum teste coletado por pytest.")
                return [], ()
            if code in {0, 1}:
                self.suites_completed += 1
            if coverage_json.exists():
                findings.extend(self._uncovered_findings(coverage_json, context))
            durations = _junit_durations(junit, context)
        return findings, durations

    def _run_npm(self, suite: Suite, context: AnalysisContext) -> list[Finding]:
        directory = str(suite.directory)
        if _WINDOWS and CMD_METACHARACTERS.intersection(directory):
            self.warnings.append(
                f"{suite.label} não foi executado: o caminho tem caracteres "
                "que o cmd.exe interpretaria."
            )
            return []
        # Fora do repositório, para o npm não ler a configuração do diretório
        # corrente; o script roda no diretório do pacote indicado por --prefix.
        with tempfile.TemporaryDirectory(prefix="sentinela-qa-npm-") as neutral:
            isolated = replace(context, root=Path(neutral))
            findings, code = self._execute(suite, ["npm", "test", "--prefix", directory], isolated)
            if code is not None:
                self.suites_completed += 1
        return findings

    def _execute(
        self,
        suite: Suite,
        command: list[str],
        context: AnalysisContext,
        *,
        no_tests_code: int | None = None,
    ) -> tuple[list[Finding], int | None]:
        """Roda a suíte, repetindo uma vez em caso de falha.

        Devolve os achados e o código da primeira execução (None quando alguma
        execução excedeu o tempo). A saída do comando nunca é guardada.
        """
        started = monotonic()
        try:
            code, _, _ = self.runner(command, context)
        except TimeoutError:
            return [self._timeout_finding(suite)], None
        if code in (0, no_tests_code):
            return [], code

        # A repetição para caçar teste instável não pode dobrar o tempo
        # da etapa: ela só roda com o orçamento que sobrou.
        remaining = context.timeout_seconds - (monotonic() - started)
        if remaining <= 0:
            retry_code = code
        else:
            retry_context = replace(context, timeout_seconds=max(1, int(remaining)))
            try:
                retry_code, _, _ = self.runner(command, retry_context)
            except TimeoutError:
                return [self._timeout_finding(suite)], None
            except (ToolUnavailableError, OSError) as exc:
                # A falha já observada não se perde se a repetição não inicia.
                raise _RetryInterrupted(self._failure_finding(suite, code), exc) from exc
        if retry_code == 0:
            finding = self._suite_finding(
                suite,
                "qa-flaky",
                "Um ou mais testes falharam e passaram na repetição",
                Severity.MEDIUM,
                f"{suite.label} falhou e passou na repetição; detalhes omitidos.",
            )
        else:
            finding = self._failure_finding(suite, code)
        return [finding], code

    def _timeout_finding(self, suite: Suite) -> Finding:
        return self._suite_finding(
            suite,
            "qa-timeout",
            f"{suite.label} excedeu o limite de tempo",
            Severity.HIGH,
        )

    def _failure_finding(self, suite: Suite, code: int) -> Finding:
        return self._suite_finding(
            suite,
            "qa-failure",
            "A suíte de testes falhou",
            Severity.HIGH,
            f"{suite.label} retornou código {code}; detalhes omitidos.",
        )

    def _uncovered_findings(self, coverage_json: Path, context: AnalysisContext) -> list[Finding]:
        """Reporta fontes alteradas sem linhas cobertas."""
        try:
            coverage = json.loads(coverage_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        changed = _changed_python_files(context)
        findings: list[Finding] = []
        for filename, details in coverage.get("files", {}).items():
            path = Path(filename)
            try:
                candidate = (
                    (context.root / path).resolve() if not path.is_absolute() else path.resolve()
                )
                relative = candidate.relative_to(context.root).as_posix()
            except (ValueError, OSError):
                relative = filename
            if relative not in changed:
                continue
            summary = details.get("summary", {})
            if summary.get("covered_lines", 0) == 0:
                findings.append(
                    self._finding(
                        f"qa-uncovered-file:{relative}",
                        "Arquivo alterado sem linhas cobertas",
                        relative,
                        Severity.MEDIUM,
                    )
                )
        return findings

    @staticmethod
    def _suite_finding(
        suite: Suite, rule: str, title: str, severity: Severity, evidence: str = ""
    ) -> Finding:
        return Finding(
            id=f"{rule}:{suite.key}",
            analyzer=Analyzer.QA,
            rule=rule,
            title=title,
            file=suite.file or "<execução>",
            evidence=evidence,
            raw_severity=severity,
        )

    @staticmethod
    def _finding(
        rule: str,
        title: str,
        file: str,
        severity: Severity,
    ) -> Finding:
        return Finding(
            id=rule,
            analyzer=Analyzer.QA,
            rule=rule,
            title=title,
            file=file,
            raw_severity=severity,
        )


def _changed_python_files(context: AnalysisContext) -> set[str]:
    return changed_files(context, (".py",))


def changed_files(context: AnalysisContext, suffixes: tuple[str, ...]) -> set[str]:
    """Arquivos alterados ou novos em relação ao último commit, com essas extensões."""
    commands = [
        ["git", "diff", "--name-only", "--relative", "--diff-filter=ACMRT", "HEAD"],
        ["git", "ls-files", "--others", "--exclude-standard"],
    ]
    paths: set[str] = set()
    git = find_executable("git", untrusted_root(context), context.root)
    if git is None:
        return paths
    for command in commands:
        try:
            result = subprocess.run(
                [git, *command[1:]],
                cwd=context.root,
                capture_output=True,
                text=True,
                timeout=min(context.timeout_seconds, 10),
                check=False,
                shell=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if result.returncode == 0:
            paths.update(line for line in result.stdout.splitlines() if line.endswith(suffixes))
    return paths


def _junit_durations(junit: Path, context: AnalysisContext) -> tuple[tuple[str, float], ...]:
    """Lê as durações do relatório JUnit gerado pelo pytest, nunca do texto de saída."""
    try:
        if junit.stat().st_size > _MAX_JUNIT_BYTES:
            return ()
        raw = junit.read_bytes()
    except OSError:
        return ()
    if not _has_no_dtd(raw):
        return ()
    try:
        tree = ET.fromstring(raw)
    except (ET.ParseError, ValueError, RecursionError):
        return ()
    modules = _ModuleIndex(context)
    durations: list[tuple[str, float]] = []
    examined = 0
    for case in tree.iter("testcase"):
        if examined >= _MAX_JUNIT_CASES:
            break
        examined += 1
        seconds = _case_seconds(case.get("time"), context.timeout_seconds)
        if seconds is None:
            continue
        node = _case_node(case.get("classname"), case.get("name"), modules)
        if node is None:
            continue
        durations.append((node, seconds))
    return tuple(durations)


def _case_seconds(value: str | None, limit: int) -> float | None:
    """Valida a duração contra o tempo disponível para a suíte.

    O valor vem do XML e pode ser controlado por um plugin do projeto testado;
    um valor dentro do limite ainda pode ser inflado, o que só afeta a
    heurística de teste lento.
    """
    if value is None:
        return None
    try:
        seconds = float(value)
    except ValueError:
        return None
    if not math.isfinite(seconds) or seconds < 0 or seconds > limit:
        return None
    return seconds


def _has_no_dtd(raw: bytes) -> bool:
    """Valida o XML com o expat, que reconhece qualquer codificação, recusando DTD."""
    parser = expat.ParserCreate()

    def reject(*_args: object) -> None:
        raise _DtdRejected

    parser.StartDoctypeDeclHandler = reject
    parser.EntityDeclHandler = reject
    try:
        parser.Parse(raw, True)
    except (_DtdRejected, expat.ExpatError):
        return False
    return True


def _case_node(classname: str | None, name: str | None, modules: _ModuleIndex) -> str | None:
    """Devolve um nó opaco vinculado a um arquivo coletado.

    O pytest grava no JUnit apenas o classname e o nome do teste, que podem
    carregar IDs de parametrização ou ser controlados por um plugin do projeto.
    Para não transportar conteúdo arbitrário ao relatório, só o arquivo coletado
    aparece; o resto do identificador vira um hash curto.
    """
    if not classname or not name:
        return None
    if len(classname) > _MAX_CASE_FIELD or len(name) > _MAX_CASE_FIELD:
        return None
    parts = classname.split(".")
    if len(parts) > _MAX_CASE_PARTS or not all(parts):
        return None
    relative = modules.resolve(parts)
    if relative is None:
        return None
    identity = f"{relative}\0{classname}\0{name}".encode()
    digest = hashlib.sha256(identity).hexdigest()[:12]
    return f"{relative}::#{digest}"


class _ModuleIndex:
    """Índice dos módulos coletados, montado uma vez por relatório JUnit.

    O pytest não grava o caminho no XML: o classname é o módulo pontuado, com
    o nome da classe quando houver. Um arquivo cujo módulo inteiro casa com o
    começo do classname tem prioridade; se só houver casamento por sufixo
    (testes em subpasta sem __init__.py), ele precisa ser único. Sem arquivo
    ou com mais de um candidato, a duração fica de fora.
    """

    def __init__(self, context: AnalysisContext) -> None:
        self._exact: dict[tuple[str, ...], str] = {}
        # Cada sufixo guarda o arquivo único ou None quando é ambíguo; assim
        # resolver um caso não percorre todos os arquivos daquele sufixo.
        self._suffix: dict[tuple[str, ...], str | None] = {}
        for path in context.python_files:
            try:
                relative = path.relative_to(context.root).as_posix()
            except ValueError:
                continue
            if not relative.endswith(".py"):
                continue
            module = tuple(relative[:-3].split("/"))
            self._exact[module] = relative
            for size in range(1, len(module) + 1):
                key = module[-size:]
                if key not in self._suffix:
                    self._suffix[key] = relative
                elif self._suffix[key] != relative:
                    self._suffix[key] = None

    def resolve(self, parts: list[str]) -> str | None:
        prefix = tuple(parts)
        exact: set[str] = set()
        suffix: str | None = None
        ambiguous = False
        for size in range(1, len(prefix) + 1):
            key = prefix[:size]
            exact_file = self._exact.get(key)
            if exact_file is not None:
                exact.add(exact_file)
            if key not in self._suffix:
                continue
            candidate = self._suffix[key]
            if candidate is None:
                ambiguous = True
            elif suffix is None:
                suffix = candidate
            elif suffix != candidate:
                ambiguous = True
        if len(exact) == 1:
            return next(iter(exact))
        if exact or ambiguous:
            return None
        return suffix
