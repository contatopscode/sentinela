"""Tipos, lint e cobertura de projetos JavaScript e TypeScript, só quando autorizados.

Cada verificação usa a ferramenta já instalada no projeto (`node_modules/.bin`):
nada é baixado. A saída das ferramentas nunca vai para o relatório; dela saem só
arquivo, linha, código da regra e contagens.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path

from sentinela.analyzers.base import CommandRunner
from sentinela.analyzers.commands import ToolUnavailableError, run_command
from sentinela.analyzers.qa import CMD_METACHARACTERS, changed_files
from sentinela.analyzers.suites import is_regular_file, read_text
from sentinela.collector import CHECKS, SCRIPT_SUFFIXES, AnalysisContext, is_excluded
from sentinela.fingerprint import content_fingerprint
from sentinela.models import Analyzer, CheckRun, CheckStatus, Finding, Severity

COVERAGE_SOURCE = "js-coverage"
_WINDOWS = os.name == "nt"
_MAX_FILES = 100
_MAX_RESULT_BYTES = 32 * 1024 * 1024
# `env: node: No such file or directory` termina com este código.
_COMMAND_NOT_FOUND = 127

_TSC_ERROR = re.compile(
    # O caminho pode ter parênteses, como as pastas de grupo do Next.js.
    r"^(?P<file>\S[^\n]*?)\((?P<line>\d+),\d+\): error (?P<code>TS\d+):",
    re.MULTILINE,
)
_TSC_GLOBAL = re.compile(r"^error (TS\d+):", re.MULTILINE)
# O projeto referenciado ainda não foi compilado: não é erro de tipo do código.
_TSC_UNBUILT = "TS6305"
_LINT_RULE = re.compile(r"[@\w/.-]{1,80}")
_ESLINT_CONFIGS = tuple(
    [f"eslint.config.{suffix}" for suffix in ("js", "mjs", "cjs", "ts", "mts", "cts")]
    + [".eslintrc"]
    + [f".eslintrc.{suffix}" for suffix in ("js", "cjs", "json", "yaml", "yml")]
)
_CONFIG_SUFFIXES = ("js", "mjs", "cjs", "ts", "mts", "cts")
_VITEST_PROVIDERS = ("coverage-v8", "coverage-istanbul")
_LABELS = {"typecheck": "tipos", "lint": "lint", "coverage": "cobertura"}


@dataclass(frozen=True, slots=True)
class _Plan:
    kind: str
    tool: str
    # Arquivo que declara a verificação, relativo à raiz analisada.
    file: str
    directory: Path
    command: str
    binary: Path | None
    missing: str = ""


class ProjectChecks:
    name = "project-checks"

    def __init__(
        self, runner: CommandRunner = run_command, warnings: list[str] | None = None
    ) -> None:
        self.runner = runner
        self.warnings: list[str] = [] if warnings is None else warnings
        self.checks: list[CheckRun] = []

    def completed(self, kind: str) -> bool:
        """Toda verificação desse tipo terminou com um resultado comparável?"""
        accepted = {CheckStatus.PASSED}
        if kind != "coverage":
            accepted.add(CheckStatus.FAILED)
        states = {check.status for check in self.checks if check.kind == kind}
        return bool(states) and states <= accepted

    def run(self, context: AnalysisContext) -> list[Finding]:
        plans = detect_checks(context)
        findings: dict[str, Finding] = {}
        for kind in CHECKS:
            selected = [plan for plan in plans if plan.kind == kind]
            if kind not in context.enabled_checks:
                for plan in selected:
                    self._record(plan, CheckStatus.DISABLED, "Detectada, mas não autorizada.")
                continue
            if not selected:
                self.warnings.append(f"Nenhuma configuração de {_LABELS[kind]} encontrada.")
            for plan in selected:
                for finding in self._run(plan, context):
                    findings.setdefault(finding.id, finding)
        return list(findings.values())

    def _record(self, plan: _Plan, status: CheckStatus, detail: str) -> None:
        self.checks.append(
            CheckRun(
                kind=plan.kind, command=plan.command, file=plan.file, status=status, detail=detail
            )
        )
        if status in {CheckStatus.TIMEOUT, CheckStatus.UNAVAILABLE, CheckStatus.ERROR}:
            self.warnings.append(f"{plan.command} ({plan.file}): {detail}")

    def _run(self, plan: _Plan, context: AnalysisContext) -> list[Finding]:
        if plan.binary is None:
            self._record(plan, CheckStatus.UNAVAILABLE, plan.missing)
            return []
        if _WINDOWS and CMD_METACHARACTERS.intersection(f"{plan.directory}{plan.binary}"):
            self._record(
                plan, CheckStatus.ERROR, "O caminho tem caracteres que o cmd.exe interpretaria."
            )
            return []
        with tempfile.TemporaryDirectory(prefix="sentinela-check-") as temporary:
            output = Path(temporary) / "result"
            argv = [str(plan.binary), *_arguments(plan, output)]
            try:
                code, stdout, _ = self.runner(argv, replace(context, root=plan.directory))
            except TimeoutError:
                self._record(
                    plan,
                    CheckStatus.TIMEOUT,
                    f"Passou do limite de {context.timeout_seconds} segundos.",
                )
                return []
            except (ToolUnavailableError, OSError) as exc:
                self._record(
                    plan, CheckStatus.UNAVAILABLE, f"Não foi iniciada: {type(exc).__name__}."
                )
                return []
            if code == _COMMAND_NOT_FOUND:
                self._record(plan, CheckStatus.UNAVAILABLE, "O Node.js não foi encontrado.")
                return []
            if plan.kind == "typecheck":
                return self._types(plan, context, code, stdout)
            if plan.kind == "lint":
                return self._lint(plan, context, code, output)
            return self._coverage(plan, context, code, output)

    def _types(
        self, plan: _Plan, context: AnalysisContext, code: int, stdout: str
    ) -> list[Finding]:
        if code == 0:
            self._record(plan, CheckStatus.PASSED, "Nenhum erro de tipo.")
            return []
        located: dict[str, list[tuple[int, str]]] = defaultdict(list)
        unbuilt = 0
        for match in _TSC_ERROR.finditer(stdout):
            if match["code"] == _TSC_UNBUILT:
                unbuilt += 1
                continue
            located[match["file"]].append((int(match["line"]), match["code"]))
        if not located or unbuilt:
            codes = sorted(set(_TSC_GLOBAL.findall(stdout)))[:5]
            reason = (
                "há projeto referenciado sem compilação prévia"
                if unbuilt
                else f"código {code}{', ' + ', '.join(codes) if codes else ''}"
            )
            self._record(plan, CheckStatus.ERROR, f"Não concluiu a verificação: {reason}.")
        else:
            total = sum(map(len, located.values()))
            self._record(
                plan, CheckStatus.FAILED, f"{total} erro(s) de tipo em {len(located)} arquivo(s)."
            )
        return self._per_file(
            plan, context, located, "type-error", "Erros de tipo no arquivo", Severity.MEDIUM
        )

    def _lint(
        self, plan: _Plan, context: AnalysisContext, code: int, output: Path
    ) -> list[Finding]:
        results = _read_json(output)
        if code not in {0, 1} or not isinstance(results, list):
            self._record(
                plan,
                CheckStatus.ERROR,
                f"Não concluiu a verificação: código {code}. Confira a configuração do ESLint.",
            )
            return []
        located: dict[str, list[tuple[int, str]]] = defaultdict(list)
        notices = 0
        for entry in results:
            if not isinstance(entry, dict) or not isinstance(entry.get("filePath"), str):
                continue
            for message in entry.get("messages") or ():
                if not isinstance(message, dict):
                    continue
                if message.get("severity") != 2:
                    notices += 1
                    continue
                rule = message.get("ruleId")
                known = isinstance(rule, str) and _LINT_RULE.fullmatch(rule)
                line = message.get("line")
                located[entry["filePath"]].append(
                    (line if isinstance(line, int) else 1, str(rule) if known else "sem regra")
                )
        total = sum(map(len, located.values()))
        self._record(
            plan,
            CheckStatus.FAILED if code or total else CheckStatus.PASSED,
            f"{total} erro(s) em {len(located)} arquivo(s) e {notices} alerta(s) da ferramenta.",
        )
        return self._per_file(
            plan, context, located, "lint-error", "Erros de lint no arquivo", Severity.LOW
        )

    def _per_file(
        self,
        plan: _Plan,
        context: AnalysisContext,
        located: dict[str, list[tuple[int, str]]],
        rule: str,
        title: str,
        severity: Severity,
    ) -> list[Finding]:
        findings = []
        for raw, entries in sorted(located.items()):
            file = _relative(raw, plan.directory, context)
            if file is None:
                continue
            codes = Counter(code for _, code in entries)
            summary = ", ".join(f"{code} ({count})" for code, count in codes.most_common(5))
            findings.append(
                Finding(
                    id=f"{plan.kind}:{file}",
                    analyzer=Analyzer.QA,
                    rule=rule,
                    title=title,
                    file=file,
                    line=max(1, min(line for line, _ in entries)),
                    evidence=f"{len(entries)} ocorrência(s): {summary}.",
                    fingerprint=content_fingerprint(f"{plan.kind}\0{sorted(codes.items())}"),
                    source=plan.kind,
                    raw_severity=severity,
                )
            )
        if len(findings) > _MAX_FILES:
            self.warnings.append(
                f"{plan.command} ({plan.file}): {len(findings) - _MAX_FILES} arquivo(s) com erro "
                "ficaram fora do relatório."
            )
        return findings[:_MAX_FILES]

    def _coverage(
        self, plan: _Plan, context: AnalysisContext, code: int, output: Path
    ) -> list[Finding]:
        summary = _read_json(output / "coverage-summary.json")
        files = summary if isinstance(summary, dict) else {}
        percent = _lines(files.get("total")).get("pct")
        measured = (
            f"{percent}% das linhas dos arquivos carregados pelos testes."
            if isinstance(percent, int | float)
            else "Sem medição de linhas."
        )
        if code != 0:
            self._record(
                plan,
                CheckStatus.FAILED,
                f"Testes ou meta de cobertura falharam (código {code}). {measured}",
            )
            return [
                Finding(
                    id=f"coverage-failure:{plan.file}",
                    analyzer=Analyzer.QA,
                    rule="coverage-failure",
                    title="A execução com cobertura falhou",
                    file=plan.file,
                    evidence=f"{plan.command} retornou código {code}; detalhes omitidos.",
                    source=COVERAGE_SOURCE,
                    raw_severity=Severity.MEDIUM,
                )
            ]
        if not files:
            self._record(plan, CheckStatus.ERROR, "Terminou sem gravar a medição de cobertura.")
            return []
        self._record(plan, CheckStatus.PASSED, measured)
        changed = changed_files(context, tuple(SCRIPT_SUFFIXES))
        findings = []
        for raw, details in files.items():
            lines = _lines(details)
            file = _relative(raw, plan.directory, context) if raw != "total" else None
            if file in changed and lines.get("total") and lines.get("covered") == 0:
                findings.append(
                    Finding(
                        id=f"qa-uncovered-file:{file}",
                        analyzer=Analyzer.QA,
                        rule="uncovered-file",
                        title="Arquivo alterado sem linhas cobertas",
                        file=str(file),
                        source=COVERAGE_SOURCE,
                        raw_severity=Severity.MEDIUM,
                    )
                )
        return findings


def _arguments(plan: _Plan, output: Path) -> list[str]:
    if plan.tool == "tsc":
        # O registro incremental vai para fora do projeto; `composite` exige que exista.
        return [
            *("--noEmit", "--pretty", "false", "--incremental"),
            *("--tsBuildInfoFile", str(output), "-p", str(plan.directory / Path(plan.file).name)),
        ]
    if plan.tool == "eslint":
        return [".", "--format", "json", "--output-file", str(output)]
    if plan.tool == "vitest":
        return [
            *("run", "--coverage.enabled", "--coverage.reporter=json-summary"),
            f"--coverage.reportsDirectory={output}",
        ]
    return [
        *("--ci", "--watchAll=false", "--coverage", "--coverageReporters=json-summary"),
        f"--coverageDirectory={output}",
    ]


def detect_checks(context: AnalysisContext) -> tuple[_Plan, ...]:
    """Verificações que o projeto declara, sem executar nada."""
    directories = sorted(
        {path.parent for path in context.package_json_files},
        key=lambda item: item.relative_to(context.root).as_posix(),
    )
    plans: dict[tuple[str, str], _Plan] = {}
    covered: dict[str, set[Path]] = {"lint": set(), "coverage": set()}
    for directory in directories:
        for config in _type_projects(directory, context):
            plan = _plan(context, "typecheck", "tsc", config, "tsc --noEmit", "o TypeScript")
            plans.setdefault((plan.kind, plan.file), plan)
        manifest = _manifest(directory / "package.json", context.max_file_bytes)
        for found in (
            _lint_plan(directory, manifest, context),
            _coverage_plan(directory, manifest, context),
        ):
            # A execução no pacote ancestral já alcança os pacotes abaixo dele.
            if found is not None and not covered[found.kind].intersection(directory.parents):
                covered[found.kind].add(directory)
                plans[(found.kind, found.file)] = found
    return tuple(plans.values())


def _plan(
    context: AnalysisContext, kind: str, tool: str, config: Path, command: str, package: str
) -> _Plan:
    binary = _installed(config.parent, context.root, f".bin/{tool}{'.cmd' if _WINDOWS else ''}")
    return _Plan(
        kind=kind,
        tool=tool,
        file=config.relative_to(context.root).as_posix(),
        directory=config.parent,
        command=command,
        binary=binary,
        missing=f"Instale as dependências do projeto: {package} não está em node_modules.",
    )


def _lint_plan(
    directory: Path, manifest: dict[str, object], context: AnalysisContext
) -> _Plan | None:
    config = _first(directory, _ESLINT_CONFIGS)
    if config is None and "eslintConfig" in manifest:
        config = directory / "package.json"
    if config is None:
        return None
    return _plan(context, "lint", "eslint", config, "eslint .", "o ESLint")


def _coverage_plan(
    directory: Path, manifest: dict[str, object], context: AnalysisContext
) -> _Plan | None:
    declared: set[str] = set()
    for section in ("dependencies", "devDependencies"):
        names = manifest.get(section)
        declared.update(names if isinstance(names, dict) else ())
    for tool, command in (("vitest", "vitest run --coverage"), ("jest", "jest --coverage")):
        config = _first(directory, [f"{tool}.config.{suffix}" for suffix in _CONFIG_SUFFIXES])
        if config is None and tool not in declared:
            continue
        config = config or directory / "package.json"
        plan = _plan(context, "coverage", tool, config, command, f"o {tool.capitalize()}")
        if tool == "vitest" and not any(
            _installed(directory, context.root, f"@vitest/{name}") for name in _VITEST_PROVIDERS
        ):
            missing = "Instale @vitest/coverage-v8 no projeto para medir a cobertura."
            return replace(plan, binary=None, missing=missing if plan.binary else plan.missing)
        return plan
    return None


def _type_projects(directory: Path, context: AnalysisContext) -> list[Path]:
    """O tsconfig do pacote ou, se ele só lista referências, os projetos referenciados.

    `tsc --noEmit` em um tsconfig com `files: []` termina com sucesso sem ler nada.
    """
    config = directory / "tsconfig.json"
    if not is_regular_file(config):
        return []
    options = _jsonc(read_text(config, context.max_file_bytes))
    references = options.get("references")
    if options.get("files") != [] or "include" in options or not isinstance(references, list):
        return [config]
    projects = []
    for item in references:
        name = item.get("path") if isinstance(item, dict) else None
        if not isinstance(name, str):
            continue
        target = Path(os.path.normpath(directory / name))
        target = target / "tsconfig.json" if target.is_dir() else target
        if (
            is_regular_file(target)
            and target.is_relative_to(context.root)
            and not is_excluded(target.relative_to(context.root), context.excludes)
        ):
            projects.append(target)
    return projects or [config]


def _jsonc(text: str | None) -> dict[str, object]:
    """tsconfig aceita comentários e vírgula sobrando; texto entre aspas fica intacto."""
    if text is None:
        return {}
    quoted = r'("(?:\\.|[^"\\\n])*")'
    clean = re.sub(rf"{quoted}|//[^\n]*|/\*[\s\S]*?\*/", lambda match: match[1] or " ", text)
    clean = re.sub(rf"{quoted}|,(?=\s*[}}\]])", lambda match: match[1] or "", clean)
    try:
        value = json.loads(clean)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def _manifest(path: Path, limit: int) -> dict[str, object]:
    try:
        value = json.loads(read_text(path, limit) or "{}")
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def _first(directory: Path, names: Iterable[str]) -> Path | None:
    return next((directory / name for name in names if is_regular_file(directory / name)), None)


def _installed(directory: Path, root: Path, name: str) -> Path | None:
    """Procura em node_modules do pacote até a raiz analisada, nunca acima dela."""
    for base in (directory, *directory.parents):
        candidate = base / "node_modules" / name
        if candidate.exists():
            return candidate
        if base == root:
            break
    return None


def _relative(raw: str, directory: Path, context: AnalysisContext) -> str | None:
    """Caminho relativo à raiz; fora dela ou excluído, o arquivo não entra no relatório."""
    try:
        relative = Path(os.path.realpath(directory / raw)).relative_to(context.root)
    except (OSError, ValueError):
        return None
    return None if is_excluded(relative, context.excludes) else relative.as_posix()


def _lines(entry: object) -> dict[str, object]:
    lines = entry.get("lines") if isinstance(entry, dict) else None
    return lines if isinstance(lines, dict) else {}


def _read_json(path: Path) -> object:
    try:
        if path.stat().st_size > _MAX_RESULT_BYTES:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
