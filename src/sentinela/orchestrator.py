"""Orquestra análises locais, agrega SARIF externo e classifica achados."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace
from pathlib import Path
from time import monotonic

from sentinela import __version__
from sentinela.adapters.sarif import parse
from sentinela.adapters.tools import ADAPTERS, run_adapter, tool_suggestions
from sentinela.analyzers.base import Analyzer
from sentinela.analyzers.commands import (
    ToolUnavailableError,
    find_executable,
    run_command,
    untrusted_root,
)
from sentinela.analyzers.performance import PerformanceAnalyzer
from sentinela.analyzers.project_checks import COVERAGE_SOURCE, ProjectChecks
from sentinela.analyzers.qa import QAAnalyzer
from sentinela.analyzers.security import SecurityAnalyzer
from sentinela.analyzers.typescript import (
    SECURITY_SOURCE,
    STRUCTURE_SOURCE,
    TypeScriptAnalyzer,
)
from sentinela.architecture_review import (
    ArchitectureReview,
    review_architecture,
    route_flow_findings,
)
from sentinela.classify.base import Classifier
from sentinela.collector import AnalysisContext
from sentinela.coverage import build_coverage
from sentinela.diagnosis import build_priorities, suppressed_keys
from sentinela.guardrails import (
    AVISO_ARQUIVO_OMITIDO,
    AVISO_DIRETORIO_OMITIDO,
    cap_findings,
)
from sentinela.masking import mask_text
from sentinela.models import (
    CheckRun,
    CheckStatus,
    ExecutionMetadata,
    Finding,
    Report,
    ReviewProfile,
)
from sentinela.request_flow import SOURCE as FLOW_SOURCE


def review(
    context: AnalysisContext,
    classifier: Classifier | None = None,
    *,
    architecture: ArchitectureReview | None = None,
    revision: str | None = None,
) -> Report:
    started = monotonic()
    tools_warnings: list[str] = [
        f"{AVISO_ARQUIVO_OMITIDO}{entry}" for entry in context.omitted_files
    ] + [f"{AVISO_DIRETORIO_OMITIDO}{entry}" for entry in context.omitted_directories]
    analyzers: list[Analyzer] = []
    qa_warnings: list[str] = []
    security_warnings: list[str] = []
    qa = QAAnalyzer(warnings=qa_warnings)
    security = SecurityAnalyzer(runner=run_command, warnings=security_warnings)
    performance = PerformanceAnalyzer(_warning_runner(tools_warnings))
    factories: dict[str, Analyzer] = {
        "qa": qa,
        "security": security,
        "performance": performance,
    }
    for name in context.enabled_analyzers:
        if name == "architecture":
            continue
        analyzer = factories.get(name)
        if analyzer is None:
            raise ValueError(f"Analisador desconhecido: {name}")
        analyzers.append(analyzer)
        # O QA avisa sobre as próprias ferramentas, só quando há suíte para rodar.
        commands = {"security": ("bandit",), "performance": ("radon",)}
        for executable in commands.get(name, ()):
            if (
                context.python_files
                and find_executable(executable, untrusted_root(context), context.root) is None
            ):
                tools_warnings.append(
                    f"Ferramenta opcional ausente: {executable}. "
                    + _how_to_get(executable, 'Instale o extra "analysis" do Sentinela.')
                )
    typescript = TypeScriptAnalyzer()
    if context.script_files and set(context.enabled_analyzers) & set(factories):
        analyzers.append(typescript)
    findings: list[Finding] = []

    checks_warnings: list[str] = []
    project_checks = ProjectChecks(warnings=checks_warnings)
    if "qa" in context.enabled_analyzers:
        try:
            findings.extend(project_checks.run(context))
        except (OSError, ValueError, RuntimeError) as exc:
            checks_warnings.append(f"Verificações do projeto falharam: {type(exc).__name__}")
        try:
            qa_findings, durations = qa.run_with_durations(context)
            findings.extend(qa_findings)
            context = replace(context, test_durations=durations)
        except (OSError, ValueError, RuntimeError, TimeoutError) as exc:
            qa_warnings.append(f"Analisador qa falhou: {type(exc).__name__}")

    failed: set[str] = set()
    remaining = [analyzer for analyzer in analyzers if analyzer.name != "qa"]
    with ThreadPoolExecutor(max_workers=max(1, len(remaining))) as pool:
        futures = {pool.submit(analyzer.run, context): analyzer.name for analyzer in remaining}
        for future in as_completed(futures):
            try:
                findings.extend(future.result())
            except (OSError, ValueError, RuntimeError, TimeoutError) as exc:
                # Falha isolada não impede os outros analisadores.
                failed.add(futures[future])
                tools_warnings.append(f"Analisador {futures[future]} falhou: {type(exc).__name__}")

    tools_warnings.extend(qa_warnings)
    tools_warnings.extend(checks_warnings)
    tools_warnings.extend(security_warnings)
    external_findings, external_sources, external_checks = _external_findings(
        context, tools_warnings
    )
    findings.extend(external_findings)
    routes = architecture
    if (
        routes is None
        and context.script_files
        and {"architecture", "security"} & set(context.enabled_analyzers)
    ):
        try:
            routes = review_architecture(context)
        except (OSError, RuntimeError, ValueError) as exc:
            tools_warnings.append(f"Analisador architecture falhou: {type(exc).__name__}")
    if "architecture" in context.enabled_analyzers:
        architecture = routes
    if routes is not None and "security" in context.enabled_analyzers:
        findings.extend(route_flow_findings(routes))
    coverage = build_coverage(
        context,
        security,
        qa,
        performance,
        architecture,
        routes,
        typescript,
        security_warnings,
        qa_warnings,
        project_checks.checks,
    )

    findings, limit_warning = cap_findings(findings, context.max_findings)
    if limit_warning:
        tools_warnings.append(limit_warning)

    selected_classifier: Classifier
    if classifier is None:
        from sentinela.classify.fake import FakeClassifier

        selected_classifier = FakeClassifier()
    else:
        selected_classifier = classifier
    decisions = selected_classifier.classify(findings)
    unclassified = sum(not item.classified for item in decisions)
    if unclassified:
        tools_warnings.append(f"{unclassified} achado(s) ficaram sem classificação validada.")
    estimated_cost = float(getattr(selected_classifier, "estimated_cost_usd", 0))
    input_tokens = int(getattr(selected_classifier, "input_tokens", 0))
    output_tokens = int(getattr(selected_classifier, "output_tokens", 0))
    model = getattr(selected_classifier, "model", None)
    summary = f"Revisão concluída: {len(findings)} achado(s) nas verificações executadas."
    if external_sources:
        summary += f" {len(external_sources)} fonte(s) externa(s) processada(s)."
    report = Report(
        summary=summary,
        findings=tuple(findings),
        decisions=tuple(decisions),
        suggestions=tool_suggestions(context.languages, context.enabled_tools),
        warnings=tuple(sorted(set(tools_warnings))),
        coverage=coverage,
        checks=(
            *qa.checks,
            *project_checks.checks,
            *_native_tools(context, security, performance),
            *external_checks,
        ),
        revision=revision,
        profile=ReviewProfile(
            sentinela_version=__version__,
            classifier=selected_classifier.name,
            languages=context.languages,
            analyzers=context.enabled_analyzers,
            excludes=tuple(map(mask_text, context.excludes)),
            tools_requested=context.enabled_tools,
            sources_received=tuple(external_sources),
            run_tests=context.run_tests,
            network_audit=context.allow_network_audit,
            checks_requested=context.enabled_checks,
        ),
        metadata=ExecutionMetadata(
            duration_seconds=monotonic() - started,
            models_used=(model,) if isinstance(model, str) else (),
            tokens_used=input_tokens + output_tokens,
            estimated_cost_usd=estimated_cost,
        ),
    )

    omitted = any(
        warning.startswith((AVISO_ARQUIVO_OMITIDO, AVISO_DIRETORIO_OMITIDO))
        for warning in report.warnings
    )
    # Ausência só pode ser comparada quando a mesma verificação terminou sem perda.
    completed = {
        "secrets": "security" in context.enabled_analyzers and "security" not in failed,
        "bandit": security.bandit_completed and not security.bandit_partial,
        "dependencies": len(security.manifests_audited) > 0
        and not security.dependency_warnings
        and len(security.manifests_audited) == len(context.dependency_files),
        "qa": qa.suites_completed > 0
        and qa.suites_completed == qa.suites_detected
        and not qa_warnings,
        "typecheck": project_checks.completed("typecheck"),
        "lint": project_checks.completed("lint"),
        COVERAGE_SOURCE: project_checks.completed("coverage"),
        "radon": performance.radon_completed and "performance" not in failed,
        "python-structure": "performance" in context.enabled_analyzers
        and "performance" not in failed
        and performance.files_parsed == len(context.python_files),
        **{
            source: "typescript" not in failed
            and typescript.files_parsed == len(context.script_files) > 0
            and not typescript.partial_files
            for source in (SECURITY_SOURCE, STRUCTURE_SOURCE)
        },
        "architecture": architecture is not None
        and not (architecture.partial_files or architecture.skipped_files),
        # Rota que saiu do alcance não prova que o fluxo foi corrigido.
        FLOW_SOURCE: "security" in context.enabled_analyzers
        and routes is not None
        and not (routes.partial_files or routes.skipped_files)
        and all(
            route.flow_status == "followed" for module in routes.modules for route in module.routes
        ),
    }
    checks = tuple(check for check, available in completed.items() if available)
    return report.model_copy(
        update={
            "priorities": build_priorities(report, architecture),
            "completed_checks": () if omitted or limit_warning else checks,
            "suppressed_priority_keys": suppressed_keys(report),
        }
    )


def _native_tools(
    context: AnalysisContext, security: SecurityAnalyzer, performance: PerformanceAnalyzer
) -> list[CheckRun]:
    """Situação das ferramentas Python que os analisadores nativos chamam."""
    if not context.python_files:
        return []
    checks = []
    for analyzer, command, completed in (
        ("security", "bandit", security.bandit_completed),
        ("performance", "radon", performance.radon_completed),
    ):
        if analyzer not in context.enabled_analyzers:
            continue
        if completed:
            status, detail = CheckStatus.PASSED, "Análise concluída; veja os achados."
        elif find_executable(command, untrusted_root(context), context.root) is None:
            status, detail = CheckStatus.UNAVAILABLE, "Ferramenta não instalada."
        else:
            status, detail = CheckStatus.ERROR, "Não concluiu a análise. Consulte os avisos."
        checks.append(CheckRun(kind="tool", command=command, status=status, detail=detail))
    return checks


def _how_to_get(command: str, install: str) -> str:
    """Explica a ausência: pode ser que só exista dentro do projeto, que não é usado."""
    if find_executable(command) is None:
        return install
    return (
        "Ela está dentro do projeto analisado e foi ignorada, porque a execução de código "
        "dele não foi autorizada. Instale-a fora do projeto."
    )


def _external_findings(
    context: AnalysisContext, warnings: list[str]
) -> tuple[list[Finding], list[str], list[CheckRun]]:
    """Agrega SARIF de ferramentas externas e de arquivos entregues na mão.

    Cada fonte falha isolada: uma ferramenta ausente ou um SARIF inválido vira
    aviso, sem derrubar a revisão.
    """
    findings: list[Finding] = []
    sources: list[str] = []
    checks: list[CheckRun] = []

    def record(command: str, status: CheckStatus, detail: str) -> None:
        checks.append(CheckRun(kind="tool", command=command, status=status, detail=detail))

    for name in context.enabled_tools:
        adapter = ADAPTERS.get(name)
        if adapter is None:
            raise ValueError(f"Ferramenta desconhecida: {name}")
        if not adapter.applies_to(context.languages):
            warnings.append(
                f"Ferramenta {adapter.name} ignorada: o repositório não tem arquivos de "
                f"{', '.join(adapter.languages)}."
            )
            record(adapter.name, CheckStatus.UNAVAILABLE, "Não se aplica às linguagens do projeto.")
            continue
        if find_executable(adapter.executable, untrusted_root(context), context.root) is None:
            record(adapter.name, CheckStatus.UNAVAILABLE, "Ferramenta não instalada.")
            warnings.append(
                f"Ferramenta opcional ausente: {adapter.executable}. "
                + _how_to_get(adapter.executable, "Instale-a ou não a solicite.")
            )
            continue
        warnings.extend(
            f'Exclusão "{entry}" não repassada ao {adapter.name}: a ferramenta pode ler '
            "esse caminho (os achados dele continuam fora do relatório)."
            for entry in adapter.unforwarded_excludes(context.excludes)
        )
        try:
            findings.extend(run_adapter(adapter, context, run_command))
            sources.append(adapter.name)
            record(adapter.name, CheckStatus.PASSED, "Análise concluída; veja os achados.")
        except TimeoutError:
            record(adapter.name, CheckStatus.TIMEOUT, "Passou do limite de tempo.")
            warnings.append(f"Ferramenta {adapter.name} falhou: TimeoutError")
        except (OSError, ValueError, RuntimeError) as exc:
            record(adapter.name, CheckStatus.ERROR, f"Não concluiu: {type(exc).__name__}.")
            warnings.append(f"Ferramenta {adapter.name} falhou: {type(exc).__name__}")
    for path in context.sarif_inputs:
        try:
            payload = Path(path).read_text(encoding="utf-8")
            findings.extend(parse(payload, root=context.root))
            sources.append("SARIF importado")
        except (OSError, ValueError) as exc:
            warnings.append(f"SARIF {path} não foi lido: {type(exc).__name__}")
    return findings, sources, checks


def _warning_runner(
    warnings: list[str],
) -> Callable[[list[str], AnalysisContext], tuple[int, str, str]]:
    def run(command: list[str], command_context: AnalysisContext) -> tuple[int, str, str]:
        try:
            return run_command(command, command_context)
        except ToolUnavailableError:
            warnings.append(f"Ferramenta opcional ausente: {command[0]}")
            raise

    return run
