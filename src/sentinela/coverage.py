"""Cobertura das verificações observadas em uma execução."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence

from sentinela.analyzers.performance import PerformanceAnalyzer
from sentinela.analyzers.qa import QAAnalyzer
from sentinela.analyzers.security import SecurityAnalyzer
from sentinela.analyzers.typescript import TypeScriptAnalyzer
from sentinela.architecture_review import ArchitectureReview
from sentinela.collector import AnalysisContext
from sentinela.guardrails import AVISO_ARQUIVO_OMITIDO, AVISO_DIRETORIO_OMITIDO
from sentinela.models import CheckRun, CheckStatus, CoverageEntry, CoverageStatus
from sentinela.route_access import AccessState

_VERIFIED = CoverageStatus.VERIFIED
_PARTIAL = CoverageStatus.PARTIAL
_NOT_VERIFIED = CoverageStatus.NOT_VERIFIED


def _entry(area: str, status: CoverageStatus, *details: str) -> CoverageEntry:
    return CoverageEntry(area=area, status=status, details=details)


def build_coverage(
    context: AnalysisContext,
    security: SecurityAnalyzer,
    qa: QAAnalyzer,
    performance: PerformanceAnalyzer,
    architecture: ArchitectureReview | None,
    routes: ArchitectureReview | None,
    typescript: TypeScriptAnalyzer,
    security_warnings: list[str],
    qa_warnings: list[str],
    checks: Sequence[CheckRun] = (),
) -> tuple[CoverageEntry, ...]:
    return (
        _security(context, security, typescript, routes, security_warnings),
        _dependencies(context, security),
        _with_checks(_quality(context, qa, typescript, qa_warnings), checks),
        _architecture(architecture),
        _performance(context, performance, typescript),
    )


def _security(
    context: AnalysisContext,
    analyzer: SecurityAnalyzer,
    typescript: TypeScriptAnalyzer,
    routes: ArchitectureReview | None,
    warnings: list[str],
) -> CoverageEntry:
    area = "Segurança"
    if "security" not in context.enabled_analyzers:
        return _entry(area, _NOT_VERIFIED, "Analisador nativo desativado no perfil.")
    if not analyzer.files_read and not analyzer.bandit_completed:
        return _entry(area, _NOT_VERIFIED, "Nenhuma verificação nativa de segurança concluída.")
    details = [f"Varredura de segredos leu {analyzer.files_read} arquivo(s)."]
    limited = bool(context.omitted_files or context.omitted_directories) or any(
        warning.startswith((AVISO_ARQUIVO_OMITIDO, AVISO_DIRETORIO_OMITIDO)) for warning in warnings
    )
    if limited:
        details.append("Há arquivos ou diretórios omitidos. Consulte os avisos.")
    if context.python_files:
        if analyzer.bandit_completed:
            details.append("Bandit avaliou padrões de segurança em Python.")
            if analyzer.bandit_partial:
                details.append("Bandit relatou omissões. Consulte os avisos.")
                limited = True
        else:
            details.append("Bandit não concluiu a análise Python. Consulte os avisos.")
            limited = True
    if context.script_files:
        details.append(
            f"Regras estruturais JS/TS aplicadas a {typescript.files_parsed} de "
            f"{len(context.script_files)} arquivo(s)."
        )
        details.extend(_route_details(routes))
        limited = True
    if not context.python_files and not context.script_files:
        details.append("A cobertura nativa ficou restrita à varredura de segredos.")
        limited = True
    return _entry(area, _PARTIAL if limited else _VERIFIED, *details)


def _route_details(review: ArchitectureReview | None) -> tuple[str, ...]:
    routes = [route for module in review.modules for route in module.routes] if review else []
    if not routes:
        return (
            (
                "Fluxo de dados e controle de acesso não foram verificados: nenhuma rota Fastify "
                "reconhecida."
            ),
        )
    flow = Counter(route.flow_status for route in routes)
    access = Counter(route.access.state for route in routes)
    return (
        (
            f"Entrada da requisição acompanhada em {flow['followed']} de {len(routes)} rota(s) "
            f"Fastify até SQL, comandos, eval e HTML; {flow['partial']} parcial(is) e "
            f"{flow['unresolved']} com handler não localizado."
        ),
        (
            f"Controle de acesso: identificado em {access[AccessState.IDENTIFIED]} rota(s), só pelo "
            f"nome em {access[AccessState.NAMED]}, não identificado em {access[AccessState.ABSENT]} e "
            f"inconclusivo em {access[AccessState.UNKNOWN]}."
        ),
        (
            "O acompanhamento para em chamadas não resolvidas, como dependências injetadas; a "
            "ausência de alertas não comprova que a rota é segura."
        ),
    )


def _dependencies(context: AnalysisContext, analyzer: SecurityAnalyzer) -> CoverageEntry:
    area = "Dependências"
    if "security" not in context.enabled_analyzers or not context.allow_network_audit:
        return _entry(area, _NOT_VERIFIED, "Auditoria de dependências não habilitada no perfil.")
    total = len(context.dependency_files)
    count = len(analyzer.manifests_audited)
    if not total:
        return _entry(area, _NOT_VERIFIED, "O coletor não identificou manifestos compatíveis.")
    details = [f"Auditoria recebeu resultados para {count} de {total} manifesto(s) reconhecido(s)."]
    incomplete = count < total or bool(analyzer.dependency_warnings)
    if incomplete:
        details.append("Há manifestos ou entradas sem auditoria concluída. Consulte os avisos.")
    status = _VERIFIED if not incomplete else (_PARTIAL if count else _NOT_VERIFIED)
    return _entry(area, status, *details)


def _quality(
    context: AnalysisContext,
    analyzer: QAAnalyzer,
    typescript: TypeScriptAnalyzer,
    warnings: list[str],
) -> CoverageEntry:
    area = "Qualidade e testes"
    if "qa" not in context.enabled_analyzers or not context.run_tests:
        skipped = "Execução de testes não habilitada no perfil."
        if "qa" in context.enabled_analyzers and typescript.files_parsed:
            static = (
                f"Tratamento de erros verificado em {typescript.files_parsed} arquivo(s) JS/TS."
            )
            return _entry(area, _PARTIAL, static, skipped)
        return _entry(area, _NOT_VERIFIED, skipped)
    total, count = analyzer.suites_detected, analyzer.suites_completed
    if not total:
        return _entry(area, _NOT_VERIFIED, "Nenhuma suíte compatível identificada.")
    details = [f"{count} de {total} suíte(s) detectada(s) retornaram um resultado de execução."]
    if count < total or warnings:
        details.append("Há verificações de teste ou cobertura pendentes. Consulte os avisos.")
    if context.package_json_files:
        details.append("O executor npm não mede cobertura por teste.")
    partial = count < total or bool(warnings) or bool(context.package_json_files)
    status = (_PARTIAL if partial else _VERIFIED) if count else _NOT_VERIFIED
    return _entry(area, status, *details)


def _with_checks(entry: CoverageEntry, checks: Sequence[CheckRun]) -> CoverageEntry:
    """Acrescenta tipos, lint e cobertura JS/TS, sem elevar a situação a verificada."""
    requested = [check for check in checks if check.status is not CheckStatus.DISABLED]
    if not requested:
        return entry
    details = []
    for kind, label in (("typecheck", "Tipos"), ("lint", "Lint"), ("coverage", "Cobertura JS/TS")):
        states = [check.status for check in requested if check.kind == kind]
        if states:
            done = sum(state in {CheckStatus.PASSED, CheckStatus.FAILED} for state in states)
            details.append(f"{label}: {done} de {len(states)} verificação(ões) com resultado.")
    finished = any(check.status in {CheckStatus.PASSED, CheckStatus.FAILED} for check in requested)
    complete = all(check.status in {CheckStatus.PASSED, CheckStatus.FAILED} for check in requested)
    status = entry.status
    if (status is _NOT_VERIFIED and finished) or (status is _VERIFIED and not complete):
        status = _PARTIAL
    return entry.model_copy(update={"status": status, "details": (*entry.details, *details)})


def _architecture(result: ArchitectureReview | None) -> CoverageEntry:
    area = "Arquitetura"
    if result is None:
        return _entry(area, _NOT_VERIFIED, "Nenhuma análise de arquitetura concluída neste escopo.")
    if not result.modules:
        return _entry(
            area,
            _NOT_VERIFIED,
            f"{result.parsed_files} arquivo(s) JS/TS lido(s) sem rotas Fastify reconhecidas.",
            f"{len(result.partial_files)} leitura(s) parcial(is) e {len(result.skipped_files)} indisponível(is).",
        )
    routes = sum(len(module.routes) for module in result.modules)
    return _entry(
        area,
        _PARTIAL,
        f"{routes} rota(s) Fastify reconhecida(s) em {len(result.modules)} módulo(s).",
        f"{result.parsed_files} arquivo(s) JS/TS lido(s), dos quais {len(result.partial_files)} "
        f"parcial(is). {len(result.skipped_files)} não lido(s).",
        "O mapa cobre rotas e relações estáticas reconhecidas do Fastify.",
    )


def _performance(
    context: AnalysisContext, analyzer: PerformanceAnalyzer, typescript: TypeScriptAnalyzer
) -> CoverageEntry:
    area = "Performance"
    if "performance" not in context.enabled_analyzers:
        return _entry(area, _NOT_VERIFIED, "Analisador nativo desativado no perfil.")
    measured = analyzer.files_parsed or analyzer.radon_completed or context.test_durations
    if not (measured or typescript.files_parsed):
        return _entry(area, _NOT_VERIFIED, "Sem análise de complexidade ou duração de testes.")
    details = [
        f"Heurística de laços aplicada a {analyzer.files_parsed} de {len(context.python_files)} arquivo(s) Python.",
        "Complexidade medida pelo Radon."
        if analyzer.radon_completed
        else "Sem resultado de complexidade do Radon.",
        f"Duração observada em {len(context.test_durations)} teste(s).",
        f"Complexidade e espera em laço verificadas em {typescript.files_parsed} arquivo(s) JS/TS.",
        "A execução não mediu a performance da aplicação em uso.",
    ]
    return _entry(area, _PARTIAL, *details)
