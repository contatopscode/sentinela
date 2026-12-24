import time
from pathlib import Path

from sentinela.analyzers.commands import ToolUnavailableError
from sentinela.analyzers.qa import QAAnalyzer
from sentinela.collector import AnalysisContext
from sentinela.models import Finding, Severity


def _context(timeout_seconds: int = 120) -> AnalysisContext:
    # O arquivo de teste é só um nome: basta para a suíte pytest ser detectada.
    return AnalysisContext(
        root=Path("."),
        python_files=(Path("test_exemplo.py"),),
        run_tests=True,
        timeout_seconds=timeout_seconds,
    )


def _qa_with(results: list[tuple[int, str] | type[Exception]]) -> list[Finding]:
    calls = iter(results)

    def runner(command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
        result = next(calls)
        if isinstance(result, type):
            raise result("simulado")
        return result[0], result[1], ""

    context = _context()
    return QAAnalyzer(runner=runner).run(context)


def test_qa_reports_flaky_suite() -> None:
    (finding,) = _qa_with([(1, ""), (0, "")])
    assert finding.rule == "qa-flaky"


def test_qa_reports_failing_suite() -> None:
    (finding,) = _qa_with([(1, ""), (1, "")])
    assert finding.rule == "qa-failure"
    assert finding.raw_severity is Severity.HIGH


def test_qa_reports_timeout() -> None:
    (finding,) = _qa_with([TimeoutError])
    assert finding.rule == "qa-timeout"


def test_qa_skips_when_pytest_is_missing() -> None:
    assert _qa_with([ToolUnavailableError]) == []


def test_qa_retry_respects_the_remaining_budget() -> None:
    """A repetição não pode passar do tempo total da etapa de QA."""
    chamadas: list[int] = []

    def runner(command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
        chamadas.append(context.timeout_seconds)
        time.sleep(0.05)
        return 1, "", ""

    context = _context(timeout_seconds=2)

    findings = QAAnalyzer(runner=runner).run(context)

    assert len(chamadas) == 2
    assert chamadas[1] < chamadas[0]
    assert findings[0].rule == "qa-failure"


def test_qa_retry_is_skipped_when_the_budget_is_gone() -> None:
    """Sem tempo restante a repetição não roda, e a falha original é reportada."""
    chamadas: list[int] = []

    def runner(command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
        chamadas.append(context.timeout_seconds)
        return 1, "", ""

    context = _context(timeout_seconds=0)

    findings = QAAnalyzer(runner=runner).run(context)

    assert len(chamadas) == 1
    assert findings[0].rule == "qa-failure"
