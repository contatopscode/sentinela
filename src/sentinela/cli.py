"""Interface de linha de comando inicial do Sentinela."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from sentinela import __version__
from sentinela.classify.router import build_classifier
from sentinela.collector import CHECKS, collect_context
from sentinela.config import load_settings
from sentinela.gate import (
    BaselineKey,
    baseline_keys,
    blocking_findings,
    has_omitted_files,
    is_truncated,
    load_baseline,
    write_baseline,
)
from sentinela.models import Severity
from sentinela.orchestrator import review
from sentinela.remote_git import working_tree_revision
from sentinela.report import json_out, markdown, sarif
from sentinela.review_history import comparison, load_snapshot, save_snapshot, scope_key, snapshot


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinela", description="Revisão local de código")
    subparsers = parser.add_subparsers(dest="command")

    review = subparsers.add_parser("review", help="Revisa um repositório")
    review.add_argument("path", nargs="?", default=".", help="Caminho do repositório")
    review.add_argument(
        "--run-tests",
        action="store_true",
        help="Autoriza explicitamente a execução dos testes do repositório analisado",
    )
    review.add_argument(
        "--network-audit",
        "--network-pip-audit",
        dest="network_audit",
        action="store_true",
        help="Autoriza a auditoria de dependências a consultar a rede (pip-audit, npm audit)",
    )
    review.add_argument("--format", choices=("markdown", "json", "sarif"), default="markdown")
    review.add_argument(
        "--sarif-output",
        metavar="ARQUIVO",
        help="Grava também o relatório SARIF neste arquivo, sem rodar a análise de novo",
    )
    review.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="CAMINHO",
        help="Ignora um diretório (nome em qualquer nível ou caminho relativo); repetível",
    )
    review.add_argument(
        "--tool",
        action="append",
        default=[],
        metavar="NOME",
        help="Roda uma ferramenta externa que emite SARIF (semgrep, trivy, ruff); repetível",
    )
    review.add_argument(
        "--check",
        action="append",
        default=[],
        choices=CHECKS,
        help="Autoriza uma verificação JS/TS com a ferramenta instalada no projeto: tipos "
        "(tsc), lint (ESLint) ou cobertura (Vitest, Jest); executa código do projeto; repetível",
    )
    review.add_argument(
        "--sarif-input",
        action="append",
        default=[],
        metavar="ARQUIVO",
        help="Agrega um SARIF já gerado por outra ferramenta; repetível",
    )
    review.add_argument(
        "--show-false-positives",
        action="store_true",
        help="Lista cada provável falso positivo no relatório Markdown, em vez de agrupá-los",
    )
    review.add_argument(
        "--fail-on",
        choices=("none", *(severity.value for severity in Severity)),
        help="Sai com código 1 se houver achado novo com esta severidade ou maior",
    )
    review.add_argument(
        "--baseline",
        metavar="ARQUIVO",
        help="Achados conhecidos, que não reprovam o --fail-on",
    )
    review.add_argument(
        "--write-baseline",
        metavar="ARQUIVO",
        help="Grava os achados atuais como baseline",
    )

    review.add_argument(
        "--compare-review",
        type=Path,
        metavar="ARQUIVO",
        help="Compara com um registro anterior do diagnóstico",
    )
    review.add_argument(
        "--save-review",
        type=Path,
        metavar="ARQUIVO",
        help="Salva um registro local para comparação futura",
    )

    subparsers.add_parser("eval", help="Executa a avaliação local")
    subparsers.add_parser("version", help="Exibe a versão instalada")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        settings = load_settings()
    except ValueError as exc:
        parser.error(str(exc))

    if args.command == "version":
        print(__version__)
        return 0
    if args.command == "review":
        try:
            context = collect_context(
                args.path,
                run_tests=args.run_tests,
                allow_network_audit=args.network_audit,
                enabled_analyzers=settings.analyzers,
                enabled_tools=settings.tools + tuple(args.tool),
                enabled_checks=tuple(sorted({*settings.checks, *args.check})),
                sarif_inputs=settings.sarif_inputs + tuple(args.sarif_input),
                max_file_bytes=settings.max_file_bytes,
                max_findings=settings.max_findings,
                max_evidence_chars=settings.max_evidence_chars,
                timeout_seconds=settings.tool_timeout_seconds,
                passthrough_env=settings.passthrough_env,
                extra_excludes=settings.excludes + tuple(args.exclude),
            )
            classifier = build_classifier(settings)
            report = review(
                context,
                classifier=classifier,
                revision=working_tree_revision(context.root),
            )
            if args.compare_review or args.save_review:
                current = snapshot(
                    report,
                    scope_key(
                        context,
                        str(context.root),
                        f"{settings.classifier}:{settings.classifier_model}",
                    ),
                )
                if args.compare_review:
                    previous = load_snapshot(args.compare_review)
                    changes, current = comparison(report, current, previous)
                    report = report.model_copy(update={"changes": changes})
                if args.save_review:
                    save_snapshot(args.save_review, current)
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"sentinela: {exc}", file=sys.stderr)
            return 2
        if args.format == "markdown":
            rendered = markdown.render(
                report,
                max_chars=settings.max_report_chars,
                show_false_positives=args.show_false_positives,
            )
        elif args.format == "json":
            rendered = json_out.render(report)
        else:
            rendered = sarif.render(report)
        if args.sarif_output:
            try:
                Path(args.sarif_output).write_text(sarif.render(report) + "\n", encoding="utf-8")
            except OSError as exc:
                print(f"sentinela: não foi possível gravar o SARIF: {exc}", file=sys.stderr)
                return 2
        known: frozenset[BaselineKey] = frozenset()
        baseline = settings.baseline if args.baseline is None else args.baseline
        if args.write_baseline is not None:
            try:
                write_baseline(Path(args.write_baseline), report)
            except OSError as exc:
                print(f"sentinela: não foi possível gravar o baseline: {exc}", file=sys.stderr)
                return 2
            # O que acabou de ser gravado prevalece sobre um baseline anterior.
            known = baseline_keys(report)
        elif baseline is not None:
            try:
                known = load_baseline(Path(baseline), max_bytes=settings.max_file_bytes)
            except (OSError, ValueError) as exc:
                print(f"sentinela: baseline: {exc}", file=sys.stderr)
                return 2
        print(rendered)
        threshold = settings.fail_on
        if args.fail_on is not None:
            threshold = None if args.fail_on == "none" else Severity(args.fail_on)
        if threshold is not None:
            blocking = blocking_findings(report, known, threshold)
            if blocking:
                print(
                    f"sentinela: {len(blocking)} achado(s) novo(s) com severidade mínima "
                    f"{threshold.value}.",
                    file=sys.stderr,
                )
                return 1
            if is_truncated(report):
                print(
                    "sentinela: gate reprovado: o relatório foi truncado por "
                    "SENTINELA_MAX_FINDINGS; aumente o teto para avaliar todos os achados.",
                    file=sys.stderr,
                )
                return 1
            if has_omitted_files(report):
                print(
                    "sentinela: gate reprovado: a varredura não leu todo o conteúdo "
                    "(limite SENTINELA_MAX_FILE_BYTES, erro de leitura ou diretório "
                    "inacessível); veja os avisos do relatório.",
                    file=sys.stderr,
                )
                return 1
        return 0
    if args.command == "eval":
        import runpy

        project_root = Path(__file__).resolve().parents[2]
        if not (project_root / "eval" / "run_eval.py").is_file():
            print(
                "sentinela: o eval acompanha o código-fonte; rode a partir de um clone do "
                "repositório (pip install -e .)",
                file=sys.stderr,
            )
            return 2
        evaluation = runpy.run_path(str(project_root / "eval" / "run_eval.py"))
        return int(evaluation["main"]())

    if args.command is None:
        # Sem comando não há o que revisar: mostra o uso e sai com código de erro,
        # em vez de imprimir nada e parecer que a revisão foi feita.
        parser.print_help(sys.stderr)
        return 2

    return 0
