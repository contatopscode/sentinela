"""Prioridades determinísticas com evidências e ações por regra."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from sentinela.architecture_review import ArchitectureReview
from sentinela.fingerprint import content_fingerprint
from sentinela.gate import actionable_findings
from sentinela.guardrails import ORDEM_SEVERIDADE
from sentinela.masking import mask_finding
from sentinela.models import Analyzer, Evidence, Finding, Priority, Report, Severity


@dataclass(frozen=True)
class _Guidance:
    impact: str
    correction: str
    verification: str


_GUIDANCE = {
    "secrets": _Guidance(
        "Uma credencial válida presente no código pode conceder acesso além da finalidade prevista.",
        "Confirme a origem em canal privado. Se for real, revogue e rotacione a credencial, "
        "mova a configuração para o gerenciador de segredos e trate a exposição no histórico.",
        "Confirme a revogação no provedor e repita a varredura na revisão corrigida.",
    ),
    "dependencies": _Guidance(
        "O auditor associou uma dependência da revisão a um aviso de segurança.",
        "Confirme a versão afetada e atualize para uma versão corrigida indicada pelo advisory. "
        "Se for transitiva, atualize a dependência que a introduz e regenere o lockfile.",
        "Revise o lockfile, rode os testes em ambiente autorizado e repita a auditoria.",
    ),
    "nested-loops-review": _Guidance(
        "O custo pode crescer com os dois conjuntos de dados percorridos.",
        "Meça o caso representativo. Se o custo estiver no cruzamento, avalie indexar um conjunto "
        "ou mover trabalho repetido para fora do laço.",
        "Compare tempo e memória antes e depois com o mesmo volume de dados.",
    ),
    "high-cyclomatic-complexity": _Guidance(
        "Muitos caminhos na função aumentam o esforço para revisar e testar mudanças.",
        "Preserve o comportamento com testes e extraia decisões independentes em unidades menores.",
        "Repita a medição de complexidade e execute os testes dos casos principais e de erro.",
    ),
    "sql-interpolation": _Guidance(
        "Um valor externo no texto da consulta pode alterar o que ela faz no banco.",
        "Passe o valor como parâmetro ou use o template seguro da biblioteca. Para nomes de tabela ou coluna, use uma lista fixa.",
        "Teste com entrada contendo aspas e confirme que ela é tratada como dado.",
    ),
    "sql-raw-interpolation": _Guidance(
        "Se o valor deixar de vir de uma lista fixa, a consulta passa a aceitar injeção.",
        "Passe o valor como parâmetro em vez de montar o texto com sql.raw.",
        "Confirme a origem do valor e teste com entrada contendo aspas.",
    ),
    "shell-injection": _Guidance(
        "Um valor externo no comando pode executar outras instruções na máquina.",
        "Use execFile ou spawn com lista de argumentos, sem shell.",
        "Teste com entrada contendo `;` e confirme que nada extra é executado.",
    ),
    "dynamic-eval": _Guidance(
        "Texto externo avaliado como código roda com as permissões da aplicação.",
        "Troque por interpretação explícita dos formatos aceitos.",
        "Confirme que uma entrada com código é rejeitada.",
    ),
    "tls-verification-disabled": _Guidance(
        "A conexão aceita certificado falso e pode ser interceptada.",
        "Remova a opção e configure a autoridade certificadora correta.",
        "Confirme que um certificado inválido derruba a conexão.",
    ),
    "cors-any-origin": _Guidance(
        "Outro site pode fazer chamadas autenticadas em nome do usuário.",
        "Liste as origens permitidas quando usar credenciais.",
        "Confirme que uma origem desconhecida é recusada.",
    ),
    "unsafe-html": _Guidance(
        "Conteúdo externo pode executar script no navegador do usuário.",
        "Renderize como texto ou sanitize o HTML antes de inserir.",
        "Teste com marcação contendo script e confirme que não executa.",
    ),
    "empty-catch": _Guidance(
        "A falha some sem registro e dificulta o diagnóstico.",
        "Trate o erro, registre-o ou documente no bloco por que pode ser ignorado.",
        "Force a falha e confira o comportamento e o registro.",
    ),
    "await-in-loop": _Guidance(
        "O tempo total cresce com a soma de cada espera.",
        "Se as iterações forem independentes, agrupe com limite de concorrência.",
        "Compare o tempo com o mesmo volume de dados.",
    ),
    "slow-test": _Guidance(
        "A suíte pode atrasar o retorno para desenvolvedores. A duração observada é do teste.",
        "Separe preparação, I/O e execução para identificar a origem do tempo.",
        "Compare novas medições do mesmo teste em condições equivalentes.",
    ),
    "qa-failure": _Guidance(
        "A verificação automatizada da revisão terminou com falha.",
        "Inspecione a saída no ambiente autorizado e corrija a primeira falha reproduzível.",
        "Rode a mesma suíte com as mesmas dependências e confirme que ela conclui com sucesso.",
    ),
    "qa-flaky": _Guidance(
        "Resultados instáveis podem ocultar regressões e tornar o gate imprevisível.",
        "Isole dependências de relógio, ordem, concorrência e estado compartilhado no teste.",
        "Repita a suíte nas mesmas condições e verifique que o resultado se mantém.",
    ),
    "qa-timeout": _Guidance(
        "A execução terminou sem completar a verificação da suíte.",
        "Identifique o ponto de espera ou o teste lento antes de ajustar o limite.",
        "Execute a suíte autorizada com o mesmo orçamento e confirme que ela termina.",
    ),
    "coverage": _Guidance(
        "A mudança observada ficou sem linhas cobertas na medição disponível.",
        "Adicione um teste focado no comportamento alterado e no principal caso de erro.",
        "Repita a medição sobre a revisão corrigida e confira as linhas cobertas.",
    ),
    "architecture": _Guidance(
        "O contrato de entrada não ficou demonstrado pela declaração e pelo handler examinados.",
        "Confira a validação delegada ou herdada. Se estiver ausente, valide o corpo antes de "
        "chamar o serviço ou declare um schema na rota.",
        "Em teste autorizado da rota, confirme que uma entrada incompatível é rejeitada antes "
        "da chamada ao serviço.",
    ),
}
_FALLBACK = _Guidance(
    "O resultado da regra merece triagem no contexto do componente indicado.",
    "Abra a referência da regra na ferramenta de origem e confirme a condição no código antes "
    "de aplicar a recomendação específica da ferramenta.",
    "Repita a mesma verificação no arquivo corrigido e valide o comportamento afetado.",
)


def _area_source(finding: Finding) -> tuple[str, str]:
    if finding.source == "dependencies":
        return "Dependências", "dependencies"
    sources = {
        Analyzer.SECURITY: (
            "Segurança",
            "bandit" if finding.id.startswith("bandit:") else "secrets",
        ),
        Analyzer.QA: ("Qualidade e testes", "qa"),
        Analyzer.PERFORMANCE: (
            "Performance",
            {"slow-test": "test-timing", "high-cyclomatic-complexity": "radon"}.get(
                finding.rule, "python-structure"
            ),
        ),
    }
    area, source = sources[finding.analyzer]
    return area, finding.source or source


def _identity(finding: Finding, source: str) -> str:
    identity = finding.fingerprint or content_fingerprint(f"{finding.title}\x00{finding.evidence}")
    # Linhas ficam na evidência; deslocamentos por novas linhas não mudam a identidade.
    if source == "qa" and finding.file.startswith("<"):
        identity = content_fingerprint(finding.id)
    return content_fingerprint(f"{source}\x00{finding.rule}\x00{finding.file}\x00{identity}")


def suppressed_keys(report: Report) -> frozenset[str]:
    suppressed = {decision.finding_id for decision in report.decisions if decision.false_positive}
    return frozenset(
        _identity(finding, _area_source(finding)[1])
        for finding in report.findings
        if finding.id in suppressed
    )


def _finding_priority(finding: Finding, severity: Severity) -> Priority:
    area, source = _area_source(finding)
    safe = mask_finding(finding, max_evidence_chars=700)
    guidance_key = "coverage" if finding.id.startswith("qa-uncovered-file:") else finding.rule
    guidance = _GUIDANCE.get(guidance_key, _GUIDANCE.get(source, _FALLBACK))
    key = _identity(finding, source)
    return Priority(
        key=key,
        area=area,
        severity=severity,
        title=safe.title,
        confidence="Requer confirmação"
        if source in {"secrets", "python-structure"}
        else "Sinal da ferramenta",
        impact=guidance.impact,
        correction=guidance.correction,
        verification=guidance.verification,
        evidence=(
            Evidence(
                source=source,
                rule=safe.rule,
                file=safe.file,
                line=safe.line,
                detail=safe.evidence or f"Resultado da regra {safe.rule}.",
            ),
        ),
    )


def architecture_priorities(architecture: ArchitectureReview) -> list[Priority]:
    items = []
    guidance = _GUIDANCE["architecture"]
    for module in architecture.modules:
        for route in module.routes:
            if (
                route.body_usage is None
                or route.input_schema
                or route.schema_reference
                or route.validation_call
                or route.local_hooks
            ):
                continue
            key = content_fingerprint(
                f"architecture\x00{module.file}\x00{route.methods}\x00{route.path or route.origin.line}"
            )
            items.append(
                Priority(
                    key=key,
                    area="Arquitetura",
                    severity=Severity.INFO,
                    title=f"Revisar validação do corpo em {' / '.join(route.methods)} {route.path or '(rota dinâmica)'}",
                    confidence="Revisão manual",
                    impact=guidance.impact,
                    correction=guidance.correction,
                    verification=guidance.verification,
                    evidence=(
                        Evidence(
                            source="architecture",
                            rule="fastify-body-contract",
                            file=route.origin.file,
                            line=route.origin.line,
                            detail="Declaração da rota sem schema de corpo ou hook local identificado.",
                        ),
                        Evidence(
                            source="architecture",
                            rule="fastify-body-contract",
                            file=route.body_usage.file,
                            line=route.body_usage.line,
                            detail="Leitura direta do corpo no handler; pode haver validação delegada.",
                        ),
                    ),
                )
            )
    return items


def build_priorities(
    report: Report, architecture: ArchitectureReview | None
) -> tuple[Priority, ...]:
    items = [
        _finding_priority(finding, severity) for finding, severity in actionable_findings(report)
    ]
    if architecture is not None:
        items.extend(architecture_priorities(architecture))
    items.sort(key=lambda item: (ORDEM_SEVERIDADE[item.severity], item.area, item.title, item.key))
    grouped: dict[str, list[Evidence]] = defaultdict(list)
    representatives: dict[str, Priority] = {}
    for item in items:
        representatives.setdefault(item.key, item)
        grouped[item.key].extend(item.evidence)
    return tuple(
        item.model_copy(update={"evidence": tuple(dict.fromkeys(grouped[key]))})
        for key, item in representatives.items()
    )
