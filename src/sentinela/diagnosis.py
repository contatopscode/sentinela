"""Prioridades determinísticas com evidências e ações por regra."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass

from sentinela.architecture_review import ArchitectureReview, Route, route_label
from sentinela.fingerprint import content_fingerprint
from sentinela.gate import actionable_findings
from sentinela.guardrails import ORDEM_SEVERIDADE
from sentinela.masking import mask_finding
from sentinela.models import Analyzer, Evidence, Finding, Priority, Report, Severity
from sentinela.route_access import AccessState
from sentinela.script_syntax import TEST_PATH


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
    "jwt-unsigned-algorithm": _Guidance(
        "Tokens sem assinatura podem ser aceitos sem garantia de autenticidade.",
        "Confirme se a opção configura JWT e use um algoritmo assinado permitido pela aplicação.",
        "Confirme que tokens sem assinatura são rejeitados pelo verificador.",
    ),
    "unsafe-html": _Guidance(
        "Conteúdo externo pode executar script no navegador do usuário.",
        "Renderize como texto ou sanitize o HTML antes de inserir.",
        "Teste com marcação contendo script e confirme que não executa.",
    ),
    "request-to-sql": _Guidance(
        "Quem chama a rota pode alterar o que a consulta faz no banco.",
        "Envie o valor como parâmetro da consulta. Para nomes de coluna ou ordenação, "
        "aceite só valores de uma lista fixa.",
        "Chame a rota com aspas no campo indicado e confirme que o valor é tratado como dado.",
    ),
    "request-to-shell": _Guidance(
        "Quem chama a rota pode executar comandos na máquina do serviço.",
        "Use execFile ou spawn com programa fixo e lista de argumentos, sem shell.",
        "Chame a rota com `;` no campo indicado e confirme que nada extra é executado.",
    ),
    "request-to-eval": _Guidance(
        "Quem chama a rota pode executar código com as permissões do serviço.",
        "Troque a avaliação por interpretação explícita dos formatos aceitos.",
        "Chame a rota com uma expressão no campo indicado e confirme que ela é rejeitada.",
    ),
    "request-to-html": _Guidance(
        "Um link preparado pode executar script no navegador de quem o abrir.",
        "Escape ou sanitize o valor antes de montar o HTML, ou responda em JSON.",
        "Chame a rota com marcação contendo script e confirme que ela volta escapada.",
    ),
    "fastify-missing-access-control": _Guidance(
        "Se a rota não for pública por decisão, qualquer pessoa pode acioná-la.",
        "Confirme se a rota deve ser pública ou se o controle fica fora do serviço, como em um "
        "gateway. Caso contrário, declare um hook de autenticação na rota ou no contexto dela.",
        "Chame a rota sem credencial em ambiente autorizado e confirme a recusa com 401 ou 403.",
    ),
    "fastify-object-access": _Guidance(
        "Uma pessoa autenticada pode alcançar o registro de outra trocando o identificador.",
        "Confirme onde o serviço compara o dono do registro com a pessoa autenticada. Se não "
        "houver comparação, inclua o usuário no filtro ou verifique a permissão antes de agir.",
        "Com duas contas de teste, tente alterar o registro de uma usando a outra.",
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
    "type-error": _Guidance(
        "O compilador encontrou uso incompatível com os tipos declarados.",
        "Rode o tsc no projeto para ler a mensagem completa e corrija a partir do primeiro erro.",
        "Repita a verificação de tipos e os testes que cobrem o arquivo.",
    ),
    "lint-error": _Guidance(
        "O arquivo descumpre regras que o próprio projeto configurou como erro.",
        "Rode o ESLint no projeto para ler a mensagem e corrija a causa em vez de silenciar a regra.",
        "Repita o lint no arquivo e confirme que não restam erros.",
    ),
    "coverage-failure": _Guidance(
        "Sem execução concluída, a cobertura dos testes não serve de referência.",
        "Rode o comando no projeto e corrija o teste que falha ou a meta de cobertura descumprida.",
        "Repita a execução com cobertura e confirme que ela termina com sucesso.",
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
        confidence="Condição direta"
        if finding.rule in {"tls-verification-disabled", "cors-any-origin", "private-key"}
        else "Requer confirmação",
        rationale=f"Severidade {severity.value} informada pela classificação ou pela regra; "
        + ("localização com linha disponível" if safe.line is not None else "linha não disponível")
        + (
            "; regra identifica configuração direta"
            if finding.rule in {"tls-verification-disabled", "cors-any-origin", "private-key"}
            else "; regra exige confirmação contextual"
        )
        + ". Na mesma severidade, condições diretas e evidências com linha aparecem primeiro; "
        "isso não estima a possibilidade de exploração.",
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


# Rotas que costumam ser públicas por desenho; continuam visíveis, sem subir de severidade.
_PUBLIC_PATH = re.compile(
    r"login|logout|signin|sign-in|signup|sign-up|register|forgot|reset|refresh|callback"
    r"|webhook|health|status|public",
    re.IGNORECASE,
)


def _route_priority(
    file: str, route: Route, rule: str, severity: Severity, title: str, reason: str, detail: str
) -> Priority:
    guidance = _GUIDANCE[rule]
    return Priority(
        key=content_fingerprint(
            f"{rule}\x00{file}\x00{route.methods}\x00{route.path or route.origin.line}"
        ),
        area="Segurança",
        severity=severity,
        title=title,
        confidence="Revisão manual",
        rationale=reason,
        impact=guidance.impact,
        correction=guidance.correction,
        verification=guidance.verification,
        evidence=(
            Evidence(
                source="architecture",
                rule=rule,
                file=route.origin.file,
                line=route.origin.line,
                detail=detail,
            ),
        ),
    )


def access_priorities(architecture: ArchitectureReview) -> list[Priority]:
    """Rotas de escrita sem controle identificado ou sem relação visível com o usuário."""
    routes = [
        (module.file, route)
        for module in architecture.modules
        for route in module.routes
        if not TEST_PATH.search(route.origin.file)
    ]
    guarded = any(route.access.state is AccessState.IDENTIFIED for _, route in routes)
    items = []
    for file, route in routes:
        if not set(route.methods) & {"POST", "PUT", "PATCH", "DELETE", "ALL"}:
            continue
        label = route_label(route)
        if route.access.state is AccessState.ABSENT:
            public = bool(_PUBLIC_PATH.search(route.path or ""))
            uneven = guarded and not public
            items.append(
                _route_priority(
                    file,
                    route,
                    "fastify-missing-access-control",
                    Severity.MEDIUM if uneven else Severity.INFO,
                    f"Confirmar acesso sem autenticação em {label}",
                    "Outras rotas do projeto têm controle identificado e esta não."
                    if uneven
                    else "O caminho sugere rota pública."
                    if public
                    else "Nenhuma rota do projeto tem controle identificado; ele pode estar "
                    "fora do serviço.",
                    "Nenhum controle identificado na rota, nos hooks herdados ou no handler.",
                )
            )
        elif (
            route.access.state is AccessState.IDENTIFIED
            and route.access.authorization is None
            and not route.access.uses_identity
            and ":" in (route.path or "")
        ):
            items.append(
                _route_priority(
                    file,
                    route,
                    "fastify-object-access",
                    Severity.INFO,
                    f"Confirmar permissão sobre o registro em {label}",
                    "Prioridade informativa: a verificação pode estar no serviço ou no banco.",
                    "Há autenticação, mas o handler usa o identificador da URL sem ler o usuário.",
                )
            )
    return items


def architecture_priorities(architecture: ArchitectureReview) -> list[Priority]:
    items = access_priorities(architecture)
    guidance = _GUIDANCE["architecture"]
    for module in architecture.modules:
        for route in module.routes:
            if (
                route.body_usage is None
                or route.input_schema
                or route.schema_reference
                or route.validation_call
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
                    title=f"Revisar validação do corpo em {route_label(route)}",
                    confidence="Revisão manual",
                    rationale="Prioridade informativa: a validação pode estar em código delegado.",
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
    items.sort(
        key=lambda item: (
            ORDEM_SEVERIDADE[item.severity],
            item.confidence != "Condição direta",
            not any(e.line is not None for e in item.evidence),
            item.area,
            item.title,
            item.key,
        )
    )
    grouped: dict[str, list[Evidence]] = defaultdict(list)
    representatives: dict[str, Priority] = {}
    for item in items:
        representatives.setdefault(item.key, item)
        grouped[item.key].extend(item.evidence)
    return tuple(
        item.model_copy(update={"evidence": tuple(dict.fromkeys(grouped[key]))})
        for key, item in representatives.items()
    )
