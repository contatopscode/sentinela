"""Regras estruturais para JavaScript e TypeScript, sem executar o código."""

from __future__ import annotations

import re
from collections.abc import Iterator

from tree_sitter import Node

from sentinela.collector import AnalysisContext
from sentinela.fingerprint import content_fingerprint
from sentinela.models import Analyzer, Finding, Severity
from sentinela.script_syntax import (
    FUNCTIONS,
    TEST_PATH,
    arguments,
    node_text,
    parse_file,
    script_parsers,
    walk,
)

SECURITY_SOURCE = "typescript"
STRUCTURE_SOURCE = "typescript-structure"
# Mesmo tipo de contagem do Radon, com limite maior: `??`, `&&` e ternários são
# comuns em TS e inflariam o relatório no limite usado para Python.
_MAX_COMPLEXITY = 15

_LOOPS = {"for_statement", "for_in_statement", "while_statement", "do_statement"}
_DECISIONS = _LOOPS | {"if_statement", "switch_case", "catch_clause", "ternary_expression"}
_SQL = re.compile(
    r"\bselect\b[\s\S]+\bfrom\b|\binsert\s+into\b|\bdelete\s+from\b|\bupdate\b[\s\S]+\bset\b",
    re.IGNORECASE,
)
_SQL_METHODS = {"query", "execute", "raw", "unsafe", "$queryRawUnsafe", "$executeRawUnsafe"}
_SANITIZERS = {"DOMPurify.sanitize"}


def _is_dynamic(node: Node | None) -> bool:
    """Texto montado em tempo de execução. Constantes em MAIÚSCULAS não contam."""
    if node is None:
        return False
    if node.type == "template_string":
        return any(
            child.type == "template_substitution"
            and not all(node_text(part).isupper() for part in child.named_children)
            for child in node.named_children
        )
    if node.type == "binary_expression":
        operator = node.child_by_field_name("operator")
        if node_text(operator) != "+":
            return False
        sides = (node.child_by_field_name("left"), node.child_by_field_name("right"))
        if not any(side and side.type in {"string", "template_string"} for side in sides):
            return any(_is_dynamic(side) for side in sides)
        return any(
            side is not None
            and side.type not in {"string", "number"}
            and not node_text(side).isupper()
            and (side.type not in {"template_string", "binary_expression"} or _is_dynamic(side))
            for side in sides
        )
    return False


def _shell_names(root: Node) -> tuple[set[str], set[str]]:
    """Nomes locais de `exec`/`execSync` e apelidos do módulo `child_process`."""
    functions: set[str] = set()
    modules: set[str] = set()
    for node in root.named_children:
        if node.type != "import_statement":
            continue
        source = node_text(node.child_by_field_name("source")).strip("'\"")
        if source not in {"child_process", "node:child_process"}:
            continue
        for item in walk(node):
            if item.type == "import_specifier":
                name = node_text(item.child_by_field_name("name"))
                if name in {"exec", "execSync"}:
                    functions.add(node_text(item.child_by_field_name("alias")) or name)
            elif (
                item.type == "identifier"
                and item.parent is not None
                and item.parent.type in {"import_clause", "namespace_import"}
            ):
                modules.add(node_text(item))
    return functions, modules


def _pairs(node: Node) -> dict[str, str]:
    result = {}
    for member in node.named_children:
        if member.type == "pair":
            key = node_text(member.child_by_field_name("key")).strip("'\"")
            result[key] = node_text(member.child_by_field_name("value")).strip("'\"")
    return result


def _sanitized(node: Node) -> bool:
    if node.type == "string":
        return True
    if node.type == "call_expression":
        return node_text(node.child_by_field_name("function")) in _SANITIZERS
    if node.type == "template_string":
        return all(
            all(_sanitized(part) for part in child.named_children)
            for child in node.named_children
            if child.type == "template_substitution"
        )
    return False


def _security_hit(
    node: Node, shell: tuple[set[str], set[str]]
) -> tuple[str, str, Severity, str] | None:
    """(regra, título, severidade, descrição) do nó, sem copiar código para o relatório."""
    if (
        node.type == "new_expression"
        and node_text(node.child_by_field_name("constructor")) == "Function"
        and any(item.type != "string" for item in arguments(node))
    ):
        return (
            "dynamic-eval",
            "Código montado com new Function",
            Severity.HIGH,
            "Construtor Function recebe valor que não é literal.",
        )
    if node.type == "call_expression":
        function = node.child_by_field_name("function")
        args = arguments(node)
        if function is None or not args:
            return None
        first = args[0]
        if function.type == "identifier":
            if node_text(function) == "eval" and first.type != "string":
                return (
                    "dynamic-eval",
                    "Uso de eval com valor dinâmico",
                    Severity.HIGH,
                    "eval recebe valor que não é literal.",
                )
            if node_text(function) in shell[0] and _is_dynamic(first):
                return (
                    "shell-injection",
                    "Comando de shell montado com valor dinâmico",
                    Severity.HIGH,
                    "exec recebe comando montado por interpolação.",
                )
        if function.type == "member_expression":
            owner = node_text(function.child_by_field_name("object"))
            method = node_text(function.child_by_field_name("property"))
            if owner in shell[1] and method in {"exec", "execSync"} and _is_dynamic(first):
                return (
                    "shell-injection",
                    "Comando de shell montado com valor dinâmico",
                    Severity.HIGH,
                    "exec recebe comando montado por interpolação.",
                )
            if method in _SQL_METHODS and _is_dynamic(first) and _SQL.search(node_text(first)):
                return (
                    "sql-interpolation",
                    "SQL montado por interpolação",
                    Severity.HIGH,
                    "Consulta recebe texto SQL montado em vez de parâmetros.",
                )
    if node.type == "call_expression":
        function = node.child_by_field_name("function")
        args = arguments(node)
        if node_text(function) == "sql.raw" and args and _is_dynamic(args[0]):
            return (
                "sql-raw-interpolation",
                "SQL bruto com valor interpolado",
                Severity.MEDIUM,
                "sql.raw não parametriza; confirme que o valor vem de uma lista fixa.",
            )
    if node.type == "pair":
        key = node_text(node.child_by_field_name("key")).strip("'\"")
        value = node.child_by_field_name("value")
        if (
            key == "algorithms"
            and value is not None
            and value.type == "array"
            and any(
                child.type == "string" and node_text(child).strip("'\"") == "none"
                for child in value.named_children
            )
        ):
            return (
                "jwt-unsigned-algorithm",
                "Algoritmo sem assinatura permitido",
                Severity.HIGH,
                "Lista algorithms inclui none; confirme se o objeto configura validação JWT.",
            )
        if key == "rejectUnauthorized" and node_text(node.child_by_field_name("value")) == "false":
            return (
                "tls-verification-disabled",
                "Verificação de certificado TLS desativada",
                Severity.HIGH,
                "rejectUnauthorized definido como false.",
            )
    if node.type == "object":
        options = _pairs(node)
        if options.get("algorithm") == "none":
            return (
                "jwt-unsigned-algorithm",
                "Algoritmo sem assinatura configurado",
                Severity.HIGH,
                "Opção algorithm definida como none; confirme se o objeto configura tokens JWT.",
            )
        if options.get("credentials") == "true" and options.get("origin") in {"true", "*"}:
            return (
                "cors-any-origin",
                "CORS aceita qualquer origem com credenciais",
                Severity.HIGH,
                "Origem irrestrita combinada com credentials: true.",
            )
    if node.type == "assignment_expression":
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return None
        target = node_text(left)
        if "NODE_TLS_REJECT_UNAUTHORIZED" in target and node_text(right).strip("'\"") == "0":
            return (
                "tls-verification-disabled",
                "Verificação de certificado TLS desativada",
                Severity.HIGH,
                "NODE_TLS_REJECT_UNAUTHORIZED definido como 0.",
            )
        if target.endswith((".innerHTML", ".outerHTML")) and not _sanitized(right):
            return (
                "unsafe-html",
                "HTML dinâmico inserido sem sanitização",
                Severity.MEDIUM,
                "innerHTML recebe valor sem sanitização visível.",
            )
    if (
        node.type == "jsx_attribute"
        and node.named_children
        and node_text(node.named_children[0]) == "dangerouslySetInnerHTML"
    ):
        for item in walk(node):
            if item.type != "pair" or node_text(item.child_by_field_name("key")) != "__html":
                continue
            value = item.child_by_field_name("value")
            if value is not None and not _sanitized(value):
                return (
                    "unsafe-html",
                    "HTML dinâmico inserido sem sanitização",
                    Severity.MEDIUM,
                    "dangerouslySetInnerHTML sem sanitização visível.",
                )
    return None


def _own_nodes(function: Node) -> Iterator[Node]:
    """Nós da função sem entrar em funções internas, medidas separadamente."""
    pending = list(function.named_children)
    while pending:
        node = pending.pop()
        yield node
        if node.type not in FUNCTIONS:
            pending.extend(node.named_children)


def _complexity(function: Node) -> int:
    total = 1
    for node in _own_nodes(function):
        if node.type in _DECISIONS:
            total += 1
        elif node.type == "binary_expression":
            total += node_text(node.child_by_field_name("operator")) in {"&&", "||", "??"}
    return total


def _function_name(function: Node) -> str:
    name = function.child_by_field_name("name")
    parent = function.parent
    if name is None and parent is not None and parent.type == "variable_declarator":
        name = parent.child_by_field_name("name")
    return node_text(name) or "função anônima"


def _awaits_in_loop(node: Node) -> bool:
    if node.type != "await_expression":
        return False
    child, parent = node, node.parent
    while parent is not None and parent.type not in FUNCTIONS:
        if parent.type in _LOOPS and child == parent.child_by_field_name("body"):
            # `for await` consome um iterador assíncrono em ordem, por definição.
            return not any(item.type == "await" for item in parent.children)
        child, parent = parent, parent.parent
    return False


class TypeScriptAnalyzer:
    name = "typescript"

    def __init__(self) -> None:
        self.files_parsed = 0
        self.partial_files = 0
        self.skipped_files = 0

    def run(self, context: AnalysisContext) -> list[Finding]:
        findings: list[Finding] = []
        parsers = script_parsers()
        enabled = set(context.enabled_analyzers)
        for path in context.script_files:
            root = parse_file(path, parsers, context.max_file_bytes)
            if root is None:
                self.skipped_files += 1
                continue
            self.files_parsed += 1
            self.partial_files += root.has_error
            file = path.relative_to(context.root).as_posix()
            findings.extend(self._file(root, file, enabled))
        return findings

    def _file(self, root: Node, file: str, enabled: set[str]) -> Iterator[Finding]:
        shell = _shell_names(root)
        production = not TEST_PATH.search(file)

        def finding(
            node: Node,
            analyzer: Analyzer,
            rule: str,
            title: str,
            severity: Severity,
            detail: str,
            source: str = STRUCTURE_SOURCE,
        ) -> Finding:
            line = node.start_point.row + 1
            return Finding(
                id=f"{source}:{rule}:{file}:{line}:{node.start_point.column}",
                analyzer=analyzer,
                rule=rule,
                title=title,
                file=file,
                line=line,
                evidence=detail,
                fingerprint=content_fingerprint(node_text(node)),
                source=source,
                raw_severity=severity,
            )

        awaits: list[Node] = []
        for node in walk(root):
            if (
                "security" in enabled
                and (hit := _security_hit(node, shell))
                and (production or hit[0] != "sql-raw-interpolation")
            ):
                yield finding(node, Analyzer.SECURITY, *hit, source=SECURITY_SOURCE)
            if not production:
                continue
            if "qa" in enabled and node.type == "catch_clause":
                body = node.child_by_field_name("body")
                if body is not None and not body.named_children:
                    yield finding(
                        node,
                        Analyzer.QA,
                        "empty-catch",
                        "Erro engolido por catch vazio",
                        Severity.LOW,
                        "Bloco catch sem tratamento nem comentário.",
                    )
            if "performance" not in enabled:
                continue
            if _awaits_in_loop(node):
                awaits.append(node)
            if node.type in FUNCTIONS and (score := _complexity(node)) > _MAX_COMPLEXITY:
                name = _function_name(node)
                yield finding(
                    node,
                    Analyzer.PERFORMANCE,
                    "high-cyclomatic-complexity",
                    f"Complexidade ciclomática elevada em {name}",
                    Severity.MEDIUM,
                    f"Complexidade: {score}",
                )
        if awaits:
            # Um aviso por arquivo: um por `await` esconderia o restante do relatório.
            lines = ", ".join(str(node.start_point.row + 1) for node in awaits[:10])
            first = finding(
                awaits[0],
                Analyzer.PERFORMANCE,
                "await-in-loop",
                "Espera sequencial dentro de laço",
                Severity.INFO,
                f"{len(awaits)} await(s) no corpo de laços (linhas {lines}); "
                "confirme se precisam ser em série.",
            )
            yield first.model_copy(update={"fingerprint": content_fingerprint("await-in-loop")})
