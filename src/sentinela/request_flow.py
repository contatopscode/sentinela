"""Segue dados da requisição Fastify entre arquivos até operações sensíveis.

A análise parte do handler da rota, acompanha atribuições, desestruturação, texto
montado e argumentos de funções do projeto, e para onde o código não permite
resolver a chamada. Nada é executado: um fluxo encontrado pede revisão, e a
ausência de fluxo não prova que a rota é segura.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace

from tree_sitter import Node

from sentinela.fingerprint import content_fingerprint
from sentinela.masking import mask_text
from sentinela.models import Analyzer, Finding, Severity
from sentinela.script_project import Definition, ScriptProject, parameters, unwrap
from sentinela.script_syntax import FUNCTIONS, Location, arguments, literal, location, node_text
from sentinela.script_values import closed_fields, is_fixed_list

SOURCE = "request-flow"
PARSE_NAMES = {"parse", "safeParse", "parseAsync", "safeParseAsync"}

_INPUTS = {"body", "query", "params", "headers", "cookies"}
_MAX_DEPTH = 8
_MAX_NODES = 60_000

_SQL_FRAGMENT = re.compile(
    r"\bselect\b|\binsert\s+into\b|\bdelete\s+from\b|\bupdate\b[\s\S]+\bset\b|\bwhere\b"
    r"|\border\s+by\b|\bgroup\s+by\b|\bvalues\b",
    re.IGNORECASE,
)
_SQL_TEXT_METHODS = {"query", "execute"}
_SQL_RAW_METHODS = {"unsafe", "raw", "$queryRawUnsafe", "$executeRawUnsafe"}
_SQL_TAGS = {"sql", "Prisma.sql"}
_SHELL_TEXT = {"exec", "execSync"}
_SHELL_FILE = {"spawn", "spawnSync", "execFile", "execFileSync"}

# Funções externas que devolvem o próprio texto recebido. As demais encerram o
# acompanhamento: sem a definição, não há como saber o que elas devolvem.
_PASS_THROUGH = {
    "String",
    "decodeURIComponent",
    "structuredClone",
    "Object.assign",
    "Object.values",
    "Object.keys",
    "Object.entries",
    "Array.from",
    "JSON.parse",
    "JSON.stringify",
    "Promise.all",
    "Promise.resolve",
    "util.format",
}
_NEUTRAL_METHODS = {
    "includes",
    "startsWith",
    "endsWith",
    "indexOf",
    "lastIndexOf",
    "findIndex",
    "test",
    "has",
    "some",
    "every",
    "charCodeAt",
    "localeCompare",
    "push",
    "forEach",
}
_JOINING_METHODS = {"join", "map", "filter", "slice", "flat", "concat", "reverse", "sort", "values"}


@dataclass(frozen=True)
class Taint:
    """Valor que veio da requisição e o caminho percorrido até aqui."""

    origin: str
    steps: tuple[Location, ...]
    validated: bool = False
    sql: bool = False
    html_safe: bool = False


@dataclass(frozen=True)
class _Request:
    """O próprio objeto `request`; só as entradas do cliente contam como origem."""


@dataclass
class _Fields:
    """Objeto ou lista montada no código, com os campos conhecidos separados."""

    items: dict[str, Value] = field(default_factory=dict)
    rest: Value = None


Value = Taint | _Request | _Fields | None
_REQUEST = _Request()


@dataclass(frozen=True)
class Flow:
    rule: str
    origin: str
    steps: tuple[Location, ...]
    validated: bool


@dataclass(frozen=True)
class RouteFlow:
    """Resultado do acompanhamento de uma rota."""

    status: str
    flows: tuple[Flow, ...] = ()
    body: Location | None = None
    validation: Location | None = None
    destinations: tuple[tuple[Location, str], ...] = ()


class _LimitReached(Exception):
    """A rota excedeu o orçamento de leitura."""


class _Env:
    def __init__(self, parent: _Env | None = None, *, branch: bool = False) -> None:
        self.parent = parent
        self.branch = branch
        self.names: dict[str, Value] = {}
        self.allowed: set[str] = set()

    def get(self, name: str) -> Value:
        env: _Env | None = self
        while env is not None:
            if name in env.names:
                return env.names[name]
            env = env.parent
        return None

    def is_allowed(self, text: str) -> bool:
        env: _Env | None = self
        while env is not None:
            if text in env.allowed:
                return True
            if text in env.names:
                return False
            env = env.parent
        return False

    def assign(self, name: str, value: Value, *, keep: bool = False) -> None:
        env: _Env | None = self
        while env is not None:
            env.allowed.discard(name)
            if name in env.names:
                # Atribuição dentro de um desvio pode não acontecer.
                env.names[name] = merge(env.names[name], value) if keep else value
                return
            keep = keep or env.branch
            env = env.parent


def flatten(value: Value) -> Taint | None:
    if isinstance(value, Taint):
        return value
    if isinstance(value, _Fields):
        result: Taint | None = None
        for item in (*value.items.values(), value.rest):
            result = _merge_taint(result, flatten(item))
        return result
    return None


def _merge_taint(left: Taint | None, right: Taint | None) -> Taint | None:
    if left is None or right is None:
        return left or right
    # Prevalece o caminho com menos proteção.
    chosen = right if left.validated and not right.validated else left
    return replace(chosen, sql=left.sql or right.sql, html_safe=left.html_safe and right.html_safe)


def merge(left: Value, right: Value) -> Value:
    if left is None or right is None:
        return left if right is None else right
    if isinstance(left, _Fields) and isinstance(right, _Fields):
        names = left.items.keys() | right.items.keys()
        return _Fields(
            {
                name: merge(left.items.get(name, left.rest), right.items.get(name, right.rest))
                for name in names
            },
            merge(left.rest, right.rest),
        )
    if isinstance(left, _Request) or isinstance(right, _Request):
        return _REQUEST
    return _merge_taint(flatten(left), flatten(right))


def _update(value: Value, change: Callable[[Taint], Taint]) -> Value:
    if isinstance(value, Taint):
        return change(value)
    if isinstance(value, _Fields):
        items = {name: _update(item, change) for name, item in value.items.items()}
        return _Fields(items, _update(value.rest, change))
    return value


def _frozen(value: Value) -> object:
    if isinstance(value, _Fields):
        items = tuple(sorted((name, repr(_frozen(item))) for name, item in value.items.items()))
        return items, _frozen(value.rest)
    # O caminho até aqui não muda o que a função faz com o valor.
    return replace(value, steps=()) if isinstance(value, Taint) else value


class _Tracer:
    def __init__(self, project: ScriptProject, validated: frozenset[str]) -> None:
        self.project = project
        self.validated = validated
        self.flows: dict[tuple[str, Location], Flow] = {}
        self.body: Location | None = None
        self.validation: Location | None = None
        self.destinations: dict[tuple[Location, str], None] = {}
        self.partial = False
        self._visited = 0
        self._active: set[object] = set()
        self._results: dict[object, Value] = {}

    # Funções ----------------------------------------------------------------

    def call(self, target: Definition, values: list[Value], depth: int) -> Value:
        key = (
            target.file,
            target.node.start_byte,
            target.node.end_byte,
            tuple(map(_frozen, values)),
        )
        if key in self._results:
            return self._results[key]
        if key in self._active:
            return None
        if depth > _MAX_DEPTH:
            self.partial = True
            return None
        self._active.add(key)
        env = _Env()
        frame = _Frame(self, target.file, depth)
        result = frame.run(target.node, values, env)
        self._active.discard(key)
        self._results[key] = result
        return result

    def tick(self) -> None:
        self._visited += 1
        if self._visited > _MAX_NODES:
            raise _LimitReached

    def report(self, rule: str, taint: Taint, sink: Location) -> None:
        flow = Flow(rule, taint.origin, (*taint.steps, sink), taint.validated)
        previous = self.flows.get((rule, sink))
        if previous is None or (previous.validated and not flow.validated):
            self.flows[(rule, sink)] = flow


class _Frame:
    """Avalia o corpo de uma função em um arquivo."""

    def __init__(self, tracer: _Tracer, file: str, depth: int) -> None:
        self.tracer = tracer
        self.project = tracer.project
        self.file = file
        self.depth = depth
        self.returns: list[Value] = [None]

    def at(self, node: Node) -> Location:
        place = location(self.file, node)
        return Location(mask_text(place.file), place.line)

    def run(self, function: Node, values: list[Value], env: _Env) -> Value:
        for index, pattern in enumerate(parameters(function)):
            if pattern.type == "rest_pattern":
                rest: Value = None
                for value in values[index:]:
                    rest = merge(rest, value)
                self.bind(pattern.named_children[0], _Fields(rest=rest), env)
                break
            self.bind(pattern, values[index] if index < len(values) else None, env)
        body = function.child_by_field_name("body")
        if body is None:
            return None
        outer, self.returns = self.returns, []
        value = self.eval(body, env)
        if body.type != "statement_block":
            self.returns.append(value)
        result: Value = None
        for item in self.returns:
            result = merge(result, item)
        self.returns = outer
        return result

    def bind(self, pattern: Node, value: Value, env: _Env) -> None:
        if pattern.type in {"identifier", "shorthand_property_identifier_pattern"}:
            env.names[node_text(pattern)] = value
        elif pattern.type in {"assignment_pattern", "object_assignment_pattern"}:
            left = pattern.child_by_field_name("left")
            if left is not None:
                if pattern.type == "object_assignment_pattern":
                    value = self.member(value, node_text(left), pattern)
                self.bind(left, value, env)
        elif pattern.type == "object_pattern":
            for item in pattern.named_children:
                if item.type == "shorthand_property_identifier_pattern":
                    self.bind(item, self.member(value, node_text(item), item), env)
                elif item.type == "pair_pattern":
                    key = item.child_by_field_name("key")
                    target = item.child_by_field_name("value")
                    if key is not None and target is not None:
                        name = literal(key) or node_text(key)
                        self.bind(target, self.member(value, name, item), env)
                elif item.type == "rest_pattern" and item.named_children:
                    self.bind(item.named_children[0], value, env)
                else:
                    self.bind(item, value, env)
        elif pattern.type == "array_pattern":
            for item in pattern.named_children:
                self.bind(item, flatten(value), env)
        elif pattern.type == "rest_pattern" and pattern.named_children:
            self.bind(pattern.named_children[0], value, env)

    def member(self, value: Value, name: str, node: Node) -> Value:
        if isinstance(value, _Request):
            if name not in _INPUTS:
                return None
            place = self.at(node)
            if name == "body":
                self.tracer.body = self.tracer.body or place
            return Taint(f"request.{name}", (place,), validated=name in self.tracer.validated)
        if isinstance(value, _Fields):
            return value.items.get(name, value.rest)
        return None if name == "length" else value

    # Expressões e comandos ----------------------------------------------------

    def eval(self, node: Node, env: _Env) -> Value:
        self.tracer.tick()
        handler = _HANDLERS.get(node.type)
        if handler is not None:
            return handler(self, node, env)
        if node.type in FUNCTIONS:
            # Função interna: percorre com as variáveis capturadas.
            self.callback(node, None, env)
            return None
        for child in node.named_children:
            self.eval(child, env)
        return None

    def callback(self, function: Node, first: Value, env: _Env) -> Value:
        return self.run(function, [first], _Env(env, branch=True))

    def _name(self, node: Node, env: _Env) -> Value:
        text = node_text(node)
        return None if env.is_allowed(text) else env.get(text)

    def _member_expression(self, node: Node, env: _Env) -> Value:
        owner = node.child_by_field_name("object")
        value = self.eval(owner, env) if owner is not None else None
        if env.is_allowed(_path(node)):
            return None
        return self.member(value, node_text(node.child_by_field_name("property")), node)

    def _subscript(self, node: Node, env: _Env) -> Value:
        owner = node.child_by_field_name("object")
        index = node.child_by_field_name("index")
        value = self.eval(owner, env) if owner is not None else None
        if index is None:
            return None
        self.eval(index, env)
        name = literal(index)
        if env.is_allowed(node_text(node)):
            return None
        if name is not None:
            return self.member(value, name, node)
        return flatten(value)

    def _template(self, node: Node, env: _Env) -> Value:
        result: Taint | None = None
        for item in node.named_children:
            if item.type == "template_substitution":
                for part in item.named_children:
                    result = _merge_taint(result, flatten(self.eval(part, env)))
        text = " ".join(
            node_text(item) for item in node.named_children if item.type == "string_fragment"
        )
        return _composed(result, text)

    def _binary(self, node: Node, env: _Env) -> Value:
        operator = node_text(node.child_by_field_name("operator"))
        left_node = node.child_by_field_name("left")
        right_node = node.child_by_field_name("right")
        left = self.eval(left_node, env) if left_node is not None else None
        branch = env
        if operator == "&&" and left_node is not None:
            branch = _Env(env, branch=True)
            branch.allowed |= self.allowlisted(left_node, env, True)
        right = self.eval(right_node, branch) if right_node is not None else None
        if operator == "&&":
            return right
        if operator in {"||", "??"}:
            return merge(left, right)
        if operator != "+":
            return None
        text = " ".join(
            node_text(item)
            for item in (left_node, right_node)
            if item is not None and item.type in {"string", "template_string"}
        )
        return _composed(_merge_taint(flatten(left), flatten(right)), text)

    def _ternary(self, node: Node, env: _Env) -> Value:
        condition = node.child_by_field_name("condition")
        result: Value = None
        if condition is not None:
            self.eval(condition, env)
        for name, positive in (("consequence", True), ("alternative", False)):
            part = node.child_by_field_name(name)
            if part is None:
                continue
            branch = _Env(env, branch=True)
            if condition is not None:
                branch.allowed |= self.allowlisted(condition, env, positive)
            result = merge(result, self.eval(part, branch))
        return result

    def _object(self, node: Node, env: _Env) -> Value:
        result = _Fields()
        for item in node.named_children:
            if item.type == "pair":
                key = item.child_by_field_name("key")
                value = item.child_by_field_name("value")
                if key is not None and value is not None:
                    result.items[literal(key) or node_text(key)] = self.eval(value, env)
            elif item.type == "shorthand_property_identifier":
                result.items[node_text(item)] = self._name(item, env)
            elif item.type == "spread_element" and item.named_children:
                spread = self.eval(item.named_children[0], env)
                if isinstance(spread, _Fields):
                    result.items.update(spread.items)
                    result.rest = merge(result.rest, spread.rest)
                elif not isinstance(spread, _Request):
                    result.rest = merge(result.rest, spread)
            else:
                self.eval(item, env)
        return result

    def _array(self, node: Node, env: _Env) -> Value:
        rest: Value = None
        for item in node.named_children:
            rest = _merge_taint(flatten(rest), flatten(self.eval(item, env)))
        return _Fields(rest=rest)

    def _inner(self, node: Node, env: _Env) -> Value:
        """Parênteses, `await` e conversões de tipo mantêm o valor de dentro."""
        return self.eval(node.named_children[0], env) if node.named_children else None

    def _new(self, node: Node, env: _Env) -> Value:
        values = [self.eval(item, env) for item in arguments(node)]
        if node_text(node.child_by_field_name("constructor")) == "Function":
            for value in values:
                if taint := flatten(value):
                    self.tracer.report("request-to-eval", taint, self.at(node))
        return None

    def _declarator(self, node: Node, env: _Env) -> Value:
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        result = self.eval(value, env) if value is not None else None
        if name is not None:
            self.bind(name, result, env)
        return None

    def _assignment(self, node: Node, env: _Env) -> Value:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        value = self.eval(right, env) if right is not None else None
        if left is None:
            return value
        augmented = node.type == "augmented_assignment_expression"
        if left.type == "identifier":
            if augmented and isinstance(value, Taint) and right is not None:
                value = _composed(value, node_text(right))
            env.assign(node_text(left), value, keep=augmented)
        elif left.type == "member_expression":
            owner = left.child_by_field_name("object")
            target = self.eval(owner, env) if owner is not None else None
            if isinstance(target, _Fields):
                name = node_text(left.child_by_field_name("property"))
                target.items[name] = merge(target.items.get(name), value) if augmented else value
        elif left.type in {"object_pattern", "array_pattern"}:
            self.bind(left, value, env)
        return value

    def _block(self, node: Node, env: _Env) -> Value:
        inner = _Env(env)
        for child in node.named_children:
            if child.type == "if_statement":
                self._if(child, inner)
            else:
                self.eval(child, inner)
        return None

    def _if(self, node: Node, env: _Env) -> Value:
        condition = node.child_by_field_name("condition")
        consequence = node.child_by_field_name("consequence")
        alternative = node.child_by_field_name("alternative")
        if condition is None:
            return None
        self.eval(condition, env)
        for part, positive in ((consequence, True), (alternative, False)):
            if part is not None:
                branch = _Env(env, branch=True)
                branch.allowed |= self.allowlisted(condition, env, positive)
                self.eval(part, branch)
        # `if (!PERMITIDOS.includes(x)) return` libera x no restante do bloco.
        if consequence is not None and _leaves(consequence):
            env.allowed |= self.allowlisted(condition, env, False)
        return None

    def _conditional(self, node: Node, env: _Env) -> Value:
        inner = _Env(env, branch=True)
        for child in node.named_children:
            self.eval(child, inner)
        return None

    def _for_in(self, node: Node, env: _Env) -> Value:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        body = node.child_by_field_name("body")
        inner = _Env(env, branch=True)
        value = self.eval(right, env) if right is not None else None
        if left is not None:
            self.bind(left, flatten(value), inner)
        if body is not None:
            self.eval(body, inner)
        return None

    def _return(self, node: Node, env: _Env) -> Value:
        for child in node.named_children:
            self.returns.append(self.eval(child, env))
        return None

    def allowlisted(self, condition: Node, env: _Env, positive: bool) -> set[str]:
        """Expressões limitadas a uma lista fixa quando a condição tem este resultado."""
        condition = unwrap(condition)
        if condition.type == "unary_expression":
            operand = condition.child_by_field_name("argument")
            if operand is None or node_text(condition.child_by_field_name("operator")) != "!":
                return set()
            return self.allowlisted(operand, env, not positive)
        if condition.type == "binary_expression":
            operator = node_text(condition.child_by_field_name("operator"))
            if operator != ("&&" if positive else "||"):
                return set()
            result: set[str] = set()
            for name in ("left", "right"):
                side = condition.child_by_field_name(name)
                if side is not None:
                    result |= self.allowlisted(side, env, positive)
            return result
        if condition.type != "call_expression" or not positive:
            return set()
        function = condition.child_by_field_name("function")
        items = arguments(condition)
        if function is None or function.type != "member_expression" or len(items) != 1:
            return set()
        owner = function.child_by_field_name("object")
        if (
            owner is None
            or node_text(function.child_by_field_name("property")) not in {"includes", "has"}
            or flatten(self.eval(owner, env)) is not None
            or not is_fixed_list(self.project, self.file, owner)
        ):
            return set()
        return {_path(unwrap(items[0]))}

    # Chamadas -------------------------------------------------------------------

    def _call(self, node: Node, env: _Env) -> Value:
        callee = node.child_by_field_name("function")
        if callee is None:
            return None
        template = node.child_by_field_name("arguments")
        if template is not None and template.type == "template_string":
            value = self.eval(template, env)
            # Nas bibliotecas de SQL, o template marcado envia valores como parâmetros.
            return None if node_text(callee) in _SQL_TAGS else value

        owner_node = (
            callee.child_by_field_name("object") if callee.type == "member_expression" else None
        )
        method = node_text(callee.child_by_field_name("property")) if owner_node else ""
        owner = self.eval(owner_node, env) if owner_node is not None else None
        carried = flatten(owner)
        items = arguments(node)
        target = self.project.function(self.file, callee)
        values: list[Value] = []
        for item in items:
            if item.type in FUNCTIONS and target is None:
                values.append(self.callback(item, carried, env))
            elif item.type == "spread_element" and item.named_children:
                values.append(flatten(self.eval(item.named_children[0], env)))
            else:
                values.append(self.eval(item, env))

        self._destination(node, callee, values)
        if target is not None:
            place = self.at(node)
            stepped = [
                _update(value, lambda taint: replace(taint, steps=_step(taint.steps, place)))
                for value in values
            ]
            return self.tracer.call(target, stepped, self.depth + 1)

        if hit := self._sink(callee, owner_node, method, items, values):
            self.tracer.report(hit[0], hit[1], self.at(node))
        return self._result(node, callee, owner_node, method, owner, values, env)

    def _destination(self, node: Node, callee: Node, values: Iterable[Value]) -> None:
        if self.depth:
            return
        base = callee
        while base.type == "member_expression":
            inner = base.child_by_field_name("object")
            if inner is None:
                return
            base = inner
        module = self.project.module(self.file)
        target = module.imports.get(node_text(base)) if module else None
        if target and any(
            (taint := flatten(value)) is not None and taint.origin == "request.body"
            for value in values
        ):
            self.tracer.destinations[(self.at(node), mask_text(target[0]))] = None

    def _sink(
        self, callee: Node, owner: Node | None, method: str, items: list[Node], values: list[Value]
    ) -> tuple[str, Taint] | None:
        first = values[0] if values else None
        taint = flatten(first)
        package = self.project.package(self.file, callee)
        if package is not None and package[0] == "child_process":
            if package[1] not in _SHELL_TEXT | _SHELL_FILE:
                return None
            if taint is None and package[1] in _SHELL_FILE and len(values) > 1:
                # Argumentos em lista são seguros, salvo quando passam por um shell.
                options = " ".join(node_text(item) for item in items[1:] if item.type == "object")
                if re.search(r"\bshell\s*:(?!\s*false\b)", options):
                    taint = flatten(values[1])
            return ("request-to-shell", taint) if taint is not None else None
        if owner is None:
            if node_text(callee) == "eval" and taint is not None:
                return "request-to-eval", taint
            return None
        if method in _SQL_RAW_METHODS and taint is not None:
            return "request-to-sql", taint
        if method in _SQL_TEXT_METHODS:
            if isinstance(first, _Fields):
                text = merge(first.items.get("text"), first.items.get("sql"))
                taint = flatten(text)
            if taint is not None and taint.sql:
                return "request-to-sql", taint
        if (
            method == "send"
            and isinstance(first, Taint)
            and not first.html_safe
            and "text/html" in node_text(owner)
        ):
            return "request-to-html", first
        return None

    def _result(
        self,
        node: Node,
        callee: Node,
        owner_node: Node | None,
        method: str,
        owner: Value,
        values: list[Value],
        env: _Env,
    ) -> Value:
        """Valor devolvido por uma chamada que não leva a uma função do projeto."""
        name = node_text(callee)
        parsed = None
        schema = owner_node
        if method in PARSE_NAMES and node_text(owner_node) != "JSON" and values:
            parsed = values[0]
        elif name in PARSE_NAMES and len(values) > 1:
            parsed, schema = values[1], arguments(node)[0]
        if parsed is not None:
            taint = flatten(parsed)
            if taint is not None and taint.origin == "request.body":
                self.tracer.validation = self.tracer.validation or self.at(node)
            accepted = _update(parsed, lambda item: replace(item, validated=True))
            closed = closed_fields(self.project, self.file, schema) if schema else frozenset()
            if not closed:
                return accepted
            narrowed = _narrowed(accepted, closed)
            if not method.startswith("safeParse"):
                return narrowed
            return _Fields({"data": narrowed}, flatten(accepted))
        if name == "DOMPurify.sanitize" and values:
            return _update(values[0], lambda item: replace(item, html_safe=True))
        if name in _PASS_THROUGH:
            result: Taint | None = None
            for value in values:
                result = _merge_taint(result, flatten(value))
            return result
        if owner_node is None:
            return None
        if method in {"push", "unshift"} and owner_node.type == "identifier":
            for value in values:
                env.assign(node_text(owner_node), _Fields(rest=flatten(value)), keep=True)
            return None
        carried = flatten(owner)
        if carried is None:
            return None
        if isinstance(owner, _Fields) and method not in _JOINING_METHODS:
            return None
        return None if method in _NEUTRAL_METHODS else carried


def _narrowed(value: Value, closed: frozenset[str]) -> _Fields:
    """Objeto validado: os campos de valores fechados deixam de carregar a entrada."""
    known: dict[str, Value] = dict(value.items) if isinstance(value, _Fields) else {}
    rest = value.rest if isinstance(value, _Fields) else value
    return _Fields(known | dict.fromkeys(closed), rest)


def _step(steps: tuple[Location, ...], place: Location) -> tuple[Location, ...]:
    return steps if steps and steps[-1] == place else (*steps, place)


def _path(node: Node) -> str:
    return re.sub(r"\s|\?(?=\.)", "", node_text(node))


def _composed(taint: Taint | None, text: str) -> Taint | None:
    if taint is None or not _SQL_FRAGMENT.search(text):
        return taint
    return replace(taint, sql=True)


def _leaves(node: Node) -> bool:
    exits = {"return_statement", "throw_statement", "continue_statement"}
    if node.type in exits:
        return True
    return node.type == "statement_block" and any(
        child.type in exits for child in node.named_children
    )


_Handler = Callable[[_Frame, Node, _Env], Value]
_HANDLERS: dict[str, _Handler] = {
    "identifier": _Frame._name,
    "member_expression": _Frame._member_expression,
    "subscript_expression": _Frame._subscript,
    "template_string": _Frame._template,
    "binary_expression": _Frame._binary,
    "ternary_expression": _Frame._ternary,
    "object": _Frame._object,
    "array": _Frame._array,
    "parenthesized_expression": _Frame._inner,
    "await_expression": _Frame._inner,
    "as_expression": _Frame._inner,
    "satisfies_expression": _Frame._inner,
    "non_null_expression": _Frame._inner,
    "new_expression": _Frame._new,
    "variable_declarator": _Frame._declarator,
    "assignment_expression": _Frame._assignment,
    "augmented_assignment_expression": _Frame._assignment,
    "statement_block": _Frame._block,
    "if_statement": _Frame._if,
    "switch_statement": _Frame._conditional,
    "catch_clause": _Frame._conditional,
    "while_statement": _Frame._conditional,
    "for_statement": _Frame._conditional,
    "for_in_statement": _Frame._for_in,
    "return_statement": _Frame._return,
    "call_expression": _Frame._call,
}


def trace_route(
    project: ScriptProject, file: str, handler: Node | None, validated: frozenset[str]
) -> RouteFlow:
    """Acompanha as entradas de uma rota a partir do handler."""
    target = project.handler(file, handler) if handler is not None else None
    if target is None:
        return RouteFlow("unresolved")
    tracer = _Tracer(project, validated)
    try:
        tracer.call(target, [_REQUEST], 0)
    except (RecursionError, _LimitReached):
        # O que já foi encontrado vale; o restante da rota fica declarado como parcial.
        tracer.partial = True
    return RouteFlow(
        "partial" if tracer.partial else "followed",
        tuple(tracer.flows.values()),
        tracer.body,
        tracer.validation,
        tuple(tracer.destinations),
    )


_FLOW_TITLES = {
    "request-to-sql": "Entrada da requisição chega ao texto de uma consulta SQL",
    "request-to-shell": "Entrada da requisição chega a um comando do sistema",
    "request-to-eval": "Entrada da requisição é avaliada como código",
    "request-to-html": "Entrada da requisição é devolvida como HTML sem sanitização",
}
FLOW_RULES = frozenset(_FLOW_TITLES)


def flow_findings(routes: Iterable[tuple[str, tuple[Flow, ...]]]) -> list[Finding]:
    """Um achado por operação sensível, mesmo quando várias rotas chegam a ela."""
    grouped: dict[tuple[str, Location], list[tuple[str, Flow]]] = {}
    for label, flows in routes:
        for flow in flows:
            grouped.setdefault((flow.rule, flow.steps[-1]), []).append((label, flow))
    findings = []
    for (rule, sink), entries in grouped.items():
        # A rota sem validação reconhecida é a que define a severidade.
        label, flow = min(entries, key=lambda item: item[1].validated)
        path = " → ".join(f"{step.file}:{step.line}" for step in flow.steps)
        evidence = f"{flow.origin} em {label}: {path}."
        if flow.validated:
            evidence += " Há validação de formato no caminho; confirme se ela restringe o conteúdo."
        if len(entries) > 1:
            evidence += f" Outras {len(entries) - 1} rota(s) chegam ao mesmo ponto."
        findings.append(
            Finding(
                id=f"{SOURCE}:{rule}:{sink.file}:{sink.line}",
                analyzer=Analyzer.SECURITY,
                rule=rule,
                title=_FLOW_TITLES[rule],
                file=sink.file,
                line=sink.line,
                evidence=evidence,
                fingerprint=content_fingerprint(f"{rule}\0{label}\0{flow.origin}"),
                source=SOURCE,
                raw_severity=Severity.MEDIUM if flow.validated else Severity.HIGH,
            )
        )
    return findings
