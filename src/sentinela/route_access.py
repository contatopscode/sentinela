"""Procura controles de acesso na rota Fastify e nos contextos de que ela herda hooks.

No Fastify, hooks valem para o contexto em que foram declarados e para os plugins
registrados nele; um plugin só altera o contexto de quem o registra quando usa
`fastify-plugin`. O resultado descreve o que o código mostra: um controle
identificado não prova que a regra de negócio está correta.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field, replace
from enum import StrEnum

from tree_sitter import Node

from sentinela.masking import mask_text
from sentinela.script_project import Definition, ScriptProject, bound_names, parameters, unwrap
from sentinela.script_syntax import (
    FUNCTIONS,
    Location,
    arguments,
    literal,
    location,
    node_text,
    walk,
)

HOOKS = ("onRequest", "preParsing", "preValidation", "preHandler")
_AUTH_NAME = re.compile(
    r"auth|jwt|session|permission|role|guard|login|token|acl|policy|protect", re.IGNORECASE
)
_AUTHN_ERROR = re.compile(r"unauthorized|unauthenticated", re.IGNORECASE)
_AUTHZ_ERROR = re.compile(r"forbidden", re.IGNORECASE)
_STATUS_CALLS = {"code", "status", "sendStatus", "createError"}
_REQUEST_FIELDS = {
    *("body", "query", "params", "headers", "cookies", "log", "id", "ip", "ips", "raw", "url"),
    *("method", "hostname", "host", "protocol", "routeOptions", "server", "socket", "is404"),
    *("originalUrl", "port"),
}
_MAX_DEPTH = 3
_MAX_PATHS = 64


class AccessState(StrEnum):
    # O código contém uma recusa (401/403) ou a verificação de um JWT.
    IDENTIFIED = "identified"
    # Só o nome do hook ou do pacote sugere controle.
    NAMED = "named"
    # Algo no caminho da rota não pôde ser resolvido.
    UNKNOWN = "unknown"
    # O caminho foi lido por inteiro e nenhum controle apareceu.
    ABSENT = "absent"


_RANK = {
    AccessState.ABSENT: 0,
    AccessState.UNKNOWN: 1,
    AccessState.NAMED: 2,
    AccessState.IDENTIFIED: 3,
}


@dataclass(frozen=True)
class Access:
    state: AccessState = AccessState.UNKNOWN
    authentication: Location | None = None
    authorization: Location | None = None
    # O handler lê algo como `request.user` ou entrega a requisição inteira adiante.
    uses_identity: bool = False


@dataclass(frozen=True)
class _Signal:
    authentication: Location | None = None
    authorization: Location | None = None
    named: bool = False
    unknown: bool = False

    def __or__(self, other: _Signal) -> _Signal:
        return _Signal(
            self.authentication or other.authentication,
            self.authorization or other.authorization,
            self.named or other.named,
            self.unknown or other.unknown,
        )

    @property
    def state(self) -> AccessState:
        if self.authentication or self.authorization:
            return AccessState.IDENTIFIED
        if self.named:
            return AccessState.NAMED
        return AccessState.UNKNOWN if self.unknown else AccessState.ABSENT


_Key = tuple[str, int, str]


@dataclass
class _Scope:
    file: str
    node: Node
    name: str
    root: bool
    hooks: list[Node] = field(default_factory=list)
    # Contextos que compartilham os hooks com este (fastify-plugin ou chamada direta).
    shared: list[_Key] = field(default_factory=list)
    parents: list[_Key] = field(default_factory=list)
    signal: _Signal = field(default_factory=_Signal)


class RouteAccess:
    def __init__(self, project: ScriptProject, receivers: dict[str, set[tuple[Node, str]]]) -> None:
        self.project = project
        self.receivers = {
            file: {(node.id, name) for node, name in items} for file, items in receivers.items()
        }
        self.scopes: dict[_Key, _Scope] = {}
        self.decorators: dict[str, list[tuple[_Key, Node]]] = defaultdict(list)
        self._pending: list[_Key] = []
        for file, items in receivers.items():
            for node, name in items:
                self._scope(file, node, name)
        while self._pending:
            self._index(self.scopes[self._pending.pop()])

    def _scope(self, file: str, node: Node, name: str) -> _Key:
        key = (file, node.id, name)
        if key not in self.scopes:
            # Uma instância criada por `fastify()` não herda de ninguém.
            self.scopes[key] = _Scope(file, node, name, node.type not in FUNCTIONS)
            self._pending.append(key)
        return key

    def _owner(self, file: str, node: Node, name: str) -> int | None:
        """Contexto a que o nome se refere, respeitando parâmetros que o encobrem."""
        known = self.receivers.get(file, set())
        parent = node.parent
        while parent is not None:
            if (parent.id, name) in known:
                return parent.id
            if parent.type in FUNCTIONS and any(
                name in bound_names(item) for item in parameters(parent)
            ):
                return parent.id
            parent = parent.parent
        return None

    def _index(self, scope: _Scope) -> None:
        key = (scope.file, scope.node.id, scope.name)
        for call in walk(scope.node):
            if call.type != "call_expression":
                continue
            function = call.child_by_field_name("function")
            items = arguments(call)
            if function is None or not items:
                continue
            if function.type == "member_expression":
                receiver = _receiver(function)
                if receiver != scope.name or self._owner(scope.file, call, receiver) != key[1]:
                    continue
                self._operation(
                    scope, key, node_text(function.child_by_field_name("property")), items
                )
            elif function.type == "identifier":
                index = next(
                    (
                        position
                        for position, item in enumerate(items)
                        if item.type == "identifier" and node_text(item) == scope.name
                    ),
                    None,
                )
                if index is None or self._owner(scope.file, call, scope.name) != key[1]:
                    continue
                target = self.project.function(scope.file, function)
                if target is not None:
                    self._attach(key, target, index, shared=True)

    def _operation(self, scope: _Scope, key: _Key, operation: str, items: list[Node]) -> None:
        if operation == "addHook" and len(items) > 1:
            name = literal(items[0])
            if name in HOOKS:
                scope.hooks.append(items[1])
            elif name in {"onRoute", "onRegister"} or name is None:
                # Podem acrescentar hooks às rotas em tempo de execução.
                scope.signal |= _Signal(unknown=True)
        elif operation == "decorate" and len(items) > 1:
            if name := literal(items[0]):
                self.decorators[name].append((key, items[1]))
        elif operation == "register":
            target = self.project.function(scope.file, items[0])
            if target is not None:
                self._attach(key, target, 0, shared=target.shared)
                return
            package = self.project.package(scope.file, items[0])
            if package is None or package[0] == "@fastify/autoload":
                scope.signal |= _Signal(unknown=True)
            elif package[0] in {"@fastify/bearer-auth"}:
                scope.signal |= _Signal(named=True)
            elif not package[0].startswith("@fastify/"):
                scope.signal |= _Signal(named=bool(_AUTH_NAME.search(package[0])), unknown=True)

    def _attach(self, parent: _Key, target: Definition, index: int, *, shared: bool) -> None:
        patterns = parameters(target.node)
        if index >= len(patterns) or patterns[index].type != "identifier":
            return
        child = self._scope(target.file, target.node, node_text(patterns[index]))
        if child == parent:
            return
        self.scopes[child].parents.append(parent)
        if shared:
            self.scopes[parent].shared.append(child)

    # Avaliação ------------------------------------------------------------------

    def _context(self, key: _Key, seen: frozenset[_Key]) -> _Signal:
        """Hooks declarados no contexto e nos plugins que o compartilham."""
        scope = self.scopes[key]
        result = scope.signal
        for hook in scope.hooks:
            result |= self._hook(scope.file, hook)
        for child in scope.shared:
            if child not in seen:
                result |= self._context(child, seen | {child})
        return result

    def _paths(self, key: _Key, seen: frozenset[_Key]) -> list[_Signal]:
        """Um sinal por caminho de registro até uma instância do Fastify."""
        scope = self.scopes[key]
        own = self._context(key, frozenset({key}))
        if scope.root:
            return [own]
        parents = [parent for parent in scope.parents if parent not in seen]
        if not parents:
            return [own | _Signal(unknown=True)]
        return [
            own | inherited
            for parent in parents
            for inherited in self._paths(parent, seen | {parent})
        ][:_MAX_PATHS]

    def _decorated(self, file: str, node: Node) -> list[tuple[_Key, Node]]:
        """Definições do decorator visíveis na instância que o usa, sem as de irmãos."""
        name = node_text(node.child_by_field_name("property"))
        receiver = _receiver(node)
        start = (file, self._owner(file, node, receiver) or 0, receiver)
        if name not in self.decorators or start not in self.scopes:
            return []
        visible: set[_Key] = set()
        contexts = [start]
        ancestors: set[_Key] = set()
        while contexts:
            context = contexts.pop()
            if context in ancestors:
                continue
            ancestors.add(context)
            contexts.extend(self.scopes[context].parents)
            shared = [context]
            while shared:
                key = shared.pop()
                if key not in visible:
                    visible.add(key)
                    shared.extend(self.scopes[key].shared)
        return [item for item in self.decorators[name] if item[0] in visible]

    def route(
        self, file: str, call: Node, options: dict[str, Node], handler: Node | None
    ) -> Access:
        function = call.child_by_field_name("function")
        receiver = _receiver(function) if function is not None else ""
        owner = self._owner(file, call, receiver)
        key = (file, owner or 0, receiver)
        local = _Signal()
        for name in HOOKS:
            if name in options:
                local |= self._hook(file, options[name])
        target = self.project.handler(file, handler) if handler is not None else None
        if target is None:
            local |= _Signal(unknown=True)
        else:
            # Dentro do handler só conta a recusa explícita, não o nome das chamadas.
            local |= replace(self._body(target, 0), named=False)
        paths = (
            self._paths(key, frozenset({key})) if key in self.scopes else [_Signal(unknown=True)]
        )
        # Registrada mais de uma vez, a rota vale pelo caminho menos protegido.
        worst = min((local | path for path in paths), key=lambda item: _RANK[item.state])
        return Access(
            worst.state,
            _masked(worst.authentication),
            _masked(worst.authorization),
            target is None or _uses_identity(target.node),
        )

    def _hook(self, file: str, node: Node, depth: int = 0) -> _Signal:
        node = unwrap(node)
        if node.type == "array":
            result = _Signal()
            for item in node.named_children:
                result |= self._hook(file, item, depth)
            return result
        if depth > _MAX_DEPTH:
            return _Signal(unknown=True)
        target = self.project.function(file, node)
        if target is not None:
            return self._body(target, 0)
        if node.type == "member_expression":
            found = [
                self._hook(key[0], value, depth + 1) for key, value in self._decorated(file, node)
            ]
            if found:
                # Mais de uma definição ao alcance depende do registro: vale a menos protegida.
                return min(found, key=lambda item: _RANK[item.state])
        if node.type == "call_expression":
            callee = node.child_by_field_name("function")
            factory = self.project.function(file, callee) if callee is not None else None
            if factory is not None:
                return self._body(factory, 0)
            result = _Signal()
            for item in arguments(node):
                if item.type in {"array", "member_expression", *FUNCTIONS}:
                    result |= self._hook(file, item, depth + 1)
            if result.state is AccessState.IDENTIFIED:
                return result
        return _Signal(named=bool(_AUTH_NAME.search(node_text(node)[:200])), unknown=True)

    def _body(self, target: Definition, depth: int) -> _Signal:
        """Recusas explícitas no corpo da função e nas funções do projeto que ela chama."""
        result = _Signal()
        received = {node_text(item) for item in parameters(target.node)}
        for node in walk(target.node):
            if node.type in {"call_expression", "new_expression", "pair"}:
                kind = _refusal(node)
                if kind == 401:
                    result |= _Signal(authentication=location(target.file, node))
                elif kind == 403:
                    result |= _Signal(authorization=location(target.file, node))
                elif node.type == "call_expression":
                    callee = node.child_by_field_name("function")
                    inner = self.project.function(target.file, callee) if callee else None
                    if inner is not None and inner.node != target.node:
                        result |= (
                            self._body(inner, depth + 1)
                            if depth < _MAX_DEPTH
                            else _Signal(unknown=True)
                        )
                    elif inner is None and callee is not None:
                        # Quem recebe a requisição inteira pode recusá-la fora do alcance.
                        result |= _Signal(
                            named=bool(_AUTH_NAME.search(node_text(callee)[:200])),
                            unknown=any(node_text(item) in received for item in arguments(node)),
                        )
        return result


def _receiver(function: Node) -> str:
    owner = function.child_by_field_name("object")
    return node_text(owner) if owner is not None and owner.type == "identifier" else ""


def _refusal(node: Node) -> int | None:
    """401 para autenticação, 403 para autorização, None para o restante."""
    if node.type == "pair":
        key = node_text(node.child_by_field_name("key"))
        value = node_text(node.child_by_field_name("value"))
        return int(value) if key in {"statusCode", "status"} and value in {"401", "403"} else None
    if node.type == "new_expression":
        name = node_text(node.child_by_field_name("constructor"))
    else:
        function = node.child_by_field_name("function")
        if function is None:
            return None
        name = node_text(function.child_by_field_name("property")) or node_text(function)
        owner = node_text(function.child_by_field_name("object"))
        if name == "jwtVerify" or (name == "verify" and re.search("jwt", owner, re.IGNORECASE)):
            return 401
        items = arguments(node)
        if name in _STATUS_CALLS and items and node_text(items[0]) in {"401", "403"}:
            return int(node_text(items[0]))
        if function.type not in {"identifier", "member_expression"}:
            return None
    if _AUTHZ_ERROR.search(name):
        return 403
    return 401 if _AUTHN_ERROR.search(name) else None


def _uses_identity(handler: Node) -> bool:
    patterns = parameters(handler)
    if not patterns:
        return False
    first = patterns[0]
    if first.type == "object_pattern":
        return bool(bound_names(first) - _REQUEST_FIELDS)
    name = node_text(first)
    body = handler.child_by_field_name("body")
    for node in walk(body) if body is not None else ():
        if node.type != "identifier" or node_text(node) != name or node.parent is None:
            continue
        parent = node.parent
        if parent.type != "member_expression":
            # Desestruturada ou entregue inteira a outra função: não dá para descartar.
            return True
        if node_text(parent.child_by_field_name("property")) not in _REQUEST_FIELDS:
            return True
    return False


def _masked(place: Location | None) -> Location | None:
    return Location(mask_text(place.file), place.line) if place is not None else None
