"""Índice sob demanda de imports, exports e funções entre arquivos JavaScript e TypeScript."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from tree_sitter import Node

from sentinela.script_syntax import (
    FUNCTIONS,
    arguments,
    literal,
    local_import,
    node_text,
    parse_file,
    properties,
    script_parsers,
    walk,
)

_WRAPPERS = {
    "parenthesized_expression",
    "as_expression",
    "satisfies_expression",
    "non_null_expression",
    "await_expression",
}
_CLASSES = {"class_declaration", "abstract_class_declaration", "class"}
_VARIABLES = {"lexical_declaration", "variable_declaration"}
_MAX_HOPS = 12
# Métodos que põem valores novos na lista, no conjunto ou no mapa.
_MUTATORS = {"push", "unshift", "splice", "fill", "add", "set"}


@dataclass(frozen=True)
class Definition:
    """Nó de código e o arquivo a que ele pertence."""

    file: str
    node: Node
    # Plugin embrulhado por fastify-plugin compartilha o contexto de quem o registra.
    shared: bool = False


@dataclass
class _Module:
    root: Node
    # Nome local -> (arquivo do projeto, nome exportado); "*" é o módulo inteiro.
    imports: dict[str, tuple[str, str]] = field(default_factory=dict)
    # Nome local -> (pacote externo, nome exportado).
    packages: dict[str, tuple[str, str]] = field(default_factory=dict)
    exports: dict[str, Node] = field(default_factory=dict)
    reexports: dict[str, tuple[str, str]] = field(default_factory=dict)
    stars: list[str] = field(default_factory=list)


def unwrap(node: Node) -> Node:
    while node.type in _WRAPPERS and node.named_children:
        node = node.named_children[0]
    return node


def parameters(function: Node) -> list[Node]:
    """Padrões dos parâmetros, na ordem da assinatura."""
    single = function.child_by_field_name("parameter")
    if single is not None:
        return [single]
    formal = function.child_by_field_name("parameters")
    result = []
    for item in formal.named_children if formal else []:
        pattern = item.child_by_field_name("pattern")
        if pattern is not None:
            result.append(pattern)
    return result


def bound_names(pattern: Node) -> set[str]:
    return {
        node_text(item)
        for item in walk(pattern)
        if item.type in {"identifier", "shorthand_property_identifier_pattern"}
    }


def _declared(scope: Node) -> dict[str, Node | None]:
    """Nomes declarados direto no bloco; None marca nome sem valor resolvível."""
    names: dict[str, Node | None] = {}
    for statement in scope.named_children:
        if statement.type == "export_statement":
            statement = statement.child_by_field_name("declaration") or statement
        name = statement.child_by_field_name("name")
        if name is not None and (
            statement.type in FUNCTIONS
            or statement.type in _CLASSES
            or statement.type == "enum_declaration"
        ):
            names[node_text(name)] = statement
        elif statement.type in _VARIABLES:
            for item in statement.named_children:
                target = item.child_by_field_name("name")
                if item.type != "variable_declarator" or target is None:
                    continue
                if target.type == "identifier":
                    names[node_text(target)] = item.child_by_field_name("value")
                else:
                    names.update(dict.fromkeys(bound_names(target)))
    return names


class ScriptProject:
    """Lê cada arquivo uma vez, só quando alguma rota chega até ele."""

    def __init__(self, sources: dict[str, Path], limit: int) -> None:
        self.sources = sources
        self.paths = set(sources)
        self._limit = limit
        self._parsers = script_parsers()
        self._modules: dict[str, _Module | None] = {}
        self._names: dict[tuple[str, int], dict[str, Node | None]] = {}
        self._changed: dict[str, set[str]] = {}

    def parse(self, file: str) -> Node | None:
        return parse_file(self.sources[file], self._parsers, self._limit)

    def keep(self, file: str, root: Node) -> None:
        """Reaproveita uma árvore já lida em vez de ler o arquivo de novo."""
        if file not in self._modules:
            self._modules[file] = self._index(file, root)

    def module(self, file: str) -> _Module | None:
        if file not in self._modules:
            root = self.parse(file) if file in self.sources else None
            self._modules[file] = self._index(file, root) if root is not None else None
        return self._modules[file]

    def changed_names(self, file: str) -> set[str]:
        """Nomes cujo conteúdo o arquivo altera depois de declarado, direto ou por apelido."""
        if file not in self._changed:
            module = self.module(file)
            self._changed[file] = _changed_names(module.root) if module else set()
        return self._changed[file]

    def _index(self, file: str, root: Node) -> _Module:
        module = _Module(root)
        for node in root.named_children:
            if node.type not in {"import_statement", "export_statement"}:
                continue
            source = literal(node.child_by_field_name("source"))
            target = (
                local_import(file, source, self.paths)
                if source is not None and source.startswith(".")
                else None
            )
            if node.type == "import_statement":
                for alias, name in _import_names(node):
                    if target is not None:
                        module.imports[alias] = (target, name)
                    elif source is not None:
                        module.packages[alias] = (source.removeprefix("node:"), name)
            else:
                _index_export(module, node, source is not None, target)
        return module

    def _local(self, file: str, start: Node, name: str) -> tuple[bool, Node | None]:
        """Procura o nome do escopo mais interno para fora, respeitando parâmetros."""
        scope = start.parent
        while scope is not None:
            if scope.type in {"statement_block", "program"}:
                key = (file, scope.id)
                if key not in self._names:
                    self._names[key] = _declared(scope)
                if name in self._names[key]:
                    return True, self._names[key][name]
            elif scope.type in FUNCTIONS and any(
                name in bound_names(item) for item in parameters(scope)
            ):
                return True, None
            scope = scope.parent
        return False, None

    def package(self, file: str, node: Node) -> tuple[str, str] | None:
        """(pacote, nome) quando a expressão vem de uma dependência externa."""
        node = unwrap(node)
        module = self.module(file)
        if module is None:
            return None
        if node.type == "identifier":
            found, value = self._local(file, node, node_text(node))
            if not found:
                return module.packages.get(node_text(node))
            if value is not None and value.type == "call_expression":
                # `const run = promisify(exec)` continua sendo o exec original.
                wrapper = node_text(value.child_by_field_name("function"))
                items = arguments(value)
                if wrapper in {"promisify", "util.promisify"} and items:
                    return self.package(file, items[0])
            return None
        if node.type == "member_expression":
            owner = node.child_by_field_name("object")
            origin = self.package(file, owner) if owner is not None else None
            if origin is not None and origin[1] in {"*", "default"}:
                return origin[0], node_text(node.child_by_field_name("property"))
        return None

    def function(self, file: str, node: Node) -> Definition | None:
        definition = self.definition(file, node)
        return definition if definition and definition.node.type in FUNCTIONS else None

    def handler(self, file: str, node: Node) -> Definition | None:
        """Função da rota, inclusive quando um utilitário externo a embrulha."""
        found = self.function(file, node)
        if found is not None or node.type != "call_expression":
            return found
        inline = [item for item in arguments(node) if item.type in FUNCTIONS]
        return Definition(file, inline[0]) if len(inline) == 1 else None

    def definition(self, file: str, node: Node, hops: int = 0) -> Definition | None:
        """Segue nomes, imports, membros e fábricas até o nó que os define."""
        node = unwrap(node)
        module = self.module(file)
        if module is None or hops > _MAX_HOPS:
            return None
        if node.type in {"identifier", "shorthand_property_identifier"}:
            name = node_text(node)
            found, value = self._local(file, node, name)
            if found:
                return self.definition(file, value, hops + 1) if value is not None else None
            if name in module.imports:
                return self.exported(*module.imports[name], hops + 1)
            return None
        if node.type == "member_expression":
            owner = node.child_by_field_name("object")
            name = node_text(node.child_by_field_name("property"))
            return self._member(file, owner, name, hops + 1) if owner is not None else None
        if node.type == "call_expression":
            callee = node.child_by_field_name("function")
            items = arguments(node)
            if callee is None:
                return None
            if callee.type == "import" and items:
                target = local_import(file, literal(items[0]) or "", self.paths)
                return self.exported(target, "default", hops + 1) if target else None
            if (self.package(file, callee) or ("",))[0] == "fastify-plugin" and items:
                inner = self.definition(file, items[0], hops + 1)
                return Definition(inner.file, inner.node, shared=True) if inner else None
        return Definition(file, node)

    def exported(self, file: str, name: str, hops: int = 0) -> Definition | None:
        module = self.module(file)
        if module is None or hops > _MAX_HOPS:
            return None
        if name == "*":
            return Definition(file, module.root)
        if name in module.exports:
            return self.definition(file, module.exports[name], hops + 1)
        if name in module.reexports:
            return self.exported(*module.reexports[name], hops + 1)
        if name != "default":
            for target in module.stars:
                if result := self.exported(target, name, hops + 1):
                    return result
        return None

    def _member(self, file: str, owner: Node, name: str, hops: int) -> Definition | None:
        owner = unwrap(owner)
        if owner.type == "this":
            holder: Node | None = owner
            while holder is not None and holder.type not in _CLASSES:
                holder = holder.parent
            base = Definition(file, holder) if holder is not None else None
        else:
            base = self.definition(file, owner, hops)
        if base is not None and base.node.type == "call_expression":
            base = self._returned_object(base, hops)
        if base is None:
            return None
        if base.node.type == "program":
            return self.exported(base.file, name, hops)
        if base.node.type == "object":
            value = properties(base.node).get(name)
            return self.definition(base.file, value, hops) if value is not None else None
        if base.node.type == "new_expression":
            constructor = base.node.child_by_field_name("constructor")
            if constructor is None:
                return None
            base = self.definition(base.file, constructor, hops)
        if base is None or base.node.type not in _CLASSES:
            return None
        body = base.node.child_by_field_name("body")
        for item in body.named_children if body else []:
            if node_text(item.child_by_field_name("name")) != name:
                continue
            if item.type == "method_definition":
                return Definition(base.file, item)
            value = item.child_by_field_name("value")
            return self.definition(base.file, value, hops) if value is not None else None
        return None

    def _returned_object(self, call: Definition, hops: int) -> Definition | None:
        """Objeto devolvido por uma fábrica do projeto, como `criarServico(banco)`."""
        callee = call.node.child_by_field_name("function")
        factory = self.definition(call.file, callee, hops + 1) if callee is not None else None
        body = factory.node.child_by_field_name("body") if factory else None
        if factory is None or body is None or factory.node.type not in FUNCTIONS:
            return None
        if body.type != "statement_block":
            return self.definition(factory.file, body, hops + 1)
        for statement in body.named_children:
            if statement.type == "return_statement" and statement.named_children:
                return self.definition(factory.file, statement.named_children[0], hops + 1)
        return None


def _last_name(node: Node | None) -> str:
    """`CONFIG.sorts` e `sorts` são reconhecidos pelo último nome."""
    if node is None:
        return ""
    node = unwrap(node)
    if node.type == "member_expression":
        return node_text(node.child_by_field_name("property"))
    return node_text(node) if node.type == "identifier" else ""


def _changed_names(root: Node) -> set[str]:
    changed: set[str] = set()
    aliases: list[tuple[str, str]] = []
    for node in walk(root):
        if node.type == "call_expression":
            function = node.child_by_field_name("function")
            if function is None or function.type != "member_expression":
                continue
            if node_text(function) in {"Object.assign", "Object.defineProperty"}:
                changed.update(_last_name(item) for item in arguments(node)[:1])
            elif node_text(function.child_by_field_name("property")) in _MUTATORS:
                changed.add(_last_name(function.child_by_field_name("object")))
        elif node.type in {"assignment_expression", "augmented_assignment_expression"}:
            left = node.child_by_field_name("left")
            changed.add(_last_name(left))
            if left is not None and left.type in {"member_expression", "subscript_expression"}:
                changed.add(_last_name(left.child_by_field_name("object")))
            aliases.append((_last_name(left), _last_name(node.child_by_field_name("right"))))
        elif node.type == "variable_declarator":
            name = _last_name(node.child_by_field_name("name"))
            aliases.append((name, _last_name(node.child_by_field_name("value"))))
    grew = True
    while grew:
        before = len(changed)
        changed.update(source for alias, source in aliases if alias in changed)
        grew = len(changed) > before
    return changed - {""}


def _import_names(statement: Node) -> Iterator[tuple[str, str]]:
    clause = next((item for item in statement.named_children if item.type == "import_clause"), None)
    for item in walk(clause) if clause is not None else ():
        if item.type == "import_specifier":
            name = node_text(item.child_by_field_name("name"))
            yield node_text(item.child_by_field_name("alias")) or name, name
        elif item.type == "namespace_import":
            yield node_text(item.named_children[0]), "*"
        elif item.type == "identifier" and item.parent == clause:
            yield node_text(item), "default"


def _index_export(module: _Module, node: Node, external: bool, target: str | None) -> None:
    clause = next((item for item in node.named_children if item.type == "export_clause"), None)
    if clause is not None:
        for item in clause.named_children:
            name = item.child_by_field_name("name")
            if name is None:
                continue
            alias = node_text(item.child_by_field_name("alias")) or node_text(name)
            if target is not None:
                module.reexports[alias] = (target, node_text(name))
            elif not external:
                module.exports[alias] = name
        return
    if external:
        if target is not None:
            module.stars.append(target)
        return
    declaration = node.child_by_field_name("declaration")
    if any(child.type == "default" for child in node.children):
        value = declaration or node.child_by_field_name("value")
        if value is not None:
            module.exports["default"] = value
    elif declaration is not None:
        for exported, defined in _declared(node).items():
            if defined is not None:
                module.exports[exported] = defined
