"""Reconhece valores que o código limita a um conjunto fixo ou a um formato inofensivo."""

from __future__ import annotations

from tree_sitter import Node

from sentinela.script_project import Definition, ScriptProject, unwrap
from sentinela.script_syntax import arguments, node_text, properties

_CONSTANTS = {"string", "number", "true", "false", "null"}
_MAX_NESTING = 6
_TYPE_WRAPPERS = {"as_expression", "satisfies_expression", "parenthesized_expression"}

# Tipos do Zod que não aceitam texto livre.
_CLOSED_TYPES = {"number", "int", "bigint", "boolean", "uuid"}
# Encadeamentos que restringem, documentam ou tornam opcional, sem trocar o valor.
_KEEPS_TYPE = {
    *("optional", "nullable", "nullish", "default", "describe", "readonly", "refine"),
    *("min", "max", "length", "nonempty", "int", "positive", "nonnegative", "negative"),
    *("nonpositive", "finite", "safe", "multipleOf", "gt", "gte", "lt", "lte"),
}
_KEEPS_FIELDS = {
    *("strict", "strip", "partial", "required", "passthrough", "loose", "readonly"),
    *("refine", "superRefine", "describe"),
}


def is_fixed_list(project: ScriptProject, file: str, node: Node, depth: int = 0) -> bool:
    """A expressão é uma lista, `Set` ou objeto de constantes escrito no código."""
    definition = project.definition(file, node)
    if (
        definition is None
        or depth > _MAX_NESTING
        or not _is_constant_binding(definition.node)
        or _is_changed(project, file, node, definition)
    ):
        return False
    file, node = definition.file, definition.node
    if node.type in _CONSTANTS:
        return depth > 0
    if node.type == "array":
        return all(is_fixed_list(project, file, item, depth + 1) for item in node.named_children)
    items = arguments(node)
    if node.type == "new_expression":
        name = node_text(node.child_by_field_name("constructor"))
        return (
            name in {"Set", "Map"}
            and len(items) == 1
            and is_fixed_list(project, file, items[0], depth + 1)
        )
    if node.type == "call_expression" and len(items) == 1:
        name = node_text(node.child_by_field_name("function"))
        if name not in {"Object.keys", "Object.values", "Object.freeze"}:
            return False
        if name == "Object.freeze":
            return is_fixed_list(project, file, items[0], depth + 1)
        return _is_fixed_object(project, file, items[0], depth + 1, keys=name == "Object.keys")
    return False


def _is_fixed_object(
    project: ScriptProject, file: str, node: Node, depth: int, *, keys: bool = False
) -> bool:
    """Objeto literal ou `enum` com chaves (e, sem `keys`, valores) escritos no código."""
    target = project.definition(file, node)
    if (
        target is None
        or not _is_constant_binding(target.node)
        or _is_changed(project, file, node, target)
    ):
        return False
    if target.node.type == "enum_declaration":
        body = target.node.child_by_field_name("body")
        values = [item.child_by_field_name("value") for item in body.named_children] if body else []
        return all(item is None or item.type in _CONSTANTS for item in values)
    if target.node.type != "object" or any(
        item.type != "pair" or _computed(item) for item in target.node.named_children
    ):
        return False
    return keys or all(
        is_fixed_list(project, target.file, value, depth + 1)
        for value in properties(target.node).values()
    )


def _computed(pair: Node) -> bool:
    key = pair.child_by_field_name("key")
    return key is None or key.type == "computed_property_name"


def _is_changed(project: ScriptProject, file: str, node: Node, definition: Definition) -> bool:
    """`const` impede trocar a variável, não o conteúdo: `lista.push(x)` ainda vale."""
    node = unwrap(node)
    names = {node_text(node.child_by_field_name("property") or node)}
    parent = definition.node.parent
    while parent is not None and parent.type in _TYPE_WRAPPERS:
        parent = parent.parent
    if parent is not None and parent.type in {"variable_declarator", "pair"}:
        field = "name" if parent.type == "variable_declarator" else "key"
        names.add(node_text(parent.child_by_field_name(field)))
    return any(names & project.changed_names(item) for item in {file, definition.file})


def closed_fields(project: ScriptProject, file: str, schema: Node) -> frozenset[str]:
    """Campos de um `z.object` que só aceitam enumeração, número, booleano ou UUID."""
    chain = _zod_chain(project, file, schema)
    if chain is None or chain[1][0][0] != "object":
        return frozenset()
    file, calls = chain
    fields: dict[str, bool] = {}
    for name, items in calls:
        if name in {"object", "extend"} and items and items[0].type == "object":
            fields.update(
                {
                    key: _is_closed(project, file, value)
                    for key, value in properties(items[0]).items()
                }
            )
            if any(item.type == "spread_element" for item in items[0].named_children):
                return frozenset()
        elif name not in _KEEPS_FIELDS:
            return frozenset()
    return frozenset(name for name, closed in fields.items() if closed)


def _is_closed(project: ScriptProject, file: str, node: Node, depth: int = 0) -> bool:
    chain = _zod_chain(project, file, node)
    if chain is None or depth > _MAX_NESTING:
        return False
    file, ((kind, items), *rest) = chain
    names = {name for name, _ in rest}
    if kind == "string":
        return "uuid" in names and names <= _KEEPS_TYPE | {"uuid"}
    if not names <= _KEEPS_TYPE:
        return False
    if kind == "enum":
        return len(items) == 1 and is_fixed_list(project, file, items[0])
    if kind == "nativeEnum":
        return len(items) == 1 and _is_fixed_object(project, file, items[0], depth)
    if kind == "literal":
        return len(items) == 1 and is_fixed_list(project, file, items[0], 1)
    if kind == "array":
        return len(items) > 0 and _is_closed(project, file, items[0], depth + 1)
    return kind in _CLOSED_TYPES


def _zod_chain(
    project: ScriptProject, file: str, node: Node
) -> tuple[str, list[tuple[str, list[Node]]]] | None:
    """`z.string().uuid()` vira [("string", []), ("uuid", [])], no arquivo que o define."""
    definition = project.definition(file, node)
    if definition is None or not _is_constant_binding(definition.node):
        return None
    file, current = definition.file, definition.node
    calls: list[tuple[str, list[Node]]] = []
    while current.type == "call_expression":
        callee = current.child_by_field_name("function")
        owner = callee.child_by_field_name("object") if callee is not None else None
        if callee is None or owner is None:
            return None
        calls.append((node_text(callee.child_by_field_name("property")), arguments(current)))
        current = unwrap(owner)
    if current.type == "member_expression":
        # `z.coerce.number()` também entrega um número.
        if node_text(current.child_by_field_name("property")) != "coerce":
            return None
        inner = current.child_by_field_name("object")
        if inner is None:
            return None
        current = inner
    if current.type != "identifier" or not calls:
        return None
    package = project.package(file, current)
    if package is not None and package[0].split("/")[0] == "zod":
        return file, calls[::-1]
    # Um esquema guardado em variável e ampliado depois: `base.extend({...})`.
    base = _zod_chain(project, file, current) if package is None else None
    if base is None or base[0] != file:
        return None
    return file, [*base[1], *calls[::-1]]


def _is_constant_binding(node: Node) -> bool:
    """Falso quando o valor inicial pertence a uma variável que pode ser trocada."""
    parent = node.parent
    while parent is not None and parent.type in _TYPE_WRAPPERS:
        parent = parent.parent
    if parent is None or parent.type != "variable_declarator" or parent.parent is None:
        return True
    return node_text(parent.parent.children[0]) == "const"
