"""Leitura sintática de JavaScript e TypeScript, sem executar o código."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from tree_sitter import Language, Node, Parser
from tree_sitter_typescript import language_tsx, language_typescript

FUNCTIONS = {
    "arrow_function",
    "function_expression",
    "function_declaration",
    "generator_function",
    "generator_function_declaration",
    "method_definition",
}
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|e2e|tests-e2e)/|\.(test|spec|e2e)\.[cm]?[jt]sx?$")


@dataclass(frozen=True)
class Location:
    file: str
    line: int


def walk(node: Node) -> Iterator[Node]:
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(current.named_children))


def node_text(node: Node | None) -> str:
    return node.text.decode("utf-8", errors="replace") if node and node.text else ""


def literal(node: Node | None) -> str | None:
    if node is None or node.type != "string":
        return None
    # Literais com escape ficam como dinâmicos para não exibir um caminho incorreto.
    if any(child.type != "string_fragment" for child in node.named_children):
        return None
    return node_text(node)[1:-1]


def properties(node: Node | None) -> dict[str, Node]:
    if node is None or node.type != "object":
        return {}
    result: dict[str, Node] = {}
    for member in node.named_children:
        if member.type == "shorthand_property_identifier":
            result[node_text(member)] = member
        elif member.type == "method_definition":
            result[node_text(member.child_by_field_name("name"))] = member
        elif member.type == "pair":
            key = member.child_by_field_name("key")
            value = member.child_by_field_name("value")
            if key and value:
                name = literal(key) if key.type == "string" else node_text(key)
                if name is not None:
                    result[name] = value
    return result


def local_import(file: str, specifier: str, paths: set[str]) -> str | None:
    stem = posixpath.normpath(posixpath.join(posixpath.dirname(file), specifier))
    base, ext = posixpath.splitext(stem)
    candidates = [stem]
    if ext in {".js", ".jsx", ".mjs", ".cjs"}:
        candidates.extend(f"{base}{suffix}" for suffix in (".ts", ".tsx", ".mts", ".cts"))
    elif not ext:
        candidates.extend(
            stem + suffix for suffix in (".ts", ".tsx", ".js", ".jsx", "/index.ts", "/index.js")
        )
    return next((candidate for candidate in candidates if candidate in paths), None)


def first_parameter(function: Node) -> Node | None:
    parameters = function.child_by_field_name("parameters")
    if parameters and parameters.named_children:
        return parameters.named_children[0].child_by_field_name("pattern")
    return function.child_by_field_name("parameter")


def _tagged_template_types(root: Node) -> Iterator[Node]:
    """Identifica só o falso `!` ausente antes de templates com argumentos de tipo."""
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type == "call_expression":
            function = node.child_by_field_name("function")
            arguments = node.child_by_field_name("arguments")
            if (
                function is not None
                and function.type == "non_null_expression"
                and arguments is not None
                and arguments.type == "template_string"
                and any(child.type == "!" and child.is_missing for child in function.children)
            ):
                for child in function.named_children:
                    if child.type == "instantiation_expression" and not child.has_error:
                        types = child.child_by_field_name("type_arguments")
                        if types is not None:
                            yield types
        pending.extend(child for child in node.named_children if child.has_error)


def _parse_script(parser: Parser, data: bytes) -> Node:
    root = parser.parse(data).root_node
    if not root.has_error:
        return root
    types = list(_tagged_template_types(root))
    if not types:
        return root

    # Argumentos de tipo do template não participam do mapa estático de rotas.
    # Substituí-los por espaços preserva bytes, linhas e a fonte em disco.
    normalized = bytearray(data)
    for node in types:
        start, end = node.start_byte, node.end_byte
        normalized[start:end] = bytes(
            byte if byte in (10, 13) else 32 for byte in normalized[start:end]
        )
    return parser.parse(bytes(normalized)).root_node


def script_parsers() -> dict[bool, Parser]:
    """Parsers de TypeScript (False) e de arquivos com JSX (True)."""
    return {False: Parser(Language(language_typescript())), True: Parser(Language(language_tsx()))}


def parse_file(path: Path, parsers: dict[bool, Parser], limit: int) -> Node | None:
    try:
        with path.open("rb") as source:
            data = source.read(limit + 1)
    except OSError:
        return None
    if len(data) > limit:
        return None
    return _parse_script(parsers[path.suffix in {".tsx", ".jsx"}], data)


def location(file: str, node: Node) -> Location:
    return Location(file, node.start_point.row + 1)


def arguments(call: Node) -> list[Node]:
    """Argumentos da chamada; vazio em template marcado, que não usa parênteses."""
    items = call.child_by_field_name("arguments")
    if items is None or items.type != "arguments":
        return []
    return [child for child in items.named_children if child.type != "comment"]
