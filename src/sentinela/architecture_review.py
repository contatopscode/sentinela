"""Mapa estático de rotas Fastify e revisão do contrato de entrada."""

from __future__ import annotations

import posixpath
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from tree_sitter import Language, Node, Parser
from tree_sitter_typescript import language_tsx, language_typescript

from sentinela.collector import AnalysisContext
from sentinela.masking import mask_text

_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ALL"}
_BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass(frozen=True)
class Location:
    file: str
    line: int


@dataclass(frozen=True)
class Registration:
    source: Location
    prefix: str | None
    kind: str = "register"


@dataclass(frozen=True)
class Route:
    methods: tuple[str, ...]
    path: str | None
    origin: Location
    input_schema: bool
    schema_reference: bool
    local_hooks: bool
    body_usage: Location | None
    validation_call: Location | None


@dataclass(frozen=True)
class Module:
    file: str
    imports: tuple[str, ...]
    routes: tuple[Route, ...]
    registrations: tuple[Registration, ...]


@dataclass(frozen=True)
class ArchitectureReview:
    languages: tuple[str, ...]
    parsed_files: int
    skipped_files: tuple[str, ...]
    partial_files: tuple[str, ...]
    modules: tuple[Module, ...]


@dataclass
class _ModuleScan:
    imports: set[str] = field(default_factory=set)
    routes: list[Route] = field(default_factory=list)
    registrations: list[tuple[str, Registration]] = field(default_factory=list)


def walk(node: Node) -> Iterator[Node]:
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(current.named_children))


def node_text(node: Node | None) -> str:
    return node.text.decode("utf-8", errors="replace") if node and node.text else ""


def _literal(node: Node | None) -> str | None:
    if node is None or node.type != "string":
        return None
    # Literais com escape ficam como dinâmicos para não exibir um caminho incorreto.
    if any(child.type != "string_fragment" for child in node.named_children):
        return None
    return node_text(node)[1:-1]


def _properties(node: Node | None) -> dict[str, Node]:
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
                name = _literal(key) if key.type == "string" else node_text(key)
                if name is not None:
                    result[name] = value
    return result


def _local_import(file: str, specifier: str, paths: set[str]) -> str | None:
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


def _read_imports(
    root: Node, file: str, paths: set[str]
) -> tuple[dict[str, str], set[str], set[str], set[str]]:
    imports: dict[str, str] = {}
    factories: set[str] = set()
    types: set[str] = set()
    plugins: set[str] = set()
    for node in root.named_children:
        if node.type != "import_statement" or node.has_error:
            continue
        source = _literal(node.child_by_field_name("source")) or ""
        clause = next(
            (child for child in node.named_children if child.type == "import_clause"), None
        )
        if clause is None:
            continue
        target = _local_import(file, source, paths) if source.startswith(".") else None
        for item in walk(clause):
            if item.type == "import_specifier":
                name = node_text(item.child_by_field_name("name"))
                alias = node_text(item.child_by_field_name("alias")) or name
                if source == "fastify" and name == "FastifyInstance":
                    types.add(alias)
                if source == "fastify" and name in {"FastifyPluginAsync", "FastifyPluginCallback"}:
                    plugins.add(alias)
                if source == "fastify" and name in {"fastify", "default"}:
                    factories.add(alias)
                if target:
                    imports[alias] = target
            elif item.type == "identifier" and item.parent == clause:
                if source == "fastify":
                    factories.add(node_text(item))
                if target:
                    imports[node_text(item)] = target
    return imports, factories, types, plugins


def _first_parameter(function: Node) -> Node | None:
    parameters = function.child_by_field_name("parameters")
    if parameters and parameters.named_children:
        return parameters.named_children[0].child_by_field_name("pattern")
    return function.child_by_field_name("parameter")


def _receiver_scopes(
    root: Node, factories: set[str], types: set[str], plugins: set[str]
) -> set[tuple[Node, str]]:
    receivers: set[tuple[Node, str]] = set()
    for node in walk(root):
        if node.type in {"required_parameter", "optional_parameter"}:
            annotation = node.child_by_field_name("type")
            parameter = node.child_by_field_name("pattern")
            if (
                annotation
                and parameter
                and parameter.type == "identifier"
                and any(
                    part.type == "type_identifier" and node_text(part) in types
                    for part in walk(annotation)
                )
            ):
                parameters = node.parent
                if parameters and parameters.parent:
                    receivers.add((parameters.parent, node_text(parameter)))
        elif node.type == "variable_declarator":
            value = node.child_by_field_name("value")
            name = node.child_by_field_name("name")
            annotation = node.child_by_field_name("type")
            if (
                value
                and value.type in {"arrow_function", "function_expression"}
                and annotation
                and any(
                    part.type == "type_identifier" and node_text(part) in plugins
                    for part in walk(annotation)
                )
            ):
                param = _first_parameter(value)
                if param and param.type == "identifier":
                    receivers.add((value, node_text(param)))
            if name and name.type == "identifier" and value and value.type == "call_expression":
                if node_text(value.child_by_field_name("function")) not in factories:
                    continue
                scope = node.parent
                while scope and scope.type not in {"statement_block", "program"}:
                    scope = scope.parent
                if scope:
                    receivers.add((scope, node_text(name)))
    return receivers


def _known_receiver(call: Node, receiver: str, scopes: set[tuple[Node, str]]) -> bool:
    parent = call.parent
    while parent:
        if (parent, receiver) in scopes:
            return True
        parent = parent.parent
    return False


_PARSE_NAMES = {"parse", "safeParse", "parseAsync", "safeParseAsync"}


def _reads_body(node: Node, request: str) -> bool:
    return any(
        item.type == "member_expression"
        and node_text(item.child_by_field_name("object")) == request
        and node_text(item.child_by_field_name("property")) == "body"
        for item in walk(node)
    )


def _is_validation(call: Node, request: str) -> bool:
    function = call.child_by_field_name("function")
    if function is None:
        return False
    if function.type == "member_expression":
        owner = node_text(function.child_by_field_name("object"))
        return (
            node_text(function.child_by_field_name("property")) in _PARSE_NAMES and owner != "JSON"
        )
    # Auxiliar `parse(schema, req.body)`: exige o esquema antes do corpo, para não
    # confundir com `parse(req.body)` de uma biblioteca de decodificação.
    arguments = call.child_by_field_name("arguments")
    if node_text(function) not in _PARSE_NAMES or arguments is None:
        return False
    return any(_reads_body(item, request) for item in arguments.named_children[1:])


def _body_signal(handler: Node | None, file: str) -> tuple[Location | None, Location | None]:
    if handler is None or handler.type not in {
        "arrow_function",
        "function_expression",
        "method_definition",
    }:
        return None, None
    parameter = _first_parameter(handler)
    if parameter is None or parameter.type != "identifier":
        return None, None
    body = handler.child_by_field_name("body")
    if body is None:
        return None, None
    evidence: Location | None = None
    validation: Location | None = None
    for node in walk(body):
        if node.type == "member_expression" and (
            node_text(node.child_by_field_name("object")) == node_text(parameter)
            and node_text(node.child_by_field_name("property")) == "body"
        ):
            evidence = evidence or Location(file, node.start_point.row + 1)
        if node.type == "call_expression" and _is_validation(node, node_text(parameter)):
            validation = validation or Location(file, node.start_point.row + 1)
    return evidence, validation


def _route(call: Node, operation: str, args: list[Node], file: str) -> Route | None:
    if not args:
        return None
    if operation == "route":
        options = _properties(args[0])
        method = options.get("method")
        values = method.named_children if method and method.type == "array" else [method]
        methods = tuple(
            value for item in values if (value := (_literal(item) or "").upper()) in _METHODS
        )
        url = _literal(options.get("url"))
        handler = options.get("handler")
    elif operation.upper() in _METHODS:
        methods = (operation.upper(),)
        url = _literal(args[0])
        options = _properties(args[1]) if len(args) > 1 else {}
        handler = options.get("handler") or (args[-1] if len(args) > 1 else None)
    else:
        return None
    if not methods:
        return None
    schema_node = options.get("schema")
    schema = _properties(schema_node)
    evidence, validation = (
        _body_signal(handler, file) if set(methods) & _BODY_METHODS else (None, None)
    )
    return Route(
        methods,
        mask_text(url, 240) if url is not None else None,
        Location(file, call.start_point.row + 1),
        "body" in schema,
        schema_node is not None
        and (
            schema_node.type != "object"
            or any(child.type == "spread_element" for child in schema_node.named_children)
        ),
        bool(options.keys() & {"preValidation", "preHandler", "onRequest"}),
        evidence,
        validation,
    )


def _scan(root: Node, raw_file: str, paths: set[str]) -> _ModuleScan:
    file = mask_text(raw_file)
    imports, factories, types, plugins = _read_imports(root, raw_file, paths)
    scan = _ModuleScan(imports=set(imports.values()))
    if not (factories or types or plugins):
        return scan
    scopes = _receiver_scopes(root, factories, types, plugins)
    for call in walk(root):
        if call.type != "call_expression" or call.has_error:
            continue
        function = call.child_by_field_name("function")
        if function is None:
            continue
        args_node = call.child_by_field_name("arguments")
        if args_node is None:
            continue
        args = [child for child in args_node.named_children if child.type != "comment"]
        if (
            function.type == "identifier"
            and (target := imports.get(node_text(function)))
            and args
            and args[0].type == "identifier"
            and _known_receiver(call, node_text(args[0]), scopes)
        ):
            scan.registrations.append(
                (target, Registration(Location(file, call.start_point.row + 1), None, "call"))
            )
        if function.type != "member_expression":
            continue
        receiver = function.child_by_field_name("object")
        if (
            not receiver
            or receiver.type != "identifier"
            or not _known_receiver(call, node_text(receiver), scopes)
        ):
            continue
        operation = node_text(function.child_by_field_name("property"))
        if operation == "register" and args:
            plugin = args[0]
            if plugin.type in {"arrow_function", "function_expression"}:
                param = _first_parameter(plugin)
                if param and param.type == "identifier":
                    scopes.add((plugin, node_text(param)))
            if target := imports.get(node_text(plugin)):
                options = _properties(args[1]) if len(args) > 1 else {}
                prefix = _literal(options.get("prefix"))
                scan.registrations.append(
                    (
                        target,
                        Registration(
                            Location(file, call.start_point.row + 1),
                            mask_text(prefix, 240) if prefix else None,
                        ),
                    )
                )
        elif route := _route(call, operation, args, file):
            scan.routes.append(route)
    return scan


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


def review_architecture(context: AnalysisContext) -> ArchitectureReview:
    sources = {path.relative_to(context.root).as_posix(): path for path in context.script_files}
    paths = set(sources)
    parsers = script_parsers()
    scans: dict[str, _ModuleScan] = {}
    skipped: list[str] = []
    partial: list[str] = []
    registrations: dict[str, list[Registration]] = defaultdict(list)
    for file, path in sorted(sources.items()):
        root = parse_file(path, parsers, context.max_file_bytes)
        if root is None:
            skipped.append(mask_text(file))
            continue
        if root.has_error:
            partial.append(mask_text(file))
        scan = _scan(root, file, paths)
        scans[file] = scan
        for target, registration in scan.registrations:
            registrations[target].append(registration)
    modules = tuple(
        Module(
            mask_text(file),
            tuple(map(mask_text, sorted(scan.imports))),
            tuple(scan.routes),
            tuple(registrations[file]),
        )
        for file, scan in scans.items()
        if scan.routes
    )
    return ArchitectureReview(
        context.languages, len(scans), tuple(skipped), tuple(partial), modules
    )
