"""Mapa estático de rotas Fastify: contrato de entrada, controle de acesso e fluxo de dados."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field, replace

from tree_sitter import Node

from sentinela.collector import AnalysisContext
from sentinela.masking import mask_text
from sentinela.models import Finding
from sentinela.request_flow import PARSE_NAMES, Flow, flow_findings, trace_route
from sentinela.route_access import Access, RouteAccess
from sentinela.script_project import ScriptProject
from sentinela.script_syntax import (
    TEST_PATH,
    Location,
    first_parameter,
    literal,
    local_import,
    node_text,
    properties,
    walk,
)

_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ALL"}
_BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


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
    body_destinations: tuple[tuple[Location, str], ...] = ()
    access: Access = field(default_factory=Access)
    flows: tuple[Flow, ...] = ()
    # "followed", "partial" (limite atingido) ou "unresolved" (handler não localizado).
    flow_status: str = "unresolved"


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


@dataclass(frozen=True)
class _RouteSource:
    call: Node
    options: dict[str, Node]
    handler: Node | None


@dataclass
class _ModuleScan:
    imports: set[str] = field(default_factory=set)
    routes: list[Route] = field(default_factory=list)
    sources: list[_RouteSource] = field(default_factory=list)
    receivers: set[tuple[Node, str]] = field(default_factory=set)
    registrations: list[tuple[str, Registration]] = field(default_factory=list)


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
        source = literal(node.child_by_field_name("source")) or ""
        clause = next(
            (child for child in node.named_children if child.type == "import_clause"), None
        )
        if clause is None:
            continue
        target = local_import(file, source, paths) if source.startswith(".") else None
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
                param = first_parameter(value)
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
            node_text(function.child_by_field_name("property")) in PARSE_NAMES and owner != "JSON"
        )
    # Auxiliar `parse(schema, req.body)`: exige o esquema antes do corpo, para não
    # confundir com `parse(req.body)` de uma biblioteca de decodificação.
    arguments = call.child_by_field_name("arguments")
    if node_text(function) not in PARSE_NAMES or arguments is None:
        return False
    return any(_reads_body(item, request) for item in arguments.named_children[1:])


def _body_signal(handler: Node | None, file: str) -> tuple[Location | None, Location | None]:
    if handler is None or handler.type not in {
        "arrow_function",
        "function_expression",
        "method_definition",
    }:
        return None, None
    parameter = first_parameter(handler)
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


def _route(
    call: Node, operation: str, args: list[Node], file: str
) -> tuple[Route, _RouteSource] | None:
    if not args:
        return None
    if operation == "route":
        options = properties(args[0])
        method = options.get("method")
        values = method.named_children if method and method.type == "array" else [method]
        methods = tuple(
            value for item in values if (value := (literal(item) or "").upper()) in _METHODS
        )
        url = literal(options.get("url"))
        handler = options.get("handler")
    elif operation.upper() in _METHODS:
        methods = (operation.upper(),)
        url = literal(args[0])
        options = properties(args[1]) if len(args) > 1 else {}
        handler = options.get("handler") or (args[-1] if len(args) > 1 else None)
    else:
        return None
    if not methods:
        return None
    schema_node = options.get("schema")
    schema = properties(schema_node)
    evidence, validation = (
        _body_signal(handler, file) if set(methods) & _BODY_METHODS else (None, None)
    )
    route = Route(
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
    return route, _RouteSource(call, options, handler)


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
                param = first_parameter(plugin)
                if param and param.type == "identifier":
                    scopes.add((plugin, node_text(param)))
            if target := imports.get(node_text(plugin)):
                options = properties(args[1]) if len(args) > 1 else {}
                prefix = literal(options.get("prefix"))
                scan.registrations.append(
                    (
                        target,
                        Registration(
                            Location(file, call.start_point.row + 1),
                            mask_text(prefix, 240) if prefix else None,
                        ),
                    )
                )
        elif found := _route(call, operation, args, file):
            scan.routes.append(found[0])
            scan.sources.append(found[1])
    scan.receivers = scopes
    return scan


_SCHEMA_INPUTS = {
    "body": "body",
    "querystring": "query",
    "query": "query",
    "params": "params",
    "headers": "headers",
}


def _declared_inputs(route: Route, options: dict[str, Node]) -> frozenset[str]:
    """Entradas com schema na rota; schema referenciado conta para todas."""
    if route.schema_reference:
        return frozenset(_SCHEMA_INPUTS.values())
    schema = properties(options.get("schema"))
    return frozenset(value for name, value in _SCHEMA_INPUTS.items() if name in schema)


def _follow(
    project: ScriptProject, access: RouteAccess, file: str, route: Route, source: _RouteSource
) -> Route:
    flow = trace_route(project, file, source.handler, _declared_inputs(route, source.options))
    try:
        control = access.route(file, source.call, source.options, source.handler)
    except RecursionError:
        control = Access()
    body = flow.body if set(route.methods) & _BODY_METHODS else None
    return replace(
        route,
        body_usage=route.body_usage or body,
        validation_call=route.validation_call or flow.validation,
        body_destinations=flow.destinations,
        access=control,
        flows=flow.flows,
        flow_status=flow.status,
    )


def review_architecture(context: AnalysisContext) -> ArchitectureReview:
    sources = {path.relative_to(context.root).as_posix(): path for path in context.script_files}
    project = ScriptProject(sources, context.max_file_bytes)
    scans: dict[str, _ModuleScan] = {}
    skipped: list[str] = []
    partial: list[str] = []
    registrations: dict[str, list[Registration]] = defaultdict(list)
    for file in sorted(sources):
        root = project.parse(file)
        if root is None:
            skipped.append(mask_text(file))
            continue
        if root.has_error:
            partial.append(mask_text(file))
        scan = _scan(root, file, project.paths)
        if scan.receivers:
            project.keep(file, root)
        scans[file] = scan
        for target, registration in scan.registrations:
            registrations[target].append(registration)
    access = RouteAccess(
        project, {file: scan.receivers for file, scan in scans.items() if scan.receivers}
    )
    modules = tuple(
        Module(
            mask_text(file),
            tuple(map(mask_text, sorted(scan.imports))),
            tuple(
                _follow(project, access, file, route, source)
                for route, source in zip(scan.routes, scan.sources, strict=True)
            ),
            tuple(registrations[file]),
        )
        for file, scan in scans.items()
        if scan.routes
    )
    return ArchitectureReview(
        context.languages, len(scans), tuple(skipped), tuple(partial), modules
    )


def route_label(route: Route) -> str:
    return f"{' / '.join(route.methods)} {route.path or '(rota dinâmica)'}"


def route_flow_findings(review: ArchitectureReview) -> list[Finding]:
    """Achados de fluxo das rotas de produção; rotas montadas em testes ficam fora."""
    return flow_findings(
        (route_label(route), route.flows)
        for module in review.modules
        for route in module.routes
        if route.flows and not TEST_PATH.search(route.origin.file)
    )
