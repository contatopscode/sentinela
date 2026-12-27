from pathlib import Path

from sentinela.architecture_review import Location, review_architecture
from sentinela.collector import collect_context


def test_fastify_pilot_maps_registration_routes_contract_and_imports(tmp_path: Path) -> None:
    (tmp_path / "server.ts").write_text(
        "import Fastify from 'fastify';\n"
        "import orders from './orders.js';\n"
        "const app = Fastify();\n"
        "app.register(orders, {prefix: '/api'});\n",
        encoding="utf-8",
    )
    (tmp_path / "orders.ts").write_text(
        "import type {FastifyPluginAsync as Plugin} from 'fastify';\n"
        "import {apply} from './service.js';\n"
        "const cache = new Map();\n"
        "const plugin: Plugin = async (server) => {\n"
        "  cache.get('/cache');\n"
        "  server.post('/orders', async (req) => apply(req.body));\n"
        "  server.route({method: ['PUT', 'PATCH'], url: '/orders/:id',\n"
        "    schema: {body: contract}, handler(req) { return apply(contract.parse(req.body)); }\n"
        "  });\n"
        "};\n"
        "export default plugin;\n",
        encoding="utf-8",
    )
    (tmp_path / "service.ts").write_text(
        "export function apply(value: unknown) {}", encoding="utf-8"
    )

    result = review_architecture(collect_context(tmp_path))

    assert result.parsed_files == 3
    assert result.skipped_files == result.partial_files == ()
    (module,) = result.modules
    assert module.file == "orders.ts"
    assert module.imports == ("service.ts",)
    (registration,) = module.registrations
    assert registration.source == Location("server.ts", 4)
    assert registration.prefix == "/api"
    first, second = module.routes
    assert first.path == "/orders"
    assert first.body_usage == Location("orders.ts", 6)
    assert first.body_destinations == ((Location("orders.ts", 6), "service.ts"),)
    assert first.validation_call is None
    assert not first.input_schema
    assert second.methods == ("PUT", "PATCH")
    assert second.input_schema
    assert second.validation_call == Location("orders.ts", 8)


def test_reports_partial_parses_without_losing_valid_route(tmp_path: Path) -> None:
    (tmp_path / "api.ts").write_text(
        "import fastify from 'fastify';\nconst app = fastify();\n"
        "app.get('/status', async () => 'ok');\nconst broken = ;\n",
        encoding="utf-8",
    )

    result = review_architecture(collect_context(tmp_path))

    assert result.partial_files == ("api.ts",)
    (module,) = result.modules
    (route,) = module.routes
    assert route.origin == Location("api.ts", 3)


def test_generic_tagged_template_keeps_fastify_route_and_source_lines(tmp_path: Path) -> None:
    source = (
        "import fastify from 'fastify';\n"
        "const app = fastify();\n"
        "app.post('/orders', async (request) => {\n"
        "  return sql<{\n"
        "    id: number; label: 'ação';\n"
        "  }>`select ${request.body}`;\n"
        "});\n"
    )
    path = tmp_path / "api.ts"
    path.write_text(source, encoding="utf-8")

    result = review_architecture(collect_context(tmp_path))

    assert result.partial_files == ()
    (module,) = result.modules
    (route,) = module.routes
    assert route.origin == Location("api.ts", 3)
    assert route.body_usage == Location("api.ts", 6)
    assert path.read_text(encoding="utf-8") == source

    path.write_text(source + "const broken = ;\n", encoding="utf-8")
    partial = review_architecture(collect_context(tmp_path))
    assert partial.partial_files == ("api.ts",)
    assert partial.modules == result.modules


def test_validation_helper_inside_nested_callback_counts(tmp_path: Path) -> None:
    (tmp_path / "api.ts").write_text(
        "import fastify from 'fastify';\n"
        "const app = fastify();\n"
        "app.post('/a', (req, reply) => run(req, reply, { run: async () => {\n"
        "  const data = parse(contract, req.body);\n"
        "} }));\n"
        "app.post('/b', (req) => parse(req.body));\n"
        "app.post('/c', (req) => JSON.parse(req.body));\n",
        encoding="utf-8",
    )

    (module,) = review_architecture(collect_context(tmp_path)).modules

    first, second, third = module.routes
    assert first.validation_call == Location("api.ts", 4)
    assert second.validation_call is None
    assert third.validation_call is None
