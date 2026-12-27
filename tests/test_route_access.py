"""Controle de acesso declarado na rota ou herdado pelos contextos do Fastify."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinela.architecture_review import Route, review_architecture
from sentinela.collector import collect_context
from sentinela.diagnosis import access_priorities
from sentinela.models import Severity
from sentinela.route_access import AccessState
from sentinela.script_syntax import Location

APP = "import fastify from 'fastify';\nimport fp from 'fastify-plugin';\nconst app = fastify();\n"
DENY = "async (req, reply) => { if (!req.user) return reply.code(401).send(); }"
PLUGIN = (
    "import type {FastifyInstance} from 'fastify';\n"
    "export default async function routes(api: FastifyInstance) {\n"
    "  api.post('/x', async () => 1);\n}\n"
)


def _routes(root: Path, app: str, files: dict[str, str] | None = None) -> dict[str, Route]:
    for name, content in {"app.ts": APP + app, **(files or {})}.items():
        (root / name).write_text(content, encoding="utf-8")
    review = review_architecture(collect_context(root))
    return {str(route.path): route for module in review.modules for route in module.routes}


def _state(root: Path, app: str, files: dict[str, str] | None = None) -> AccessState:
    return _routes(root, app, files)["/x"].access.state


ROUTES = "import routes from './routes';\n"


@pytest.mark.parametrize(
    ("app", "state"),
    [
        ("app.post('/x', async () => 1);", AccessState.ABSENT),
        (f"app.post('/x', {{onRequest: {DENY}}}, async () => 1);", AccessState.IDENTIFIED),
        (f"app.post('/x', {{preHandler: [log, {DENY}]}}, async () => 1);", AccessState.IDENTIFIED),
        # A ordem de declaração não muda os hooks de um mesmo contexto.
        (
            f"app.post('/x', async () => 1);\napp.addHook('onRequest', {DENY});",
            AccessState.IDENTIFIED,
        ),
        (
            (
                "app.addHook('onRequest', async (req) => { await req.jwtVerify(); });\n"
                "app.post('/x', async () => 1);"
            ),
            AccessState.IDENTIFIED,
        ),
        ("app.post('/x', {preHandler: verifyAuth}, async () => 1);", AccessState.NAMED),
        ("app.post('/x', {preHandler: other}, async () => 1);", AccessState.UNKNOWN),
        (
            "app.post('/x', {preHandler: async (req) => { req.log.info('a'); }}, async () => 1);",
            AccessState.ABSENT,
        ),
        (
            "app.post('/x', {preHandler: async (req) => check(req)}, async () => 1);",
            AccessState.UNKNOWN,
        ),
        (
            "app.addHook('onSend', async () => {});\napp.post('/x', async () => 1);",
            AccessState.ABSENT,
        ),
        ("app.addHook('onRoute', add);\napp.post('/x', async () => 1);", AccessState.UNKNOWN),
        (
            "app.post('/x', async (req) => { if (!req.user) throw new UnauthorizedError(); });",
            AccessState.IDENTIFIED,
        ),
        # Hook de um plugin comum fica no contexto dele e não protege o irmão.
        (
            (
                f"app.register(async (s) => {{ s.addHook('onRequest', {DENY}); }});\n"
                "app.post('/x', async () => 1);"
            ),
            AccessState.ABSENT,
        ),
        (
            (
                f"app.register(fp(async (s) => {{ s.addHook('onRequest', {DENY}); }}));\n"
                "app.post('/x', async () => 1);"
            ),
            AccessState.IDENTIFIED,
        ),
        (
            (
                f"function setup(s) {{ s.addHook('onRequest', {DENY}); }}\nsetup(app);\n"
                "app.post('/x', async () => 1);"
            ),
            AccessState.IDENTIFIED,
        ),
        (
            f"app.decorate('check', {DENY});\napp.post('/x', {{onRequest: [app.check]}}, async () => 1);",
            AccessState.IDENTIFIED,
        ),
        (
            (
                f"app.register(async (app) => {{ app.addHook('onRequest', {DENY});\n"
                "  app.post('/x', async () => 1); });"
            ),
            AccessState.IDENTIFIED,
        ),
        ("app.register(unknownPlugin);\napp.post('/x', async () => 1);", AccessState.UNKNOWN),
    ],
)
def test_state_of_a_route_in_one_file(tmp_path: Path, app: str, state: AccessState) -> None:
    assert _state(tmp_path, app) is state


@pytest.mark.parametrize(
    ("app", "state"),
    [
        (ROUTES + "app.register(routes);", AccessState.ABSENT),
        (
            ROUTES + f"app.register(routes);\napp.addHook('onRequest', {DENY});",
            AccessState.IDENTIFIED,
        ),
        (
            ROUTES + "app.register(async (s) => { "
            f"s.addHook('preHandler', {DENY}); s.register(routes); }});",
            AccessState.IDENTIFIED,
        ),
        # Registrada também sem proteção: vale o caminho mais fraco.
        (
            ROUTES + "app.register(async (s) => { "
            f"s.addHook('preHandler', {DENY}); s.register(routes); }});\n"
            "app.register(routes, {prefix: '/aberta'});",
            AccessState.ABSENT,
        ),
        (ROUTES + "routes(app);", AccessState.ABSENT),
        ("app.register(import('./routes.js'));", AccessState.ABSENT),
        ("", AccessState.UNKNOWN),
    ],
)
def test_hooks_are_inherited_across_files(tmp_path: Path, app: str, state: AccessState) -> None:
    assert _state(tmp_path, app, {"routes.ts": PLUGIN}) is state


def test_decorator_from_shared_plugin_and_role_factory(tmp_path: Path) -> None:
    routes = _routes(
        tmp_path,
        "import auth from './auth';\nimport {role} from './role';\napp.register(auth);\n"
        "app.delete('/x', {onRequest: [app.authenticate, role('admin')]}, async () => 1);",
        {
            "auth.ts": "import fp from 'fastify-plugin';\nexport default fp(async (server) => {\n"
            "  server.decorate('authenticate', async (req) => {\n    await req.jwtVerify();\n"
            "  });\n});\n",
            "role.ts": "export function role(name) {\n  return async (req, reply) => {\n"
            "    if (req.user.role !== name) return reply.status(403).send();\n  };\n}\n",
        },
    )

    access = routes["/x"].access
    assert access.state is AccessState.IDENTIFIED
    assert access.authentication == Location("auth.ts", 4)
    assert access.authorization == Location("role.ts", 3)


CHECK = "async (req, reply) => { if (!req.user) return reply.code(401).send(); }"


@pytest.mark.parametrize(
    ("app", "state"),
    [
        # Cada plugin comum tem o próprio `check`; o do irmão não protege esta rota.
        (
            (
                f"app.register(async (one) => {{ one.decorate('check', {CHECK}); }});\n"
                "app.register(async (two) => { two.decorate('check', async () => {});\n"
                "  two.post('/x', {onRequest: two.check}, async () => 1); });"
            ),
            AccessState.ABSENT,
        ),
        (
            (
                f"app.register(async (one) => {{ one.decorate('check', {CHECK}); }});\n"
                "app.register(async (two) => {\n"
                "  two.post('/x', {onRequest: two.check}, async () => 1); });"
            ),
            AccessState.UNKNOWN,
        ),
        # O decorator do contexto pai vale no filho, por qualquer dos dois nomes.
        (
            (
                f"app.decorate('check', {CHECK});\napp.register(async (two) => {{\n"
                "  two.post('/x', {onRequest: two.check}, async () => 1); });"
            ),
            AccessState.IDENTIFIED,
        ),
        (
            (
                f"app.decorate('check', {CHECK});\napp.register(async (two) => {{\n"
                "  two.post('/x', {onRequest: app.check}, async () => 1); });"
            ),
            AccessState.IDENTIFIED,
        ),
        (
            (
                f"app.register(fp(async (one) => {{ one.decorate('check', {CHECK}); }}));\n"
                "app.register(async (two) => {\n"
                "  two.post('/x', {onRequest: two.check}, async () => 1); });"
            ),
            AccessState.IDENTIFIED,
        ),
    ],
)
def test_decorator_is_read_only_from_contexts_the_route_can_see(
    tmp_path: Path, app: str, state: AccessState
) -> None:
    assert _state(tmp_path, app) is state


def _advice(root: Path, app: str) -> dict[str, tuple[str, Severity]]:
    _routes(root, app)
    items = access_priorities(review_architecture(collect_context(root)))
    return {item.title.rsplit(" ", 1)[1]: (item.evidence[0].rule, item.severity) for item in items}


def test_advice_raises_only_the_route_that_differs_from_the_project(tmp_path: Path) -> None:
    advice = _advice(
        tmp_path,
        f"app.post('/a', {{onRequest: {DENY}}}, async () => 1);\n"
        "app.post('/b', async () => 1);\napp.post('/login', async () => 1);\n"
        "app.get('/c', async () => 1);\n",
    )

    assert advice == {
        "/b": ("fastify-missing-access-control", Severity.MEDIUM),
        "/login": ("fastify-missing-access-control", Severity.INFO),
    }


def test_advice_is_informative_when_no_route_has_control(tmp_path: Path) -> None:
    assert _advice(tmp_path, "app.post('/a', async () => 1);") == {
        "/a": ("fastify-missing-access-control", Severity.INFO)
    }


def test_object_access_needs_identifier_without_user_or_permission(tmp_path: Path) -> None:
    guard = f"{{onRequest: {DENY}}}"
    forbid = "{onRequest: async (r, reply) => reply.code(403).send()}"
    advice = _advice(
        tmp_path,
        f"app.put('/a/:id', {guard}, async (req) => save(req.params.id));\n"
        f"app.put('/b/:id', {guard}, async (req) => save(req.params.id, req.user.id));\n"
        f"app.put('/c/:id', {guard}, async (req) => save(req));\n"
        f"app.put('/d/:id', {forbid}, async (req) => save(req.params.id));\n"
        f"app.put('/e', {guard}, async (req) => save(req.body));\n"
        f"app.put('/f/:id', {guard}, async ({{params, user}}) => save(params.id, user));\n",
    )

    assert advice == {"/a/:id": ("fastify-object-access", Severity.INFO)}
