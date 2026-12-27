"""Fluxo da entrada de rotas Fastify até operações sensíveis, dentro e entre arquivos."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinela import request_flow
from sentinela.architecture_review import Route, review_architecture, route_flow_findings
from sentinela.collector import collect_context
from sentinela.models import Severity
from sentinela.orchestrator import review
from sentinela.script_syntax import Location

APP = "import fastify from 'fastify';\nconst app = fastify();\n"


def _write(root: Path, files: dict[str, str]) -> None:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _route(root: Path, handler: str, files: dict[str, str] | None = None, head: str = "") -> Route:
    _write(root, {"app.ts": f"{head}{APP}app.post('/x/:id', {handler});\n", **(files or {})})
    (module,) = review_architecture(collect_context(root)).modules
    return module.routes[0]


def _rules(route: Route) -> list[str]:
    return sorted(flow.rule for flow in route.flows)


SORTS = "const SORTS = ['id', 'name'] as const;\nconst MAP = {id: 'id', name: 'name'};\n"
SQL = "db.query(`SELECT * FROM t WHERE a='${VALUE}'`)"


@pytest.mark.parametrize(
    "body",
    [
        SQL.replace("VALUE", "req.body.a"),
        SQL.replace("VALUE", "req.params.id"),
        SQL.replace("VALUE", "(req.query as any).a"),
        SQL.replace("VALUE", "req.headers['x-id']"),
        "const {a: {b}} = req.body; " + SQL.replace("VALUE", "b"),
        "const {body} = req; const c = body?.a ?? ''; " + SQL.replace("VALUE", "c"),
        "let q = 'SELECT * FROM t'; if (req.query.s) { q += ' ORDER BY ' + req.query.s; } db.query(q)",
        "const w = []; w.push(`a = '${req.query.a}'`); db.query('SELECT 1 FROM t WHERE ' + w.join(' AND '))",
        'for (const n of req.body.names) { await db.query("DELETE FROM t WHERE n=\'" + n + "\'"); }',
        "const o = {}; o.a = req.body.a.trim(); " + SQL.replace("VALUE", "o.a"),
        "const v = req.body.a; if (!v.includes('x')) return; " + SQL.replace("VALUE", "v"),
        "let v = 'a'; if (req.query.a) v = req.query.a; " + SQL.replace("VALUE", "v"),
        "req.body.ids.map((i) => db.execute(`DELETE FROM t WHERE id=${i}`))",
        "prisma.$queryRawUnsafe(req.body.q)",
        "db.query({text: `SELECT a FROM t WHERE b='${req.body.a}'`, values: []})",
        "sql.raw(req.query.sort)",
    ],
)
def test_input_in_sql_text_is_followed(tmp_path: Path, body: str) -> None:
    assert _rules(_route(tmp_path, f"async (req) => {{ {body}; }}")) == ["request-to-sql"]


@pytest.mark.parametrize(
    "body",
    [
        "db.query('SELECT * FROM t WHERE a=$1', [req.body.a])",
        "db.query({text: 'SELECT a FROM t WHERE b=$1', values: [req.body.a]})",
        "sql`SELECT * FROM t WHERE a=${req.body.a}`",
        "useCase.execute(req.body)",
        SQL.replace("VALUE", "Number(req.params.id)"),
        SQL.replace("VALUE", "req.user.id"),
        SQL.replace("VALUE", "req.body.names.length"),
        "let v = req.body.a; v = 'fixo'; " + SQL.replace("VALUE", "v"),
        "const o = {a: req.body.a, n: 1}; " + SQL.replace("VALUE", "o.n"),
        "if (!SORTS.includes(req.query.s)) return; " + SQL.replace("VALUE", "req.query.s"),
        "const s = SORTS.includes(req.query.s) ? req.query.s : 'id'; " + SQL.replace("VALUE", "s"),
        "const s = MAP[req.query.s]; " + SQL.replace("VALUE", "s"),
        "const a = req.body.a; [1].map((a) => " + SQL.replace("VALUE", "a") + ")",
        "log(`where is ${req.body.a}`)",
    ],
)
def test_parameters_allowlists_and_constants_are_not_flows(tmp_path: Path, body: str) -> None:
    assert _rules(_route(tmp_path, f"async (req) => {{ {body}; }}", head=SORTS)) == []


@pytest.mark.parametrize(
    ("declaration", "fixed"),
    [
        ("const allowed = ['a', 'b'];", True),
        ("const allowed = new Set(['a', 'b']);", True),
        ("const allowed = Object.freeze(['a']);", True),
        ("const base = {a: 1}; const allowed = Object.keys(base);", True),
        ("const base = {a: 'x'}; const allowed = Object.values(base);", True),
        ("const allowed = await loadAllowed();", False),
        # `const` não impede alterar o conteúdo.
        ("const allowed = new Set(['a']); allowed.add(req.body.v);", False),
        ("const allowed = ['a']; allowed.push(await other());", False),
        ("const allowed = ['a']; allowed[1] = other();", False),
        ("const allowed = ['a']; const alias = allowed; alias.push(other());", False),
        ("const base = {a: 1}; base[other()] = 1; const allowed = Object.keys(base);", False),
        ("const base = {[other()]: 1}; const allowed = Object.keys(base);", False),
        ("enum Kind {A = 'a', B = 'b'} const allowed = Object.values(Kind);", True),
        ("enum Kind {A = other()} const allowed = Object.values(Kind);", False),
        ("const allowed = ['a', other()];", False),
        ("let allowed = ['a']; allowed = await loadAllowed();", False),
        ("const base = {a: other()}; const allowed = Object.values(base);", False),
        ("const base = {...other()}; const allowed = Object.keys(base);", False),
        ("const {allowed} = await loadAllowed();", False),
    ],
)
def test_only_a_list_written_in_the_code_clears_the_input(
    tmp_path: Path, declaration: str, fixed: bool
) -> None:
    method = "has" if "Set" in declaration else "includes"
    body = f"{declaration} const v = req.body.v; if (!allowed.{method}(v)) return; "
    route = _route(tmp_path, f"async (req) => {{ {body}{SQL.replace('VALUE', 'v')}; }}")
    assert _rules(route) == ([] if fixed else ["request-to-sql"])


@pytest.mark.parametrize(
    ("field", "closed"),
    [
        ("z.enum(['a', 'b'])", True),
        ("z.enum(KINDS)", True),
        ("z.array(z.enum(KINDS)).max(4).default([])", True),
        ("z.literal('a').optional()", True),
        ("z.coerce.number().int().min(1)", True),
        ("z.string().uuid()", True),
        ("z.uuid()", True),
        ("z.string().max(10)", False),
        ("z.string()", False),
        ("z.enum(load())", False),
        ("z.enum(CHANGED)", False),
        ("z.nativeEnum(Kind)", True),
        ("z.nativeEnum({A: 'a'})", True),
        ("z.nativeEnum(await load())", False),
        ("z.nativeEnum(loaded)", False),
        ("z.array(z.string())", False),
        ("z.enum(['a']).or(z.string())", False),
        ("z.number().transform(other)", False),
        ("other.enum(['a'])", False),
        ("z.any()", False),
    ],
)
@pytest.mark.parametrize(
    "use",
    [
        "const v = schema.parse(req.body).a;",
        "const b = schema.safeParse(req.body); if (!b.success) return; const v = b.data.a;",
        "const {data} = await schema.safeParseAsync(req.body); const v = data?.a ?? 'x';",
        "const o = {...schema.parse(req.body)}; const v = o.a;",
        "const {a: v} = parse(schema, req.body);",
    ],
)
def test_field_with_closed_values_does_not_carry_the_input(
    tmp_path: Path, field: str, closed: bool, use: str
) -> None:
    schema = (
        "import {z} from 'zod';\nconst KINDS = ['a', 'b'] as const;\n"
        "export enum Kind {A = 'a', B = 'b'}\nconst CHANGED = ['a'];\nCHANGED.push(load());\n"
        f"const base = z.object({{b: z.string()}});\nexport const schema = "
        f"base.extend({{a: {field}}}).strict();\n"
    )
    route = _route(
        tmp_path,
        f"async (req) => {{ {use} {SQL.replace('VALUE', 'v')}; }}",
        {"schema.ts": schema},
        "import {schema} from './schema';\n",
    )
    assert _rules(route) == ([] if closed else ["request-to-sql"])


@pytest.mark.parametrize(
    "body",
    [
        "const d = schema.parse(req.body); " + SQL.replace("VALUE", "d.b"),
        "const d = schema.parse(req.body); d.a = req.query.a; " + SQL.replace("VALUE", "d.a"),
        "let d = schema.parse(req.body); if (x) d = req.body; " + SQL.replace("VALUE", "d.a"),
        "const d = schema.parse(req.body); " + SQL.replace("VALUE", "JSON.stringify(d)"),
        "const d = schema.transform(f).parse(req.body); " + SQL.replace("VALUE", "d.a"),
    ],
)
def test_other_fields_and_later_changes_still_carry_the_input(tmp_path: Path, body: str) -> None:
    head = "import {z} from 'zod';\nconst schema = z.object({a: z.enum(['x']), b: z.string()});\n"
    assert _rules(_route(tmp_path, f"async (req) => {{ {body}; }}", head=head)) == [
        "request-to-sql"
    ]


@pytest.mark.parametrize(
    ("head", "body", "rules"),
    [
        ("import {exec} from 'node:child_process';\n", "exec(req.body.c)", ["request-to-shell"]),
        (
            "import * as cp from 'child_process';\n",
            "cp.execSync(`ls ${req.body.c}`)",
            ["request-to-shell"],
        ),
        (
            (
                "import {exec} from 'child_process';\nimport {promisify} from 'util';\n"
                "const run = promisify(exec);\n"
            ),
            "await run('ls ' + req.query.d)",
            ["request-to-shell"],
        ),
        (
            "import {spawn} from 'child_process';\n",
            "spawn('ls', [req.body.c], {shell: true})",
            ["request-to-shell"],
        ),
        ("import {spawn} from 'child_process';\n", "spawn('ls', [req.body.c])", []),
        ("import {spawn} from 'child_process';\n", "spawn('ls', [req.body.c], {shell: false})", []),
        ("", "exec(req.body.c)", []),
        ("", "eval(req.body.c)", ["request-to-eval"]),
        ("", "new Function('a', req.body.c)", ["request-to-eval"]),
        ("", "eval('1 + 1')", []),
        ("", "reply.type('text/html').send(`<p>${req.query.n}</p>`)", ["request-to-html"]),
        ("", "reply.type('text/html').send(DOMPurify.sanitize(req.query.n))", []),
        ("", "reply.send(`oi ${req.query.n}`)", []),
    ],
)
def test_shell_eval_and_html_sinks(tmp_path: Path, head: str, body: str, rules: list[str]) -> None:
    assert _rules(_route(tmp_path, f"async (req, reply) => {{ {body}; }}", head=head)) == rules


SINK = "db.query(`UPDATE t SET a='${value}' WHERE id=1`)"


@pytest.mark.parametrize(
    ("imported", "call", "files"),
    [
        (
            "import {save} from './service.js';\n",
            "save(req.body.a)",
            {"service.ts": f"export function save(value) {{ return {SINK}; }}"},
        ),
        (
            "import save from './service';\n",
            "save(req.body.a)",
            {"service/index.ts": f"const save = async (value) => {SINK};\nexport default save;"},
        ),
        (
            "import * as s from './service';\n",
            "s.save(req.body.a)",
            {"service.ts": f"export const save = (value) => {SINK};"},
        ),
        (
            "import {save as store} from './barrel';\n",
            "store(req.body.a)",
            {
                "barrel.ts": "export * from './service';",
                "service.ts": f"export function save(value) {{ {SINK}; }}",
            },
        ),
        (
            "import {Service} from './service';\nconst s = new Service();\n",
            "s.save(req.body)",
            {
                "service.ts": "export class Service {\n  save(body) { return this.run(body.a); }\n"
                f"  private run(value) {{ return {SINK}; }}\n}}"
            },
        ),
        (
            "import {create} from './service';\nconst s = create(db);\n",
            "s.save({value: req.body.a, other: 1})",
            {
                "service.ts": "export function create(db) {\n"
                f"  return {{ save({{value}}) {{ return {SINK}; }} }};\n}}"
            },
        ),
        (
            "import {build} from './service';\n",
            "db.query(build(req.body.a))",
            {"service.ts": "export const build = (v) => `SELECT a FROM t WHERE b='${v}'`;"},
        ),
    ],
)
def test_flow_crosses_files(
    tmp_path: Path, imported: str, call: str, files: dict[str, str]
) -> None:
    assert _rules(_route(tmp_path, f"async (req) => {call}", files, imported)) == ["request-to-sql"]


def test_flow_reports_both_ends_and_every_step(tmp_path: Path) -> None:
    route = _route(
        tmp_path,
        "async (req) => {\n  return save(req.body.a);\n}",
        {
            "service.ts": "import {run} from './repo';\n"
            "export function save(a) {\n  return run(a);\n}\n",
            "repo.ts": f"export function run(value) {{\n  return {SINK};\n}}\n",
        },
        "import {save} from './service';\n",
    )

    (flow,) = route.flows
    assert flow.origin == "request.body"
    assert flow.steps == (
        Location("app.ts", 5),
        Location("service.ts", 3),
        Location("repo.ts", 2),
    )
    assert route.flow_status == "followed"
    assert route.body_destinations == ((Location("app.ts", 5), "service.ts"),)

    report = review(collect_context(tmp_path))
    (finding,) = [item for item in report.findings if item.rule == "request-to-sql"]
    assert (finding.file, finding.line) == ("repo.ts", 2)
    assert finding.raw_severity is Severity.HIGH
    assert "request.body em POST /x/:id: app.ts:5 → service.ts:3 → repo.ts:2" in finding.evidence
    assert "request-flow" in report.completed_checks


def test_validation_lowers_severity_and_satisfies_the_body_contract(tmp_path: Path) -> None:
    route = _route(
        tmp_path,
        "async (req) => save(req.body)",
        {
            "service.ts": "export function save(input) {\n  const {value} = schema.parse(input);\n"
            f"  return {SINK};\n}}\n"
        },
        "import {save} from './service';\n",
    )

    (flow,) = route.flows
    assert flow.validated
    assert route.validation_call == Location("service.ts", 2)
    report = review(collect_context(tmp_path))
    (finding,) = [item for item in report.findings if item.rule == "request-to-sql"]
    assert finding.raw_severity is Severity.MEDIUM
    assert "validação de formato" in finding.evidence
    rules = {item.evidence[0].rule for item in report.priorities}
    assert "fastify-body-contract" not in rules


def test_named_handler_and_controller_are_followed(tmp_path: Path) -> None:
    route = _route(
        tmp_path,
        "controller.create",
        {
            "controller.ts": "export const controller = {\n"
            f"  async create(req) {{ const value = req.body.a; return {SINK}; }}\n}};"
        },
        "import {controller} from './controller';\n",
    )

    assert _rules(route) == ["request-to-sql"]
    assert route.body_usage == Location("controller.ts", 2)


def test_unresolved_handler_is_declared_and_blocks_the_resolved_claim(tmp_path: Path) -> None:
    route = _route(tmp_path, "container.get('handler')")

    assert route.flow_status == "unresolved"
    report = review(collect_context(tmp_path))
    assert "request-flow" not in report.completed_checks
    security = next(item for item in report.coverage if item.area == "Segurança")
    assert any("1 com handler não localizado" in detail for detail in security.details)


def test_recursion_and_budget_end_as_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {"s.ts": "export function a(v) { return b(v); }\nexport function b(v) { return a(v); }"}
    head = "import {a} from './s';\n"
    assert _route(tmp_path, "async (req) => a(req.body)", files, head).flow_status == "followed"

    monkeypatch.setattr(request_flow, "_MAX_NODES", 5)
    assert _route(tmp_path, "async (req) => a(req.body)", files, head).flow_status == "partial"


def test_deeply_nested_expression_does_not_break_the_review(tmp_path: Path) -> None:
    chain = " + ".join(["req.body.a"] * 5000)

    assert _route(tmp_path, f"async (req) => db.query({chain})").flow_status == "partial"


def test_shared_sink_is_one_finding_and_test_routes_stay_out(tmp_path: Path) -> None:
    routes = "app.post('/a', (r) => save(r.body.a));\napp.post('/b', (r) => save(r.body.b));\n"
    _write(
        tmp_path,
        {
            "app.ts": f"import {{save}} from './s';\n{APP}{routes}",
            "s.ts": f"export function save(value) {{ return {SINK}; }}",
            "tests/app.ts": f"{APP}app.post('/t', (r) => db.query('DELETE FROM t WHERE a=' + r.body.a));",
        },
    )

    (finding,) = route_flow_findings(review_architecture(collect_context(tmp_path)))

    assert finding.file == "s.ts"
    assert "Outras 1 rota(s)" in finding.evidence


def test_flow_runs_with_security_alone_and_not_without_it(tmp_path: Path) -> None:
    _route(tmp_path, "async (req) => eval(req.body.a)")

    only = review(collect_context(tmp_path, enabled_analyzers=("security",)))
    assert "request-to-eval" in {finding.rule for finding in only.findings}
    assert not any(item.evidence[0].source == "architecture" for item in only.priorities)
    without = review(collect_context(tmp_path, enabled_analyzers=("architecture",)))
    assert without.findings == ()
