from pathlib import Path

import pytest

from sentinela.analyzers.typescript import TypeScriptAnalyzer
from sentinela.collector import collect_context


def rules(tmp_path: Path, source: str, name: str = "app.ts") -> list[str]:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    return [item.rule for item in TypeScriptAnalyzer().run(collect_context(tmp_path))]


@pytest.mark.parametrize(
    ("source", "rule"),
    [
        ("eval(input);", "dynamic-eval"),
        ("new Function('a', code);", "dynamic-eval"),
        ("import {exec} from 'node:child_process';\nexec(`ls ${dir}`);", "shell-injection"),
        ("import cp from 'child_process';\ncp.execSync('ls ' + dir);", "shell-injection"),
        ("db.query(`select * from t where id = ${id}`);", "sql-interpolation"),
        ("db.query('delete from t where id = ' + id);", "sql-interpolation"),
        ("sql.raw(`'{${list.join(',')}}'`);", "sql-raw-interpolation"),
        ("const a = {rejectUnauthorized: false};", "tls-verification-disabled"),
        ("process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';", "tls-verification-disabled"),
        ("app.use(cors({origin: true, credentials: true}));", "cors-any-origin"),
        ("el.innerHTML = `<b>${name}</b>`;", "unsafe-html"),
        ("try { run(); } catch {}", "empty-catch"),
        ("async function f() { for (const a of b) { await send(a); } }", "await-in-loop"),
    ],
)
def test_reports_risky_pattern(tmp_path: Path, source: str, rule: str) -> None:
    assert rules(tmp_path, source) == [rule]


@pytest.mark.parametrize(
    "source",
    [
        "eval('1 + 1');",
        "const m = pattern.exec(`${value}`);",
        "import {exec} from 'node:child_process';\nexec('ls -la');",
        "sql`select * from t where id = ${id}`.execute(db);",
        "db.query('select * from t where id = $1', [id]);",
        "db.query(`select * from ${TABLE} where id = $1`, [id]);",
        "api.query(`/users/${id}`);",
        "sql.raw('select 1');",
        "const a = {rejectUnauthorized: true};",
        "app.use(cors({origin: true}));",
        "el.innerHTML = DOMPurify.sanitize(value);",
        "el.innerHTML = '';",
        "try { run(); } catch { /* opcional */ }",
        "async function f() { for await (const a of stream) { use(a); } }",
        "async function f() { for (const a of b) { jobs.push(async () => await send(a)); } }",
    ],
)
def test_ignores_legitimate_lookalike(tmp_path: Path, source: str) -> None:
    assert rules(tmp_path, source) == []


def test_jsx_html_requires_sanitizer(tmp_path: Path) -> None:
    source = (
        "export const A = () => <div dangerouslySetInnerHTML={{__html: body}} />;\n"
        "export const B = () => <div dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(body)}} />;\n"
    )

    assert rules(tmp_path, source, "view.tsx") == ["unsafe-html"]


def test_sanitizer_name_alone_is_not_evidence_of_sanitization(tmp_path: Path) -> None:
    assert rules(tmp_path, "el.innerHTML = sanitizeButReturnInput(value);") == ["unsafe-html"]


def test_unsigned_algorithm_option_requires_review(tmp_path: Path) -> None:
    assert rules(tmp_path, "jwt.sign(payload, key, {algorithm: 'none'});") == [
        "jwt-unsigned-algorithm"
    ]
    assert rules(tmp_path, "jwt.sign(payload, key, {algorithm: 'RS256'});") == []
    assert rules(tmp_path, "jwt.verify(token, key, {algorithms: ['none', 'RS256']});") == [
        "jwt-unsigned-algorithm"
    ]
    assert rules(tmp_path, "jwt.verify(token, key, {algorithms: ['RS256']});") == []


def test_measures_complexity_per_function(tmp_path: Path) -> None:
    branches = "if (a) { b(); }\n" * 16
    source = f"function big() {{\n{branches}}}\nfunction small() {{ if (a) b(); }}\n"

    assert rules(tmp_path, source) == ["high-cyclomatic-complexity"]


def test_test_files_keep_only_security_rules(tmp_path: Path) -> None:
    source = "try { eval(x); } catch {}"

    assert rules(tmp_path, source, "tests/app.test.ts") == ["dynamic-eval"]


def test_groups_awaits_in_loop_by_file(tmp_path: Path) -> None:
    source = "async function f() { for (const a of b) { await x(a); await y(a); } }"

    assert rules(tmp_path, source) == ["await-in-loop"]
