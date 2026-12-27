"""Interface local: página configurada e solicitações de revisão pelo servidor real."""

from __future__ import annotations

import json
import re
import socket
import sqlite3
import sys
import threading
import time
from collections.abc import Callable
from http.client import HTTPConnection
from importlib.resources import files
from pathlib import Path
from typing import Any

import pytest

from sentinela import local_ui
from sentinela.projects import ProjectRegistry, review_origin

Post = Callable[[str, dict[str, object]], tuple[int, dict[str, Any]]]


def test_page_has_the_place_where_the_server_writes_the_configuration() -> None:
    page = files("sentinela").joinpath("local_ui.html").read_text(encoding="utf-8")
    assert page.count(f"const config = {local_ui.CONFIG_MARKER};") == 1


@pytest.fixture(autouse=True)
def _no_name_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    """Com DNS lento, descobrir o nome da máquina atrasaria a abertura da porta."""

    def lookup(name: str = "") -> str:
        raise AssertionError("a interface local não deve consultar o DNS")

    monkeypatch.setattr(socket, "getfqdn", lookup)


@pytest.fixture
def server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], Post]:
    project = tmp_path / "project"
    project.mkdir()
    (project / "package.json").write_text('{"scripts": {"test": "exit 0"}}', encoding="utf-8")
    (project / "tsconfig.json").write_text("{}", encoding="utf-8")
    (project / "app.ts").write_text(
        "import fastify from 'fastify';\nconst app = fastify();\n"
        "app.post('/x', async (req) => db.query(`SELECT a FROM t WHERE b='${req.body.b}'`));\n",
        encoding="utf-8",
    )
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    monkeypatch.setenv("SENTINELA_PROJECTS_DB", str(tmp_path / "projects.sqlite3"))
    monkeypatch.setattr(sys, "argv", ["local_ui", str(project), "--port", str(port)])
    threading.Thread(target=local_ui.main, daemon=True).start()

    def request(method: str, path: str, body: str | None, token: str) -> tuple[int, str]:
        connection = HTTPConnection("127.0.0.1", port, timeout=30)
        headers = {"Origin": f"http://127.0.0.1:{port}", "X-Sentinela-Token": token}
        if token:
            headers["X-Sentinela-Project"] = config["projects"][0]["id"]
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        return response.status, response.read().decode()

    for _ in range(100):
        try:
            page = request("GET", "/", None, "")[1]
            break
        except ConnectionRefusedError:
            time.sleep(0.05)
    match = re.search(r"const config = (\{.*\});", page)
    assert match is not None
    config = json.loads(match[1])

    def post(path: str, data: dict[str, object]) -> tuple[int, dict[str, Any]]:
        status, text = request("POST", path, json.dumps(data), config["token"])
        return status, json.loads(text)

    return config, post


def test_review_shows_commands_access_and_flow(server: tuple[dict[str, Any], Post]) -> None:
    config, post = server
    assert [item["name"] for item in config["projects"]] == ["project"]

    status, result = post("/review", {})

    assert status == 200, result
    assert {(item["command"], item["status"]) for item in result["checks"]} == {
        ("npm test", "disabled"),
        ("tsc --noEmit", "disabled"),
    }
    assert "request-to-sql" in json.dumps(result["priorities"])
    assert "fastify-missing-access-control" in json.dumps(result["priorities"])


def test_authorized_check_without_the_tool_is_unavailable(
    server: tuple[dict[str, Any], Post],
) -> None:
    status, result = server[1]("/review", {"checks": ["typecheck"]})

    assert status == 200, result
    assert ("tsc --noEmit", "unavailable", "Indisponível") in {
        (item["command"], item["status"], item["label"]) for item in result["checks"]
    }


def test_unknown_check_is_rejected(server: tuple[dict[str, Any], Post]) -> None:
    assert server[1]("/review", {"checks": ["deploy"]})[0] == 400


def test_saved_review_is_listed_and_reopened_with_current_triage(
    server: tuple[dict[str, Any], Post],
) -> None:
    post = server[1]
    assert post("/history", {}) == (200, {"reviews": []})
    result = post("/review", {})[1]
    key = result["priorities"][0]["key"]

    listed = post("/history", {})[1]["reviews"]
    assert [item["id"] for item in listed] == [result["id"]]
    assert listed[0]["changes"] is None
    assert sum(listed[0]["severities"].values()) == len(result["priorities"])
    assert post("/history/result", {"id": result["id"]}) == (200, result)

    assert post("/triage", {"scope": result["scope"], "key": key, "marked": True})[0] == 200
    reopened = post("/history/result", {"id": result["id"]})[1]
    assert reopened["false_positives"] == [key]


def test_history_keeps_the_old_result_after_the_fix(
    server: tuple[dict[str, Any], Post],
) -> None:
    config, post = server
    first = post("/review", {})[1]
    source = Path(config["projects"][0]["path"]) / "app.ts"
    source.write_text("export const ready = true;\n", encoding="utf-8")
    second = post("/review", {})[1]

    assert second["changes"]["resolved"] > 0
    listed = post("/history", {})[1]["reviews"]
    assert [item["id"] for item in listed] == [second["id"], first["id"]]
    assert listed[0]["changes"]["resolved"] == second["changes"]["resolved"]
    old = post("/history/result", {"id": first["id"]})[1]
    assert old["priorities"] == first["priorities"]
    # O achado já saiu do último registro, mas ainda pode ser classificado na análise antiga.
    triage = {"scope": first["scope"], "key": first["priorities"][0]["key"], "marked": True}
    assert post("/triage", triage)[0] == 200


@pytest.mark.parametrize(("review_id", "status"), [("deadbeef", 404), ("../x", 400)])
def test_unknown_saved_review_is_refused(
    server: tuple[dict[str, Any], Post], review_id: str, status: int
) -> None:
    assert server[1]("/history/result", {"id": review_id})[0] == status


def test_review_is_delivered_when_the_history_cannot_be_written(
    server: tuple[dict[str, Any], Post], monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_: object) -> None:
        raise sqlite3.OperationalError("disco cheio")

    monkeypatch.setattr(ProjectRegistry, "save_result", fail)
    status, result = server[1]("/review", {})

    assert status == 200
    assert result["priorities"]
    assert "não pôde ser guardada" in result["warnings"][-1]


def test_history_is_separate_by_origin_and_limited(tmp_path: Path) -> None:
    registry = ProjectRegistry(tmp_path / "projects.sqlite3", history_limit=2)
    main_branch, other = review_origin("/p", "main"), review_origin("/p", "dev")
    registry.save_result(other, "s", {"id": "other"}, {})
    for name in ("a", "b", "c"):
        registry.save_result(main_branch, "s", {"id": name}, {"value": name})

    assert [item["id"] for item in registry.results(main_branch)] == ["c", "b"]
    assert [item["id"] for item in registry.results(other)] == ["other"]
    assert registry.result(main_branch, "a") is None
    assert registry.result(main_branch, "other") is None


@pytest.mark.parametrize("value", ["0", "-1", "abc", "1001", "²"])
def test_invalid_history_limit_stops_the_start(
    value: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SENTINELA_PROJECTS_DB", str(tmp_path / "projects.sqlite3"))
    monkeypatch.setenv("SENTINELA_HISTORY_LIMIT", value)
    monkeypatch.setattr(sys, "argv", ["local_ui"])
    with pytest.raises(SystemExit) as stopped:
        local_ui.main()
    assert stopped.value.code == 2
    assert "SENTINELA_HISTORY_LIMIT" in capsys.readouterr().err


def test_new_review_waits_for_the_previous_one_to_be_saved(
    server: tuple[dict[str, Any], Post], monkeypatch: pytest.MonkeyPatch
) -> None:
    post = server[1]
    save = ProjectRegistry.save_result
    during: list[int] = []

    def slow_save(self: ProjectRegistry, *args: Any) -> None:
        during.append(post("/review", {})[0])
        save(self, *args)

    monkeypatch.setattr(ProjectRegistry, "save_result", slow_save)
    first = post("/review", {})
    monkeypatch.setattr(ProjectRegistry, "save_result", save)

    assert (first[0], during) == (200, [409])
    second = post("/review", {})[1]
    assert [item["id"] for item in post("/history", {})[1]["reviews"]] == [
        second["id"],
        first[1]["id"],
    ]
