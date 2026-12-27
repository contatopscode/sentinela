"""Interface local para solicitar uma análise estática do Sentinela."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sqlite3
from collections import Counter
from contextlib import nullcontext
from dataclasses import asdict
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from socketserver import TCPServer
from threading import Lock
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sentinela.architecture_review import review_architecture
from sentinela.classify.fake import FakeClassifier
from sentinela.collector import collect_context
from sentinela.masking import mask_finding, mask_text
from sentinela.models import Report
from sentinela.orchestrator import review
from sentinela.projects import Project, ProjectInput, ProjectRegistry, review_origin
from sentinela.remote_git import (
    RemoteGitError,
    checkout_branch,
    list_branches,
    working_tree_revision,
)
from sentinela.report import markdown
from sentinela.review_history import scope_key, snapshot

_HOST = "127.0.0.1"


CONFIG_MARKER = "/* configuração local */ null"


class _LocalServer(ThreadingHTTPServer):
    def server_bind(self) -> None:
        """Abre a porta sem consultar o DNS, que pode levar dezenas de segundos."""
        TCPServer.server_bind(self)
        self.server_name = _HOST
        self.server_port = self.server_address[1]


class BranchRequest(BaseModel):
    url: str


class TriageRequest(BaseModel):
    scope: str = Field(pattern=r"^[0-9a-f]{16}$")
    key: str = Field(pattern=r"^[0-9a-f]{16}$")
    marked: bool


class SavedReviewRequest(BaseModel):
    id: str = Field(pattern=r"^[0-9a-f]{8}$")


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    commit: str | None = Field(default=None, pattern=r"^(?:[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$")
    audit_dependencies: bool = False
    run_tests: bool = False
    checks: list[Literal["typecheck", "lint", "coverage"]] = Field(
        default_factory=list, max_length=3
    )
    tools: list[Literal["ruff", "semgrep", "trivy"]] = Field(default_factory=list, max_length=3)


def _history_limit() -> int:
    raw = os.environ.get("SENTINELA_HISTORY_LIMIT") or "30"
    if not raw.isascii() or not raw.isdigit() or not 1 <= int(raw) <= 1000:
        raise ValueError("SENTINELA_HISTORY_LIMIT deve ser um inteiro entre 1 e 1000")
    return int(raw)


def _summary(report: Report, review_id: str, created_at: str, findings: int) -> dict[str, object]:
    """Linha da lista de análises: contagens, sem o conteúdo dos achados."""
    changes = report.changes
    return {
        "id": review_id,
        "created_at": created_at,
        "revision": report.revision,
        "findings": findings,
        "severities": Counter(item.severity.value for item in report.priorities),
        "changes": changes.model_dump(include={"new", "persistent", "resolved", "unverified"})
        if changes
        else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "projects", nargs="*", type=Path, help="Diretórios adicionais para esta sessão"
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Diretório a ignorar nos projetos informados pelo terminal",
    )
    parser.add_argument("--port", type=int, default=0, help="Porta local (0 escolhe uma livre)")
    args = parser.parse_args()
    config_home = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    database = Path(
        os.environ.get("SENTINELA_PROJECTS_DB") or config_home / "sentinela" / "projects.sqlite3"
    ).expanduser()
    try:
        registry = ProjectRegistry(database, _history_limit())
        temporary = [
            Project(
                id=f"session-{index}",
                **ProjectInput(
                    name=path.name or str(path),
                    path=str(path.expanduser().absolute()),
                    excludes=tuple(args.exclude),
                ).model_dump(),
            )
            for index, path in enumerate(args.projects)
        ]
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.error(str(exc))

    token = secrets.token_urlsafe()
    busy = Lock()
    page = files("sentinela").joinpath("local_ui.html").read_text(encoding="utf-8")

    def list_projects() -> list[Project]:
        saved = registry.list()
        saved_paths = {project.path for project in saved}
        return saved + [project for project in temporary if project.path not in saved_paths]

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload: dict[str, object]) -> None:
            self._send(status, json.dumps(payload).encode(), "application/json; charset=utf-8")

        def do_GET(self) -> None:
            if self.headers.get("Host") != authority or self.path != "/":
                self.send_error(404)
                return
            try:
                projects = list_projects()
            except sqlite3.Error:
                self.send_error(500, "Cadastro local indisponível.")
                return
            config = json.dumps(
                {"token": token, "projects": [project.model_dump() for project in projects]}
            ).replace("<", "\\u003c")
            html = page.replace(CONFIG_MARKER, config, 1)
            self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")

        def do_POST(self) -> None:
            if (
                self.headers.get("Host") != authority
                or self.headers.get("Origin") != f"http://{authority}"
                or self.headers.get("X-Sentinela-Token") != token
            ):
                self._json(403, {"error": "Solicitação local inválida."})
                return
            if self.path == "/projects":
                self._save_project()
            elif self.path == "/branches":
                self._list_branches()
            elif self.path == "/review":
                self._review_project()
            elif self.path in {"/history", "/history/result"}:
                self._show_history()
            elif self.path == "/triage":
                try:
                    data = TriageRequest.model_validate_json(self._body())
                    registry.set_false_positive(data.scope, data.key, data.marked)
                except (ValueError, sqlite3.Error):
                    self._json(400, {"error": "Não foi possível salvar a classificação."})
                    return
                self._json(200, {"ok": True})
            else:
                self._json(404, {"error": "Solicitação desconhecida."})

        def _body(self) -> bytes:
            try:
                length = int(self.headers.get("Content-Length", ""))
                if not 0 < length <= 32768:
                    raise ValueError
                self.connection.settimeout(5)
                return self.rfile.read(length)
            except (ValueError, TimeoutError) as exc:
                raise ValueError("Dados da solicitação inválidos.") from exc

        def _list_branches(self) -> None:
            try:
                request = BranchRequest.model_validate_json(self._body())
                branches = list_branches(request.url.strip())
            except (ValueError, RemoteGitError) as exc:
                self._json(400, {"error": str(exc)})
                return
            self._json(200, {"branches": branches})

        def _save_project(self) -> None:
            try:
                data = ProjectInput.model_validate_json(self._body())
                if data.branch is not None and data.branch not in list_branches(data.path):
                    self._json(400, {"error": "A branch escolhida não está mais disponível."})
                    return
            except ValidationError as exc:
                message = exc.errors()[0]["msg"]
                self._json(400, {"error": f"Confira os dados do projeto. {message}"})
                return
            except (ValueError, RemoteGitError) as exc:
                self._json(400, {"error": str(exc)})
                return

            project_id = self.headers.get("X-Sentinela-Project") or None
            try:
                saved = registry.save(data, project_id)
            except sqlite3.IntegrityError:
                self._json(409, {"error": "Essa origem já está cadastrada."})
                return
            except LookupError as exc:
                self._json(404, {"error": str(exc)})
                return
            except sqlite3.Error:
                self._json(500, {"error": "Não foi possível salvar o cadastro local."})
                return
            self._json(200, {"project": saved.model_dump()})

        def _selected_project(self) -> Project | None:
            """Projeto do cabeçalho; sem ele, a resposta de erro já foi enviada."""
            project_id = self.headers.get("X-Sentinela-Project")
            try:
                project = next((item for item in list_projects() if item.id == project_id), None)
            except sqlite3.Error:
                self._json(500, {"error": "Cadastro local indisponível."})
                return None
            if project is None:
                self._json(400, {"error": "Selecione um projeto cadastrado."})
            return project

        def _show_history(self) -> None:
            project = self._selected_project()
            if project is None:
                return
            origin = review_origin(project.path, project.branch)
            try:
                body = self._body()
                if self.path == "/history":
                    self._json(200, {"reviews": registry.results(origin)})
                    return
                request = SavedReviewRequest.model_validate_json(body)
                result = registry.result(origin, request.id)
            except sqlite3.Error:
                self._json(500, {"error": "Histórico local indisponível."})
                return
            except ValueError:
                self._json(400, {"error": "Análise inválida."})
                return
            if result is None:
                self._json(404, {"error": "Essa análise não está mais no histórico."})
                return
            self._json(200, result)

        def _review_project(self) -> None:
            project = self._selected_project()
            if project is None:
                return

            try:
                options = (
                    ReviewRequest.model_validate_json(self._body())
                    if self.headers.get("Content-Length") not in {None, "0"}
                    else ReviewRequest()
                )
            except ValueError:
                self._json(400, {"error": "Confira o perfil e o SHA completo do commit."})
                return
            executes = options.run_tests or bool(options.checks)
            if (options.commit and not project.branch) or (executes and project.branch):
                self._json(
                    400,
                    {
                        "error": "SHA personalizado exige origem remota. Testes, tipos, lint e "
                        "cobertura só rodam em pastas locais."
                    },
                )
                return

            if not busy.acquire(blocking=False):
                self._json(409, {"error": "Já existe uma análise em andamento. Tente novamente."})
                return
            try:
                # O registro no histórico fica sob o bloqueio para manter a ordem das análises.
                status, payload = self._run_review(project, options)
            finally:
                busy.release()
            self._json(status, payload)

        def _run_review(
            self, project: Project, options: ReviewRequest
        ) -> tuple[int, dict[str, object]]:
            try:
                source = (
                    checkout_branch(project.path, project.branch, commit=options.commit)
                    if project.branch is not None
                    else nullcontext((Path(project.path), None))
                )
                with source as (path, commit):
                    if path.resolve(strict=True) != path:
                        raise ValueError("O diretório cadastrado mudou.")
                    context = collect_context(
                        path,
                        extra_excludes=project.excludes,
                        run_tests=options.run_tests,
                        allow_network_audit=options.audit_dependencies,
                        enabled_tools=tuple(sorted(set(options.tools))),
                        enabled_checks=tuple(sorted(set(options.checks))),
                        max_findings=2000,
                    )
                    architecture = review_architecture(context)
                    report = review(
                        context,
                        classifier=FakeClassifier(),
                        architecture=architecture,
                        revision=commit or working_tree_revision(path),
                    )
                    scope = scope_key(context, review_origin(project.path, project.branch), "fake")
                    current = snapshot(report, scope)
                    try:
                        changes = registry.record_review(report, current)
                        report = report.model_copy(update={"changes": changes})
                    except (sqlite3.Error, ValueError):
                        report = report.model_copy(
                            update={
                                "warnings": (
                                    *report.warnings,
                                    "Histórico local indisponível nesta execução.",
                                ),
                            }
                        )
                decisions = {decision.finding_id: decision for decision in report.decisions}
                findings = []
                for finding in report.findings:
                    decision = decisions.get(finding.id)
                    if decision is not None and decision.false_positive:
                        continue
                    safe = mask_finding(finding)
                    findings.append(
                        {
                            "title": safe.title,
                            "file": safe.file,
                            "line": finding.line,
                            "severity": (decision.severity if decision else finding.raw_severity),
                        }
                    )
            except RemoteGitError as exc:
                return 502, {"error": str(exc)}
            except (OSError, RuntimeError, ValueError):
                return 500, {"error": "A análise falhou. Confira se o projeto está disponível."}

            review_id = secrets.token_hex(4)
            created_at = datetime.now(UTC).isoformat(timespec="seconds")
            try:
                false_positives = sorted(registry.triaged(scope))
            except sqlite3.Error:
                false_positives = []
            result: dict[str, object] = {
                "id": review_id,
                "created_at": created_at,
                "warnings": [mask_text(item) for item in report.warnings],
                "checks": [
                    {**item.model_dump(mode="json"), "label": item.status.label}
                    for item in report.checks
                ],
                "coverage": [entry.model_dump(mode="json") for entry in report.coverage],
                "suppressed": len(report.findings) - len(findings),
                "revision": report.revision,
                "profile": report.profile.model_dump(mode="json") if report.profile else None,
                "priorities": [item.model_dump(mode="json") for item in report.priorities],
                "scope": scope,
                "false_positives": false_positives,
                "changes": report.changes.model_dump(mode="json") if report.changes else None,
                "markdown": markdown.render(report, include_findings=False),
                "commit": commit,
                "architecture": asdict(architecture),
                "findings": findings,
                "duration": report.metadata.duration_seconds,
            }
            try:
                registry.save_result(
                    review_origin(project.path, project.branch),
                    scope,
                    _summary(report, review_id, created_at, len(findings)),
                    result,
                )
            except sqlite3.Error:
                result["warnings"] = [
                    *(mask_text(item) for item in report.warnings),
                    "Esta análise não pôde ser guardada no histórico local.",
                ]
            return 200, result

    with _LocalServer((_HOST, args.port), Handler) as server:
        authority = f"{_HOST}:{server.server_port}"
        print(f"Interface local em http://{authority}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
