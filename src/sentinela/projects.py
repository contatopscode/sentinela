"""Cadastro de projetos da interface local."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinela.models import Report, ReviewChanges
from sentinela.remote_git import repository_url
from sentinela.review_history import ReviewSnapshot, comparison


class ProjectScope(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=120)
    path: str = Field(min_length=1, max_length=4096)
    branch: str | None = Field(default=None, min_length=1, max_length=1024)
    excludes: tuple[str, ...] = Field(default=(), max_length=100)


class ProjectInput(ProjectScope):
    @model_validator(mode="after")
    def validate_scope(self) -> Self:
        self.path = (
            self._validate_local_path() if self.branch is None else repository_url(self.path)
        )
        normalized_excludes: list[str] = []
        for entry in self.excludes:
            relative = Path(entry.strip())
            if not relative.parts or relative.anchor or ".." in relative.parts:
                raise ValueError("Use nomes ou caminhos relativos nas exclusões.")
            normalized_excludes.append(relative.as_posix())
        self.excludes = tuple(dict.fromkeys(normalized_excludes))
        return self

    def _validate_local_path(self) -> str:
        path = Path(self.path).expanduser()
        if not path.is_absolute():
            raise ValueError("Informe o caminho absoluto da pasta.")
        try:
            resolved = path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ValueError("A pasta informada não está disponível.") from exc
        if not resolved.is_dir():
            raise ValueError("Informe uma pasta existente.")
        return str(resolved)


class Project(ProjectScope):
    id: str


def review_origin(path: str, branch: str | None) -> str:
    """Identifica o alvo da análise, inclusive o de pastas abertas só na sessão."""
    return json.dumps([path, branch])


class ProjectRegistry:
    def __init__(self, database: Path, history_limit: int = 30) -> None:
        self.database = database
        self.history_limit = history_limit
        database.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.close(os.open(database, os.O_CREAT | os.O_WRONLY, 0o600))
        with closing(sqlite3.connect(database)) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """CREATE TABLE IF NOT EXISTS projects (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL,
                    path TEXT NOT NULL UNIQUE, excludes TEXT NOT NULL, branch TEXT
                )"""
            )
            columns = {row[1] for row in connection.execute("PRAGMA table_info(projects)")}
            if "branch" not in columns:
                connection.execute("ALTER TABLE projects ADD COLUMN branch TEXT")
            connection.execute(
                """CREATE TABLE IF NOT EXISTS review_history (
                    scope TEXT PRIMARY KEY, snapshot TEXT NOT NULL
                )"""
            )
            connection.execute("""CREATE TABLE IF NOT EXISTS priority_triage (
                scope TEXT NOT NULL, priority_key TEXT NOT NULL,
                PRIMARY KEY (scope, priority_key))""")
            connection.execute("""CREATE TABLE IF NOT EXISTS reviews (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
                origin TEXT NOT NULL, scope TEXT NOT NULL,
                summary TEXT NOT NULL, result TEXT NOT NULL)""")
            connection.execute(
                "CREATE INDEX IF NOT EXISTS reviews_origin ON reviews (origin, sequence)"
            )

    def save_result(
        self, origin: str, scope: str, summary: dict[str, object], result: dict[str, object]
    ) -> None:
        """Guarda a análise e descarta as mais antigas do mesmo alvo acima do limite."""
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "INSERT INTO reviews (id, origin, scope, summary, result) VALUES (?, ?, ?, ?, ?)",
                (summary["id"], origin, scope, json.dumps(summary), json.dumps(result)),
            )
            connection.execute(
                """DELETE FROM reviews WHERE origin = ? AND sequence NOT IN (
                    SELECT sequence FROM reviews WHERE origin = ?
                    ORDER BY sequence DESC LIMIT ?)""",
                (origin, origin, self.history_limit),
            )

    def results(self, origin: str) -> list[dict[str, object]]:
        """Resumos das análises guardadas, da mais recente para a mais antiga."""
        with closing(sqlite3.connect(self.database)) as connection:
            rows = connection.execute(
                "SELECT summary FROM reviews WHERE origin = ? ORDER BY sequence DESC", (origin,)
            ).fetchall()
        return [json.loads(row[0]) for row in rows]

    def result(self, origin: str, review_id: str) -> dict[str, object] | None:
        with closing(sqlite3.connect(self.database)) as connection:
            row = connection.execute(
                "SELECT scope, result FROM reviews WHERE origin = ? AND id = ?",
                (origin, review_id),
            ).fetchone()
        if row is None:
            return None
        # A classificação manual pode ter mudado depois da análise.
        return {**json.loads(row[1]), "false_positives": sorted(self.triaged(row[0]))}

    def triaged(self, scope: str) -> set[str]:
        with closing(sqlite3.connect(self.database)) as connection:
            return {
                row[0]
                for row in connection.execute(
                    "SELECT priority_key FROM priority_triage WHERE scope = ?", (scope,)
                )
            }

    def set_false_positive(self, scope: str, key: str, marked: bool) -> None:
        with closing(sqlite3.connect(self.database)) as connection, connection:
            row = connection.execute(
                "SELECT snapshot FROM review_history WHERE scope = ?", (scope,)
            ).fetchone()
            known = row is not None and (
                key in ReviewSnapshot.model_validate_json(row[0]).priorities
                or self._in_saved_result(connection, scope, key)
            )
            if not known:
                raise ValueError("Achado não encontrado no histórico deste perfil.")
            if marked:
                connection.execute(
                    "INSERT OR IGNORE INTO priority_triage VALUES (?, ?)", (scope, key)
                )
            else:
                connection.execute(
                    "DELETE FROM priority_triage WHERE scope = ? AND priority_key = ?", (scope, key)
                )

    @staticmethod
    def _in_saved_result(connection: sqlite3.Connection, scope: str, key: str) -> bool:
        """O achado pode ter saído do último registro e ainda estar em uma análise antiga."""
        rows = connection.execute("SELECT result FROM reviews WHERE scope = ?", (scope,))
        return any(
            item["key"] == key for row in rows for item in json.loads(row[0]).get("priorities", ())
        )

    def record_review(self, report: Report, current: ReviewSnapshot) -> ReviewChanges | None:
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            previous = connection.execute(
                "SELECT snapshot FROM review_history WHERE scope = ?", (current.scope,)
            ).fetchone()
            changes = None
            if previous is not None:
                changes, current = comparison(
                    report, current, ReviewSnapshot.model_validate_json(previous[0])
                )
            connection.execute(
                """INSERT INTO review_history (scope, snapshot) VALUES (?, ?)
                ON CONFLICT(scope) DO UPDATE SET snapshot = excluded.snapshot""",
                (current.scope, current.model_dump_json()),
            )
        return changes

    def list(self) -> list[Project]:
        with closing(sqlite3.connect(self.database)) as connection:
            rows = connection.execute(
                "SELECT id, name, path, excludes, branch FROM projects ORDER BY name COLLATE NOCASE, id"
            ).fetchall()
        return [
            Project(id=key, name=name, path=path, excludes=json.loads(excludes), branch=branch)
            for key, name, path, excludes, branch in rows
        ]

    def save(self, data: ProjectInput, project_id: str | None) -> Project:
        fields = (data.name, data.path, json.dumps(data.excludes), data.branch)
        with closing(sqlite3.connect(self.database)) as connection, connection:
            if project_id is None:
                project_id = secrets.token_hex(16)
                connection.execute(
                    "INSERT INTO projects (name, path, excludes, branch, id) VALUES (?, ?, ?, ?, ?)",
                    (*fields, project_id),
                )
            else:
                updated = connection.execute(
                    "UPDATE projects SET name = ?, path = ?, excludes = ?, branch = ? WHERE id = ?",
                    (*fields, project_id),
                )
                if updated.rowcount == 0:
                    raise LookupError("Projeto não encontrado. Recarregue a página.")
        return Project(
            id=project_id,
            name=data.name,
            path=data.path,
            excludes=data.excludes,
            branch=data.branch,
        )
