"""Comparação local entre análises de escopo equivalente."""

from __future__ import annotations

import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Literal

from pydantic import BaseModel, ConfigDict

from sentinela import __version__
from sentinela.collector import AnalysisContext
from sentinela.fingerprint import content_fingerprint
from sentinela.models import Report, ReviewChanges

_MAX_SNAPSHOT_BYTES = 10_000_000


class ObservedPriority(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str
    reference: str


class ReviewSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    scope: str
    revision: str
    priorities: dict[str, ObservedPriority]


def scope_key(context: AnalysisContext, origin: str, classifier: str) -> str:
    profile = (
        __version__,
        origin,
        classifier,
        context.enabled_analyzers,
        context.enabled_tools,
        context.sarif_inputs,
        context.excludes,
        context.run_tests,
        context.allow_network_audit,
        context.max_file_bytes,
        context.max_findings,
        context.max_evidence_chars,
        context.timeout_seconds,
        context.passthrough_env,
    )
    # Só entra quando usado, para não separar o histórico de quem não usa a opção.
    extra = (context.enabled_checks,) if context.enabled_checks else ()
    return content_fingerprint(json.dumps(profile + extra))


def snapshot(report: Report, scope: str) -> ReviewSnapshot:
    priorities = {}
    for item in report.priorities:
        evidence = item.evidence[0]
        location = evidence.file or "origem sem arquivo"
        if evidence.line is not None:
            location += f":{evidence.line}"
        priorities[item.key] = ObservedPriority(
            source=evidence.source,
            reference=f"{item.area} · {evidence.rule} · {location}",
        )
    return ReviewSnapshot(
        scope=scope,
        revision=report.revision or "Arquivos locais",
        priorities=priorities,
    )


def comparison(
    report: Report, current: ReviewSnapshot, previous: ReviewSnapshot
) -> tuple[ReviewChanges, ReviewSnapshot]:
    if previous.scope != current.scope:
        raise ValueError("Compare análises do mesmo projeto e perfil.")
    states = {
        key: "persistent" if key in previous.priorities else "new" for key in current.priorities
    }
    resolved: list[str] = []
    unverified: dict[str, ObservedPriority] = {}
    for key, item in previous.priorities.items():
        if key in states:
            continue
        if item.source in report.completed_checks and key not in report.suppressed_priority_keys:
            resolved.append(item.reference)
        else:
            unverified[key] = item
    changes = ReviewChanges(
        previous_revision=previous.revision,
        new=len(current.priorities.keys() - previous.priorities.keys()),
        persistent=len(current.priorities.keys() & previous.priorities.keys()),
        resolved=len(resolved),
        unverified=len(unverified),
        states=states,
        resolved_items=tuple(resolved),
        unverified_items=tuple(item.reference for item in unverified.values()),
    )
    next_snapshot = current.model_copy(update={"priorities": {**current.priorities, **unverified}})
    return changes, next_snapshot


def load_snapshot(path: Path) -> ReviewSnapshot:
    with path.open("rb") as source:
        payload = source.read(_MAX_SNAPSHOT_BYTES + 1)
    if len(payload) > _MAX_SNAPSHOT_BYTES:
        raise ValueError("O registro anterior excede o limite de leitura.")
    try:
        return ReviewSnapshot.model_validate_json(payload)
    except ValueError as exc:
        raise ValueError("Registro de diagnóstico inválido.") from exc


def save_snapshot(path: Path, current: ReviewSnapshot) -> None:
    temporary: Path | None = None
    try:
        payload = current.model_dump_json().encode()
        if len(payload) > _MAX_SNAPSHOT_BYTES:
            raise ValueError("O registro do diagnóstico excede o limite de gravação.")
        with NamedTemporaryFile(dir=path.parent, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(payload)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
