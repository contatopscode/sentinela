"""Contratos de dados entre os componentes do Sentinela."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Analyzer(StrEnum):
    QA = "qa"
    SECURITY = "security"
    PERFORMANCE = "performance"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Finding(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    analyzer: Analyzer
    rule: str
    title: str
    file: str
    line: int | None = Field(default=None, ge=1)
    evidence: str = ""
    # Identidade de conteúdo para o baseline: hash, nunca texto bruto do achado.
    # Fica fora das saídas (JSON, SARIF) para não mudar o contrato do relatório.
    fingerprint: str = Field(default="", exclude=True)
    source: str = Field(default="", exclude=True)
    raw_severity: Severity


class Decision(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    finding_id: str
    severity: Severity
    false_positive: bool = False
    duplicate_group: str | None = None
    confidence: float = Field(ge=0, le=1)
    classified: bool = True


class ExecutionMetadata(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    duration_seconds: float = Field(default=0, ge=0)
    models_used: tuple[str, ...] = ()
    tokens_used: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0, ge=0)


class CoverageStatus(StrEnum):
    VERIFIED = "verified"
    PARTIAL = "partial"
    NOT_VERIFIED = "not_verified"

    @property
    def label(self) -> str:
        return {
            CoverageStatus.VERIFIED: "Verificada",
            CoverageStatus.PARTIAL: "Parcial",
            CoverageStatus.NOT_VERIFIED: "Não verificada",
        }[self]


class CoverageEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    area: str
    status: CoverageStatus
    details: tuple[str, ...]


class CheckStatus(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    ERROR = "error"
    UNAVAILABLE = "unavailable"
    DISABLED = "disabled"

    @property
    def label(self) -> str:
        return {
            CheckStatus.PASSED: "Concluída sem erros",
            CheckStatus.FAILED: "Encontrou erros",
            CheckStatus.TIMEOUT: "Tempo esgotado",
            CheckStatus.ERROR: "Sem resultado",
            CheckStatus.UNAVAILABLE: "Indisponível",
            CheckStatus.DISABLED: "Não habilitada",
        }[self]


class CheckRun(BaseModel):
    """Comando detectado na revisão e o que aconteceu com ele."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: str
    command: str
    file: str = ""
    status: CheckStatus
    detail: str = ""


class Evidence(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source: str
    rule: str
    file: str
    line: int | None = None
    detail: str


class Priority(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    key: str
    area: str
    severity: Severity
    title: str
    confidence: str
    rationale: str = ""
    impact: str
    correction: str
    verification: str
    evidence: tuple[Evidence, ...]


class ReviewChanges(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    previous_revision: str
    new: int
    persistent: int
    resolved: int
    unverified: int
    states: dict[str, str]
    resolved_items: tuple[str, ...] = ()
    unverified_items: tuple[str, ...] = ()


class ReviewProfile(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    sentinela_version: str
    classifier: str
    languages: tuple[str, ...]
    analyzers: tuple[str, ...]
    excludes: tuple[str, ...]
    tools_requested: tuple[str, ...]
    sources_received: tuple[str, ...]
    run_tests: bool
    network_audit: bool
    checks_requested: tuple[str, ...] = ()


class Report(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    summary: str
    findings: tuple[Finding, ...] = ()
    decisions: tuple[Decision, ...] = ()
    suggestions: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    coverage: tuple[CoverageEntry, ...] = ()
    checks: tuple[CheckRun, ...] = ()
    priorities: tuple[Priority, ...] = ()
    revision: str | None = None
    changes: ReviewChanges | None = None
    profile: ReviewProfile | None = None
    completed_checks: tuple[str, ...] = ()
    suppressed_priority_keys: frozenset[str] = Field(default=frozenset(), exclude=True)
    metadata: ExecutionMetadata = Field(default_factory=ExecutionMetadata)


def json_compatible(value: Any) -> Any:
    """Converte modelos Sentinela em estruturas Python serializáveis em JSON."""
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    raise TypeError(f"Tipo não suportado: {type(value).__name__}")
