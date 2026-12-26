"""Leitura de SARIF 2.1.0 produzido por ferramentas externas.

O Sentinela agrega resultados de qualquer ferramenta que emita SARIF, em vez de
reimplementar regras por linguagem. Nenhum trecho de código do repositório
analisado entra no achado: a mensagem passa pelo mascaramento e a evidência
fica vazia, como já acontece com o Bandit.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from sentinela.analyzers.security import mask_secrets
from sentinela.fingerprint import content_fingerprint
from sentinela.models import Analyzer, Finding, Severity

_LEVELS: dict[str, Severity] = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFO,
}

_QUALITY_TAGS = frozenset({"quality", "maintainability", "correctness", "bug", "style"})


class SarifError(ValueError):
    """O documento não é um SARIF 2.1.0 utilizável."""


def _security_severity(value: object) -> Severity | None:
    """Escala numérica do code scanning: >9 crítica, 7–8,9 alta, 4–6,9 média, 0,1–3,9 baixa."""
    try:
        score = float(str(value))
    except (TypeError, ValueError):
        return None
    # NaN, infinito e valores fora da escala de 0 a 10 deixam a decisão para o level.
    if not math.isfinite(score) or not 0.0 <= score <= 10.0:
        return None
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score >= 0.1:
        return Severity.LOW
    return Severity.INFO


def _level(value: object) -> Severity | None:
    if not isinstance(value, str):
        return None
    return _LEVELS.get(value.strip().lower())


def _relative_path(uri: str, root: Path) -> str:
    """Converte a URI do artefato em caminho relativo à raiz analisada."""
    if not uri:
        return ""
    if uri.startswith("file://"):
        parsed = urlparse(uri)
        raw = unquote(parsed.path)
        # Windows: file:///C:/x chega como /C:/x.
        if len(raw) > 2 and raw[0] == "/" and raw[2] == ":":
            raw = raw[1:]
        candidate = Path(raw)
    else:
        candidate = Path(unquote(uri))
    try:
        # Relativa parte da raiz; absoluta ignora a raiz no join. As duas passam
        # pela mesma contenção, que também desfaz os "..".
        return (root / candidate).resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        return "" if candidate.name == ".." else candidate.name


def _first_location(result: dict[str, Any], root: Path) -> tuple[str, int | None]:
    locations = result.get("locations")
    if not isinstance(locations, list):
        return "", None
    for location in locations:
        if not isinstance(location, dict):
            continue
        physical = location.get("physicalLocation")
        if not isinstance(physical, dict):
            continue
        artifact = physical.get("artifactLocation")
        if not isinstance(artifact, dict):
            continue
        uri = artifact.get("uri")
        if not isinstance(uri, str) or not uri:
            continue
        line: int | None = None
        region = physical.get("region")
        if isinstance(region, dict):
            start = region.get("startLine")
            if isinstance(start, int) and not isinstance(start, bool) and start >= 1:
                line = start
        return _relative_path(uri, root), line
    return "", None


def _rule_for(result: dict[str, Any], rules: list[Any]) -> dict[str, Any]:
    index = result.get("ruleIndex")
    if isinstance(index, int) and not isinstance(index, bool) and 0 <= index < len(rules):
        candidate = rules[index]
        if isinstance(candidate, dict):
            return candidate
    rule_id = result.get("ruleId")
    for candidate in rules:
        if isinstance(candidate, dict) and candidate.get("id") == rule_id:
            return candidate
    return {}


def _suppressed(result: dict[str, Any]) -> bool:
    """Supressões aceitas não são achados: a ferramenta já decidiu que não vale reportar."""
    suppressions = result.get("suppressions")
    if not isinstance(suppressions, list):
        return False
    return any(
        isinstance(item, dict) and str(item.get("status", "")).lower() == "accepted"
        for item in suppressions
    )


def _severity(result: dict[str, Any], rule: dict[str, Any]) -> Severity:
    for source in (result.get("properties"), rule.get("properties")):
        if isinstance(source, dict):
            mapped = _security_severity(source.get("security-severity"))
            if mapped is not None:
                return mapped
    direct = _level(result.get("level"))
    if direct is not None:
        return direct
    configuration = rule.get("defaultConfiguration")
    if isinstance(configuration, dict):
        fallback = _level(configuration.get("level"))
        if fallback is not None:
            return fallback
    return Severity.INFO


def _analyzer_for(result: dict[str, Any], rule: dict[str, Any], default: Analyzer) -> Analyzer:
    """Sem analisador declarado, as tags da regra dizem a que área o achado pertence."""
    for source in (result.get("properties"), rule.get("properties")):
        if not isinstance(source, dict):
            continue
        tags = source.get("tags")
        if not isinstance(tags, list):
            continue
        lowered = {str(tag).strip().lower() for tag in tags}
        if "security" in lowered:
            return Analyzer.SECURITY
        if "performance" in lowered:
            return Analyzer.PERFORMANCE
        if lowered & _QUALITY_TAGS:
            return Analyzer.QA
    return default


def _message(result: dict[str, Any], rule: dict[str, Any], rule_id: str) -> str:
    message = result.get("message")
    if isinstance(message, dict):
        text = message.get("text")
        if isinstance(text, str) and text:
            return text
    description = rule.get("shortDescription")
    if isinstance(description, dict):
        short = description.get("text")
        if isinstance(short, str):
            return short
    return rule_id


def parse(
    payload: str,
    *,
    root: Path,
    analyzer: Analyzer | None = None,
    tool: str | None = None,
) -> list[Finding]:
    """Converte um documento SARIF em achados do Sentinela.

    O nome da ferramenta vem de `runs[].tool.driver.name` quando existir, para
    que um SARIF entregue por arquivo seja identificado sem configuração. Sem
    analisador explícito, as tags da regra definem a área do achado.
    """
    try:
        document = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise SarifError("o conteúdo não é JSON válido") from exc
    if not isinstance(document, dict) or not isinstance(document.get("runs"), list):
        raise SarifError("o documento não tem a lista runs do SARIF 2.1.0")

    findings: list[Finding] = []
    for run in document["runs"]:
        if not isinstance(run, dict):
            continue
        driver: dict[str, Any] = {}
        tool_object = run.get("tool")
        if isinstance(tool_object, dict):
            candidate = tool_object.get("driver")
            if isinstance(candidate, dict):
                driver = candidate
        name = str(driver.get("name") or tool or "sarif")
        raw_rules = driver.get("rules")
        rules: list[Any] = raw_rules if isinstance(raw_rules, list) else []
        raw_results = run.get("results")
        results: list[Any] = raw_results if isinstance(raw_results, list) else []
        for result in results:
            if not isinstance(result, dict) or _suppressed(result):
                continue
            rule = _rule_for(result, rules)
            rule_id = str(result.get("ruleId") or rule.get("id") or name)
            file, line = _first_location(result, root)
            message = _message(result, rule, rule_id)
            title = mask_secrets(message)[:200]
            source = file or f"<{name}>"
            findings.append(
                Finding(
                    source="external",
                    id=f"{name}:{rule_id}:{file}:{line or 0}",
                    analyzer=_analyzer_for(result, rule, analyzer or Analyzer.SECURITY),
                    rule=rule_id,
                    title=title,
                    file=source,
                    line=line,
                    evidence="",
                    # Hash da mensagem antes de mascarar: o título mascarado não
                    # distingue conteúdo diferente no mesmo local.
                    fingerprint=content_fingerprint(
                        "\x00".join((name, rule_id, source, str(line or 0), message))
                    ),
                    raw_severity=_severity(result, rule),
                )
            )
    return findings
