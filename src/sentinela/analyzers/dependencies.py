"""Auditoria de dependências declaradas no repositório (pip-audit e npm audit)."""

from __future__ import annotations

import codecs
import json
import os
import re
import shlex
import tempfile
import tomllib
from collections.abc import Iterator
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

from sentinela.analyzers.base import CommandRunner
from sentinela.analyzers.commands import ToolUnavailableError
from sentinela.collector import AnalysisContext
from sentinela.manifests import ManifestKind, manifest_kind
from sentinela.masking import mask_text
from sentinela.models import Analyzer, Finding, Severity

_MAX_TEXT = 200

_NPM_SEVERITIES = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "moderate": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}
_GHSA = re.compile(r"(?i)GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}")
# IDs de vulnerabilidade conhecidos dos serviços usados pelo pip-audit (PyPI e OSV).
_PIP_ADVISORY = re.compile(
    r"(?i)(?:PYSEC-\d{4}-\d+|CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}"
    r"|OSV-\d{4}-\d+)"
)
# Formatos esperados de nome de pacote (PEP 503 e npm). O "~" fica de fora para que
# um identificador opaco nunca se confunda com um valor literal.
_PIP_PACKAGE = re.compile(r"[a-z0-9](?:[a-z0-9._-]{0,212}[a-z0-9])?")
_NPM_PACKAGE = re.compile(r"(?:@[a-z0-9][a-z0-9._-]{0,213}/)?[a-z0-9][a-z0-9._-]{0,213}")
_MAX_PACKAGE = 214

# Espelham o pip_requirements_parser, que o pip-audit usa: o que ele entende como
# inclusão precisa ser visto aqui, inclusive a codificação declarada no arquivo.
_COMMENT = re.compile(r"(^|\s+)(#.*)$")
_ENCODING = re.compile(rb"coding[:=]\s*([-\w.]+)")
# BOMs maiores primeiro: o de UTF-32 LE começa com os mesmos bytes do de UTF-16 LE.
_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
)

# Só nome, extras e versões de índice. O pip-audit grava as dependências do
# pyproject num requirements sem validar, e ali URL, caminho ou opção do pip fariam
# o pip construir (e executar) código escolhido pelo repositório.
_INDEX_REQUIREMENT = re.compile(
    r"\s*[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
    r"\s*(?:\[[A-Za-z0-9._,\s-]*\])?"
    r"\s*[()<>=!~,.*+\sA-Za-z0-9_-]*"
    r"(?:;[\sA-Za-z0-9._'\"<>=!~(),+*-]*)?"
)
_PIP_OPTION = re.compile(r"(?:^|\s)-")

# No Windows o npm é um .cmd, e o cmd.exe interpreta estes caracteres no caminho.
_WINDOWS = os.name == "nt"
_CMD_METACHARACTERS = frozenset('&|<>^%!"')


class ToolReportedError(ValueError):
    """A ferramenta devolveu um JSON de erro em vez do resultado."""


class InvalidResponseError(ValueError):
    """O JSON não tem o formato esperado."""


def audit_dependencies(
    context: AnalysisContext,
    runner: CommandRunner,
    warnings: list[str],
    completed: list[str] | None = None,
) -> list[Finding]:
    """Audita cada manifesto coletado; a falha de um não impede os demais."""
    if not context.dependency_files:
        warnings.append(
            "Auditoria de dependências: nenhum manifesto reconhecido "
            "(requirements*.txt, pyproject.toml, package-lock.json)."
        )
        return []
    findings: list[Finding] = []
    missing: set[str] = set()
    # Fora do repositório: o pip-audit chama `python -m pip`, que importaria um
    # `pip.py` do diretório corrente. Os alvos vão sempre por caminho absoluto.
    with tempfile.TemporaryDirectory(prefix="sentinela-audit-") as neutral:
        isolated = replace(context, root=Path(neutral))
        for path in sorted(
            context.dependency_files, key=lambda item: item.relative_to(context.root).as_posix()
        ):
            manifest = path.relative_to(context.root).as_posix()
            command = _command(path, manifest, context.max_file_bytes, warnings)
            if command is None:
                continue
            tool = command[0]
            if tool in missing:
                continue
            try:
                code, stdout, _ = runner(command, isolated)
                audited = _findings(tool, code, stdout, manifest, warnings)
                if audited is not None:
                    findings.extend(audited)
                    if completed is not None:
                        completed.append(manifest)
            except ToolUnavailableError:
                missing.add(tool)
                warnings.append(f"Ferramenta opcional ausente: {tool}")
            except TimeoutError:
                warnings.append(
                    f"Auditoria de dependências excedeu o tempo em {manifest} ({tool})."
                )
            except OSError as exc:
                warnings.append(_failure(manifest, tool, type(exc).__name__))
    return findings


def _command(path: Path, manifest: str, max_bytes: int, warnings: list[str]) -> list[str] | None:
    """Argv do auditor para o manifesto, ou None quando não há o que auditar."""
    absolute = path.absolute()
    kind = manifest_kind(path.name)
    if kind is ManifestKind.REQUIREMENTS:
        raw = _read_manifest(absolute, manifest, max_bytes, warnings)
        if raw is None:
            return None
        if _has_include(raw):
            warnings.append(
                f"Auditoria de dependências ignorou {manifest}: há inclusão por "
                "-r/--requirement, que o modo congelado não lê."
            )
            return None
        # Modo congelado: sem venv e sem pip, logo sem executar código do repositório.
        return ["pip-audit", "--format", "json", "--no-deps", "--disable-pip", "-r", str(absolute)]
    if kind is ManifestKind.PYPROJECT:
        raw = _read_manifest(absolute, manifest, max_bytes, warnings)
        if raw is None:
            return None
        dependencies = _project_dependencies(raw)
        if not dependencies:
            return None
        if not all(map(_is_index_requirement, dependencies)):
            warnings.append(
                f"Auditoria de dependências ignorou {manifest}: há dependência com URL, "
                "caminho ou opção do pip, que poderia executar código."
            )
            return None
        return ["pip-audit", "--format", "json", str(absolute.parent)]
    if kind is ManifestKind.PACKAGE_LOCK:
        directory = str(absolute.parent)
        if _WINDOWS and _CMD_METACHARACTERS.intersection(directory):
            warnings.append(
                f"Auditoria de dependências ignorou {manifest}: o caminho tem caracteres "
                "que o cmd.exe interpretaria."
            )
            return None
        return ["npm", "audit", "--json", "--prefix", directory]
    return None


def _is_index_requirement(item: str) -> bool:
    return (
        item.splitlines() == [item]
        and _PIP_OPTION.search(item) is None
        and _INDEX_REQUIREMENT.fullmatch(item) is not None
    )


def _read_manifest(path: Path, manifest: str, max_bytes: int, warnings: list[str]) -> bytes | None:
    """Conteúdo do manifesto Python, ou None (com aviso) se não der para lê-lo inteiro."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
    except OSError as exc:
        warnings.append(_failure(manifest, "pip-audit", type(exc).__name__))
        return None
    if len(raw) > max_bytes:
        warnings.append(_failure(manifest, "pip-audit", "arquivo acima do limite"))
        return None
    return raw


def _has_include(raw: bytes) -> bool:
    return any(map(_is_include, _logical_lines(_decode_requirements(raw))))


def _decode_requirements(raw: bytes) -> str:
    for bom, encoding in _BOMS:
        if raw.startswith(bom):
            return raw[len(bom) :].decode(encoding, "replace")
    for line in raw.split(b"\n")[:2]:
        if line.startswith(b"#") and (declared := _ENCODING.search(line)):
            try:
                return raw.decode(declared.group(1).decode("ascii"), "replace")
            except (LookupError, ValueError):
                break
    return raw.decode("utf-8", "replace")


def _logical_lines(text: str) -> Iterator[str]:
    """Linhas com as continuações por barra invertida unidas e sem comentários."""
    pending: list[str] = []
    for line in text.splitlines():
        comment = _COMMENT.match(line)
        if line.endswith("\\") and not comment:
            pending.append(line.strip("\\"))
            continue
        # O espaço mantém o comentário reconhecível depois da união.
        pending.append(f" {line}" if comment else line)
        yield _COMMENT.sub("", "".join(pending)).strip()
        pending = []
    if pending:
        yield _COMMENT.sub("", "".join(pending)).strip()


def _is_include(line: str) -> bool:
    # A inclusão pode vir depois de outra opção (`--pre -r base.txt`).
    tokens = line.split(" ")
    start = next((index for index, token in enumerate(tokens) if token.startswith("-")), None)
    if start is None:
        return False
    options = " ".join(tokens[start:])
    try:
        words = shlex.split(options)
    except ValueError:
        words = options.split()
    return any(word.startswith(("-r", "--requirement")) for word in words)


def _project_dependencies(raw: bytes) -> list[str]:
    """`[project].dependencies`; TOML inválido ou sem lista estática vira lista vazia."""
    try:
        project = tomllib.loads(raw.decode("utf-8")).get("project")
    except (ValueError, RecursionError):
        return []
    dependencies = project.get("dependencies") if isinstance(project, dict) else None
    if not isinstance(dependencies, list):
        return []
    if not all(isinstance(item, str) for item in dependencies):
        return []
    return dependencies


def _findings(
    tool: str, code: int, stdout: str, manifest: str, warnings: list[str]
) -> list[Finding] | None:
    # stdout e stderr nunca vão para os avisos: podem trazer caminho, URL ou credencial.
    if code not in {0, 1} or not stdout.strip():
        warnings.append(_failure(manifest, tool, f"código {code}"))
        return None
    try:
        if tool == "npm":
            return parse_npm_audit(stdout, manifest)
        findings, skipped = parse_pip_audit(stdout, manifest)
    except ToolReportedError:
        warnings.append(_failure(manifest, tool, f"código {code}"))
        return None
    except (ValueError, RecursionError):
        warnings.append(_failure(manifest, tool, "resposta inválida"))
        return None
    if skipped:
        warnings.append(
            f"Auditoria de dependências ignorou {skipped} dependência(s) "
            f"sem versão fixada em {manifest}."
        )
    return findings


def _failure(manifest: str, tool: str, detail: str) -> str:
    return f"Auditoria de dependências falhou para {manifest} ({tool}, {detail})."


def _safe_text(value: str) -> str:
    return mask_text(value, _MAX_TEXT)


def _digest(value: str) -> str:
    return sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


def _safe_package(value: str, pattern: re.Pattern[str]) -> str:
    """Nome de pacote no formato esperado, ou identificador opaco estável."""
    if (
        len(value) <= _MAX_PACKAGE
        and pattern.fullmatch(value) is not None
        and mask_text(value, _MAX_PACKAGE) == value
    ):
        return value
    return f"~pkg-{_digest(value)}"


def _safe_advisory_id(value: str) -> str:
    """ID de vulnerabilidade em formato conhecido, ou identificador opaco estável."""
    if _PIP_ADVISORY.fullmatch(value) is not None:
        return value.upper()
    return f"~vuln-{_digest(value)}"


def parse_pip_audit(payload: str, manifest: str) -> tuple[list[Finding], int]:
    """Achados e número de dependências puladas."""
    data = json.loads(payload)
    packages = data.get("dependencies") if isinstance(data, dict) else None
    if not isinstance(packages, list):
        raise InvalidResponseError("saída do pip-audit sem a lista `dependencies`")
    findings: dict[tuple[str, str], Finding] = {}
    skipped = 0
    for package in packages:
        if not isinstance(package, dict):
            continue
        # O nome de uma entrada pulada pode ser a linha inteira, com URL e credencial.
        if "skip_reason" in package:
            skipped += 1
            continue
        name, version = package.get("name"), package.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        for vulnerability in _dicts(package.get("vulns")):
            identifier = vulnerability.get("id")
            if not isinstance(identifier, str) or not identifier:
                continue
            evidence = f"Versão instalada: {version}"
            fixes = vulnerability.get("fix_versions")
            if isinstance(fixes, list) and fixes:
                evidence += f"; corrigido em: {', '.join(map(str, fixes))}"
            safe_name = _safe_package(name, _PIP_PACKAGE)
            safe_id = _safe_advisory_id(identifier)
            findings.setdefault(
                (name, safe_id),
                Finding(
                    id=f"pip-audit:{manifest}:{safe_name}:{safe_id}",
                    analyzer=Analyzer.SECURITY,
                    source="dependencies",
                    rule=safe_id,
                    title=_safe_text(f"Vulnerabilidade reportada em {safe_name}"),
                    file=manifest,
                    evidence=_safe_text(evidence),
                    # O pip-audit não informa severidade.
                    raw_severity=Severity.HIGH,
                ),
            )
    return list(findings.values()), skipped


def parse_npm_audit(payload: str, manifest: str) -> list[Finding]:
    """Um achado por advisory; itens de `via` em texto são só dependência transitiva."""
    data = json.loads(payload)
    if isinstance(data, dict) and "error" in data:
        raise ToolReportedError("npm audit devolveu erro")
    vulnerabilities = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(vulnerabilities, dict):
        raise InvalidResponseError("saída do npm audit sem o dicionário `vulnerabilities`")
    findings: dict[tuple[str, str], Finding] = {}
    for package, entry in vulnerabilities.items():
        if not isinstance(entry, dict):
            continue
        safe_package = _safe_package(package, _NPM_PACKAGE)
        via = entry.get("via")
        for position, advisory in enumerate(via if isinstance(via, list) else []):
            if not isinstance(advisory, dict):
                continue
            rule = _npm_rule(advisory, position)
            severity = str(advisory.get("severity") or entry.get("severity")).lower()
            title = _safe_text(str(advisory.get("title") or "sem título"))
            affected = advisory.get("range") or entry.get("range") or "desconhecida"
            findings.setdefault(
                (package, rule),
                Finding(
                    id=f"npm-audit:{manifest}:{safe_package}:{rule}",
                    analyzer=Analyzer.SECURITY,
                    source="dependencies",
                    rule=rule,
                    title=_safe_text(f"Vulnerabilidade em {safe_package}: {title}"),
                    file=manifest,
                    evidence=_safe_text(f"Pacote: {safe_package}; faixa vulnerável: {affected}"),
                    raw_severity=_NPM_SEVERITIES.get(severity, Severity.HIGH),
                ),
            )
    return list(findings.values())


def _npm_rule(advisory: dict[str, object], position: int) -> str:
    match = _GHSA.search(str(advisory.get("url", "")))
    if match:
        return match.group(0).upper()
    source = advisory.get("source")
    if type(source) is int:
        return f"npm-{source}"
    if isinstance(source, str) and source:
        return f"~npm-advisory-{_digest(source)}"
    return f"~npm-position-{position}"


def _dicts(value: object) -> Iterator[dict[str, object]]:
    if isinstance(value, list):
        yield from (item for item in value if isinstance(item, dict))
