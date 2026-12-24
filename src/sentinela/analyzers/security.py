"""Análise de segurança local e ferramentas externas opcionais."""

from __future__ import annotations

import json
import re
from pathlib import Path

from sentinela.analyzers.base import CommandRunner
from sentinela.analyzers.commands import ToolUnavailableError, run_command
from sentinela.collector import AnalysisContext
from sentinela.masking import mask_text
from sentinela.models import Analyzer, Finding, Severity

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    (
        "generic-assignment",
        re.compile(r"(?i)\b(?:api[_-]?key|secret|password)\s*[:=]\s*['\"]([^'\"]{12,})['\"]"),
    ),
)


# Formas que a atribuição entre aspas acima não cobre: `.env`, YAML e INI com
# `CHAVE=valor` ou `chave: valor` sem aspas, e SQL com `PASSWORD 'valor'`. A
# palavra-chave pode estar no fim de um identificador (`DB_PASSWORD`), daí não usar
# \b dos dois lados. O valor precisa parecer literal: referências (`${VAR}`,
# `os.environ`) já caem fora da classe de caracteres, e prosa ou nome de variável
# não têm número, o que evita transformar configuração legítima em achado.
_LITERAL_KEYWORDS = (
    r"api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key"
    r"|secret|password|passwd|pwd|token|senha|credencial"
)
_LITERAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "credential-literal",
        re.compile(
            r"(?i)(?<![A-Za-z0-9])(?:" + _LITERAL_KEYWORDS + r")(?![A-Za-z0-9])"
            r"\s*[:=]\s*['\"]?([A-Za-z0-9+/=-]{12,})['\"]?"
        ),
    ),
    # SQL usa aspas simples e espaço: `PASSWORD 'valor'`. Só as palavras que
    # aparecem em DDL, para que prosa do tipo "token 'reply-to-inbound'" não entre.
    (
        "sql-credential",
        re.compile(
            r"(?i)(?<![A-Za-z0-9])(?:password|passwd|pwd)(?![A-Za-z0-9])"
            r"\s+'([^'\n]{12,})'"
        ),
    ),
)

_PLACEHOLDER_HINTS = (
    "example",
    "exemplo",
    "fake",
    "dummy",
    "changeme",
    "change-me",
    "change_me",
    "placeholder",
    "replace",
    "your-",
    "your_",
    "sua-",
    "seu-",
    "todo",
)


def _literal_secret_value(value: str) -> bool:
    """Valor literal de verdade tem número: é o que separa segredo de prosa e de
    placeholder (`dev-owner-password`, `changeme`, `your-token-here`).
    """
    lowered = value.lower()
    if any(hint in lowered for hint in _PLACEHOLDER_HINTS):
        return False
    return re.search(r"[0-9]", value) is not None


def _match_secret(line: str) -> tuple[str, re.Pattern[str]] | None:
    """Primeira regra que casa com a linha; padrões literais exigem valor plausível."""
    for rule, pattern in _SECRET_PATTERNS:
        if pattern.search(line):
            return rule, pattern
    for rule, pattern in _LITERAL_PATTERNS:
        match = pattern.search(line)
        if match and _literal_secret_value(match.group(1)):
            return rule, pattern
    return None


SECRET_MARKER = "[SEGREDO:mascarado]"

# Mensagem de ferramenta externa é texto livre, e aqui mascarar demais é melhor do
# que vazar. A palavra-chave vale no meio ou no fim de um identificador composto
# (DB_PASSWORD, AWS_SECRET_ACCESS_KEY, secret_key), por isso não há `\b` antes dela.
# Os quantificadores têm teto: a mensagem pode refletir o repositório analisado, e
# repetições abertas custam tempo quadrático em texto longo.
_KEYWORD = (
    r"(?:api[_-]?key|access[_-]?key|private[_-]?key|secret|password|passwd|pwd|token"
    r"|senha|credencial|credential)[\w.-]{0,64}"
)
_QUOTED = r"\"[^\"\n]*\"|'[^'\n]*'|`[^`\n]*`"
# Fecha aspas e colchetes em volta do nome: "password": x, environ["TOKEN"] = x.
_AFTER_KEYWORD = r"[\"'`\]]{0,2}"

_FREE_TEXT_SECRETS: tuple[re.Pattern[str], ...] = (
    # Atribuição com "=": qualquer valor, de qualquer tamanho.
    re.compile(
        rf"(?i){_KEYWORD}{_AFTER_KEYWORD}\s{{0,64}}(?::=|=>|={{1,3}})\s{{0,64}}({_QUOTED}|\S+)"
    ),
    # Com ":" ou palavras no meio ("senha fixa: valor"): prosa curta como
    # "password: use env" continua legível; dígito, 8+ caracteres ou fim de texto não.
    re.compile(
        rf"(?i){_KEYWORD}{_AFTER_KEYWORD}(?:\s{{1,16}}\w{{1,32}}){{0,2}}\s{{0,64}}[:=]\s{{0,64}}"
        rf"({_QUOTED}|(?=\S*\d)\S+|\S{{8,}}|\S+(?=\s*$))"
    ),
    # Valor entre aspas sem separador ("hardcoded password 'valor'").
    re.compile(rf"(?i){_KEYWORD}[^\n:='\"]{{0,20}}['\"]([^'\"\n]{{8,}})['\"]"),
)


def _mask_value(match: re.Match[str]) -> str:
    """Troca só o trecho do valor; um replace apagaria repetições fora dele."""
    whole, offset = match.group(0), match.start()
    return whole[: match.start(1) - offset] + SECRET_MARKER + whole[match.end(1) - offset :]


def mask_secrets(text: str) -> str:
    """Mascara valores de segredo em texto livre, preservando o contexto da frase.

    As regras do analisador cobrem formas que o mascaramento genérico não pega,
    e o texto de ferramentas externas pode trazer o valor junto da descrição.
    """
    masked = text
    for pattern in _FREE_TEXT_SECRETS:
        masked = pattern.sub(_mask_value, masked)
    for label, pattern in _SECRET_PATTERNS:

        def replacement(match: re.Match[str], current: str = label) -> str:
            if match.groups():
                return match.group(0).replace(match.group(1), SECRET_MARKER)
            return f"[SEGREDO:{current}]"

        masked = pattern.sub(replacement, masked)
    return mask_text(masked)


class SecurityAnalyzer:
    name = "security"

    def __init__(self, runner: CommandRunner = run_command) -> None:
        self.runner = runner

    def run(self, context: AnalysisContext) -> list[Finding]:
        findings = self._scan_secrets(context)
        findings.extend(self._bandit(context))
        if context.allow_network_audit:
            findings.extend(self._pip_audit(context))
        return findings

    def _scan_secrets(self, context: AnalysisContext) -> list[Finding]:
        findings: list[Finding] = []
        # text_files cobre qualquer linguagem, mesmo vazio; None é o contexto montado
        # à mão, que segue valendo com as fontes Python e script.
        files = context.text_files
        if files is None:
            files = (*context.python_files, *context.script_files)
        for path in files:
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for number, line in enumerate(lines, start=1):
                matched = _match_secret(line)
                if matched is None:
                    continue
                rule, pattern = matched
                # O padrão que disparou é trocado pelo marcador; o resto da linha
                # passa por mask_text, que cobre credenciais que moram no mesmo
                # trecho e não casam com o padrão que disparou.
                masked = mask_text(pattern.sub(SECRET_MARKER, line))
                findings.append(
                    Finding(
                        id=f"{rule}:{path.relative_to(context.root).as_posix()}:{number}",
                        analyzer=Analyzer.SECURITY,
                        rule=rule,
                        title="Possível segredo embutido no código",
                        file=path.relative_to(context.root).as_posix(),
                        line=number,
                        evidence=masked[:500],
                        raw_severity=Severity.HIGH,
                    )
                )
        return findings

    def _bandit(self, context: AnalysisContext) -> list[Finding]:
        try:
            code, stdout, _ = self.runner(_bandit_command(context), context)
        except ToolUnavailableError:
            return []
        except TimeoutError:
            return []
        if code not in {0, 1}:
            return []
        try:
            results = json.loads(stdout).get("results", [])
        except (json.JSONDecodeError, AttributeError):
            return []
        findings: list[Finding] = []
        for item in results:
            severity = _severity(item.get("issue_severity"))
            filename = str(item.get("filename", ""))
            try:
                path = Path(filename)
                candidate = (
                    (context.root / path).resolve() if not path.is_absolute() else path.resolve()
                )
                filename = candidate.relative_to(context.root).as_posix()
            except (ValueError, OSError):
                filename = Path(filename).name
            findings.append(
                Finding(
                    id=f"bandit:{item.get('test_id')}:{filename}:{item.get('line_number')}",
                    analyzer=Analyzer.SECURITY,
                    rule=str(item.get("test_id", "bandit")),
                    # O issue_text do Bandit embute o valor encontrado (ex.:
                    # "Possible hardcoded password: 'valor'"); mascarar antes de virar título.
                    title=mask_text(str(item.get("issue_text", "Padrão inseguro")))[:200],
                    file=filename,
                    line=item.get("line_number"),
                    evidence="[conteúdo de código omitido]",
                    raw_severity=severity,
                )
            )
        return findings

    def _pip_audit(self, context: AnalysisContext) -> list[Finding]:
        try:
            code, stdout, _ = self.runner(["pip-audit", "--format", "json"], context)
        except ToolUnavailableError:
            return []
        except TimeoutError:
            return []
        if code not in {0, 1}:
            return []
        try:
            packages = json.loads(stdout)
        except json.JSONDecodeError:
            return []
        findings: list[Finding] = []
        for package in packages:
            for vulnerability in package.get("vulns", []):
                identifier = str(vulnerability.get("id", "unknown"))
                findings.append(
                    Finding(
                        id=f"pip-audit:{package.get('name')}:{identifier}",
                        analyzer=Analyzer.SECURITY,
                        rule=identifier,
                        title=f"Vulnerabilidade reportada em {package.get('name', 'dependência')}",
                        file="<dependências>",
                        evidence=f"Versão instalada: {package.get('version', 'desconhecida')}",
                        raw_severity=Severity.HIGH,
                    )
                )
        return findings


def _bandit_command(context: AnalysisContext) -> list[str]:
    """Repasse ao Bandit as mesmas exclusões que o coletor aplica.

    O Bandit casa o padrão contra o caminho relativo ao alvo. Um nome simples
    precisa de dois padrões: "*/nome" para o arquivo com esse nome, em qualquer
    nível, e "*/nome/*" para o conteúdo de um diretório com esse nome. Um
    caminho com "/" é ancorado na raiz.
    """
    patterns: list[str] = []
    for entry in context.excludes:
        cleaned = entry.strip("/")
        if not cleaned:
            continue
        if "/" in cleaned:
            patterns.append(f"./{cleaned}")
            patterns.append(f"./{cleaned}/*")
        else:
            patterns.append(f"*/{cleaned}")
            patterns.append(f"*/{cleaned}/*")
    return ["bandit", "-f", "json", "-r", "-q", "-x", ",".join(patterns), "."]


def _severity(value: object) -> Severity:
    normalized = str(value).lower()
    return {"high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}.get(
        normalized, Severity.INFO
    )
