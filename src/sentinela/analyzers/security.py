"""Análise de segurança local e ferramentas externas opcionais."""

from __future__ import annotations

import json
import re
from bisect import bisect_right
from collections.abc import Callable
from pathlib import Path

from sentinela.analyzers.base import CommandRunner
from sentinela.analyzers.commands import ToolUnavailableError, run_command
from sentinela.analyzers.dependencies import audit_dependencies
from sentinela.collector import AnalysisContext
from sentinela.fingerprint import content_fingerprint
from sentinela.guardrails import AVISO_ARQUIVO_OMITIDO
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
# \b dos dois lados. Os filtros abaixo separam valor literal de referência,
# placeholder e nome de campo.
_LITERAL_KEYWORDS = (
    r"api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key"
    r"|secret|password|passwd|pwd|token|senha|credencial"
)

_PLACEHOLDER_HINTS = (
    "example",
    "exemplo",
    "sample",
    "fixture",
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
# O prefixo de ambiente sozinho não prova nada: o resto precisa ser uma frase de
# palavras minúsculas e sem número, como em `dev-owner-password`.
_ENVIRONMENT_PLACEHOLDER = re.compile(r"(?:dev|test|local|ci|demo)[-_][a-z]+(?:[-_.][a-z]+)+")
# Aplicadas com `match`: interpolação, variável de ambiente, URL sem credencial e caminho.
_REFERENCE = re.compile(
    r".*\$[{(]|\$[A-Za-z_]\w*$|<[^>]*>$|\{.*\}$|%\w+%$"
    r"|(?:process\.env|import\.meta\.env|os\.environ|env|secrets|vars|var|config|settings"
    r"|self|this)\."
    r"|https?://[^@]*$|(?:\.{1,2}|~)?/[a-z._-]+(?:[/:]|$)"
)
# Sem aspas, também é referência: chamada, índice, tag YAML e atributo pontuado.
_BARE_REFERENCE = re.compile(r"[$<{\[(%*!&|>=]|[A-Za-z_][\w.]*[\[(]|[A-Za-z_]+(?:\.[A-Za-z_]+)+$")
_CONSTANT_NAME = re.compile(r"[A-Z]+(?:_[A-Z]+)+")
# Em código, "refresh_token" ou "confirmPassword" entre aspas é nome de campo.
_FIELD_NAME = re.compile(r"[a-z]+(?:[_.:][a-z]+)+|[a-z]+(?:[A-Z][a-z]+)+")
# Nestes arquivos o que vem sem aspas é expressão ou prosa, não um valor literal.
_CODE_SUFFIX = re.compile(
    r"\.(?:c|cc|cjs|cpp|cs|cts|dart|go|h|hpp|java|js|jsx|kt|md|mdx|mjs|mts|php|py|rb|rs|rst"
    r"|scala|svelte|swift|tf|ts|tsx|vue)"
)


def _has_digit(value: str) -> bool:
    return re.search(r"[0-9]", value) is not None


def _placeholder_or_reference(value: str) -> bool:
    lowered = value.lower()
    return (
        any(hint in lowered for hint in _PLACEHOLDER_HINTS)
        or _ENVIRONMENT_PLACEHOLDER.fullmatch(value) is not None
        or _REFERENCE.match(value) is not None
        or _CONSTANT_NAME.fullmatch(value) is not None
        # Preenchimento do tipo `xxxxxxxxxxxx` ou `************`.
        or len(set(lowered)) <= 2
    )


def _literal_credential(match: re.Match[str], suffix: str) -> bool:
    quote, value = match.groups()
    if _placeholder_or_reference(value):
        return False
    if _CODE_SUFFIX.fullmatch(suffix):
        if quote:
            return _FIELD_NAME.fullmatch(value) is None
        # Sem aspas em código (ex.: string de conexão), só um trecho com número.
        token = re.match(r"[A-Za-z0-9+/=-]{12,}", value)
        return token is not None and _has_digit(token.group(0))
    return bool(quote) or _BARE_REFERENCE.match(value) is None


def _sql_credential(match: re.Match[str], suffix: str) -> bool:
    value = match.group(1)
    if _placeholder_or_reference(value):
        return False
    # Fora de .sql, frase entre aspas sem número é prosa ("password 'must be ...'").
    return suffix == ".sql" or _has_digit(value) or not any(char.isspace() for char in value)


_LITERAL_PATTERNS: tuple[tuple[str, re.Pattern[str], Callable[[re.Match[str], str], bool]], ...] = (
    (
        "credential-literal",
        re.compile(
            r"(?i)(?<![A-Za-z0-9])(?:" + _LITERAL_KEYWORDS + r")(?![A-Za-z0-9])"
            # Sem aspas, `;`, `,` e `&` separam o valor do próximo parâmetro.
            r"""\s*[:=]\s*(['"])?((?(1)[^\s'"]|[^\s'",;&]){12,})"""
        ),
        _literal_credential,
    ),
    # SQL usa aspas simples e espaço: `PASSWORD 'valor'`. Só as palavras que
    # aparecem em DDL, para que prosa do tipo "token 'reply-to-inbound'" não entre.
    (
        "sql-credential",
        re.compile(
            r"(?i)(?<![A-Za-z0-9])(?:password|passwd|pwd)(?![A-Za-z0-9])"
            r"\s+'([^'\n]{12,})'"
        ),
        _sql_credential,
    ),
)


def _match_secret(line: str, suffix: str) -> str | None:
    """Primeira regra que casa com a linha; padrões literais exigem valor plausível."""
    for rule, pattern in _SECRET_PATTERNS:
        if pattern.search(line):
            return rule
    for rule, pattern, is_literal in _LITERAL_PATTERNS:
        match = pattern.search(line)
        if match and is_literal(match, suffix):
            return rule
    return None


SECRET_MARKER = "[SEGREDO:mascarado]"
_PRIVATE_KEY_HEADER = re.compile(r"-----BEGIN ((?:RSA |EC |OPENSSH )?)PRIVATE KEY-----")
_PRIVATE_KEY_END = re.compile(r"-----END ((?:RSA |EC |OPENSSH )?)PRIVATE KEY-----")
# Chave privada costuma ter poucas dezenas de linhas; o teto limita o custo por
# bloco e, quando estourado, a varredura é marcada como incompleta (fail-closed).
_MAX_KEY_BLOCK_LINES = 512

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


def _key_markers(lines: list[str]) -> tuple[dict[str, list[int]], list[int]]:
    """Índices de END por família e de cabeçalhos, montados uma vez por arquivo."""
    positions: dict[str, list[int]] = {}
    headers: list[int] = []
    for index, line in enumerate(lines):
        if _PRIVATE_KEY_HEADER.search(line):
            headers.append(index)
        for match in _PRIVATE_KEY_END.finditer(line):
            positions.setdefault(match.group(1), []).append(index)
    return positions, headers


def _secret_material(
    rule: str,
    line: str,
    lines: list[str],
    index: int,
    key_ends: dict[str, list[int]],
    key_headers: list[int],
) -> tuple[str, bool]:
    """Material cuja troca muda a identidade do achado, e se o bloco ficou incompleto.

    Segredo de uma linha usa a própria linha. Chave privada é um bloco: o material
    começa no BEGIN do cabeçalho e termina no END da mesma família (inclusive na
    própria linha, sem incluir o que vem depois dele), senão trocar a chave mantendo
    o cabeçalho não mudaria o achado; um END de outra família não encerra o bloco.
    Bloco sem fechamento, com outro cabeçalho antes do END ou acima do teto não é
    coberto: devolve o marcador de incompleto para o chamador registrar a varredura
    incompleta, sem custo quadrático em arquivo com muitos cabeçalhos.
    """
    if rule != "private-key":
        return line.strip(), False
    header = _PRIVATE_KEY_HEADER.search(line)
    if header is None:
        return line.strip(), False
    family = header.group(1)
    end_marker = f"-----END {family}PRIVATE KEY-----"
    same_line = line.find(end_marker, header.end())
    if same_line != -1:
        return line[header.start() : same_line + len(end_marker)].strip(), False
    candidates = key_ends.get(family, [])
    slot = bisect_right(candidates, index)
    block_end = candidates[slot] if slot < len(candidates) else None
    header_slot = bisect_right(key_headers, index)
    nested_header = (
        block_end is not None
        and header_slot < len(key_headers)
        and key_headers[header_slot] <= block_end
    )
    if block_end is None or nested_header or block_end - index + 1 > _MAX_KEY_BLOCK_LINES:
        marker = "bloco de chave privada sem END da mesma família em até"
        incomplete = f"{line[header.start() :].strip()}\x00{marker} {_MAX_KEY_BLOCK_LINES} linhas"
        return incomplete, True
    block = [line[header.start() :].strip()]
    block.extend(lines[number].strip() for number in range(index + 1, block_end))
    closing = lines[block_end]
    close_at = closing.find(end_marker)
    block.append(closing[: close_at + len(end_marker)].strip())
    return "\n".join(block), False


class SecurityAnalyzer:
    name = "security"

    def __init__(
        self, runner: CommandRunner = run_command, warnings: list[str] | None = None
    ) -> None:
        self.runner = runner
        self.warnings: list[str] = [] if warnings is None else warnings

    def run(self, context: AnalysisContext) -> list[Finding]:
        findings = self._scan_secrets(context)
        findings.extend(self._bandit(context))
        if context.allow_network_audit:
            findings.extend(audit_dependencies(context, self.runner, self.warnings))
        return findings

    def _scan_secrets(self, context: AnalysisContext) -> list[Finding]:
        findings: list[Finding] = []
        # text_files cobre qualquer linguagem, mesmo vazio; None é o contexto montado
        # à mão, que segue valendo com as fontes Python e script.
        files = context.text_files
        if files is None:
            files = (*context.python_files, *context.script_files)
        for path in files:
            relative = path.relative_to(context.root).as_posix()
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError as exc:
                # Lido na coleta mas ilegível agora: a varredura fica incompleta.
                self.warnings.append(
                    f"{AVISO_ARQUIVO_OMITIDO}{relative}: erro de leitura na varredura "
                    f"de segredos ({type(exc).__name__})"
                )
                continue
            key_ends: dict[str, list[int]] | None = None
            key_headers: list[int] = []
            warned_incomplete = False
            for index, line in enumerate(lines):
                number = index + 1
                rule = _match_secret(line, path.suffix.lower())
                if rule is None:
                    continue
                if rule == "private-key" and key_ends is None:
                    key_ends, key_headers = _key_markers(lines)
                material, incomplete = _secret_material(
                    rule, line, lines, index, key_ends or {}, key_headers
                )
                if incomplete and not warned_incomplete:
                    warned_incomplete = True
                    self.warnings.append(
                        f"{AVISO_ARQUIVO_OMITIDO}{relative}: bloco de chave privada sem END "
                        f"da mesma família em até {_MAX_KEY_BLOCK_LINES} linhas"
                    )
                findings.append(
                    Finding(
                        id=f"{rule}:{relative}:{number}",
                        analyzer=Analyzer.SECURITY,
                        rule=rule,
                        title="Possível segredo embutido no código",
                        file=relative,
                        line=number,
                        # Só o marcador: qualquer resto da linha pode ser pedaço do
                        # valor (ou outro segredo) que o padrão não delimitou.
                        evidence=SECRET_MARKER,
                        # Hash do conteúdo: trocar o segredo no mesmo local muda a
                        # identidade do achado, sem guardar o valor em texto.
                        fingerprint=content_fingerprint(material),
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
            raw_issue = str(item.get("issue_text", "Padrão inseguro"))
            findings.append(
                Finding(
                    id=f"bandit:{item.get('test_id')}:{filename}:{item.get('line_number')}",
                    analyzer=Analyzer.SECURITY,
                    rule=str(item.get("test_id", "bandit")),
                    # O issue_text do Bandit embute o valor encontrado (ex.:
                    # "Possible hardcoded password: 'valor'"); mascarar antes de virar título.
                    title=mask_text(raw_issue)[:200],
                    file=filename,
                    line=item.get("line_number"),
                    evidence="[conteúdo de código omitido]",
                    # Hash do texto bruto: o título mascarado não distingue um
                    # segredo substituído no mesmo local.
                    fingerprint=content_fingerprint(
                        "\x00".join(
                            (str(item.get("test_id")), raw_issue, str(item.get("code", "")))
                        )
                    ),
                    raw_severity=severity,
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
