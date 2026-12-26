"""Análise de segurança local e ferramentas externas opcionais."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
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
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|password)\s*[:=]\s*"
            r"""(?:"((?:\\.|[^"\\\n]){12,})"|'((?:\\.|[^'\\\n]){12,})')"""
        ),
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


def _has_placeholder_hint(value: str) -> bool:
    """Placeholder só vale como palavra ou segmento, não no meio de um token maior."""
    lowered = value.lower()
    for hint in _PLACEHOLDER_HINTS:
        start = lowered.find(hint)
        while start != -1:
            if start == 0 or not lowered[start - 1].isalnum():
                return True
            start = lowered.find(hint, start + 1)
    return False


def _contains_high_confidence_secret(value: str) -> bool:
    """Token reconhecido por padrão específico (AWS, GitHub) dentro do valor."""
    return any(
        pattern.search(value)
        for rule, pattern in _SECRET_PATTERNS
        if rule in {"aws-access-key", "github-token"}
    )


def _placeholder_or_reference(value: str) -> bool:
    # Um valor que carrega token específico (AWS, GitHub) é tratado como literal
    # mesmo com prefixo de referência (env., self., ...) ou segmento fake/example:
    # o resto do valor também precisa entrar no baseline.
    if _contains_high_confidence_secret(value):
        return False
    lowered = value.lower()
    return (
        _has_placeholder_hint(value)
        or _ENVIRONMENT_PLACEHOLDER.fullmatch(value) is not None
        or _REFERENCE.match(value) is not None
        or _CONSTANT_NAME.fullmatch(value) is not None
        # Preenchimento do tipo `xxxxxxxxxxxx` ou `************`.
        or len(set(lowered)) <= 2
    )


def _literal_credential(match: re.Match[str], suffix: str) -> bool:
    double_quoted, single_quoted, bare = match.groups()
    if double_quoted is not None:
        quoted, value = True, double_quoted
    elif single_quoted is not None:
        quoted, value = True, single_quoted
    else:
        quoted, value = False, bare or ""
    # Token específico (AWS, GitHub) vale como literal mesmo rodeado de símbolo
    # de referência (*, <, {, ...) ou em arquivo de código: o valor inteiro
    # precisa entrar no baseline.
    if _contains_high_confidence_secret(value):
        return True
    if _placeholder_or_reference(value):
        return False
    if _CODE_SUFFIX.fullmatch(suffix):
        if quoted:
            return _FIELD_NAME.fullmatch(value) is None
        # Sem aspas em código (ex.: string de conexão), só um trecho com número.
        token = re.match(r"[A-Za-z0-9+/=-]{12,}", value)
        return token is not None and _has_digit(token.group(0))
    return quoted or _BARE_REFERENCE.match(value) is None


def _sql_credential(match: re.Match[str], suffix: str) -> bool:
    value = match.group(1)
    if _contains_high_confidence_secret(value):
        return True
    if _placeholder_or_reference(value):
        return False
    # Fora de .sql, frase entre aspas sem número é prosa ("password 'must be ...'").
    return suffix == ".sql" or _has_digit(value) or not any(char.isspace() for char in value)


_LITERAL_PATTERNS: tuple[tuple[str, re.Pattern[str], Callable[[re.Match[str], str], bool]], ...] = (
    (
        "credential-literal",
        re.compile(
            r"(?i)(?<![A-Za-z0-9])(?:" + _LITERAL_KEYWORDS + r")(?![A-Za-z0-9])"
            # Entre aspas, aceita espaços e aspas escapadas da própria família;
            # sem aspas, `;`, `,` e `&` separam o valor do próximo parâmetro,
            # mas um separador logo no início (`token=&...`) faz parte do valor.
            r"""\s*[:=]\s*(?:"((?:\\.|[^"\\\n]){12,})"|'((?:\\.|[^'\\\n]){12,})'|([&;,]?[^\s'",;&]{12,}))"""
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


def _match_secrets(line: str, suffix: str) -> list[tuple[str, str]]:
    """Todos os segredos distintos da linha, em ordem de regra e de posição.

    Cada regra percorre todas as correspondências; padrões literais exigem valor
    plausível, então um placeholder no começo não esconde um valor real adiante.
    O mesmo trecho com o mesmo valor reconhecido por duas regras conta uma vez só
    (fica a regra mais específica, pela ordem dos padrões); trechos sobrepostos
    com valores diferentes, como um token dentro de uma atribuição maior, ficam
    ambos para que a troca de qualquer parte mude uma impressão digital. O texto
    devolvido é o valor (ou o token) que disparou a regra, usado só no hash.

    Os spans aceitos ficam agrupados pelo valor, em ordem de posição e sem
    sobreposição; cada regra anda um cursor sobre os spans já aceitos daquele
    valor e funde as listas por merge linear, sem inserção no meio de lista:
    uma linha cheia de segredos repetidos ou intercalados custa linear.
    """
    accepted: dict[str, list[tuple[int, int]]] = {}
    found: list[tuple[str, str]] = []

    def merge_spans(
        first: list[tuple[int, int]], second: list[tuple[int, int]]
    ) -> list[tuple[int, int]]:
        merged: list[tuple[int, int]] = []
        left = right = 0
        while left < len(first) and right < len(second):
            if first[left][0] <= second[right][0]:
                merged.append(first[left])
                left += 1
            else:
                merged.append(second[right])
                right += 1
        merged.extend(first[left:])
        merged.extend(second[right:])
        return merged

    def add_rule(rule: str, matches: list[re.Match[str]]) -> None:
        # Cada padrão já entrega as correspondências em ordem de posição; os
        # spans deste texto são comparados com os já aceitos andando um cursor
        # uma vez só e fundidos por merge linear (sem inserção no meio de lista).
        cursors: dict[str, int] = {}
        new_spans: dict[str, list[tuple[int, int]]] = {}
        for match in matches:
            text = match.group(match.lastindex or 0)
            start, end = match.span()
            previous = accepted.get(text, [])
            index = cursors.get(text, 0)
            while index < len(previous) and previous[index][1] <= start:
                index += 1
            cursors[text] = index
            if index < len(previous) and previous[index][0] < end:
                continue
            new_spans.setdefault(text, []).append((start, end))
            found.append((rule, text))
        for text, spans in new_spans.items():
            previous = accepted.get(text, [])
            accepted[text] = merge_spans(previous, spans) if previous else spans

    for rule, pattern in _SECRET_PATTERNS:
        if rule == "private-key":
            continue
        add_rule(rule, list(pattern.finditer(line)))
    for rule, pattern, is_literal in _LITERAL_PATTERNS:
        add_rule(rule, [match for match in pattern.finditer(line) if is_literal(match, suffix)])
    return found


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
# Aspas da mesma família, com escapes (barra invertida antes da aspa ou da barra):
# uma aspa escapada não encerra o valor, então o sufixo depois dela também é mascarado.
_QUOTED = (
    r'"(?:\\.|[^"\\\n])*"'
    r"|'(?:\\.|[^'\\\n])*'"
    r"|`(?:\\.|[^`\\\n])*`"
)
# Fecha aspas e colchetes em volta do nome: "password": x, environ["TOKEN"] = x.
_AFTER_KEYWORD = r"[\"'`\]]{0,2}"

_FREE_TEXT_SECRETS: tuple[re.Pattern[str], ...] = (
    # Atribuição com "=": qualquer valor, de qualquer tamanho; aspas sem fechamento
    # mascaram o resto da linha, já que a mensagem externa pode vir truncada.
    re.compile(
        rf"""(?i){_KEYWORD}{_AFTER_KEYWORD}\s{{0,64}}(?::=|=>|={{1,3}})\s{{0,64}}({_QUOTED}|["'`][^\n]*|\S+)"""
    ),
    # Com ":" ou palavras no meio ("senha fixa: valor"): prosa curta como
    # "password: use env" continua legível; dígito, 8+ caracteres ou fim de texto não.
    re.compile(
        rf"(?i){_KEYWORD}{_AFTER_KEYWORD}(?:\s{{1,16}}\w{{1,32}}){{0,2}}\s{{0,64}}[:=]\s{{0,64}}"
        rf"""({_QUOTED}|["'`][^\n]*|(?=\S*\d)\S+|\S{{8,}}|\S+(?=\s*$))"""
    ),
    # Valor entre aspas sem separador ("hardcoded password 'valor'"), fechadas ou
    # sem fechamento (o resto da linha é mascarado); o trecho antes do valor não
    # pode consumir a aspa de abertura. O mínimo de 8 caracteres brutos depois da
    # aspa é checado em _mask_value: uma sequência escapada ocupa dois, não um.
    re.compile(
        rf"""(?i){_KEYWORD}[^\n:='"`]{{0,20}}"""
        r"""(?:"((?:\\.|[^"\\\n])*)"|'((?:\\.|[^'\\\n])*)'|`((?:\\.|[^`\\\n])*)`|["'`]([^\n]*))"""
    ),
)
_FREE_TEXT_MIN_CHARS: tuple[int, ...] = (0, 0, 8)


def _mask_value(match: re.Match[str], min_chars: int = 0) -> str:
    """Troca só o trecho do valor; um replace apagaria repetições fora dele."""
    whole, offset = match.group(0), match.start()
    for group in range(1, (match.lastindex or 0) + 1):
        start, end = match.span(group)
        if start == -1:
            continue
        # O mínimo conta caracteres brutos: uma sequência escapada ocupa dois.
        if end - start < min_chars:
            return whole
        return whole[: start - offset] + SECRET_MARKER + whole[end - offset :]
    return whole


def mask_secrets(text: str) -> str:
    """Mascara valores de segredo em texto livre, preservando o contexto da frase.

    As regras do analisador cobrem formas que o mascaramento genérico não pega,
    e o texto de ferramentas externas pode trazer o valor junto da descrição.
    """
    masked = text
    for pattern, min_chars in zip(_FREE_TEXT_SECRETS, _FREE_TEXT_MIN_CHARS, strict=True):
        masked = pattern.sub(partial(_mask_value, min_chars=min_chars), masked)
    for label, pattern in _SECRET_PATTERNS:

        def replacement(match: re.Match[str], current: str = label) -> str:
            value = next((group for group in match.groups() if group is not None), None)
            if value is not None:
                return match.group(0).replace(value, SECRET_MARKER)
            return f"[SEGREDO:{current}]"

        masked = pattern.sub(replacement, masked)
    return mask_text(masked)


@dataclass(slots=True)
class _BlocoAberto:
    family: str
    line_index: int
    start_col: int
    header_end: int
    header_text: str


@dataclass(slots=True)
class _BlocoChave:
    line: int
    material: str
    incomplete: bool
    # Trechos da chave a mascarar antes das demais regras: (linha 0-based, início, fim).
    spans: tuple[tuple[int, int, int], ...]


def _incomplete_key_material(header_text: str) -> str:
    marker = "bloco de chave privada sem END da mesma família em até"
    return f"{header_text}\x00{marker} {_MAX_KEY_BLOCK_LINES} linhas"


def _key_block_material(
    lines: list[str], start_index: int, start_col: int, end_index: int, end_col: int
) -> str:
    """Texto do bloco do BEGIN até o END, sem o que vem antes do BEGIN nem depois do END."""
    if start_index == end_index:
        return lines[start_index][start_col:end_col].strip()
    parts = [lines[start_index][start_col:].strip()]
    parts.extend(lines[number].strip() for number in range(start_index + 1, end_index))
    parts.append(lines[end_index][:end_col].strip())
    return "\n".join(parts)


def _closed_key_spans(
    start_index: int,
    start_col: int,
    header_end: int,
    end_index: int,
    end_start_col: int,
    end_col: int,
) -> tuple[tuple[int, int, int], ...]:
    """Mascara só os marcadores BEGIN e END; o resto da linha segue para as regras."""
    return (
        (start_index, start_col, header_end),
        (end_index, end_start_col, end_col),
    )


def _private_key_blocks(lines: list[str]) -> list[_BlocoChave]:
    """Blocos de chave privada em ordem de início, com o material e os spans a mascarar.

    Cada marcador BEGIN abre um bloco, que fecha no primeiro END da mesma família;
    outro BEGIN antes do fechamento marca o bloco anterior como incompleto, e um
    END posterior não fecha o bloco anterior. O material vai do BEGIN até o END,
    sem o texto anterior ao BEGIN nem posterior ao END. Blocos com mais de
    _MAX_KEY_BLOCK_LINES linhas também são marcados incompletos, para manter o
    custo linear no número de marcadores mesmo com muitos cabeçalhos sem
    fechamento.
    """
    blocks: list[_BlocoChave] = []
    open_block: _BlocoAberto | None = None

    def mark_incomplete(state: _BlocoAberto) -> None:
        blocks.append(
            _BlocoChave(
                line=state.line_index + 1,
                material=_incomplete_key_material(state.header_text),
                incomplete=True,
                # Sem END, só o cabeçalho é chave; o resto da linha segue para as regras.
                spans=((state.line_index, state.start_col, state.header_end),),
            )
        )

    for index, line in enumerate(lines):
        if "PRIVATE KEY" not in line:
            continue
        events: list[tuple[int, str, str, int]] = []
        for match in _PRIVATE_KEY_HEADER.finditer(line):
            events.append((match.start(), "begin", match.group(1), match.end()))
        for match in _PRIVATE_KEY_END.finditer(line):
            events.append((match.start(), "end", match.group(1), match.end()))
        events.sort(key=lambda item: item[0])
        for col, kind, family, end_col in events:
            if kind == "begin":
                if open_block is not None:
                    mark_incomplete(open_block)
                open_block = _BlocoAberto(family, index, col, end_col, line[col:end_col])
                continue
            if open_block is None or open_block.family != family:
                continue
            if index - open_block.line_index + 1 > _MAX_KEY_BLOCK_LINES:
                mark_incomplete(open_block)
            else:
                material = _key_block_material(
                    lines, open_block.line_index, open_block.start_col, index, end_col
                )
                spans = _closed_key_spans(
                    open_block.line_index,
                    open_block.start_col,
                    open_block.header_end,
                    index,
                    col,
                    end_col,
                )
                blocks.append(
                    _BlocoChave(
                        line=open_block.line_index + 1,
                        material=material,
                        incomplete=False,
                        spans=spans,
                    )
                )
            open_block = None
    if open_block is not None:
        mark_incomplete(open_block)
    return blocks


def _mask_key_spans(line: str, spans: list[tuple[int, int]]) -> str:
    """Troca cada marcador por um espaço, mantendo o resto da linha para as regras."""
    if not spans:
        return line
    parts: list[str] = []
    cursor = 0
    for start, end in sorted(spans):
        if end <= cursor:
            continue
        parts.append(line[cursor:start])
        parts.append(" ")
        cursor = end
    parts.append(line[cursor:])
    return "".join(parts)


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
            file_findings: list[Finding] = []
            key_blocks = _private_key_blocks(lines)
            if any(block.incomplete for block in key_blocks):
                self.warnings.append(
                    f"{AVISO_ARQUIVO_OMITIDO}{relative}: bloco de chave privada sem END "
                    f"da mesma família em até {_MAX_KEY_BLOCK_LINES} linhas"
                )
            key_spans: dict[int, list[tuple[int, int]]] = {}
            ordinals: dict[int, int] = {}
            for block in key_blocks:
                for line_index, start_col, end_col in block.spans:
                    key_spans.setdefault(line_index, []).append((start_col, end_col))
                ordinals[block.line] = ordinals.get(block.line, 0) + 1
                ordinal = ordinals[block.line]
                identifier = f"private-key:{relative}:{block.line}"
                if ordinal > 1:
                    identifier += f":{ordinal}"
                file_findings.append(
                    Finding(
                        id=identifier,
                        analyzer=Analyzer.SECURITY,
                        rule="private-key",
                        title="Possível segredo embutido no código",
                        file=relative,
                        line=block.line,
                        # Só o marcador: qualquer resto da linha pode ser pedaço do
                        # valor (ou outro segredo) que o padrão não delimitou.
                        evidence=SECRET_MARKER,
                        # Hash do conteúdo: trocar a chave no mesmo local muda a
                        # identidade do achado, sem guardar o valor em texto.
                        fingerprint=content_fingerprint(block.material),
                        raw_severity=Severity.HIGH,
                    )
                )
            secret_ordinals: dict[tuple[str, int], int] = {}
            for index, line in enumerate(lines):
                # Fora do trecho da chave a linha segue valendo: um segredo na
                # mesma linha (antes do BEGIN ou depois do END) tem achado próprio.
                masked = _mask_key_spans(line, key_spans.get(index, []))
                number = index + 1
                for rule, secret_text in _match_secrets(masked, path.suffix.lower()):
                    counter = (rule, number)
                    secret_ordinals[counter] = secret_ordinals.get(counter, 0) + 1
                    ordinal = secret_ordinals[counter]
                    identifier = f"{rule}:{relative}:{number}"
                    if ordinal > 1:
                        identifier += f":{ordinal}"
                    file_findings.append(
                        Finding(
                            id=identifier,
                            analyzer=Analyzer.SECURITY,
                            rule=rule,
                            title="Possível segredo embutido no código",
                            file=relative,
                            line=number,
                            evidence=SECRET_MARKER,
                            # Hash do valor que casou a regra: o resto da linha (inclusive
                            # o corpo de uma chave) não interfere na identidade do achado.
                            fingerprint=content_fingerprint(secret_text),
                            raw_severity=Severity.HIGH,
                        )
                    )
            file_findings.sort(key=lambda item: (item.line or 0, item.id))
            findings.extend(file_findings)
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
