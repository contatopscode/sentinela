"""Mascaramento local de padrões comuns de credenciais."""

from __future__ import annotations

import math
import re
from collections import Counter
from functools import partial

from sentinela.models import Finding

SECRET_MARKER = "[SEGREDO:mascarado]"

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9][A-Za-z0-9_-]{15,}\b")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{16,}={0,2}")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    (
        "credential_assignment",
        re.compile(
            r"(?i)(\b(?:api[_-]?key|secret|password|token)\s*[:=]\s*)"
            r"""(?:"((?:\\.|[^"\\\n])*)"|'((?:\\.|[^'\\\n])*)'|`((?:\\.|[^`\\\n])*)`|(["'`])([^\n]*))"""
        ),
    ),
    ("jwt", re.compile(r"\b[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\b")),
    ("long_token", re.compile(r"\b[A-Za-z0-9_+/=-]{32,}\b")),
)


_ASSIGNMENT_QUOTES = {2: '"', 3: "'", 4: "`"}


def _mask_assignment(match: re.Match[str]) -> str:
    """Mantém as aspas em volta do marcador, inclusive com aspas escapadas."""
    for group, quote in _ASSIGNMENT_QUOTES.items():
        start, end = match.span(group)
        if start == -1:
            continue
        # O mínimo conta caracteres brutos: uma sequência escapada ocupa dois.
        if end - start < 8:
            return match.group(0)
        return f"{match.group(1)}{quote}{SECRET_MARKER}{quote}"
    rest_start, rest_end = match.span(6)
    if rest_start == -1 or rest_end - rest_start < 8:
        return match.group(0)
    return f"{match.group(1)}{match.group(5)}{SECRET_MARKER}"


# Mensagem de ferramenta externa é texto livre, e aqui mascarar demais é melhor do
# que vazar. A palavra-chave vale no meio ou no fim de um identificador composto
# (DB_PASSWORD, AWS_SECRET_ACCESS_KEY, secret_key), por isso não há \b antes dela.
# Os quantificadores têm teto: a mensagem pode refletir o repositório analisado, e
# repetições abertas custam tempo quadrático em texto longo.
_KEYWORD_STEM = (
    r"(?:api[_-]?key|access[_-]?key|private[_-]?key|secret|password|passwd|pwd|token"
    r"|senha|credencial|credential)"
)
_KEYWORD = rf"{_KEYWORD_STEM}[\w.-]{{0,64}}"
_CHAINED_KEYWORD = re.compile(rf"(?:{_KEYWORD_STEM}|secret[_-]key)", re.IGNORECASE)
_VERSION_WORD = re.compile(r"(?:version|v)[0-9]+(?:[._-][0-9]+)*", re.IGNORECASE)
# Aspas da mesma família, com escapes (barra invertida antes da aspa ou da barra):
# uma aspa escapada não encerra o valor, então o sufixo depois dela também é mascarado.
_QUOTED = (
    r'"(?:\\.|[^"\\\n])*"'
    r"|'(?:\\.|[^'\\\n])*'"
    r"|```(?:\\.|[^`\\\n]|`(?!``))*```"
    r"|``(?!`)(?:\\.|[^`\\\n]|`(?!`))*``"
    r"|`(?!`)(?:\\.|[^`\\\n])*`"
)
# Fecha aspas e colchetes em volta do nome quando há separador (`:` ou `=`) depois:
# "password": x, environ["TOKEN"] = x, ```password``` = x.
_AFTER_KEYWORD = r"[\"'`\]]{0,3}"

# Nome delimitado por aspas/crases/colchetes. Exigir abertura e fechamento do mesmo
# par evita que uma aspa solta consuma a abertura do próprio valor sem separador
# ("hardcoded password`valor`"), e cobre espaços antes do fechamento com separador
# ("hardcoded `password `: `valor`").
_QUOTED_KEYWORD = (
    rf"(?<!\w)(?:```[^\n`]{{0,16}}{_KEYWORD}\s{{0,4}}```"
    rf"|``(?!`)[^\n`]{{0,16}}{_KEYWORD}\s{{0,4}}``"
    rf"|`(?!`)[^\n`]{{0,16}}{_KEYWORD}\s{{0,4}}`"
    rf'|"(?:[^"\n]{{0,16}}){_KEYWORD}\s{{0,4}}"'
    rf"|'(?:[^'\n]{{0,16}}){_KEYWORD}\s{{0,4}}'"
    rf"""|\[\s{{0,4}}["']?\s{{0,4}}{_KEYWORD}\s{{0,4}}["']?\s{{0,4}}\]"""
    r")"
)

_NO_SEP_QUOTED_VALUE = (
    r'(?:"((?:\\.|[^"\\\n])*)"'
    r"|'((?:\\.|[^'\\\n])*)'"
    r"|```((?:\\.|[^`\\\n]|`(?!``))*)```"
    r"|``(?!`)((?:\\.|[^`\\\n]|`(?!`))*)``"
    r"|`(?!`)((?:\\.|[^`\\\n])*)`"
    r'|(?:`{1,3}|["\'])([^\n]*))'
)

_NO_SEP_TOKEN = r"""(?<=\s)([^\s"'`]{8,})"""

_FREE_TEXT_SECRETS: tuple[re.Pattern[str], ...] = (
    # Atribuição com "=": qualquer valor, de qualquer tamanho; aspas sem fechamento
    # mascaram o resto da linha, já que a mensagem externa pode vir truncada.
    re.compile(
        rf"""(?i)(?:{_QUOTED_KEYWORD}|{_KEYWORD}{_AFTER_KEYWORD})\s{{0,64}}(?::=|=>|={{1,3}})\s{{0,64}}({_QUOTED}|(?:`{{1,3}}|["'])[^\n]*|\S+)"""
    ),
    # Com ":" ou palavras no meio ("senha fixa: valor"): prosa curta como
    # "password: use env" continua legível; dígito, 8+ caracteres ou fim de texto não.
    re.compile(
        rf"""(?i)(?:{_QUOTED_KEYWORD}|{_KEYWORD}{_AFTER_KEYWORD})(?:\s{{1,16}}\w{{1,32}}){{0,2}}\s{{0,64}}[:=]\s{{0,64}}"""
        rf"""({_QUOTED}|(?:`{{1,3}}|["'])[^\n]*|(?=\S*\d)\S+|\S{{8,}}|\S+(?=\s*$))"""
    ),
)


# Valor sem separador ("hardcoded password 'valor'" ou "hardcoded `password` valor"):
# a janela preguiçosa pega o primeiro valor (delimitado ou token não delimitado)
# após o nome; quando o nome está delimitado, o valor é opcional para impedir
# retrocesso para dentro do nome.
def _no_sep_pattern(value: str) -> re.Pattern[str]:
    window = rf"""[^\n:='`"]{{0,20}}?{value}"""
    return re.compile(rf"(?i)(?:{_QUOTED_KEYWORD}(?:{window})?|{_KEYWORD}{window})")


_FREE_TEXT_NO_SEP = _no_sep_pattern(rf"(?:{_NO_SEP_QUOTED_VALUE}|{_NO_SEP_TOKEN})")
_FREE_TEXT_NO_SEP_QUOTED = _no_sep_pattern(_NO_SEP_QUOTED_VALUE)
_NO_SEP_MIN_CHARS = 8
_NO_SEP_QUOTE_PREFIX_LEN = {1: 1, 2: 1, 3: 3, 4: 2, 5: 1, 6: 1}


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


def _is_unquoted_secret(token: str) -> bool:
    """Identifica token sem aspas com perfil de credencial, preservando prosa comum."""
    if (
        len(token) < _NO_SEP_MIN_CHARS
        or token.startswith("[SEGREDO:")
        or _VERSION_WORD.fullmatch(token)
    ):
        return False
    if any(ch.isalpha() for ch in token) and any(ch.isdigit() for ch in token):
        return True
    if sum(ch.isupper() for ch in token) >= 2 and any(ch.islower() for ch in token):
        return True
    return _high_entropy(token)


def _mask_no_sep(text: str) -> str:
    """Mascara valores sem separador preservando nomes curtos encadeados e prosa."""
    parts: list[str] = []
    last_emitted = 0
    pos = 0
    while (match := _FREE_TEXT_NO_SEP.search(text, pos)) is not None:
        if match.lastindex is None:
            pos = match.end()
            continue
        groups_per_branch = _FREE_TEXT_NO_SEP.groups // 2
        group = (match.lastindex - 1) % groups_per_branch + 1
        start, end = match.span(match.lastindex)
        if group == groups_per_branch and not _is_unquoted_secret(text[start:end]):
            # Prosa entre o nome e o valor ainda pode preceder um valor entre aspas.
            quoted = _FREE_TEXT_NO_SEP_QUOTED.match(text, match.start())
            if quoted is None or quoted.lastindex is None:
                pos = start
                continue
            group = (quoted.lastindex - 1) % (_FREE_TEXT_NO_SEP_QUOTED.groups // 2) + 1
            start, end = quoted.span(quoted.lastindex)

        # Nomes delimitados podem introduzir outro valor, mesmo se tiverem 8+ letras.
        prefix_len = _NO_SEP_QUOTE_PREFIX_LEN.get(group, 0)
        opening = start - prefix_len
        if end - start < _NO_SEP_MIN_CHARS:
            pos = max(match.start() + 1, opening)
            continue
        if group <= 5 and _CHAINED_KEYWORD.fullmatch(text[start:end].strip()):
            following = _FREE_TEXT_NO_SEP.match(text, opening)
            if following is not None and following.lastindex is not None:
                pos = opening
                continue
        parts.append(text[last_emitted:start])
        parts.append(SECRET_MARKER)
        last_emitted = end
        pos = end
    if last_emitted == 0:
        return text
    parts.append(text[last_emitted:])
    return "".join(parts)


def mask_free_text(text: str) -> str:
    """Mascara atribuições e valores entre aspas em texto livre, de qualquer origem."""
    masked = text
    for pattern in _FREE_TEXT_SECRETS:
        masked = pattern.sub(partial(_mask_value, min_chars=0), masked)
    return _mask_no_sep(masked)


def mask_text(value: str, max_chars: int = 1000) -> str:
    """Mascara credenciais conhecidas e limita o texto que pode ir a um modelo."""
    masked = mask_free_text(value)
    for label, pattern in _PATTERNS:
        if label == "credential_assignment":
            masked = pattern.sub(_mask_assignment, masked)
        else:

            def replacement(match: re.Match[str], current_label: str = label) -> str:
                if current_label != "long_token" or _high_entropy(match.group(0)):
                    return f"[SEGREDO:{current_label}]"
                return match.group(0)

            masked = pattern.sub(replacement, masked)
    return masked[:max_chars]


def _high_entropy(candidate: str) -> bool:
    frequencies = [count / len(candidate) for count in Counter(candidate).values()]
    entropy = -sum(frequency * math.log2(frequency) for frequency in frequencies)
    character_groups = sum(
        bool(re.search(pattern, candidate))
        for pattern in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]")
    )
    return entropy >= 3.5 and character_groups >= 3


def mask_finding(finding: Finding, max_evidence_chars: int = 1000) -> Finding:
    """Retorna uma cópia com todos os campos textuais mascarados."""
    return finding.model_copy(
        update={
            "id": mask_text(finding.id, max_evidence_chars),
            "rule": mask_text(finding.rule, max_evidence_chars),
            "title": mask_text(finding.title, max_evidence_chars),
            "file": mask_text(finding.file, max_evidence_chars),
            "evidence": mask_text(finding.evidence, max_evidence_chars),
        }
    )
