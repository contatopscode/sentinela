"""Execução limitada de ferramentas externas."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
from contextlib import suppress
from pathlib import Path

from sentinela.collector import AnalysisContext


class ToolUnavailableError(RuntimeError):
    """A ferramenta solicitada não está instalada."""


# Variáveis necessárias para localizar ferramentas e interpretar texto. Nada que
# costume carregar credenciais: o código do repositório analisado roda com este
# ambiente quando os testes são autorizados.
_BASE_ENVIRONMENT = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TZ",
        "TMPDIR",
        "TEMP",
        "TMP",
        # Interpretadores e ambientes Python (venv, pyenv, conda, toolcache do CI).
        "VIRTUAL_ENV",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONUTF8",
        "PYENV_ROOT",
        "PYENV_VERSION",
        "CONDA_PREFIX",
        "CONDA_DEFAULT_ENV",
        "LD_LIBRARY_PATH",
        "DYLD_LIBRARY_PATH",
        # Windows: sem estes, Path.home() e ferramentas do sistema falham.
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "COMSPEC",
        "PATHEXT",
        "WINDIR",
        "USERPROFILE",
        "USERNAME",
        "HOMEDRIVE",
        "HOMEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
    }
)

# Somente ferramentas que consultam a rede por autorização explícita recebem
# configuração de proxy e certificados, que pode conter credenciais.
_NETWORK_ENVIRONMENT = frozenset(
    {
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "PIP_INDEX_URL",
        "PIP_EXTRA_INDEX_URL",
        "PIP_CERT",
        "NODE_EXTRA_CA_CERTS",
    }
)
_NETWORK_TOOLS = frozenset({"pip-audit", "npm"})

# O pip-audit chama `python -m pip`: com estas, o interpretador poderia importar
# código do repositório. Nem o passthrough as devolve aos auditores.
_PYTHON_IMPORT_ENVIRONMENT = frozenset({"PYTHONPATH", "PYTHONHOME"})


def child_environment(
    tool: str,
    passthrough: tuple[str, ...] = (),
    source: dict[str, str] | None = None,
) -> dict[str, str]:
    """Monta o ambiente mínimo de um processo externo, sem herdar segredos."""
    origin = dict(os.environ) if source is None else source
    allowed = set(_BASE_ENVIRONMENT) | set(passthrough)
    if tool in _NETWORK_TOOLS:
        allowed |= _NETWORK_ENVIRONMENT
        allowed -= _PYTHON_IMPORT_ENVIRONMENT
    environment = {name: value for name, value in origin.items() if name in allowed}
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PYTHONIOENCODING"] = "utf-8"
    return environment


def untrusted_root(context: AnalysisContext) -> Path | None:
    """Diretório cujos programas não podem rodar: o projeto, sem autorização de execução."""
    if context.run_tests or context.enabled_checks:
        return None
    return context.project_root or context.root


def safe_search_path(value: str, untrusted: Path | None) -> list[str]:
    """Entradas de PATH ou PYTHONPATH que não apontam para dentro do projeto analisado.

    Entrada relativa (como `.`) é resolvida a partir do projeto, que é o diretório de
    trabalho das ferramentas, e por isso é sempre descartada quando ele não é confiável.
    O ambiente do próprio Sentinela continua valendo, mesmo instalado dentro do projeto.
    """
    entries = [entry for entry in value.split(os.pathsep) if entry]
    if untrusted is None:
        return entries
    root = untrusted.resolve()
    own = Path(sys.executable).parent
    safe = []
    for entry in entries:
        directory = Path(entry)
        if not directory.is_absolute():
            continue
        if directory != own and directory.resolve().is_relative_to(root):
            continue
        safe.append(entry)
    return safe


# Dizem a um processo de onde carregar programas, módulos e bibliotecas.
_LOAD_PATHS = (
    "PATH",
    "PYTHONPATH",
    "PYTHONHOME",
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "PYENV_ROOT",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
)
# Deles o Python deriva os pacotes do usuário, carregados na inicialização.
_USER_HOMES = ("HOME", "USERPROFILE", "APPDATA", "PYTHONUSERBASE")


def restrict_environment(environment: dict[str, str], untrusted: Path | None) -> None:
    """Retira do ambiente de um processo o que o faria carregar código do projeto."""
    if untrusted is None:
        return
    for name in _LOAD_PATHS:
        if name not in environment:
            continue
        if safe := safe_search_path(environment[name], untrusted):
            environment[name] = os.pathsep.join(safe)
        else:
            del environment[name]
    for name in _USER_HOMES:
        value = environment.get(name)
        if value and safe_search_path(value, untrusted) != [value]:
            environment["PYTHONNOUSERSITE"] = "1"


def find_executable(
    name: str, untrusted: Path | None = None, base: Path | None = None
) -> str | None:
    """Procura no PATH e ao lado do interpretador Python ativo.

    O diretório atual só é consultado se estiver no PATH e não houver raiz a proteger
    (no Windows, `shutil.which` o incluiria sempre). Entrada relativa parte de `base`.
    """
    own = Path(sys.executable).parent
    directories = safe_search_path(os.environ.get("PATH", os.defpath), untrusted)
    for entry in (*directories, str(own)):
        directory = (base or Path.cwd()) / entry
        for candidate in _candidates(name):
            found = shutil.which(os.path.join(directory, candidate))
            if found and not (directory != own and _links_into(found, untrusted)):
                return found
    return None


def _links_into(executable: str, untrusted: Path | None) -> bool:
    """Um link fora do projeto pode apontar para um programa de dentro dele."""
    return untrusted is not None and Path(executable).resolve().is_relative_to(untrusted.resolve())


def _candidates(name: str) -> list[str]:
    """Nomes a testar: no Windows o Python 3.11 não aplica o PATHEXT a um caminho."""
    if sys.platform != "win32":
        return [name]
    suffixes = os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep)
    named = [name] if Path(name).suffix else []
    return named + [name + suffix for suffix in suffixes if suffix]


def run_command(command: list[str], context: AnalysisContext) -> tuple[int, str, str]:
    untrusted = untrusted_root(context)
    # Caminho absoluto já foi escolhido por quem chamou (ferramenta do projeto autorizada).
    executable = (
        command[0]
        if Path(command[0]).is_absolute()
        else find_executable(command[0], untrusted, context.root)
    )
    if executable is None:
        raise ToolUnavailableError(command[0])
    argv = [executable, *command[1:]]
    # `npm test` roda código do repositório: não é o auditor, e não recebe proxy
    # nem certificados, que podem conter credenciais.
    # Caminho absoluto é ferramenta instalada no próprio projeto, com a mesma confiança.
    installed = Path(command[0]).is_absolute()
    project_script = installed or command[:2] == ["npm", "test"]
    tool = "npm-test" if project_script else command[0]
    environment = child_environment(tool, context.passthrough_env)
    restrict_environment(environment, untrusted)
    if installed:
        # Evita modo interativo e gravação de snapshots novos no projeto.
        environment["CI"] = "true"
    if context.coverage_file is not None:
        environment["COVERAGE_FILE"] = str(context.coverage_file)
    try:
        if project_script and sys.platform != "win32":
            return _run_process_group(argv, context, environment)
        result = subprocess.run(
            argv,
            cwd=context.root,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=context.timeout_seconds,
            check=False,
            shell=False,
            env=environment,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = (
            exc.stdout.decode(errors="replace")
            if isinstance(exc.stdout, bytes)
            else exc.stdout or ""
        )
        stderr = (
            exc.stderr.decode(errors="replace")
            if isinstance(exc.stderr, bytes)
            else exc.stderr or ""
        )
        raise TimeoutError(
            f"Comando excedeu {context.timeout_seconds}s: {command[0]}\n{stdout}\n{stderr}"
        ) from exc
    return result.returncode, result.stdout, result.stderr


def _run_process_group(
    argv: list[str], context: AnalysisContext, environment: dict[str, str]
) -> tuple[int, str, str]:
    """Como `subprocess.run`, mas o timeout encerra também os processos filhos.

    O npm roda o script em um shell: matar só o npm deixaria os testes rodando.
    A entrada vazia evita que um executor entre em modo interativo.
    """
    if sys.platform == "win32":
        raise OSError("grupos de processo exigem POSIX")
    with subprocess.Popen(
        argv,
        cwd=context.root,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        errors="replace",
        env=environment,
        start_new_session=True,
    ) as process:
        try:
            stdout, stderr = process.communicate(timeout=context.timeout_seconds)
        except BaseException:
            # Inclui Ctrl+C: o grupo separado não recebe o sinal do terminal.
            with suppress(ProcessLookupError, PermissionError):
                os.killpg(process.pid, signal.SIGKILL)
            raise
    return process.returncode, stdout, stderr
