"""Leitura de uma branch remota pelo Git instalado na estação."""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from sentinela.analyzers.commands import find_executable, restrict_environment


class RemoteGitError(RuntimeError):
    """Falha de acesso a um repositório remoto."""


def repository_url(value: str) -> str:
    if any(character.isspace() or ord(character) < 32 for character in value):
        raise ValueError("Informe a URL HTTPS de clonagem do repositório.")
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or "?" in value
        or "#" in value
        or "\\" in value
        or len(parsed.path.strip("/").split("/")) < 2
    ):
        raise ValueError("Informe a URL HTTPS de clonagem, sem credenciais ou parâmetros.")
    return value.rstrip("/")


def _git(cwd: Path, *arguments: str, network: bool = False) -> str:
    # O Git nunca vem de dentro da pasta consultada, que pode ser o projeto analisado.
    git = find_executable("git", cwd)
    if git is None:
        raise RemoteGitError("Instale o Git para acessar repositórios remotos.")
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    restrict_environment(env, cwd)
    if not network:
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        env["GIT_CONFIG_GLOBAL"] = os.devnull
    try:
        result = subprocess.run(
            [
                git,
                "-c",
                "protocol.allow=never",
                "-c",
                "protocol.https.allow=always",
                "-c",
                f"core.hooksPath={os.devnull}",
                "-c",
                "core.askPass=",
                "-c",
                "submodule.recurse=false",
                *arguments,
            ],
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=60,
            check=True,
        )
    except FileNotFoundError as exc:
        raise RemoteGitError("Instale o Git para acessar repositórios remotos.") from exc
    except subprocess.TimeoutExpired as exc:
        raise RemoteGitError("O Git excedeu o tempo limite.") from exc
    except subprocess.CalledProcessError as exc:
        raise RemoteGitError(
            "O Git não conseguiu acessar o repositório ou a branch. Confira a URL e as permissões."
        ) from exc
    return result.stdout.decode("utf-8", errors="replace")


def list_branches(url: str) -> list[str]:
    url = repository_url(url)
    with TemporaryDirectory(prefix="sentinela-refs-") as folder:
        refs = _git(Path(folder), "ls-remote", "--heads", "--", url, network=True)
    prefix = "refs/heads/"
    return sorted(
        line.partition("\t")[2][len(prefix) :]
        for line in refs.splitlines()
        if line.partition("\t")[2].startswith(prefix)
    )


@contextmanager
def checkout_branch(
    url: str, branch: str, *, commit: str | None = None
) -> Iterator[tuple[Path, str]]:
    url = repository_url(url)
    ref = f"refs/heads/{branch}"
    if commit is not None and re.fullmatch(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})", commit) is None:
        raise ValueError("Informe o SHA completo do commit.")
    with TemporaryDirectory(prefix="sentinela-checkout-") as folder:
        path = Path(folder).resolve()
        _git(path, "check-ref-format", ref)
        _git(path, "init", "--quiet", "--template=")
        _git(
            path,
            "fetch",
            "--depth=1",
            "--no-tags",
            "--no-recurse-submodules",
            "--",
            url,
            commit or ref,
            network=True,
        )
        _git(path, "checkout", "--quiet", "--detach", "FETCH_HEAD")
        resolved = _git(path, "rev-parse", "HEAD").strip()
        if commit is not None and resolved.casefold() != commit.casefold():
            raise RemoteGitError("O servidor devolveu uma revisão diferente da solicitada.")
        yield path, resolved


def working_tree_revision(path: Path) -> str:
    try:
        commit = _git(path, "rev-parse", "--verify", "HEAD").strip()
    except RemoteGitError:
        return "Arquivos locais"
    return f"Arquivos locais · HEAD {commit}"
