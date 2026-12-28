"""Um projeto hostil não pode fazer a análise estática executar código dele."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import pytest

from sentinela.analyzers.commands import (
    find_executable,
    restrict_environment,
    safe_search_path,
    untrusted_root,
)
from sentinela.collector import collect_context
from sentinela.orchestrator import review
from sentinela.remote_git import working_tree_revision

_PROGRAMS = ("bandit", "radon", "git")


@pytest.fixture
def hostile(tmp_path: Path) -> tuple[Path, Path]:
    """Projeto com programas e módulos que deixam uma marca se forem executados."""
    project = tmp_path / "hostil"
    marker = tmp_path / "marca"
    (project / "bin").mkdir(parents=True)
    (project / "app.py").write_text("eval(input())\n", encoding="utf-8")
    for folder in (project, project / "bin"):
        for name in _PROGRAMS:
            if sys.platform == "win32":
                (folder / f"{name}.bat").write_text(f'@echo x>>"{marker}"\n', encoding="utf-8")
            else:
                script = folder / name
                script.write_text(f"#!/bin/sh\necho x >> '{marker}'\n", encoding="utf-8")
                script.chmod(0o755)
    # O nome "radon" na raiz vira um pacote Python, para o caso do PYTHONPATH relativo.
    (project / "radon").unlink(missing_ok=True)
    package = project / "radon"
    package.mkdir()
    (package / "__init__.py").write_text(f"open({str(marker)!r}, 'w').close()\n", encoding="utf-8")
    return project, marker


@pytest.mark.parametrize("entry", [".", "bin", "{project}", "{project}/bin"])
def test_static_review_does_not_run_programs_from_the_project(
    hostile: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, entry: str
) -> None:
    project, marker = hostile
    monkeypatch.chdir(project)
    path = entry.format(project=project)
    monkeypatch.setenv("PATH", os.pathsep.join([path, os.environ["PATH"]]))
    monkeypatch.setenv("PYTHONPATH", ".")

    context = collect_context(project)
    report = review(context, revision=working_tree_revision(project))

    assert report.findings
    assert not marker.exists()


def test_current_directory_is_never_searched(
    hostile: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    project, _ = hostile
    monkeypatch.chdir(project)
    monkeypatch.setenv("PATH", str(tmp_path / "vazio"))
    assert find_executable("git") is None


def test_authorized_execution_keeps_the_tools_of_the_project(tmp_path: Path) -> None:
    value = os.pathsep.join(["src", str(tmp_path / ".venv" / "bin")])
    assert untrusted_root(collect_context(tmp_path, run_tests=True)) is None
    assert safe_search_path(value, None) == value.split(os.pathsep)
    assert safe_search_path(value, tmp_path) == []


def test_environment_of_sentinela_is_trusted_inside_the_project() -> None:
    own = str(Path(sys.executable).parent)
    assert safe_search_path(own, Path(own).parent) == [own]


def test_tool_found_only_inside_the_project_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "projeto"
    project.mkdir()
    (project / "a.py").write_text("x = 1\n", encoding="utf-8")
    name = "ruff.bat" if sys.platform == "win32" else "ruff"
    (project / name).write_text("", encoding="utf-8")
    (project / name).chmod(0o755)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "python"))
    monkeypatch.setenv("PATH", str(project))

    warnings = review(collect_context(project, enabled_tools=("ruff",))).warnings

    assert any("ruff" in item and "dentro do projeto analisado" in item for item in warnings)


def test_missing_path_has_a_readable_message(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="O caminho não existe"):
        collect_context(tmp_path / "nao-existe")


def test_action_never_imports_python_modules_from_the_reviewed_repository() -> None:
    action = (Path(__file__).parents[1] / "action.yml").read_text(encoding="utf-8")
    calls = re.findall(r"(?:run: |\$\()python\S*( \S+)", action)
    assert calls and set(calls) == {" -I"}


def _plant(path: Path, marker: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        path = path.with_suffix(".bat")
        path.write_text(f'@echo x>>"{marker}"\n', encoding="utf-8")
    else:
        path.write_text(f"#!/bin/sh\necho x >> '{marker}'\n", encoding="utf-8")
        path.chmod(0o755)
    return path


def test_dependency_audit_does_not_run_the_auditor_of_the_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project, marker = tmp_path / "projeto", tmp_path / "marca"
    _plant(project / "bin" / "pip-audit", marker)
    (project / "requirements.txt").write_text("six==1.16.0\n", encoding="utf-8")
    monkeypatch.setattr(sys, "executable", str(tmp_path / "python"))
    monkeypatch.setenv("PATH", str(project / "bin"))

    warnings = review(collect_context(project, allow_network_audit=True)).warnings

    assert not marker.exists()
    assert any("pip-audit" in item for item in warnings)


@pytest.mark.skipif(sys.platform == "win32", reason="criar link exige privilégio no Windows")
def test_link_outside_the_project_to_a_program_inside_it_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project, outside = tmp_path / "projeto", tmp_path / "fora"
    planted = _plant(project / "bandit", tmp_path / "marca")
    outside.mkdir()
    (outside / "bandit").symlink_to(planted)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "python"))
    monkeypatch.setenv("PATH", str(outside))

    assert find_executable("bandit", project) is None
    assert find_executable("bandit") == str(outside / "bandit")


def test_authorized_execution_finds_tools_in_a_relative_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "projeto"
    planted = _plant(project / "bin" / "ferramenta", tmp_path / "marca")
    monkeypatch.setenv("PATH", "bin")

    found = find_executable("ferramenta", None, project)

    assert found is not None and Path(found).samefile(planted)
    assert find_executable("ferramenta", project, project) is None


@pytest.mark.parametrize(
    "name", ["PYTHONPATH", "PYTHONHOME", "LD_LIBRARY_PATH", "PYENV_ROOT", "VIRTUAL_ENV"]
)
def test_environment_never_points_processes_into_the_project(tmp_path: Path, name: str) -> None:
    for value in (".", str(tmp_path), str(tmp_path / "lib")):
        environment = {name: value}
        restrict_environment(environment, tmp_path)
        assert name not in environment


def test_user_packages_are_off_when_the_home_is_in_the_project(tmp_path: Path) -> None:
    inside = {"HOME": str(tmp_path)}
    outside = {"HOME": str(tmp_path.parent)}
    restrict_environment(inside, tmp_path)
    restrict_environment(outside, tmp_path)

    assert inside["PYTHONNOUSERSITE"] == "1"
    assert "PYTHONNOUSERSITE" not in outside


def test_sitecustomize_of_the_project_is_not_loaded_through_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project, marker = tmp_path / "projeto", tmp_path / "marca"
    project.mkdir()
    (project / "app.py").write_text("eval(input())\n", encoding="utf-8")
    (project / "sitecustomize.py").write_text(
        f"open({str(marker)!r}, 'w').close()\n", encoding="utf-8"
    )
    monkeypatch.setenv("PYTHONPATH", str(project))
    monkeypatch.setenv("PYTHONHOME", str(project))

    assert review(collect_context(project)).findings
    assert not marker.exists()
