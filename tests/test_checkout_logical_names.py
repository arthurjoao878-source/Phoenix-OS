"""Uppercase, space and accented names in registered development checkouts."""

from __future__ import annotations

import os
import sys
import unicodedata
from fnmatch import fnmatchcase
from pathlib import Path
from uuid import UUID

import pytest

import test_rfc0039_native_tool_task_end_to_end as native_task
from phoenix_os.agent import AgentRunId
from phoenix_os.agent.checkout_workspace import (
    CheckoutTargetUnavailableError,
    RegisteredDevelopmentCheckout,
    RegisteredDevelopmentCheckoutAdapter,
    canonical_checkout_logical_path,
    checkout_logical_path_from_resource,
    checkout_path_resource,
    checkout_prefix_resource,
)
from phoenix_os.agent.errors import AgentCodecError
from phoenix_os.authority import BUILTIN_AUTHORITY_CATALOG
from phoenix_os.policy import PolicyRequest
from test_rfc0039_task_resume_from_text import _Stopped

_RUN_ID = AgentRunId(UUID("10000000-0000-4000-8000-000000000001"))
_WORKSPACE_ID = UUID("20000000-0000-4000-8000-000000000002")
_BASE = f"development-checkout:{_WORKSPACE_ID}/path:"

_ACCEPTED = (
    "README.md",
    "src/README.md",
    "Docs/Guia Rápido.md",
    "src/Ação e Reação.py",
    "src/ÀÖØöøÿ.txt",
    "src/a  b.txt",
)
_REJECTED = (
    "src/.GIT/config",
    "src/.Git",
    "src/.HG",
    "src/.sVn/entries",
    "src/CON",
    "src/Con.txt",
    "src/con .txt",
    "src/LPT1.md",
    "src/COM\u00b9.txt",
    "src/file ",
    "src/ file",
    "src /file",
    "src/file.",
    "src/file. ",
    "src/.. /file",
    "src/ ",
    "src/File.txt:stream",
    "src/PROGRA~1",
    "src/[a]*.py",
    "src/a?.py",
    "src/a*b.py",
    "src/a\tb.py",
    "src/a\u00a0b.py",
    "src/a\u200bb.py",
    "src/a\u202eyp.txt",
    "src/\u0430pp.py",
    "src/a\u00d7b.py",
    "src/a\u00f7b.py",
    "src/\uff21.py",
    "src/\u212a.py",
    "src/\u0130.py",
    "src/\ud800.py",
    "src/A\u0301rvore.py",
    "src/.Phoenix-Patch-0123456789ABCDEF0123456789abcdef.TMP",
)


def _registration(*read_prefixes: str) -> RegisteredDevelopmentCheckout:
    return RegisteredDevelopmentCheckout(
        workspace_id=_WORKSPACE_ID,
        workspace_name="project",
        generation=1,
        root_identity="sha256:" + "0" * 64,
        read_prefixes=read_prefixes or ("src",),
    )


def _adapter(
    root: Path, *read_prefixes: str, **options: object
) -> RegisteredDevelopmentCheckoutAdapter:
    return RegisteredDevelopmentCheckoutAdapter(
        workspace_id=_WORKSPACE_ID,
        workspace_name="project",
        generation=1,
        root=root,
        read_prefixes=read_prefixes or ("src",),
        **options,  # type: ignore[arg-type]
    )


def _root(tmp_path: Path) -> Path:
    root = (tmp_path / "Project").resolve()
    (root / "src").mkdir(parents=True)
    return root


@pytest.mark.parametrize("path", _ACCEPTED)
def test_name_has_one_policy_safe_reversible_resource(path: str) -> None:
    resource = checkout_path_resource(_registration(), path)

    assert canonical_checkout_logical_path(path) == path
    assert resource.isascii() and resource == resource.lower()
    assert PolicyRequest(action="workspace.read", resource=resource).resource == resource
    assert BUILTIN_AUTHORITY_CATALOG.require("workspace.patch").accepts_resource(resource)
    assert checkout_logical_path_from_resource(resource.removeprefix(_BASE)) == path


def test_resource_encoding_is_exact_and_keeps_existing_names_unchanged() -> None:
    registration = _registration()
    assert checkout_path_resource(registration, "src/.env-a_b.py") == _BASE + "src/.env-a_b.py"
    assert checkout_path_resource(registration, "src/Á b") == _BASE + "src/:c3:81:20b"
    assert checkout_prefix_resource(registration, "Docs").endswith("/prefix::44ocs")


@pytest.mark.parametrize("path", _REJECTED)
def test_dangerous_or_misleading_name_is_rejected(path: str) -> None:
    with pytest.raises(ValueError):
        canonical_checkout_logical_path(path)


def test_paths_that_differ_only_by_case_or_accent_never_share_a_resource() -> None:
    paths = ("src/key", "SRC/key", "src/Key", "src/kéy", "src/kÉy", "src/k y", "src/k-y")
    registration = _registration()
    assert len({checkout_path_resource(registration, path) for path in paths}) == len(paths)

    allowed = checkout_path_resource(registration, "src") + "/*"
    granted = [p for p in paths if fnmatchcase(checkout_path_resource(registration, p), allowed)]
    assert granted == [path for path in paths if path.startswith("src/")]


@pytest.mark.parametrize(
    "escaped",
    (
        "src/README.md",
        "src/:61.py",
        "src/:2e:2e/x",
        "src/:2fx",
        "src/:5C.py",
        "src/:5",
        "src/:c3",
        "src/:ff",
        "src/:c1:81",
        "src/:20",
        "src/.:47:49:54/config",
        "src/a:00b",
        "../x",
        "",
    ),
)
def test_noncanonical_resource_text_is_never_decoded(escaped: str) -> None:
    with pytest.raises(ValueError):
        checkout_logical_path_from_resource(escaped)


@pytest.mark.parametrize(
    "escaped",
    (
        ".:47it/config",
        "src/.:47:49:54",
        "src/.:48:47/x",
        "src/.s:56n",
        "src/:61.py",
        "src/:2e:2e/x",
        "src/:2fx",
        "src/:c3",
        "src/:c3:97",
        "src/:c3:b7",
        "src/:c4:80",
        "src/a*",
    ),
)
def test_authority_catalog_rejects_unreviewed_escapes(escaped: str) -> None:
    entry = BUILTIN_AUTHORITY_CATALOG.require("workspace.patch")
    assert entry.accepts_resource(_BASE + "src/:41.py")
    assert not entry.accepts_resource(_BASE + escaped)


def test_escaped_resource_stays_within_durable_bounds() -> None:
    longest = "/".join(["src", "É" * 100, "É" * 48])
    assert len(checkout_path_resource(_registration(), longest)) <= 1_024
    with pytest.raises(ValueError, match="exceeds bound"):
        canonical_checkout_logical_path(longest + "É")


@pytest.mark.asyncio
async def test_list_and_read_use_the_stored_name(tmp_path: Path) -> None:
    root = _root(tmp_path)
    folder = root / "src" / "Ação e Reação"
    folder.mkdir()
    (folder / "README.md").write_text("olá", encoding="utf-8")
    (root / "src" / "nota [1].md").write_text("hidden", encoding="utf-8")
    adapter = _adapter(root)

    listed = await adapter.list("src")
    assert [entry.logical_path for entry in listed.entries] == ["src/Ação e Reação"]
    assert listed.excluded_count == 1
    inside = await adapter.list("src/Ação e Reação")
    assert [entry.logical_path for entry in inside.entries] == ["src/Ação e Reação/README.md"]
    result = await adapter.read("src/Ação e Reação/README.md", run_id=_RUN_ID)
    assert result.text == "olá"
    assert result.snapshot.logical_path == "src/Ação e Reação/README.md"


@pytest.mark.asyncio
async def test_other_spelling_of_a_stored_name_is_unavailable(tmp_path: Path) -> None:
    root = _root(tmp_path)
    (root / "src" / "Pkg").mkdir()
    (root / "src" / "Pkg" / "Éa.md").write_text("x", encoding="utf-8")
    adapter = _adapter(root, "src", "SRC", patch_prefixes=("src", "SRC"))

    assert (await adapter.read("src/Pkg/Éa.md", run_id=_RUN_ID)).text == "x"
    assert adapter._patch_target_for_commit("src/Pkg/Éa.md").name == "Éa.md"
    for alias in ("src/pkg/Éa.md", "src/Pkg/éa.md", "src/Pkg/Éa.MD", "SRC/Pkg/Éa.md"):
        with pytest.raises(CheckoutTargetUnavailableError):
            await adapter.read(alias, run_id=_RUN_ID)
        with pytest.raises(AgentCodecError):
            adapter._patch_target_for_commit(alias)
    for alias in ("src/pkg", "SRC"):
        with pytest.raises(CheckoutTargetUnavailableError):
            await adapter.list(alias)


@pytest.mark.asyncio
async def test_decomposed_stored_name_is_excluded(tmp_path: Path) -> None:
    root = _root(tmp_path)
    stored = unicodedata.normalize("NFD", "Ação.md")
    (root / "src" / stored).write_text("x", encoding="utf-8")
    if os.listdir(root / "src") != [stored]:
        pytest.skip("filesystem rewrites names")
    adapter = _adapter(root)

    listed = await adapter.list("src")
    assert (listed.entries, listed.excluded_count) == ((), 1)
    with pytest.raises(CheckoutTargetUnavailableError):
        await adapter.read("src/Ação.md", run_id=_RUN_ID)


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform != "win32", reason="Windows name aliases")
async def test_protected_file_stays_protected_under_every_spelling(tmp_path: Path) -> None:
    root = _root(tmp_path)
    protected = root / "src" / "Segredo É.toml"
    protected.write_text("secret", encoding="utf-8")
    adapter = _adapter(root, protected_paths=(protected,))

    assert (await adapter.list("src")).entries == ()
    for name in ("Segredo É.toml", "segredo é.toml", "SEGREDO É.TOML"):
        with pytest.raises(CheckoutTargetUnavailableError):
            await adapter.read(f"src/{name}", run_id=_RUN_ID)


def test_whole_task_reads_and_changes_a_file_with_such_a_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(native_task, "_FILE", "Meus Códigos/Exemplo Ação.py")
    status, _ = native_task._run(
        tmp_path,
        monkeypatch,
        native_task._patching_model,
        patch=True,
        answers="PREPARE\nAPPLY\n",
    )

    assert status == "completed"
    assert native_task._source(tmp_path) == native_task._TARGET
    shown = capsys.readouterr().err
    assert "+++ b/Meus Códigos/Exemplo Ação.py\n" in shown
    assert (
        "Phoenix applied the approved patch\nlogical_path=Meus Códigos/Exemplo Ação.py\n" in shown
    )


def test_stopped_task_resumes_on_a_file_with_such_a_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(native_task, "_FILE", "Meus Códigos/Exemplo Ação.py")
    stopped = _Stopped(tmp_path, monkeypatch)
    stopped.run_until(prompt=2)
    stopped.expire_lease()

    assert stopped.resume() == "completed"
    assert native_task._source(tmp_path) == native_task._TARGET
