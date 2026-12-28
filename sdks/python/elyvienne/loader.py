from __future__ import annotations

import importlib.abc
import importlib.machinery
import sys
from pathlib import Path
from typing import Optional

from .client import ElyvienneClient


class ElyvienneLoader(importlib.abc.Loader):
    def __init__(
        self,
        client: ElyvienneClient,
        enc_path: Path,
        resource_id: str,
        is_package: bool,
    ) -> None:
        self._client = client
        self._enc_path = enc_path
        self._resource_id = resource_id
        self._is_package = is_package

    def create_module(self, spec: importlib.machinery.ModuleSpec):
        return None

    def exec_module(self, module) -> None:
        plaintext = self._client.decrypt_file(
            self._enc_path, expected_resource_id=self._resource_id
        )
        source = plaintext.decode("utf-8")
        if self._is_package:
            module.__path__ = [str(self._enc_path.parent)]
        code = compile(source, f"elyvienne://{self._resource_id}", "exec", dont_inherit=True)
        exec(code, module.__dict__)


class ElyvienneFinder(importlib.abc.MetaPathFinder):
    """MetaPathFinder that imports encrypted `.py.enc` modules strictly in RAM."""

    def __init__(self, client: ElyvienneClient, enc_root: str | Path) -> None:
        self._client = client
        self._enc_root = Path(enc_root).resolve()

    def find_spec(
        self,
        fullname: str,
        path: Optional[list[str]] = None,
        target=None,
    ) -> Optional[importlib.machinery.ModuleSpec]:
        parts = fullname.split(".")
        rel_pkg = Path(*parts) / "__init__.py.enc"
        pkg_candidate = self._enc_root / rel_pkg
        if pkg_candidate.is_file():
            res_id = "/" + "/".join([*parts, "__init__.py"])
            loader = ElyvienneLoader(self._client, pkg_candidate, res_id, is_package=True)
            return importlib.machinery.ModuleSpec(
                fullname, loader, is_package=True, origin=f"elyvienne://{res_id}"
            )

        rel_mod = Path(*parts[:-1], f"{parts[-1]}.py.enc") if len(parts) > 1 else Path(f"{parts[0]}.py.enc")
        mod_candidate = self._enc_root / rel_mod
        if mod_candidate.is_file():
            res_id = "/" + "/".join([*parts[:-1], f"{parts[-1]}.py"])
            loader = ElyvienneLoader(self._client, mod_candidate, res_id, is_package=False)
            return importlib.machinery.ModuleSpec(
                fullname, loader, is_package=False, origin=f"elyvienne://{res_id}"
            )

        return None


def install_import_hook(client: ElyvienneClient, enc_root: str | Path) -> ElyvienneFinder:
    """Disables `.pyc` disk bytecode writes and installs `ElyvienneFinder` on `sys.meta_path`."""
    sys.dont_write_bytecode = True
    finder = ElyvienneFinder(client, enc_root)
    sys.meta_path.insert(0, finder)
    return finder
