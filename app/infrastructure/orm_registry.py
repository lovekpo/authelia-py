"""Import side-effect module: registers every ORM model on ``Base.metadata``.

Models live in ``app/domain/<feature>/repositories/models/*.py``. They are discovered
automatically so a new model only needs a new module (plus an Alembic revision).
"""

from __future__ import annotations

import importlib
import pkgutil
from pathlib import Path

_DOMAIN_DIR = Path(__file__).resolve().parent.parent / "domain"


def _import_models() -> list[str]:
    imported: list[str] = []
    for models_dir in sorted(_DOMAIN_DIR.glob("*/repositories/models")):
        feature = models_dir.parent.parent.name
        package = f"app.domain.{feature}.repositories.models"
        for module in pkgutil.iter_modules([str(models_dir)]):
            name = f"{package}.{module.name}"
            importlib.import_module(name)
            imported.append(name)
    return imported


MODEL_MODULES = _import_models()
