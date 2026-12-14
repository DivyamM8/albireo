"""Built-in reference data (brand list, free-mail providers)."""

from __future__ import annotations

import json
from functools import cache
from importlib.resources import files
from typing import Any


@cache
def load_json(name: str) -> Any:
    return json.loads(files(__package__).joinpath(name).read_text("utf-8"))
