"""Late-bound references between portal modules.

Settings are re-applied at runtime by rebinding module globals of
portal.settings (``global`` statements), and some modules call functions that
live in modules imported after them. Reading those names through a
LazyModule always returns the current value and avoids circular imports.
"""

import importlib


class LazyModule:
    __slots__ = ("_name",)

    def __init__(self, name: str):
        self._name = name

    def __getattr__(self, attr):
        return getattr(importlib.import_module(self._name), attr)

    def __repr__(self):
        return f"<LazyModule {self._name}>"
