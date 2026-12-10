"""WSGI entry point (gunicorn ``app:app``). The code lives in the portal package.

This module also acts as a facade over the portal modules, so existing code
and tests can keep using ``app.<name>``:

* reading ``app.X`` returns the current value of X from the portal module
  that defines it (settings rebound at runtime included);
* setting ``app.X`` (for example ``monkeypatch.setattr(app, "_graphql", ...)``)
  rebinds X in every portal module that holds the same object, so callers in
  any module see the new value.
"""

import sys
import types

import portal
from portal import app  # noqa: F401  (gunicorn app:app)

_MISSING = object()
_ORIGINALS = {}  # name -> [(portal module, original value)] for forwarded sets


class _PortalFacade(types.ModuleType):
    def __getattr__(self, name):
        for mod in portal.MODULES:
            value = mod.__dict__.get(name, _MISSING)
            if value is not _MISSING:
                return value
        raise AttributeError(f"module {self.__name__!r} has no attribute {name!r}")

    def __setattr__(self, name, value):
        holders = [mod for mod in portal.MODULES if name in mod.__dict__]
        if name.startswith("__") or name == "app" or not holders:
            return super().__setattr__(name, value)
        current = self.__getattr__(name)
        same = [mod for mod in holders if mod.__dict__[name] is current]
        _ORIGINALS.setdefault(name, [(mod, current) for mod in same])
        for mod in same:
            setattr(mod, name, value)
        return None

    def __delattr__(self, name):
        # Undo of a forwarded set (pytest's monkeypatch restores this way):
        # put the original object back in the portal modules.
        if name in _ORIGINALS:
            for mod, value in _ORIGINALS.pop(name):
                setattr(mod, name, value)
            return None
        if name not in self.__dict__ and any(name in mod.__dict__ for mod in portal.MODULES):
            return None  # already restored (the same name patched twice)
        return super().__delattr__(name)


sys.modules[__name__].__class__ = _PortalFacade


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
